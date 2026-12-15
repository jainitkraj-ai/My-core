package org.mycore.inspector;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import java.io.DataInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.json.JSONObject;

public class MyCoreSyncService extends Service {
    private static final String CHANNEL_ID = "mycore_dsra_channel";
    public static final int DEFAULT_PORT = 5050;
    public static final int DISCOVERY_PORT = 5051;
    public static final byte FLAG_DATA = 0x01;
    public static final byte FLAG_ACK = 0x02;
    public static final byte FLAG_CMD = 0x04;
    public static final byte FLAG_RESUME_REQ = 0x08;
    public static final byte FLAG_VERIFY = 0x10;
    public static final byte FLAG_HELLO = 0x20;
    public static final long UNKNOWN_TOTAL_SIZE = -1L; // 0xFFFFFFFFFFFFFFFFL on wire
    public static final int NDM_HEADER_SIZE = 74;
    public static final int PLAIN_CHUNK_CAP = 65536 - 28; // 28B ASTRA nonce+tag overhead inside 64 KB limit

    public static final String[] CANDIDATE_HOSTS = {
        "192.168.42.129", // Priority 1: USB RNDIS Virtual Ethernet
        "192.168.137.1",  // Priority 2: Wi-Fi Direct Group Owner
        "100.64.0.1"      // Priority 3: WireGuard / Tailscale Overlay
    };

    private static final Object DTN_DRAIN_LOCK = new Object();

    public static final class Endpoint {
        public final String host;
        public final int port;

        public Endpoint(String host, int port) {
            this.host = host;
            this.port = port;
        }

        @Override
        public String toString() {
            return host + ":" + port;
        }
    }

    private WifiManager.WifiLock wifiLock;
    private PowerManager.WakeLock wakeLock;
    private ScheduledExecutorService dtnScheduler;

    @Override
    public void onCreate() {
        super.onCreate();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID, "MyCore Tri-Mode Link", NotificationManager.IMPORTANCE_LOW
            );
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(ch);
        }

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ? new Notification.Builder(this, CHANNEL_ID)
            : new Notification.Builder(this);

        Notification notif = builder
            .setContentTitle("MyCore Edge Active")
            .setContentText("PCS Discovery + DSRA Tri-Mode & ASTRA DTN Ready")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .build();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(101, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        } else {
            startForeground(101, notif);
        }

        WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wm != null) {
            wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "MyCore:WifiLock");
            wifiLock.acquire();
        }

        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        if (pm != null) {
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "MyCore:WakeLock");
            wakeLock.acquire();
        }

        dtnScheduler = Executors.newSingleThreadScheduledExecutor();
        dtnScheduler.scheduleWithFixedDelay(() -> {
            try {
                AndroidDtnQueue q = new AndroidDtnQueue(getApplicationContext());
                int pending = q.countPending();
                q.close();
                if (pending > 0) {
                    String storedKey = KeystoreCredentialVault.loadPairingKey(getApplicationContext());
                    if (storedKey != null && storedKey.trim().length() >= 8) {
                        AstraCrypto bgCrypto = AstraCrypto.fromPreSharedPassphrase(
                            storedKey, "windows-ravan-core"
                        );
                        for (Endpoint ep : probeCandidateEndpoints(DEFAULT_PORT)) {
                            try (Socket sock = new Socket()) {
                                sock.connect(new InetSocketAddress(ep.host, ep.port), 2000);
                                sock.setSoTimeout(60000);
                                DeviceHandshake.authenticate(bgCrypto, sock.getOutputStream(), new DataInputStream(sock.getInputStream()));
                                drainDtnQueue(
                                    getApplicationContext(),
                                    bgCrypto,
                                    sock.getOutputStream(),
                                    new DataInputStream(sock.getInputStream())
                                );
                                break;
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }
            } catch (Exception ignored) {
            }
        }, 5, 5, TimeUnit.SECONDS);
    }

    public static Endpoint discoverDynamicEndpoint() {
        try (DatagramSocket udp = new DatagramSocket()) {
            udp.setBroadcast(true);
            udp.setSoTimeout(250);
            byte[] probe = "MCPCS1:PROBE".getBytes(StandardCharsets.US_ASCII);
            DatagramPacket pkt = new DatagramPacket(
                probe, probe.length, InetAddress.getByName("255.255.255.255"), DISCOVERY_PORT
            );
            udp.send(pkt);
            byte[] buf = new byte[128];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            udp.receive(resp);
            String msg = new String(resp.getData(), 0, resp.getLength(), StandardCharsets.US_ASCII).trim();
            if (msg.startsWith("MCPCS1:HERE:")) {
                int advertisedPort = Integer.parseInt(msg.substring("MCPCS1:HERE:".length()).trim());
                if (advertisedPort > 0 && advertisedPort <= 65535) {
                    return new Endpoint(resp.getAddress().getHostAddress(), advertisedPort);
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    public static List<Endpoint> probeCandidateEndpoints(int fallbackPort) {
        Set<String> seen = new LinkedHashSet<>();
        List<Endpoint> reachable = new ArrayList<>();

        Endpoint dynamic = discoverDynamicEndpoint();
        if (dynamic != null && isTcpReachable(dynamic.host, dynamic.port)) {
            seen.add(dynamic.toString());
            reachable.add(dynamic);
        }

        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (!(addr instanceof Inet4Address)) continue;
                    String ip = addr.getHostAddress();
                    int lastDot = ip.lastIndexOf('.');
                    if (lastDot <= 0) continue;
                    String prefix = ip.substring(0, lastDot);
                    String[] guesses = ip.startsWith("192.168.42.")
                        ? new String[]{prefix + ".129", prefix + ".1"}
                        : new String[]{prefix + ".1"};
                    for (String guess : guesses) {
                        if (!guess.equals(ip)) {
                            Endpoint ep = new Endpoint(guess, fallbackPort);
                            if (!seen.contains(ep.toString()) && isTcpReachable(ep.host, ep.port)) {
                                seen.add(ep.toString());
                                reachable.add(ep);
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }

        for (String host : CANDIDATE_HOSTS) {
            Endpoint ep = new Endpoint(host, fallbackPort);
            if (!seen.contains(ep.toString()) && isTcpReachable(ep.host, ep.port)) {
                seen.add(ep.toString());
                reachable.add(ep);
            }
        }
        return reachable;
    }

    public static String probeBestHost(int port) {
        List<Endpoint> endpoints = probeCandidateEndpoints(port);
        return endpoints.isEmpty() ? null : endpoints.get(0).toString();
    }

    private static boolean isTcpReachable(String host, int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 200);
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    public static byte[] packNdmFrameJavaFallback(
            byte flags, byte[] msgId16, long offset, long totalSize, byte[] authTag32, byte[] ciphertext) {
        ByteBuffer buf = ByteBuffer.allocate(NDM_HEADER_SIZE + ciphertext.length).order(ByteOrder.LITTLE_ENDIAN);
        buf.put((byte) 'M').put((byte) 'C').put((byte) 'N').put((byte) 'D');
        buf.put((byte) 2);
        buf.put(flags);
        buf.put(Arrays.copyOf(msgId16, 16));
        buf.putLong(offset);
        buf.putLong(totalSize);
        buf.putInt(ciphertext.length);
        buf.put(Arrays.copyOf(authTag32, 32));
        buf.put(ciphertext);
        return buf.array();
    }

    public static byte[] buildEncryptedFrame(
            AstraCrypto crypto, byte flags, byte[] msgId16, long offset, long totalSize, byte[] plaintext)
            throws Exception {
        byte[] id16 = Arrays.copyOf(msgId16, 16);
        byte[] sealed = crypto.sealPayload(plaintext, id16);
        byte[] tag32 = crypto.computeFrameTag(id16, offset, totalSize, flags, sealed);
        byte[] packed = SignalCore.tryPackNdmV2(flags, id16, offset, totalSize, tag32, sealed);
        return packed != null ? packed : packNdmFrameJavaFallback(flags, id16, offset, totalSize, tag32, sealed);
    }

    public static boolean verifyAckHeader(
            AstraCrypto crypto, byte[] ackHdr, byte[] expectedMsgId16, long expectedOffset, long expectedTotalSize)
            throws Exception {
        if (ackHdr == null || ackHdr.length != NDM_HEADER_SIZE) {
            return false;
        }
        ByteBuffer hb = ByteBuffer.wrap(ackHdr).order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[4];
        hb.get(magic);
        byte ver = hb.get();
        byte rFlags = hb.get();
        byte[] rId = new byte[16];
        hb.get(rId);
        long rOffset = hb.getLong();
        long rTotal = hb.getLong();
        int rPayLen = hb.getInt();
        byte[] rTag = new byte[32];
        hb.get(rTag);

        if (magic[0] != 'M' || magic[1] != 'C' || magic[2] != 'N' || magic[3] != 'D') {
            return false;
        }
        if (ver != 2 || rFlags != FLAG_ACK || rPayLen != 0) {
            return false;
        }
        if (!Arrays.equals(rId, expectedMsgId16) || rOffset != expectedOffset || rTotal != expectedTotalSize) {
            return false;
        }
        return crypto.verifyFrameTag(expectedMsgId16, expectedOffset, expectedTotalSize, FLAG_ACK, new byte[0], rTag);
    }

    public static byte[] readAndVerifyCommandResponse(
            AstraCrypto crypto, DataInputStream in, byte[] expectedMsgId16) throws Exception {
        byte[] respHdr = new byte[NDM_HEADER_SIZE];
        in.readFully(respHdr);
        ByteBuffer hb = ByteBuffer.wrap(respHdr).order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[4];
        hb.get(magic);
        byte ver = hb.get();
        byte rFlags = hb.get();
        byte[] rId = new byte[16];
        hb.get(rId);
        long rOffset = hb.getLong();
        long rTotal = hb.getLong();
        int rPayLen = hb.getInt();
        byte[] rTag = new byte[32];
        hb.get(rTag);

        if (magic[0] != 'M' || magic[1] != 'C' || magic[2] != 'N' || magic[3] != 'D') {
            throw new SecurityException("Invalid NDM magic on command response");
        }
        if (ver != 2 || rFlags != FLAG_ACK || rPayLen <= 0 || rPayLen > 65536) {
            throw new SecurityException("Invalid NDM v2 command response header (payLen=" + rPayLen + ")");
        }
        if (!Arrays.equals(rId, expectedMsgId16) || rOffset != 0) {
            throw new SecurityException("Command response msgId/offset mismatch");
        }
        byte[] respCt = new byte[rPayLen];
        in.readFully(respCt);

        if (!crypto.verifyFrameTag(rId, rOffset, rTotal, rFlags, respCt, rTag)) {
            throw new SecurityException("HMAC tag mismatch on command response");
        }
        return crypto.openPayload(respCt, rId);
    }

    public static long queryResumeOffset(
            AstraCrypto crypto, OutputStream out, DataInputStream in, byte[] msgId16) {
        try {
            byte[] req = buildEncryptedFrame(crypto, FLAG_RESUME_REQ, msgId16, 0, 0, new byte[0]);
            out.write(req);
            out.flush();
            byte[] ackHdr = new byte[NDM_HEADER_SIZE];
            in.readFully(ackHdr);
            ByteBuffer hb = ByteBuffer.wrap(ackHdr).order(ByteOrder.LITTLE_ENDIAN);
            byte[] magic = new byte[4];
            hb.get(magic);
            byte ver = hb.get();
            byte rFlags = hb.get();
            byte[] rId = new byte[16];
            hb.get(rId);
            long savedOffset = hb.getLong();
            long rTotal = hb.getLong();
            int rPayLen = hb.getInt();
            byte[] rTag = new byte[32];
            hb.get(rTag);
            if (magic[0] == 'M' && magic[1] == 'C' && magic[2] == 'N' && magic[3] == 'D'
                    && ver == 2 && rFlags == FLAG_ACK && rPayLen == 0
                    && Arrays.equals(rId, msgId16)
                    && crypto.verifyFrameTag(msgId16, savedOffset, rTotal, FLAG_ACK, new byte[0], rTag)) {
                return Math.max(0L, savedOffset);
            }
        } catch (Exception ignored) {
        }
        return 0L;
    }

    private static boolean verified(AstraCrypto crypto, DataInputStream in, byte[] id, long total) throws Exception {
        byte[] header = new byte[NDM_HEADER_SIZE];
        in.readFully(header);
        if (verifyAckHeader(crypto, header, id, total, total)) return true;
        ByteBuffer b = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        byte[] reason = "VERIFY_REJECTED".getBytes(StandardCharsets.US_ASCII);
        if (b.getInt(0) != 0x444e434d || header[4]!=2 || header[5]!=FLAG_ACK ||
            !Arrays.equals(id, Arrays.copyOfRange(header,6,22)) || b.getLong(22)!=0 ||
            b.getLong(30)!=reason.length || b.getInt(38)!=reason.length+28)
            throw new SecurityException("Invalid integrity acknowledgement");
        byte[] wire = new byte[reason.length+28];
        in.readFully(wire);
        if (!crypto.verifyFrameTag(id,0,reason.length,FLAG_ACK,wire,Arrays.copyOfRange(header,42,74)) ||
            !Arrays.equals(reason,crypto.openPayload(wire,id)))
            throw new SecurityException("Unauthenticated integrity response");
        return false;
    }

    private static int drainDtnQueue(
            Context ctx, AstraCrypto crypto, OutputStream out, DataInputStream in) throws Exception {
        synchronized (DTN_DRAIN_LOCK) {
            int drained = 0;
            AndroidDtnQueue queue = new AndroidDtnQueue(ctx);
            try {
                while (true) {
                    List<AndroidDtnQueue.QueuedFrame> batch = queue.pendingBatch();
                    if (batch.isEmpty()) {
                        break;
                    }
                    for (AndroidDtnQueue.QueuedFrame item : batch) {
                        // Issue 15: Quarantine malformed records instead of looping forever or blocking valid bundles
                        if (item.frame == null || item.frame.length < NDM_HEADER_SIZE) {
                            queue.quarantineBundle(item.id, item.msgIdHex, item.frame, "Frame truncated below 74-byte NDM header");
                            continue;
                        }
                        ByteBuffer reqBuf = ByteBuffer.wrap(item.frame, 0, NDM_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
                        byte m0 = reqBuf.get(0), m1 = reqBuf.get(1), m2 = reqBuf.get(2), m3 = reqBuf.get(3);
                        byte ver = reqBuf.get(4);
                        byte reqFlags = reqBuf.get(5);
                        if (m0 != 'M' || m1 != 'C' || m2 != 'N' || m3 != 'D' || ver != 2) {
                            queue.quarantineBundle(item.id, item.msgIdHex, item.frame, "Corrupt NDM v2 magic/version header");
                            continue;
                        }
                        byte[] expId = new byte[16];
                        reqBuf.position(6);
                        reqBuf.get(expId);
                        long expOffset = reqBuf.getLong();
                        long expTotal = reqBuf.getLong();
                        int payLen = reqBuf.getInt();
                        if ((reqFlags != FLAG_CMD && reqFlags != FLAG_DATA && reqFlags != FLAG_VERIFY) || payLen < 28 || payLen > 65536 || item.frame.length != NDM_HEADER_SIZE + payLen) {
                            queue.quarantineBundle(item.id, bytesToHex(expId), item.frame, "Declared payload length mismatches frame size");
                            continue;
                        }

                        out.write(item.frame);
                        out.flush();

                        if (reqFlags == FLAG_CMD) {
                            byte[] decryptedReply = readAndVerifyCommandResponse(crypto, in, expId);
                            String replyJson = new String(decryptedReply, StandardCharsets.UTF_8);
                            JSONObject obj = new JSONObject(replyJson);
                            String status = obj.optString("status", "ok");
                            if ("denied".equalsIgnoreCase(status) || "error".equalsIgnoreCase(status)) {
                                queue.recordRejectedCommand(item.id, bytesToHex(expId), "", item.frame,
                                        "denied".equalsIgnoreCase(status) ? "Permission denied" : "Command failed");
                            } else {
                                queue.deleteAcked(item.id);
                                drained++;
                            }
                        } else if (reqFlags == FLAG_VERIFY) {
                            boolean ok = verified(crypto, in, expId, expTotal);
                            queue.finishVerification(item.id, bytesToHex(expId), expTotal, ok);
                            if (ok) drained++;
                        } else {
                            byte[] ackHdr = new byte[NDM_HEADER_SIZE];
                            in.readFully(ackHdr);
                            if (verifyAckHeader(crypto, ackHdr, expId, expOffset, expTotal)) {
                                queue.deleteAcked(item.id);
                                drained++;
                            } else {
                                throw new SecurityException("Unauthenticated or mismatched FLAG_ACK from peer; retaining DTN bundle.");
                            }
                        }
                    }
                }
            } finally {
                queue.close();
            }
            return drained;
        }
    }

    public static String sendStreamedFile(
            Context ctx, String pairingKey, String displayName, InputStream fileStream, long totalSize, int port) {
        return sendStreamedFile(ctx, pairingKey, displayName, null, fileStream, totalSize, port);
    }

    public static String sendStreamedFile(
            Context ctx,
            String pairingKey,
            String displayName,
            String transferKey,
            InputStream fileStream,
            long totalSize,
            int port) {
        return stream(ctx, pairingKey, displayName, transferKey, fileStream, totalSize, port, false);
    }

    private static String stream(Context ctx, String pairingKey, String displayName, String transferKey,
            InputStream fileStream, long totalSize, int port, boolean localTest) {
        if (pairingKey == null || pairingKey.trim().length() < 8) {
            return "Security error: Enter the >=8-character ASTRA Pairing Key from your receiver first.";
        }
        String effectiveTransferKey = (transferKey != null && !transferKey.isEmpty())
            ? transferKey
            : (displayName + "|" + totalSize);

        byte[] msgId;
        if (localTest) {
            msgId = new byte[16];
            new SecureRandom().nextBytes(msgId);
        } else {
            AndroidDtnQueue idStore = new AndroidDtnQueue(ctx);
            try { msgId = idStore.getOrCreateTransferMsgId(effectiveTransferKey); }
            finally { idStore.close(); }
        }
        String msgIdHex = bytesToHex(msgId);

        try {
            AstraCrypto crypto = AstraCrypto.fromPreSharedPassphrase(pairingKey, "windows-ravan-core");
            MessageDigest fileDigest = MessageDigest.getInstance("SHA-256");
            byte[] chunkBuf = new byte[PLAIN_CHUNK_CAP];
            boolean unknownLength = totalSize < 0L;

            List<Endpoint> endpoints = localTest
                ? java.util.Collections.singletonList(new Endpoint("127.0.0.1", port))
                : probeCandidateEndpoints(port);
            if (endpoints.isEmpty()) {
                return enqueueRemainingStream(
                    ctx, crypto, msgId, msgIdHex, fileDigest, null, 0L, null, fileStream, chunkBuf, 0L, totalSize, 0
                );
            }

            long offset = 0L;
            int chunks = 0;
            for (Endpoint ep : endpoints) {
                byte[] pendingVerify = null;
                long verifySize = 0;
                byte[] unackedFrame = null;
                byte[] unackedPlainSlice = null;
                long unackedOffset = offset;
                try (Socket sock = new Socket()) {
                    sock.connect(new InetSocketAddress(ep.host, ep.port), 2000);
                    sock.setSoTimeout(60000);
                    OutputStream out = sock.getOutputStream();
                    DataInputStream in = new DataInputStream(sock.getInputStream());

                    DeviceHandshake.authenticate(crypto, out, in);
                    if (!localTest) drainDtnQueue(ctx, crypto, out, in);

                    long resumeOffset = queryResumeOffset(crypto, out, in, msgId);
                    if (resumeOffset > offset && (unknownLength || resumeOffset < totalSize)) {
                        long toSkip = resumeOffset - offset;
                        while (toSkip > 0) {
                            int r = readChunk(fileStream, chunkBuf, (int) Math.min(chunkBuf.length, toSkip));
                            if (r <= 0) break;
                            fileDigest.update(chunkBuf, 0, r);
                            offset += r;
                            toSkip -= r;
                        }
                    }

                    if (!unknownLength && totalSize == 0L) {
                        unackedOffset = 0L;
                        unackedPlainSlice = new byte[0];
                        unackedFrame = buildEncryptedFrame(crypto, FLAG_DATA, msgId, 0L, 0L, unackedPlainSlice);
                        out.write(unackedFrame);
                        out.flush();
                        byte[] ackHdr = new byte[NDM_HEADER_SIZE];
                        in.readFully(ackHdr);
                        if (!verifyAckHeader(crypto, ackHdr, msgId, 0L, 0L)) {
                            throw new SecurityException("Zero-byte file ACK verification failed");
                        }
                        unackedFrame = null;
                        unackedPlainSlice = null;
                        chunks = 1;
                    } else {
                        int read;
                        while ((read = readChunk(fileStream, chunkBuf, chunkBuf.length)) > 0) {
                    // BUG 02 FIX: Hold unacknowledged chunk in memory until ACK is verified;
                            // never advance stream position without preserving the unacknowledged frame.
                            unackedOffset = offset;
                            unackedPlainSlice = Arrays.copyOf(chunkBuf, read);
                            unackedFrame = buildEncryptedFrame(
                                crypto, FLAG_DATA, msgId, unackedOffset, totalSize, unackedPlainSlice
                            );
                            out.write(unackedFrame);
                            out.flush();
                            byte[] ackHdr = new byte[NDM_HEADER_SIZE];
                            in.readFully(ackHdr);
                            if (!verifyAckHeader(crypto, ackHdr, msgId, unackedOffset, totalSize)) {
                                throw new SecurityException("Chunk delivery ACK verification failed at offset " + unackedOffset);
                            }
                            fileDigest.update(unackedPlainSlice);
                            offset += read;
                            chunks++;
                            unackedFrame = null;
                            unackedPlainSlice = null;
                        }
                        // Handle unknown-length stream that turned out to be 0 bytes
                        if (unknownLength && offset == 0L && chunks == 0) {
                            unackedOffset = 0L;
                            unackedPlainSlice = new byte[0];
                            unackedFrame = buildEncryptedFrame(crypto, FLAG_DATA, msgId, 0L, 0L, unackedPlainSlice);
                            out.write(unackedFrame);
                            out.flush();
                            byte[] ackHdr = new byte[NDM_HEADER_SIZE];
                            in.readFully(ackHdr);
                            if (!verifyAckHeader(crypto, ackHdr, msgId, 0L, 0L)) {
                                throw new SecurityException("Zero-byte unknown-length ACK verification failed");
                            }
                            unackedFrame = null;
                            unackedPlainSlice = null;
                            chunks = 1;
                        }
                    }

                    long finalTotalSize = unknownLength ? offset : totalSize;
                    String shaHex = bytesToHex(fileDigest.digest());
                    byte[] verifyFrame = buildEncryptedFrame(
                        crypto, FLAG_VERIFY, msgId, 0L, finalTotalSize, shaHex.getBytes(StandardCharsets.US_ASCII)
                    );
                    // digest() resets the hasher. Retry the identical wire record on any lost reply.
                    verifySize = finalTotalSize;
                    pendingVerify = verifyFrame;
                    out.write(verifyFrame);
                    out.flush();
                    if (!verified(crypto, in, msgId, finalTotalSize)) {
                        if (localTest) return "Local checksum rejected.";
                        AndroidDtnQueue failed = new AndroidDtnQueue(ctx);
                        try { failed.finishVerification(-1, msgIdHex, finalTotalSize, false); }
                        finally { failed.close(); }
                        return "Integrity check rejected. Reselect the original file to resend.";
                    }

                    if (!localTest) {
                        AndroidDtnQueue doneQ = new AndroidDtnQueue(ctx);
                        try {
                            doneQ.clearTransferMsgId(effectiveTransferKey);
                        } finally {
                            doneQ.close();
                        }
                    }
                    return "Synced " + displayName + " (" + offset + " B in " + chunks + " chunks, sha256=" + shaHex.substring(0, 12) + "...) -> " + ep;
                } catch (Exception routeErr) {
                    if (localTest) return "Local file test failed: " + routeErr.getClass().getSimpleName();
                    if (pendingVerify != null) {
                        AndroidDtnQueue retry = new AndroidDtnQueue(ctx);
                        try { retry.enqueue(msgIdHex, verifySize + 1, verifySize, pendingVerify); }
                        finally { retry.close(); }
                        return "Final receipt unavailable. Original SHA-256 verification queued.";
                    }
                    // BUG 02 FIX: Whether interruption happened on the very first chunk (offset == 0)
                    // or mid-transfer (offset > 0), preserve unackedFrame + all remaining bytes into DTN!
                    if (unackedFrame != null || offset > 0L) {
                        return enqueueRemainingStream(
                            ctx,
                            crypto,
                            msgId,
                            msgIdHex,
                            fileDigest,
                            unackedFrame,
                            unackedOffset,
                            unackedPlainSlice,
                            fileStream,
                            chunkBuf,
                            offset,
                            totalSize,
                            chunks
                        );
                    }
                }
            }
            return enqueueRemainingStream(
                ctx, crypto, msgId, msgIdHex, fileDigest, null, offset, null, fileStream, chunkBuf, offset, totalSize, chunks
            );
        } catch (Exception e) {
            return "File sync error: " + e.getMessage();
        }
    }

    private static String enqueueRemainingStream(
            Context ctx,
            AstraCrypto crypto,
            byte[] msgId,
            String msgIdHex,
            MessageDigest fileDigest,
            byte[] unackedFrame,
            long unackedOffset,
            byte[] unackedPlainSlice,
            InputStream fileStream,
            byte[] chunkBuf,
            long startOffset,
            long totalSize,
            int alreadySentChunks) throws Exception {
        AndroidDtnQueue queue = new AndroidDtnQueue(ctx);
        long offset = startOffset;
        int queuedChunks = 0;
        boolean unknownLength = totalSize < 0L;
        try {
            // Preserve the exact in-flight unacknowledged chunk first so 0 bytes are ever lost
            if (unackedFrame != null) {
                queue.enqueue(msgIdHex, unackedOffset, totalSize, unackedFrame);
                if (unackedPlainSlice != null && unackedPlainSlice.length > 0) {
                    fileDigest.update(unackedPlainSlice);
                    offset = unackedOffset + unackedPlainSlice.length;
                }
                queuedChunks++;
            }

            if (!unknownLength && totalSize == 0L && alreadySentChunks == 0 && queuedChunks == 0) {
                byte[] zeroFrame = buildEncryptedFrame(crypto, FLAG_DATA, msgId, 0L, 0L, new byte[0]);
                queue.enqueue(msgIdHex, 0L, 0L, zeroFrame);
                queuedChunks = 1;
            } else {
                int read;
                while ((read = readChunk(fileStream, chunkBuf, chunkBuf.length)) > 0) {
                    byte[] slice = Arrays.copyOf(chunkBuf, read);
                    byte[] frame = buildEncryptedFrame(crypto, FLAG_DATA, msgId, offset, totalSize, slice);
                    queue.enqueue(msgIdHex, offset, totalSize, frame);
                    fileDigest.update(slice);
                    offset += read;
                    queuedChunks++;
                }
                if (unknownLength && offset == 0L && alreadySentChunks == 0 && queuedChunks == 0) {
                    byte[] zeroFrame = buildEncryptedFrame(crypto, FLAG_DATA, msgId, 0L, 0L, new byte[0]);
                    queue.enqueue(msgIdHex, 0L, 0L, zeroFrame);
                    queuedChunks = 1;
                }
            }

            // Issue 05: Queue final FLAG_VERIFY record in DTN so offline transfers verify SHA-256 on sync
            long finalTotalSize = unknownLength ? offset : totalSize;
            String shaHex = bytesToHex(fileDigest.digest());
            byte[] verifyFrame = buildEncryptedFrame(
                crypto, FLAG_VERIFY, msgId, 0L, finalTotalSize, shaHex.getBytes(StandardCharsets.US_ASCII)
            );
            queue.enqueue(msgIdHex, finalTotalSize + 1L, finalTotalSize, verifyFrame);

            return "Offline DTN: Queued " + queuedChunks + " encrypted chunks + SHA-256 verify (" + offset + " B) in SQLite (pending=" + queue.countPending() + ").";
        } finally {
            queue.close();
        }
    }

    private static int readChunk(InputStream in, byte[] buf, int maxLen) throws Exception {
        int total = 0;
        while (total < maxLen) {
            int n = in.read(buf, total, maxLen - total);
            if (n < 0) break;
            total += n;
        }
        return total;
    }

    public static String sendRavanBrainCommand(
            Context ctx, String pairingKey, String jsonIntent, int port) {
        return command(ctx, pairingKey, jsonIntent, port, false);
    }

    private static String command(Context ctx, String pairingKey, String jsonIntent, int port, boolean localTest) {
        if (pairingKey == null || pairingKey.trim().length() < 8) {
            return "Security error: Enter the >=8-character ASTRA Pairing Key from your receiver first.";
        }
        try {
            AstraCrypto crypto = AstraCrypto.fromPreSharedPassphrase(pairingKey, "windows-ravan-core");
            byte[] msgId = new byte[16];
            new SecureRandom().nextBytes(msgId);
            String msgIdHex = bytesToHex(msgId);
            byte[] plainBytes = jsonIntent.getBytes(StandardCharsets.UTF_8);
            if (plainBytes.length > PLAIN_CHUNK_CAP) return "Command too large. Shorten the note.";
            byte[] frame = buildEncryptedFrame(crypto, FLAG_CMD, msgId, 0, plainBytes.length, plainBytes);

            List<Endpoint> endpoints = localTest
                ? java.util.Collections.singletonList(new Endpoint("127.0.0.1", port))
                : probeCandidateEndpoints(port);
            for (Endpoint ep : endpoints) {
                try (Socket sock = new Socket()) {
                    sock.connect(new InetSocketAddress(ep.host, ep.port), 2000);
                    sock.setSoTimeout(60000);
                    OutputStream out = sock.getOutputStream();
                    DataInputStream in = new DataInputStream(sock.getInputStream());

                    DeviceHandshake.authenticate(crypto, out, in);
                    if (!localTest) drainDtnQueue(ctx, crypto, out, in);

                    out.write(frame);
                    out.flush();

                    byte[] respPlain = readAndVerifyCommandResponse(crypto, in, msgId);
                    return "RAVAN Brain (" + ep + "): " + new String(respPlain, StandardCharsets.UTF_8);
                } catch (Exception ignored) {
                    if (localTest) return "Local ping failed. Check the receiver and key. " + ignored.getClass().getSimpleName();
                }
            }

            AndroidDtnQueue queue = new AndroidDtnQueue(ctx);
            queue.enqueue(msgIdHex, 0, plainBytes.length, frame);
            int pending = queue.countPending();
            queue.close();
            return "Offline: All routes unreachable -> Stored encrypted bundle in SQLite DTN (pending=" + pending + ").";
        } catch (Exception e) {
            return "MyCore sync error: " + e.getMessage();
        }
    }

    static String testTermux(String key, int port) {
        String ping = command(null, key, "{\"action\":\"ping\"}", port, true);
        if (!ping.startsWith("RAVAN Brain (") || !ping.replace(" ", "").contains("\"status\":\"ok\"")) return ping;
        byte[] sample = new byte[131072];
        new SecureRandom().nextBytes(sample);
        return "Local ping OK. " + stream(null, key, "termux-test.bin", null,
                new java.io.ByteArrayInputStream(sample), sample.length, port, true);
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    @Override
    public void onDestroy() {
        if (dtnScheduler != null) dtnScheduler.shutdownNow();
        if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
