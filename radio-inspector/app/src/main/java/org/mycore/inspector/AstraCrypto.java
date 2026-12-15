package org.mycore.inspector;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Zero-cost, zero-external-dependency Android implementation of BUID + ASTRA v2.
 * Wire-compatible with mycore/crypto.py (PBKDF2-HMAC-SHA256 -> HKDF-SHA256 -> CTR-HMAC-SHA256 + 32B frame tag).
 */
public final class AstraCrypto {
    private static final SecureRandom RNG = new SecureRandom();
    private final byte[] encKey;
    private final byte[] macKey;
    private final String peerBuid;

    private AstraCrypto(byte[] sharedSecret, String peerBuid) throws GeneralSecurityException {
        if (sharedSecret == null || sharedSecret.length < 16) {
            throw new IllegalArgumentException("Shared secret must be >= 16 bytes");
        }
        this.peerBuid = peerBuid;
        byte[] salt = "MyCore-ASTRA-v2".getBytes(StandardCharsets.UTF_8);
        this.encKey = hkdfSha256(sharedSecret, salt, "ASTRA-ENC-KEY".getBytes(StandardCharsets.UTF_8), 32);
        this.macKey = hkdfSha256(sharedSecret, salt, "ASTRA-MAC-KEY".getBytes(StandardCharsets.UTF_8), 32);
    }

    public static AstraCrypto fromPreSharedPassphrase(String passphrase, String peerBuid) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(
            passphrase.toCharArray(),
            "MyCore-BUID-Pairing".getBytes(StandardCharsets.UTF_8),
            100_000,
            256
        );
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] dk = skf.generateSecret(spec).getEncoded();
        return new AstraCrypto(dk, peerBuid);
    }

    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length) throws GeneralSecurityException {
        byte[] prk = hmacSha256(salt, ikm);
        byte[] okm = new byte[length];
        byte[] t = new byte[0];
        int offset = 0;
        byte counter = 1;
        while (offset < length) {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            mac.update(t);
            mac.update(info);
            mac.update(counter);
            t = mac.doFinal();
            int take = Math.min(t.length, length - offset);
            System.arraycopy(t, 0, okm, offset, take);
            offset += take;
            counter++;
        }
        return okm;
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    private byte[] ctrXor(byte[] input, byte[] nonce12) throws GeneralSecurityException {
        byte[] out = new byte[input.length];
        long blockIdx = 0;
        int pos = 0;
        ByteBuffer ctrBuf = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
        while (pos < input.length) {
            ctrBuf.clear();
            ctrBuf.put(nonce12);
            ctrBuf.putLong(blockIdx);
            byte[] ks = hmacSha256(encKey, ctrBuf.array());
            int take = Math.min(32, input.length - pos);
            for (int i = 0; i < take; i++) {
                out[pos + i] = (byte) (input[pos + i] ^ ks[i]);
            }
            pos += take;
            blockIdx++;
        }
        return out;
    }

    public byte[] sealPayload(byte[] plaintext, byte[] aad) throws GeneralSecurityException {
        byte[] nonce = new byte[12];
        RNG.nextBytes(nonce);
        byte[] ct = ctrXor(plaintext, nonce);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        mac.update(nonce);
        if (aad != null) mac.update(aad);
        mac.update(ct);
        byte[] tag16 = Arrays.copyOf(mac.doFinal(), 16);

        byte[] sealed = new byte[12 + ct.length + 16];
        System.arraycopy(nonce, 0, sealed, 0, 12);
        System.arraycopy(ct, 0, sealed, 12, ct.length);
        System.arraycopy(tag16, 0, sealed, 12 + ct.length, 16);
        return sealed;
    }

    public byte[] openPayload(byte[] sealed, byte[] aad) throws GeneralSecurityException {
        if (sealed == null || sealed.length < 28) {
            throw new GeneralSecurityException("Ciphertext truncated");
        }
        byte[] nonce = Arrays.copyOfRange(sealed, 0, 12);
        byte[] ct = Arrays.copyOfRange(sealed, 12, sealed.length - 16);
        byte[] tag16 = Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length);

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        mac.update(nonce);
        if (aad != null) mac.update(aad);
        mac.update(ct);
        byte[] expected16 = Arrays.copyOf(mac.doFinal(), 16);

        if (!MessageDigest.isEqual(tag16, expected16)) {
            throw new GeneralSecurityException("ASTRA payload authentication failed");
        }
        return ctrXor(ct, nonce);
    }

    public byte[] computeFrameTag(byte[] msgId16, long offset, long totalSize, byte flags, byte[] ciphertext)
            throws GeneralSecurityException {
        byte[] id = Arrays.copyOf(msgId16, 16);
        ByteBuffer meta = ByteBuffer.allocate(1 + 8 + 8 + 4).order(ByteOrder.LITTLE_ENDIAN);
        meta.put(flags);
        meta.putLong(offset);
        meta.putLong(totalSize);
        meta.putInt(ciphertext.length);

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        mac.update(id);
        mac.update(meta.array());
        mac.update(ciphertext);
        return mac.doFinal();
    }

    public boolean verifyFrameTag(
            byte[] msgId16, long offset, long totalSize, byte flags, byte[] ciphertext, byte[] tag32)
            throws GeneralSecurityException {
        byte[] expected = computeFrameTag(msgId16, offset, totalSize, flags, ciphertext);
        return MessageDigest.isEqual(expected, Arrays.copyOf(tag32, 32));
    }

    public String getPeerBuid() {
        return peerBuid;
    }
}
