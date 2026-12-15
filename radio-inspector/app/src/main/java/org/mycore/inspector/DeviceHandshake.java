package org.mycore.inspector;

import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;

final class DeviceHandshake {
    private static byte[] exchange(AstraCrypto c, DataInputStream in, OutputStream out,
                                   byte[] id, byte[] request) throws Exception {
        byte hello = MyCoreSyncService.FLAG_HELLO;
        out.write(MyCoreSyncService.buildEncryptedFrame(c, hello, id, 0, request.length, request));
        out.flush();
        byte[] header = new byte[74];
        in.readFully(header);
        ByteBuffer b = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        if (b.getInt() != 0x444e434d || b.get() != 2 || b.get() != hello)
            throw new SecurityException("Unexpected pairing response");
        byte[] responseId = new byte[16], tag = new byte[32];
        b.get(responseId);
        if (!Arrays.equals(responseId,id) || b.getLong()!=0 || b.getLong()!=37 || b.getInt()!=65)
            throw new SecurityException("Invalid pairing response");
        b.get(tag);
        byte[] wire = new byte[65];
        in.readFully(wire);
        if (!c.verifyFrameTag(id,0,37,hello,wire,tag))
            throw new SecurityException("Pairing authentication failed");
        return c.openPayload(wire,id);
    }

    static void authenticate(AstraCrypto c, OutputStream out, DataInputStream in) throws Exception {
        byte[] id = new byte[16];
        new SecureRandom().nextBytes(id);
        byte[] reply = exchange(c,in,out,id,"MC12?".getBytes(StandardCharsets.US_ASCII));
        if (!new String(reply,0,5,StandardCharsets.US_ASCII).equals("MC12!"))
            throw new SecurityException("Invalid server challenge");
        KeyPair pair = DeviceSigner.load();
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(pair.getPrivate());
        sig.update("MyCore-v12-device".getBytes(StandardCharsets.US_ASCII));
        sig.update(reply,5,32);
        sig.update(id);
        byte[] der = pair.getPublic().getEncoded(), signature = sig.sign();
        byte[] proof = ByteBuffer.allocate(7+der.length+signature.length)
                .put("MC12S".getBytes(StandardCharsets.US_ASCII)).putShort((short)der.length)
                .put(der).put(signature).array();
        reply[4] = '+';
        if (!MessageDigest.isEqual(reply,exchange(c,in,out,id,proof)))
            throw new SecurityException("Device pairing rejected");
    }
}
