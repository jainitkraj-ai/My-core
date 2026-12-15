package org.mycore.inspector;
public final class SignalCore {
 private static boolean loaded;
 private static synchronized void load(){if(!loaded){System.loadLibrary("mycore_spl");loaded=true;}}
 private SignalCore(){}
 public static native boolean selfTest();
 private static native String probeQrtr();
 public static native byte[] packNdmV2(byte flags, byte[] msgId, long offset, long totalSize, byte[] authTag, byte[] ciphertext);
 public static native int shakuniMaxBufferBytes();
 public static native long currentRssBytes();
 public static byte[] tryPackNdmV2(byte flags, byte[] msgId, long offset, long totalSize, byte[] authTag, byte[] ciphertext) {
  try {
   load();
   return packNdmV2(flags, msgId, offset, totalSize, authTag, ciphertext);
  } catch (Throwable ignored) {
   return null;
  }
 }
 public static String hardwareStatus(){
  try{load();return probeQrtr();}
  catch(LinkageError e){return "QRTR bridge unavailable: "+e.getMessage();}
 }
 // Input must already be encrypted by the caller. CRC is not authentication.
 public static native byte[] frame(byte[] ciphertext);
 public static String status(){
  try {
   load();
   boolean ok = selfTest();
   long rss = currentRssBytes();
   String rssText = rss >= 0 ? (", processRSS=" + (rss / 1024) + " KB") : "";
   return ok
    ? "Native SPL self-test passed (CRC32 + NDMv2 + SHAKUNI ceiling=" + shakuniMaxBufferBytes() + " B" + rssText + ")."
    : "Native SPL self-test failed.";
  }
  catch(LinkageError e){return "Native SPL unavailable: "+e.getMessage();}
 }
}
