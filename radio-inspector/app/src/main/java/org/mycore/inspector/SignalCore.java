package org.mycore.inspector;
public final class SignalCore {
 private static boolean loaded;
 private static synchronized void load(){if(!loaded){System.loadLibrary("mycore_spl");loaded=true;}}
 private SignalCore(){}
 public static native boolean selfTest();
 private static native String probeQrtr();
 public static String hardwareStatus(){
  try{load();return probeQrtr();}
  catch(LinkageError e){return "QRTR bridge unavailable: "+e.getMessage();}
 }
 // Input must already be encrypted by the caller. CRC is not authentication.
 public static native byte[] frame(byte[] ciphertext);
 public static String status(){
  try {load();return selfTest() ? "Native SPL self-test passed; physical modem transport NOT connected." : "Native SPL self-test failed.";}
  catch(LinkageError e){return "Native SPL unavailable: "+e.getMessage();}
 }
}
