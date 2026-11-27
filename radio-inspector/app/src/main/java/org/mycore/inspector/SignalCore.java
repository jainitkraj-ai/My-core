package org.mycore.inspector;
public final class SignalCore {
 private static boolean loaded;
 private static synchronized void load(){if(!loaded){System.loadLibrary("mycore_spl");loaded=true;}}
 private SignalCore(){}
 public static native boolean selfTest();
 // Input must already be encrypted by the caller. CRC is not authentication.
 public static native byte[] frame(byte[] ciphertext);
 public static String status(){
  try {load();return selfTest() ? "Native SPL self-test passed; physical modem transport NOT connected." : "Native SPL self-test failed.";}
  catch(LinkageError e){return "Native SPL unavailable: "+e.getMessage();}
 }
}
