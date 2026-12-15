from pathlib import Path
j=Path('radio-inspector/app/src/main/java/org/mycore/inspector')
s=(j/'MyCoreSyncService.java').read_text()
def block(a,b):
 i=s.index(a);return s[i:s.index(b,i)]
t="""package org.mycore.inspector;
import java.security.*;
import java.io.*;
import java.util.*;
import java.net.InetSocketAddress;
import java.nio.*;
import java.nio.charset.*;
class DeviceSigner {
 static KeyPair load() throws Exception {
  KeyPairGenerator gen=KeyPairGenerator.getInstance("EC");
  gen.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
  return gen.generateKeyPair();
 }
}
public class MyCoreSyncService {
"""
t+=block('    public static final byte FLAG_DATA','    private WifiManager')+block('    public static byte[] packNdmFrameJavaFallback','    private static int drainDtnQueue')+block('    public static String sendStreamedFile','    @Override')
t+="""
static class Context{}
static byte[] retry;
static class AndroidDtnQueue {
 AndroidDtnQueue(Context ctx){if(ctx==null)throw new AssertionError("local test touched queue");}
 byte[] getOrCreateTransferMsgId(String k){return new byte[16];}
 void clearTransferMsgId(String k){}
 void finishVerification(long id,String k,long n,boolean ok){throw new AssertionError();}
 void enqueue(String id,long off,long size,byte[] frame){if(frame[5]!=FLAG_VERIFY)throw new AssertionError("unexpected data retry"); retry=frame;}
 int countPending(){return 0;}
 void close(){}
}
static boolean drop;
static class Socket extends java.net.Socket {
 public InputStream getInputStream() throws IOException {
  return new FilterInputStream(super.getInputStream()){
   public int read(byte[] buf,int off,int n) throws IOException{
    int r=super.read(buf,off,n);
    if(drop && r==74 && buf[5]==2 && ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN).getLong(22)==262144L){
     drop=false;throw new EOFException("lost final ACK");
    }
    return r;
   }
  };
 }
}
static List<Endpoint> probeCandidateEndpoints(int p){return List.of(new Endpoint("127.0.0.1",p));}
static void drainDtnQueue(Object...args){}
public static void main(String[] args)throws Exception{
 String key=System.getenv("MYCORE_PAIRING_KEY");
 int port=Integer.parseInt(args[0]);
 if(!testTermux("incorrect-"+key,port).startsWith("Local ping failed"))throw new AssertionError("wrong key accepted");
 String local=testTermux(key,port);
 System.out.println(local);
 if(!local.startsWith("Local ping OK. Synced termux-test.bin"))throw new AssertionError(local);
 for(int i=0;i<2;i++){
  drop=i==0;
  String result=sendStreamedFile(new Context(),key,"java.bin",new FileInputStream("java.bin"),262144,port);
  System.out.println(result);
  if(i==0){
   if(drop || retry==null)throw new AssertionError(result);
   AstraCrypto c=AstraCrypto.fromPreSharedPassphrase(key,"win");
   try(Socket sock=new Socket()){
    sock.connect(new InetSocketAddress("127.0.0.1",port));
    DataInputStream in=new DataInputStream(sock.getInputStream());
    OutputStream out=sock.getOutputStream();
    DeviceHandshake.authenticate(c,out,in);
    out.write(retry);out.flush();
    if(!verified(c,in,new byte[16],262144))throw new AssertionError();
    System.out.println("Dropped receipt retry verified");
   }
  } else if(!result.startsWith("Synced"))throw new AssertionError(result);
 }
}
}
"""
Path('build/live/MyCoreSyncService.java').write_text(t)
