package org.mycore.inspector;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.zip.CRC32;

// Experimental aligned PCM modem. Synthetic test data only; not ASTRA authentication.
public final class AudioSignalCore {
 public static final int RATE=8000, SAMPLES=40;
 private static final int MAGIC=0x4d434131, MAX=256;
 private AudioSignalCore(){}
 public static short[] encode(byte[] address, byte[] payload){
  if(address.length!=32 || payload.length>MAX)throw new IllegalArgumentException("Invalid test frame");
  ByteBuffer b=ByteBuffer.allocate(42+payload.length);
  b.putInt(MAGIC).put(address).putShort((short)payload.length).put(payload);
  CRC32 crc=new CRC32();crc.update(b.array(),0,b.position());b.putInt((int)crc.getValue());
  byte[] frame=b.array();short[] pcm=new short[frame.length*8*SAMPLES];
  int k=0;
  for(byte v:frame)for(int bit=7;bit>=0;bit--){
   int f=((v>>>bit)&1)==0?1200:2000;
   for(int n=0;n<SAMPLES;n++)pcm[k++]=(short)(12000*Math.sin(2*Math.PI*f*n/RATE));
  }
  return pcm;
 }
 private static double energy(short[] pcm,int start,int f){
  double x=0,y=0;
  for(int n=0;n<SAMPLES;n++){double a=2*Math.PI*f*n/RATE;x+=pcm[start+n]*Math.cos(a);y+=pcm[start+n]*Math.sin(a);}
  return x*x+y*y;
 }
 public static byte[] decode(short[] pcm,byte[] expected){
  if(expected.length!=32 || pcm.length%(8*SAMPLES)!=0 || pcm.length<42*8*SAMPLES || pcm.length>(42+MAX)*8*SAMPLES)throw new IllegalArgumentException("Invalid PCM size");
  byte[] frame=new byte[pcm.length/(8*SAMPLES)];
  for(int i=0;i<frame.length;i++)for(int bit=0;bit<8;bit++){
   int offset=(i*8+bit)*SAMPLES;
   double a=energy(pcm,offset,1200),b=energy(pcm,offset,2000);
   if(Math.max(a,b)<1e8 || Math.max(a,b)<2*Math.min(a,b))throw new IllegalArgumentException("Unclear tone");
   frame[i]=(byte)((frame[i]<<1)|(b>a?1:0));
  }
  ByteBuffer buf=ByteBuffer.wrap(frame);if(buf.getInt()!=MAGIC)throw new IllegalArgumentException("Bad header");
  byte[] addr=new byte[32];buf.get(addr);if(!Arrays.equals(addr,expected))throw new IllegalArgumentException("Wrong recipient");
  int len=buf.getShort()&65535;if(len>MAX || len!=frame.length-42)throw new IllegalArgumentException("Bad length");
  byte[] payload=new byte[len];buf.get(payload);CRC32 crc=new CRC32();crc.update(frame,0,frame.length-4);
  if(buf.getInt()!=(int)crc.getValue())throw new IllegalArgumentException("CRC mismatch");
  return payload;
 }
 public static String selfTest(){
  byte[] id=new byte[32], wrong=new byte[32], payload={0,1,2,127,(byte)255};id[0]=1;wrong[0]=2;
  short[] pcm=encode(id,payload);
  if(!Arrays.equals(payload,decode(pcm,id)))throw new IllegalStateException("Round trip failed");
  try{decode(pcm,wrong);throw new IllegalStateException("Wrong recipient accepted");}catch(IllegalArgumentException expected){}
  short[] damaged=pcm.clone();Arrays.fill(damaged,38*8*SAMPLES,38*8*SAMPLES+SAMPLES,(short)0);
  try{decode(damaged,id);throw new IllegalStateException("Damaged frame accepted");}catch(IllegalArgumentException expected){}
  return "Audio PCM loopback passed: binary round trip, wrong recipient rejected, damaged tone rejected. 200 bps raw; no physical audio or modem transmission tested.";
 }
}
