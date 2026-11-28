package org.mycore.inspector;
import android.media.*;
public final class AcousticSender {
 private AcousticSender(){}
 public static String send(){
  byte[] id=new byte[32];id[0]=1;
  return sendFrame(id,new byte[]{0,1,2,127,(byte)255});
 }
 public static String sendFrame(byte[] id,byte[] payload){
  short[] data=AudioSignalCore.encode(id,payload);
  short[] pcm=new short[1600+4000+data.length+2400];
  // Alternating tones for acquisition, followed by the existing frame.
  for(int i=0;i<1600;i++)pcm[i]=(short)(6000*Math.sin(2*Math.PI*1200*i/8000));
  for(int i=0;i<4000;i++){int f=(i/40)%2==0?1200:2000;pcm[1600+i]=(short)(24000*Math.sin(2*Math.PI*f*(i%40)/8000));}
  for(int i=0;i<data.length;i++)pcm[5600+i]=(short)(data[i]*2);
  java.util.LinkedHashSet<Integer> rates=new java.util.LinkedHashSet<>();
  int nativeRate=AudioTrack.getNativeOutputSampleRate(AudioManager.STREAM_MUSIC);
  if(nativeRate>0)rates.add(nativeRate);
  rates.add(48000);rates.add(44100);rates.add(8000);
  StringBuilder failures=new StringBuilder();
  for(int rate:rates){
   for(int channels:new int[]{1,2}){
    AudioTrack track=null;
    try{
     int mask=channels==1?AudioFormat.CHANNEL_OUT_MONO:AudioFormat.CHANNEL_OUT_STEREO;
     int min=AudioTrack.getMinBufferSize(rate,mask,AudioFormat.ENCODING_PCM_16BIT);
     if(min<=0)throw new IllegalStateException("minBuffer="+min);
     int frames=(int)Math.round(pcm.length*(double)rate/8000);
     short[] output=new short[frames*channels];
     for(int i=0;i<frames;i++){
      double pos=i*8000.0/rate;
      int a=Math.min((int)pos,pcm.length-1), b=Math.min(a+1,pcm.length-1);
      short v=(short)Math.round(pcm[a]+(pcm[b]-pcm[a])*(pos-a));
      for(int ch=0;ch<channels;ch++)output[i*channels+ch]=v;
     }
     track=new AudioTrack.Builder()
       .setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA).setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
       .setAudioFormat(new AudioFormat.Builder().setSampleRate(rate).setEncoding(AudioFormat.ENCODING_PCM_16BIT).setChannelMask(mask).build())
       .setTransferMode(AudioTrack.MODE_STREAM).setBufferSizeInBytes(Math.max(min,rate*channels/5)).build();
     if(track.getState()!=AudioTrack.STATE_INITIALIZED)throw new IllegalStateException("state="+track.getState());
     track.play();
     long deadline=android.os.SystemClock.elapsedRealtime()+frames*1000L/rate+5000;
     int offset=0;
     while(offset<output.length && android.os.SystemClock.elapsedRealtime()<deadline){
      int n=track.write(output,offset,output.length-offset,AudioTrack.WRITE_NON_BLOCKING);
      if(n<0)throw new IllegalStateException("write="+n);
      offset+=n;
      if(n==0)android.os.SystemClock.sleep(10);
     }
     if(offset!=output.length)throw new IllegalStateException("write timeout "+offset+"/"+output.length);
     while(Integer.toUnsignedLong(track.getPlaybackHeadPosition())<frames && android.os.SystemClock.elapsedRealtime()<deadline)android.os.SystemClock.sleep(20);
     if(Integer.toUnsignedLong(track.getPlaybackHeadPosition())<frames)throw new IllegalStateException("playback timeout");
     return "Speaker playback completed ("+payload.length+" bytes, "+rate+" Hz, "+channels+" channel); remote reception not verified. Earlier attempts: "+failures;
    }catch(RuntimeException e){failures.append(rate).append(" Hz/").append(channels).append("ch: ").append(e.getClass().getSimpleName()).append(": ").append(e.getMessage()).append("; ");}
    finally{if(track!=null){try{track.stop();}catch(RuntimeException ignored){}track.release();}}
   }
  }
  throw new IllegalStateException("Audio output failed; native rate="+nativeRate+"; "+failures);
 }
}
