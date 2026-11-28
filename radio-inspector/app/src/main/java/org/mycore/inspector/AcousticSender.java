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
  AudioTrack track=new AudioTrack.Builder().setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA).setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build()).setAudioFormat(new AudioFormat.Builder().setSampleRate(8000).setEncoding(AudioFormat.ENCODING_PCM_16BIT).setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build()).setTransferMode(AudioTrack.MODE_STATIC).setBufferSizeInBytes(pcm.length*2).build();
  try{
   if(track.getState()!=AudioTrack.STATE_INITIALIZED || track.write(pcm,0,pcm.length)!=pcm.length)throw new IllegalStateException("Audio output initialization failed");
   track.play();
   long deadline=android.os.SystemClock.elapsedRealtime()+pcm.length/8+3000;
   while(track.getPlaybackHeadPosition()<pcm.length && android.os.SystemClock.elapsedRealtime()<deadline)android.os.SystemClock.sleep(20);
   if(track.getPlaybackHeadPosition()<pcm.length)throw new IllegalStateException("Playback incomplete");
   return "Speaker playback completed ("+payload.length+" bytes); remote reception not verified.";
  }finally{track.release();}
 }
}
