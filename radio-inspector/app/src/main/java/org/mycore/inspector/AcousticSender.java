package org.mycore.inspector;
import android.media.*;
public final class AcousticSender {
 private AcousticSender(){}
 public static void send(){
  byte[] id=new byte[32];id[0]=1;
  short[] data=AudioSignalCore.encode(id,new byte[]{0,1,2,127,(byte)255});
  short[] pcm=new short[4000+data.length+4000];
  // Alternating tones for acquisition, followed by the existing frame.
  for(int i=0;i<4000;i++){int f=(i/40)%2==0?1200:2000;pcm[i]=(short)(12000*Math.sin(2*Math.PI*f*(i%40)/8000));}
  System.arraycopy(data,0,pcm,4000,data.length);
  AudioTrack track=new AudioTrack.Builder().setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA).setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build()).setAudioFormat(new AudioFormat.Builder().setSampleRate(8000).setEncoding(AudioFormat.ENCODING_PCM_16BIT).setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build()).setTransferMode(AudioTrack.MODE_STATIC).setBufferSizeInBytes(pcm.length*2).build();
  try{
   if(track.getState()!=AudioTrack.STATE_INITIALIZED || track.write(pcm,0,pcm.length)!=pcm.length)throw new IllegalStateException("Audio output initialization failed");
   track.play();
   long deadline=android.os.SystemClock.elapsedRealtime()+pcm.length/8+3000;
   while(track.getPlaybackHeadPosition()<pcm.length && android.os.SystemClock.elapsedRealtime()<deadline)android.os.SystemClock.sleep(20);
   if(track.getPlaybackHeadPosition()<pcm.length)throw new IllegalStateException("Playback incomplete");
  }finally{track.release();}
 }
}
