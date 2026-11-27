package org.mycore.inspector;
import android.content.Context;
import android.telephony.MbmsDownloadSession;
import android.telephony.MbmsStreamingSession;
import android.telephony.mbms.*;
import java.util.*;
import java.util.concurrent.Executor;
public final class SignalSession implements AutoCloseable {
 public interface Log { void write(String message); }
 private MbmsDownloadSession download;
 private MbmsStreamingSession streaming;
 private final Log log;
 private final Executor executor;
 private final android.os.Handler handler=new android.os.Handler(android.os.Looper.getMainLooper());
 private int generation;
 private boolean downloadReply, streamingReply;
 public SignalSession(Context context, Log log) {
  this.log=log; this.executor=command->handler.post(command);
 }
 public void start(Context context) {
  close();
  final int run= generation;
  downloadReply=false; streamingReply=false;
  log.write("Requesting middleware service inventory; no user files needed.");
  handler.postDelayed(()->{if(run==generation) log.write("Discovery summary: download callback="+downloadReply+", streaming callback="+streamingReply+". No callback is not proof of no service.");},30000);
  try {
   download=MbmsDownloadSession.create(context,executor,new MbmsDownloadSessionCallback(){
    @Override public void onMiddlewareReady(){
     log.write("Download middleware ready");
     if(run!=generation)return;
     try {if(download!=null) download.requestUpdateFileServices(Collections.emptyList());} catch(RuntimeException e){log.write("Download request failed: "+e);}
    }
    @Override public void onError(int code,String message){log.write("Download error "+code+": "+message);}
    @Override public void onFileServicesUpdated(List<FileServiceInfo> services){
     if(run!=generation)return;
     downloadReply=true;
     log.write("Download services: "+services.size());
     if(services.isEmpty())log.write("No matching download services advertised for this request.");
     for(FileServiceInfo s:services) log.write("Service ID: "+s.getServiceId()+"; files: "+s.getFiles().size());
    }
   });
   log.write("Download session created: "+(download!=null));
  } catch(RuntimeException e){log.write("Download unavailable: "+e);}
  try {
   streaming=MbmsStreamingSession.create(context,executor,new MbmsStreamingSessionCallback(){
    @Override public void onMiddlewareReady(){
     log.write("Streaming middleware ready");
     if(run!=generation)return;
     try {if(streaming!=null) streaming.requestUpdateStreamingServices(Collections.emptyList());} catch(RuntimeException e){log.write("Streaming request failed: "+e);}
    }
    @Override public void onError(int code,String message){log.write("Streaming error "+code+": "+message);}
    @Override public void onStreamingServicesUpdated(List<StreamingServiceInfo> services){
     if(run!=generation)return;
     streamingReply=true;
     log.write("Streaming services: "+services.size());
     if(services.isEmpty())log.write("No matching streaming services advertised for this request.");
     for(StreamingServiceInfo s:services) log.write("Service ID: "+s.getServiceId());
    }
   });
   log.write("Streaming session created: "+(streaming!=null));
  } catch(RuntimeException e){log.write("Streaming unavailable: "+e);}
 }
 @Override public void close(){
  generation++;
  handler.removeCallbacksAndMessages(null);
  if(download!=null){try{download.close();}catch(RuntimeException e){log.write(e.toString());} download=null;}
  if(streaming!=null){try{streaming.close();}catch(RuntimeException e){log.write(e.toString());} streaming=null;}
 }
}
