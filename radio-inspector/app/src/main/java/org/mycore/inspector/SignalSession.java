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
 private StreamingService activeStream;
 private final Log log;
 private final Executor executor;
 private final android.os.Handler handler=new android.os.Handler(android.os.Looper.getMainLooper());
 private int generation;
 private boolean downloadReply, streamingReply, downloadAccepted, streamingAccepted;
 private boolean downloadReady, streamingReady;
 public SignalSession(Context context, Log log) {
  this.log=log; this.executor=command->handler.post(command);
 }
 public void start(Context context) { start(context, Collections.emptyList()); }
 public void start(Context context, List<String> classes) {
  final List<String> filters=Collections.unmodifiableList(new ArrayList<>(classes));
  close();
  final int run= generation;
  downloadReply=false; streamingReply=false; downloadAccepted=false; streamingAccepted=false; downloadReady=false; streamingReady=false;
  log.write("Requesting middleware service inventory; no user files needed.");
  handler.postDelayed(()->{if(run==generation) log.write("Discovery summary: download request accepted="+downloadAccepted+", streaming request accepted="+streamingAccepted+", download callback="+downloadReply+", streaming callback="+streamingReply+". No callback is not proof of no service.");},30000);
  try {
   download=MbmsDownloadSession.create(context,executor,new MbmsDownloadSessionCallback(){
    @Override public void onMiddlewareReady(){
     if(run!=generation || downloadReady)return;
     downloadReady=true;
     log.write("Download middleware ready");
     handler.postDelayed(()->requestServices(run,filters,true,0),1500);
    }
    @Override public void onError(int code,String message){if(run==generation)log.write("Download error "+code+": "+message);}
    @Override public void onFileServicesUpdated(List<FileServiceInfo> services){
     if(run!=generation || download==null)return;
     downloadReply=true;
     log.write("Download services: "+services.size());
     if(services.isEmpty())log.write("No matching download services advertised for this request.");
     for(FileServiceInfo s:services) log.write("Service ID: "+s.getServiceId()+"; files: "+s.getFiles().size());
    }
   });
   log.write("Download session created: "+(download!=null));
  } catch(RuntimeException e){log.write("Download unavailable: "+e);}
  handler.postDelayed(()->{
   if(run!=generation)return;
   if(download!=null){try{download.close();}catch(RuntimeException e){log.write("Download close: "+e);}download=null;}
   log.write("Download phase ended; starting independent streaming phase.");
   startStreaming(context,run,filters);
  },15000);
 }
 private void startStreaming(Context context,int run,List<String> filters){
  try {
   streaming=MbmsStreamingSession.create(context,executor,new MbmsStreamingSessionCallback(){
    @Override public void onMiddlewareReady(){
     if(run!=generation || streamingReady)return;
     streamingReady=true;
     log.write("Streaming middleware ready");
     handler.postDelayed(()->requestServices(run,filters,false,0),1500);
    }
    @Override public void onError(int code,String message){if(run==generation)log.write("Streaming error "+code+": "+message);}
    @Override public void onStreamingServicesUpdated(List<StreamingServiceInfo> services){
     if(run!=generation)return;
     streamingReply=true;
     log.write("Streaming services: "+services.size());
     if(services.isEmpty())log.write("No matching streaming services advertised for this request.");
     for(StreamingServiceInfo s:services) log.write("Service ID: "+s.getServiceId());
     if(streamingAccepted && !services.isEmpty() && activeStream==null && streaming!=null){
      try {activeStream=streaming.startStreaming(services.get(0),executor,new StreamingServiceCallback(){
       @Override public void onStreamStateUpdated(int state,int reason){if(run==generation)log.write("Stream state="+state+" reason="+reason+"; payload reception not verified.");}
       @Override public void onError(int code,String message){if(run==generation)log.write("Stream error "+code+": "+message);}
      });log.write("Advertised stream start requested: "+(activeStream!=null));}catch(RuntimeException e){log.write("Stream start failed: "+e);}
     }
    }
   });
   log.write("Streaming session created: "+(streaming!=null));
  } catch(RuntimeException e){log.write("Streaming unavailable: "+e);}
 }
 private void requestServices(int run,List<String> filters,boolean file,int attempt){
  if(run!=generation || (file && download==null) || (!file && streaming==null))return;
  String name=file?"Download":"Streaming";
  try {
   if(file){if(download==null)throw new IllegalStateException("No download session");download.requestUpdateFileServices(filters);}
   else {if(streaming==null)throw new IllegalStateException("No streaming session");streaming.requestUpdateStreamingServices(filters);}
   if(file)downloadAccepted=true;else streamingAccepted=true;
   log.write(name+" request accepted by API; awaiting service response.");
  }catch(IllegalStateException e){
   log.write(name+" initialization unavailable, attempt "+(attempt+1)+": "+e.getMessage());
   if(attempt<3)handler.postDelayed(()->requestServices(run,filters,file,attempt+1),1000L*(attempt+1));
   else log.write(name+" blocked after bounded retries; carrier or middleware support remains unverified.");
  }catch(RuntimeException e){log.write(name+" request failed: "+e);}
 }
 @Override public void close(){
  generation++;
  handler.removeCallbacksAndMessages(null);
  if(download!=null){try{download.close();}catch(RuntimeException e){log.write(e.toString());} download=null;}
  if(activeStream!=null){try{activeStream.close();}catch(RuntimeException e){log.write(e.toString());}activeStream=null;}
  if(streaming!=null){try{streaming.close();}catch(RuntimeException e){log.write(e.toString());} streaming=null;}
 }
}
