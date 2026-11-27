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
 public SignalSession(Context context, Log log) {
  this.log=log; this.executor=context.getMainExecutor();
 }
 public void start(Context context) {
  close();
  try {
   download=MbmsDownloadSession.create(context,executor,new MbmsDownloadSessionCallback(){
    @Override public void onMiddlewareReady(){
     log.write("Download middleware ready");
     if(download!=null) log.write("Download discovery return: "+download.requestUpdateFileServices(Collections.emptyList()));
    }
    @Override public void onError(int code,String message){log.write("Download error "+code+": "+message);}
    @Override public void onFileServicesUpdated(List<FileServiceInfo> services){
     log.write("Download services: "+services.size());
     for(FileServiceInfo s:services) log.write("Service ID: "+s.getServiceId()+"; files: "+s.getFiles().size());
    }
   });
   log.write("Download session created: "+(download!=null));
  } catch(RuntimeException e){log.write("Download unavailable: "+e);}
  try {
   streaming=MbmsStreamingSession.create(context,executor,new MbmsStreamingSessionCallback(){
    @Override public void onMiddlewareReady(){
     log.write("Streaming middleware ready");
     if(streaming!=null) log.write("Streaming discovery return: "+streaming.requestUpdateStreamingServices(Collections.emptyList()));
    }
    @Override public void onError(int code,String message){log.write("Streaming error "+code+": "+message);}
    @Override public void onStreamingServicesUpdated(List<StreamingServiceInfo> services){
     log.write("Streaming services: "+services.size());
     for(StreamingServiceInfo s:services) log.write("Service ID: "+s.getServiceId());
    }
   });
   log.write("Streaming session created: "+(streaming!=null));
  } catch(RuntimeException e){log.write("Streaming unavailable: "+e);}
 }
 @Override public void close(){
  if(download!=null){try{download.close();}catch(RuntimeException e){log.write(e.toString());} download=null;}
  if(streaming!=null){try{streaming.close();}catch(RuntimeException e){log.write(e.toString());} streaming=null;}
 }
}
