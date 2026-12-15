package org.mycore.inspector;
import android.app.Activity;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.content.*;
import android.widget.*;
import java.io.InputStream;
import java.util.List;
import org.json.JSONObject;

public class MainActivity extends Activity {
 private static final int REQ_PICK_FILE = 4041;
 private SignalSession session;
 private EditText pairingInput;
 private EditText kingPinInput;
 private TextView report;
 private Dashboard ui;

 @Override protected void onResume(){
  super.onResume();
  ui.refreshQueue();
 }

 @Override protected void onSaveInstanceState(Bundle out){
  out.putInt("tab",ui.selected);
  super.onSaveInstanceState(out);
 }

 private void result(String reply){
  report.append(reply+"\n");
  ui.refreshQueue();
  if(reply.startsWith("Synced "))ui.status("File verified",reply,false);
  else if(reply.startsWith("RAVAN Brain ("))ui.status("Reply received","See Activity for the receiver response.",false);
  else if(reply.startsWith("Final receipt unavailable.")||reply.startsWith("Offline DTN:")||reply.startsWith("Offline:"))
   ui.status("Delivery pending","Check Activity for the queue details.",false);
  else ui.status("Check activity",reply,false);
  if(!isFinishing())new android.app.AlertDialog.Builder(this).setTitle("Receiver result")
    .setMessage(reply).setPositiveButton("OK",null).show();
 }

 @Override public void onCreate(Bundle b){
 super.onCreate(b);
 ui=new Dashboard(this);
 pairingInput=ui.key;
 kingPinInput=ui.pin;
 report=ui.report;
 if(b!=null)ui.show(b.getInt("tab",0));
 EditText intentInput=ui.note;
 Button local=ui.local,triModeBtn=ui.discover,brainPingBtn=ui.ping,storeMemBtn=ui.save;
 Button recallMemBtn=ui.recall,sendFileBtn=ui.file,failedCmdBtn=ui.failed;
 Button nativeTest=ui.nativeTest,stop=ui.stop,copy=ui.copy;
 local.setOnClickListener(v->{
  EditText secret=new EditText(this);
  secret.setSingleLine(true);
  secret.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
  secret.setHint("Termux ASTRA key");
  new android.app.AlertDialog.Builder(this).setTitle("Local test only")
   .setMessage("Ping 127.0.0.1:5050 and save 128 KiB of random data in the Termux inbox. Your normal key and queue stay separate.")
   .setView(secret).setNegativeButton("Cancel",null)
   .setPositiveButton("Test",(dialog,which)->{
    String testKey=secret.getText().toString().trim();
    secret.setText("");
    local.setEnabled(false);
    local.setText("Testing…");
    report.append("Testing Termux on 127.0.0.1:5050...\n");
    new Thread(()->{
     String result=MyCoreSyncService.testTermux(testKey,5050);
     runOnUiThread(()->{if(!isDestroyed()&&!isFinishing()){
      local.setEnabled(true);
      local.setText("Test with Termux");
      report.append(result+"\n");
      new android.app.AlertDialog.Builder(this).setTitle("Termux result").setMessage(result).setPositiveButton("OK",null).show();
     }});
    }).start();
   }).show();
 });

 triModeBtn.setOnClickListener(v->{
  triModeBtn.setEnabled(false);
  ui.status("Searching…","Checking receiver routes.",true);
  Intent svc=new Intent(this,MyCoreSyncService.class);
  if(Build.VERSION.SDK_INT>=Build.VERSION_CODES.O){startForegroundService(svc);}else{startService(svc);}
  report.append("Started MyCoreSyncService (WifiLock + WakeLock). Probing PCS UDP -> USB RNDIS -> Wi-Fi Direct -> WireGuard...\n");
  new Thread(()->{
   String active=MyCoreSyncService.probeBestHost(5050);
   String msg=active!=null?"DSRA Active Route: "+active:"DSRA Result: Offline -> SQLite DTN queue active.";
   runOnUiThread(()->{if(!isDestroyed()){ui.status(active==null?"No route found":"Route found",active==null?"Try Termux for a same-phone test.":active+" · Ping to check pairing.",false);report.append(msg+"\n");triModeBtn.setEnabled(true);}});
  }).start();
 });

 brainPingBtn.setOnClickListener(v->{
  if(!ui.ready())return;
  brainPingBtn.setEnabled(false);
  ui.status("Pinging…","Waiting for RAVAN Brain.",true);
  final String key=pairingInput.getText().toString().trim();
  if(key.length()>=8){try{KeystoreCredentialVault.savePairingKey(this,key);}catch(Exception ke){report.append("Keystore warning: "+ke.getMessage()+"\n");}}
  report.append("Pinging RAVAN Brain...\n");
  final String pin=kingPinInput.getText().toString().trim();
  new Thread(()->{
   
   String pingJson=pin.isEmpty()?"{\"action\":\"ping\"}":"{\"action\":\"ping\",\"king_pin\":\""+pin+"\"}";
   String reply=MyCoreSyncService.sendRavanBrainCommand(this,key,pingJson,5050);
   runOnUiThread(()->{if(!isDestroyed()){result(reply);brainPingBtn.setEnabled(true);}});
  }).start();
 });

 storeMemBtn.setOnClickListener(v->{
  if(!ui.ready())return;
  final String text=intentInput.getText().toString().trim();
  if(text.isEmpty()){intentInput.setError("Enter a note first.");return;}
  storeMemBtn.setEnabled(false);
  final String key=pairingInput.getText().toString().trim();
  if(key.length()>=8){try{KeystoreCredentialVault.savePairingKey(this,key);}catch(Exception ke){report.append("Keystore warning: "+ke.getMessage()+"\n");}}
  final String pin=kingPinInput.getText().toString().trim();
  new Thread(()->{
   try{
    JSONObject obj=new JSONObject();
    obj.put("action","remember");
    obj.put("domain","mobile_edge");
    obj.put("topic","redmi_note");
    obj.put("content",text);
    
    if(!pin.isEmpty()){obj.put("visibility","king");obj.put("king_pin",pin);}
    String reply=MyCoreSyncService.sendRavanBrainCommand(this,key,obj.toString(),5050);
    runOnUiThread(()->{if(!isDestroyed()){result(reply);storeMemBtn.setEnabled(true);}});
   }catch(Exception e){
    runOnUiThread(()->{if(!isDestroyed()){report.append("Error: "+e.getMessage()+"\n");storeMemBtn.setEnabled(true);}});
   }
  }).start();
 });

 recallMemBtn.setOnClickListener(v->{
  if(!ui.ready())return;
  final String q=intentInput.getText().toString().trim();
  recallMemBtn.setEnabled(false);
  final String key=pairingInput.getText().toString().trim();
  if(key.length()>=8){try{KeystoreCredentialVault.savePairingKey(this,key);}catch(Exception ke){report.append("Keystore warning: "+ke.getMessage()+"\n");}}
  final String pin=kingPinInput.getText().toString().trim();
  new Thread(()->{
   try{
    JSONObject obj=new JSONObject();
    obj.put("action","recall");
    obj.put("query",q);
    
    if(!pin.isEmpty()){obj.put("king_pin",pin);}
    String reply=MyCoreSyncService.sendRavanBrainCommand(this,key,obj.toString(),5050);
    runOnUiThread(()->{if(!isDestroyed()){result(reply);recallMemBtn.setEnabled(true);}});
   }catch(Exception e){
    runOnUiThread(()->{if(!isDestroyed()){report.append("Error: "+e.getMessage()+"\n");recallMemBtn.setEnabled(true);}});
   }
  }).start();
 });

 sendFileBtn.setOnClickListener(v->{
  if(!ui.ready())return;
  Intent pick=new Intent(Intent.ACTION_OPEN_DOCUMENT);
  pick.addCategory(Intent.CATEGORY_OPENABLE);
  pick.setType("*/*");
  startActivityForResult(pick,REQ_PICK_FILE);
 });

 // Issue 08: Surface rejected DTN commands with recoverable payloads in UI and allow retry
 failedCmdBtn.setOnClickListener(v->{
  AndroidDtnQueue q=new AndroidDtnQueue(this);
  try{
   List<AndroidDtnQueue.FailedCommandRecord> failed=q.getFailedCommands();
   if(failed.isEmpty()){
    report.append("No rejected DTN commands recorded.\n");Toast.makeText(this,"No failed commands",Toast.LENGTH_SHORT).show();
   }else{
    for(AndroidDtnQueue.FailedCommandRecord rec:failed){
     report.append("Rejected CMD ["+rec.msgIdHex.substring(0,Math.min(8,rec.msgIdHex.length()))+"]: reason="+rec.reason+"\n");
    }
    new android.app.AlertDialog.Builder(this).setTitle("Retry encrypted commands?")
     .setMessage("Retries reuse the original credentials. For an incorrect PIN, cancel and submit a new command.")
     .setNegativeButton("Cancel",null).setPositiveButton("Retry", (dialog,which)->{
      AndroidDtnQueue retry=new AndroidDtnQueue(this);
      try{report.append("Requeued "+retry.retryAllFailedCommands()+" commands.\n");}
      finally{retry.close();ui.refreshQueue();}
     }).show();
   }
  }finally{
   q.close();
  }
 });

 nativeTest.setOnClickListener(v->{String status=SignalCore.status();report.append(status+"\n");new android.app.AlertDialog.Builder(this).setMessage(status).setPositiveButton("OK",null).show();});
 session=new SignalSession(this,msg->report.append(msg+"\n"));
 String ksErr=KeystoreCredentialVault.getLastError();
 if(ksErr!=null && !ksErr.isEmpty()){report.append("Keystore notice: "+ksErr+"\n");}
 AndroidDtnQueue bootQ=new AndroidDtnQueue(this);
 int failedCount=bootQ.countFailedCommands();
 int vf=bootQ.verificationFailures();
 if(vf>0)report.append(vf+" past integrity failures. Reselect affected files.\n");
 bootQ.close();
 if(failedCount>0){report.append("Notice: "+failedCount+" rejected DTN command(s) awaiting review/retry.\n");}
 stop.setOnClickListener(v->{session.close();stopService(new Intent(this,MyCoreSyncService.class));ui.status("Service stopped","Start discovery to reconnect.",false);report.append("Background service stopped.\n");});
 copy.setOnClickListener(v->{((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("MyCore execution log",report.getText()));Toast.makeText(this,"Log copied",Toast.LENGTH_SHORT).show();});
 }

 @Override protected void onActivityResult(int req, int res, Intent data){
  super.onActivityResult(req,res,data);
  if(req==REQ_PICK_FILE && res==RESULT_OK && data!=null && data.getData()!=null){
   final Uri uri=data.getData();
   final String key=pairingInput.getText().toString().trim();
   if(key.length()>=8){try{KeystoreCredentialVault.savePairingKey(this,key);}catch(Exception ke){report.append("Keystore warning: "+ke.getMessage()+"\n");}}
   ui.status("Sending file…","Waiting for checksum verification.",true);
   ui.file.setEnabled(false);
   report.append("Streaming selected file in 64 KB ASTRA-encrypted chunks...\n");
   new Thread(()->{
    String name="mobile_upload.bin";
    // Issue 07: Default unknown sizes to UNKNOWN_TOTAL_SIZE (-1L) rather than 0L
    long size=MyCoreSyncService.UNKNOWN_TOTAL_SIZE;
    try(Cursor c=getContentResolver().query(uri,null,null,null,null)){
     if(c!=null && c.moveToFirst()){
      int ni=c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
      int si=c.getColumnIndex(OpenableColumns.SIZE);
      if(ni>=0 && !c.isNull(ni))name=c.getString(ni);
      if(si>=0 && !c.isNull(si))size=c.getLong(si);
     }
    }catch(Exception ignored){}
    if(size<0L){
     try(AssetFileDescriptor afd=getContentResolver().openAssetFileDescriptor(uri,"r")){
      if(afd!=null && afd.getLength()>=0L)size=afd.getLength();
     }catch(Exception ignored){}
    }
    final String transferKey=uri.toString()+"|"+name+"|"+size;
    try(InputStream is=getContentResolver().openInputStream(uri)){
     String outcome=MyCoreSyncService.sendStreamedFile(this,key,name,transferKey,is,size,5050);
     runOnUiThread(()->{if(!isDestroyed()){ui.file.setEnabled(true);result(outcome);}});
    }catch(Exception e){
     runOnUiThread(()->{if(!isDestroyed()){ui.file.setEnabled(true);result("Stream failed: "+e.getMessage());}});
    }
   }).start();
  }
 }

 @Override protected void onDestroy(){if(session!=null)session.close();super.onDestroy();}
}
