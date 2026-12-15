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

 @Override public void onCreate(Bundle b){
 super.onCreate(b);
 LinearLayout l=new LinearLayout(this); l.setOrientation(1); l.setPadding(24,24,24,24); l.setBackgroundColor(0xff090f1c);
 ImageView logo=new ImageView(this);logo.setImageResource(R.drawable.mycore_logo);logo.setScaleType(ImageView.ScaleType.FIT_CENTER);logo.setContentDescription("MyCore logo");l.addView(logo,new LinearLayout.LayoutParams(-1,(int)(120*getResources().getDisplayMetrics().density)));
 TextView title=new TextView(this);title.setText("MyCore | Hybrid Tri-Mode Edge");title.setTextSize(19);title.setTextColor(0xffe5edff);title.setGravity(android.view.Gravity.CENTER);l.addView(title);

 pairingInput=new EditText(this);pairingInput.setSingleLine(true);pairingInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);pairingInput.setText(KeystoreCredentialVault.loadPairingKey(this));pairingInput.setHint("ASTRA Pairing Key (AndroidKeyStore Protected)");l.addView(pairingInput);
 kingPinInput=new EditText(this);kingPinInput.setSingleLine(true);kingPinInput.setInputType(android.text.InputType.TYPE_CLASS_NUMBER|android.text.InputType.TYPE_NUMBER_VARIATION_PASSWORD);kingPinInput.setHint("King Mode PIN (blank = Public Mode)");l.addView(kingPinInput);
 EditText intentInput=new EditText(this);intentInput.setSingleLine(true);intentInput.setHint("RAVAN Brain memory note or recall query");l.addView(intentInput);

 Button local=new Button(this);
 local.setText("Test Termux on this phone (128 KiB)");
 l.addView(local);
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
    report.append("Testing Termux on 127.0.0.1:5050...\n");
    new Thread(()->{
     String result=MyCoreSyncService.testTermux(testKey,5050);
     runOnUiThread(()->{if(!isDestroyed()){
      local.setEnabled(true);
      report.append(result+"\n");
      new android.app.AlertDialog.Builder(this).setTitle("Termux result").setMessage(result).setPositiveButton("OK",null).show();
     }});
    }).start();
   }).show();
 });

 Button triModeBtn=new Button(this);triModeBtn.setText("Start Tri-Mode Service & Auto-Discover Link");l.addView(triModeBtn);
 Button brainPingBtn=new Button(this);brainPingBtn.setText("Ping RAVAN Brain (ASTRA Encrypted)");l.addView(brainPingBtn);
 Button storeMemBtn=new Button(this);storeMemBtn.setText("Store Note in RAVAN NeuralMemory");l.addView(storeMemBtn);
 Button recallMemBtn=new Button(this);recallMemBtn.setText("Recall from RAVAN NeuralMemory");l.addView(recallMemBtn);
 Button sendFileBtn=new Button(this);sendFileBtn.setText("Select & Sync File (64 KB NDM + DTN)");l.addView(sendFileBtn);
 Button failedCmdBtn=new Button(this);failedCmdBtn.setText("Review failed commands");l.addView(failedCmdBtn);
 Button nativeTest=new Button(this);nativeTest.setText("Test native SPL & SHAKUNI ceiling");l.addView(nativeTest);
 Button stop=new Button(this);stop.setText("Stop background service");l.addView(stop);
 Button copy=new Button(this);copy.setText("Copy execution log");l.addView(copy);

 ScrollView s=new ScrollView(this);report=new TextView(this);report.setTextIsSelectable(true);report.setTextColor(0xffcbd5e1);report.setPadding(16,16,16,16);report.setBackgroundColor(0xff101a2b);s.addView(report);l.addView(s,new LinearLayout.LayoutParams(-1,(int)(220*getResources().getDisplayMetrics().density)));ScrollView page=new ScrollView(this);page.setFitsSystemWindows(true);page.addView(l);setContentView(page);

 triModeBtn.setOnClickListener(v->{
  triModeBtn.setEnabled(false);
  Intent svc=new Intent(this,MyCoreSyncService.class);
  if(Build.VERSION.SDK_INT>=Build.VERSION_CODES.O){startForegroundService(svc);}else{startService(svc);}
  report.append("Started MyCoreSyncService (WifiLock + WakeLock). Probing PCS UDP -> USB RNDIS -> Wi-Fi Direct -> WireGuard...\n");
  new Thread(()->{
   String active=MyCoreSyncService.probeBestHost(5050);
   String msg=active!=null?"DSRA Active Route: "+active+":5050":"DSRA Result: Offline -> SQLite DTN queue active.";
   runOnUiThread(()->{if(!isDestroyed()){report.append(msg+"\n");triModeBtn.setEnabled(true);}});
  }).start();
 });

 brainPingBtn.setOnClickListener(v->{
  brainPingBtn.setEnabled(false);
  final String key=pairingInput.getText().toString().trim();
  if(key.length()>=8){try{KeystoreCredentialVault.savePairingKey(this,key);}catch(Exception ke){report.append("Keystore warning: "+ke.getMessage()+"\n");}}
  report.append("Pinging RAVAN Brain...\n");
  final String pin=kingPinInput.getText().toString().trim();
  new Thread(()->{
   
   String pingJson=pin.isEmpty()?"{\"action\":\"ping\"}":"{\"action\":\"ping\",\"king_pin\":\""+pin+"\"}";
   String reply=MyCoreSyncService.sendRavanBrainCommand(this,key,pingJson,5050);
   runOnUiThread(()->{if(!isDestroyed()){report.append(reply+"\n");brainPingBtn.setEnabled(true);}});
  }).start();
 });

 storeMemBtn.setOnClickListener(v->{
  final String text=intentInput.getText().toString().trim();
  if(text.isEmpty()){report.append("Enter a note first.\n");return;}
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
    runOnUiThread(()->{if(!isDestroyed()){report.append(reply+"\n");storeMemBtn.setEnabled(true);}});
   }catch(Exception e){
    runOnUiThread(()->{if(!isDestroyed()){report.append("Error: "+e.getMessage()+"\n");storeMemBtn.setEnabled(true);}});
   }
  }).start();
 });

 recallMemBtn.setOnClickListener(v->{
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
    runOnUiThread(()->{if(!isDestroyed()){report.append(reply+"\n");recallMemBtn.setEnabled(true);}});
   }catch(Exception e){
    runOnUiThread(()->{if(!isDestroyed()){report.append("Error: "+e.getMessage()+"\n");recallMemBtn.setEnabled(true);}});
   }
  }).start();
 });

 sendFileBtn.setOnClickListener(v->{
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
    report.append("No rejected DTN commands recorded.\n");
   }else{
    for(AndroidDtnQueue.FailedCommandRecord rec:failed){
     report.append("Rejected CMD ["+rec.msgIdHex.substring(0,Math.min(8,rec.msgIdHex.length()))+"]: reason="+rec.reason+"\n");
    }
    new android.app.AlertDialog.Builder(this).setTitle("Retry encrypted commands?")
     .setMessage("Retries reuse the original credentials. For an incorrect PIN, cancel and submit a new command.")
     .setNegativeButton("Cancel",null).setPositiveButton("Retry", (dialog,which)->{
      AndroidDtnQueue retry=new AndroidDtnQueue(this);
      try{report.append("Requeued "+retry.retryAllFailedCommands()+" commands.\n");}
      finally{retry.close();}
     }).show();
   }
  }finally{
   q.close();
  }
 });

 nativeTest.setOnClickListener(v->{report.append(SignalCore.status()+"\n");});
 session=new SignalSession(this,msg->report.append(msg+"\n"));
 String ksErr=KeystoreCredentialVault.getLastError();
 if(ksErr!=null && !ksErr.isEmpty()){report.append("Keystore notice: "+ksErr+"\n");}
 AndroidDtnQueue bootQ=new AndroidDtnQueue(this);
 int failedCount=bootQ.countFailedCommands();
 int vf=bootQ.verificationFailures();
 if(vf>0)report.append(vf+" past integrity failures. Reselect affected files.\n");
 bootQ.close();
 if(failedCount>0){report.append("Notice: "+failedCount+" rejected DTN command(s) awaiting review/retry.\n");}
 stop.setOnClickListener(v->{session.close();stopService(new Intent(this,MyCoreSyncService.class));report.append("Background service stopped.\n");});
 copy.setOnClickListener(v->((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("MyCore execution log",report.getText())));
 }

 @Override protected void onActivityResult(int req, int res, Intent data){
  super.onActivityResult(req,res,data);
  if(req==REQ_PICK_FILE && res==RESULT_OK && data!=null && data.getData()!=null){
   final Uri uri=data.getData();
   final String key=pairingInput.getText().toString().trim();
   if(key.length()>=8){try{KeystoreCredentialVault.savePairingKey(this,key);}catch(Exception ke){report.append("Keystore warning: "+ke.getMessage()+"\n");}}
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
     runOnUiThread(()->{if(!isDestroyed())report.append(outcome+"\n");});
    }catch(Exception e){
     runOnUiThread(()->{if(!isDestroyed())report.append("Stream failed: "+e.getMessage()+"\n");});
    }
   }).start();
  }
 }

 @Override protected void onDestroy(){if(session!=null)session.close();super.onDestroy();}
}
