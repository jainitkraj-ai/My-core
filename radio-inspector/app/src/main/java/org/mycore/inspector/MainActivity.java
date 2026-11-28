package org.mycore.inspector;
import android.app.Activity;
import android.os.Bundle;
import android.content.*;
import android.widget.*;
public class MainActivity extends Activity {
 private SignalSession session;
 @Override public void onCreate(Bundle b){
 super.onCreate(b);
 LinearLayout l=new LinearLayout(this); l.setOrientation(1); l.setPadding(24,24,24,24); l.setBackgroundColor(0xff090f1c);
 ImageView logo=new ImageView(this);logo.setImageResource(R.drawable.mycore_logo);logo.setScaleType(ImageView.ScaleType.FIT_CENTER);logo.setContentDescription("MyCore logo");l.addView(logo,new LinearLayout.LayoutParams(-1,(int)(180*getResources().getDisplayMetrics().density)));
 TextView title=new TextView(this);title.setText("MyCore | Signal Engine");title.setTextSize(20);title.setTextColor(0xffe5edff);title.setGravity(android.view.Gravity.CENTER);l.addView(title);
 EditText serviceClass=new EditText(this);serviceClass.setSingleLine(true);serviceClass.setHint("Carrier service class (optional)");l.addView(serviceClass);
 Button nativeTest=new Button(this);nativeTest.setText("Test native signal core");l.addView(nativeTest);
 Button hardware=new Button(this);hardware.setText("Inspect QRTR hardware access");l.addView(hardware);
 Button audioTest=new Button(this);audioTest.setText("Test pager/fax audio codec");l.addView(audioTest);
 Button acoustic=new Button(this);acoustic.setText("Transmit physical audio test");l.addView(acoustic);
 Button start=new Button(this);start.setText("Start cellular broadcast session");l.addView(start);
 Button stop=new Button(this);stop.setText("Stop session");l.addView(stop);
 Button copy=new Button(this);copy.setText("Copy execution log");l.addView(copy);
 ScrollView s=new ScrollView(this);TextView report=new TextView(this);report.setTextIsSelectable(true);report.setTextColor(0xffcbd5e1);report.setPadding(16,16,16,16);report.setBackgroundColor(0xff101a2b);s.addView(report);l.addView(s,new LinearLayout.LayoutParams(-1,0,1));setContentView(l);
 nativeTest.setOnClickListener(v->{report.append(SignalCore.status()+"\n");try(RadioTransport radio=RadioTransport.unavailable()){report.append("Physical uplink: "+radio.state()+" — "+radio.description()+"\n");}});
 hardware.setOnClickListener(v->{
 hardware.setEnabled(false);
 report.append("Starting read-only QRTR/QMI diagnostics. No RF payload transmission.\n");
 new Thread(()->{
  String outcome;
  try{outcome=SignalCore.hardwareStatus();}catch(RuntimeException e){outcome="Hardware diagnostic failed: "+e.getMessage();}
  final String message=outcome;
  runOnUiThread(()->{if(!isDestroyed()){report.append(message+"\n");hardware.setEnabled(true);}});
 }).start();
 });
 audioTest.setOnClickListener(v->{audioTest.setEnabled(false);new Thread(()->{String result;try{result=AudioSignalCore.selfTest();}catch(RuntimeException e){result="Audio test failed: "+e.getMessage();}final String msg=result;runOnUiThread(()->{if(!isDestroyed()){report.append(msg+"\n");audioTest.setEnabled(true);}});}).start();});
 acoustic.setOnClickListener(v->{acoustic.setEnabled(false);new Thread(()->{String result;try{result=AcousticSender.send();}catch(RuntimeException e){result="Speaker test failed: "+e.getMessage();}final String msg=result;runOnUiThread(()->{if(!isDestroyed()){report.append(msg+"\n");acoustic.setEnabled(true);}});}).start();});
 session=new SignalSession(this,msg->report.append(msg+"\n"));
 start.setOnClickListener(v->{report.setText("Starting live MBMS sessions. No SMS or internet fallback.\n");String filter=serviceClass.getText().toString().trim();session.start(this,filter.isEmpty()?java.util.Collections.emptyList():java.util.Arrays.asList(filter.split("\\s*,\\s*")));});
 stop.setOnClickListener(v->{session.close();report.append("Sessions closed.\n");});
 copy.setOnClickListener(v->((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("MyCore execution log",report.getText())));
 }
 @Override protected void onDestroy(){if(session!=null)session.close();super.onDestroy();}
}
