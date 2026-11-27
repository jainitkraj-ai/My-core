package org.mycore.inspector;
import android.app.Activity;
import android.os.Bundle;
import android.content.*;
import android.widget.*;
public class MainActivity extends Activity {
 private SignalSession session;
 @Override public void onCreate(Bundle b){
 super.onCreate(b);
 LinearLayout l=new LinearLayout(this); l.setOrientation(1); l.setPadding(24,64,24,32);
 TextView title=new TextView(this);title.setText("MyCore | Signal Engine v0.1");title.setTextSize(24);l.addView(title);
 Button start=new Button(this);start.setText("Start cellular broadcast session");l.addView(start);
 Button stop=new Button(this);stop.setText("Stop session");l.addView(stop);
 Button copy=new Button(this);copy.setText("Copy execution log");l.addView(copy);
 ScrollView s=new ScrollView(this);TextView report=new TextView(this);report.setTextIsSelectable(true);s.addView(report);l.addView(s,new LinearLayout.LayoutParams(-1,0,1));setContentView(l);
 session=new SignalSession(this,msg->report.append(msg+"\n"));
 start.setOnClickListener(v->{report.setText("Starting live MBMS sessions. No SMS or internet fallback.\n");session.start(this);});
 stop.setOnClickListener(v->{session.close();report.append("Sessions closed.\n");});
 copy.setOnClickListener(v->((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("MyCore execution log",report.getText())));
 }
 @Override protected void onDestroy(){if(session!=null)session.close();super.onDestroy();}
}
