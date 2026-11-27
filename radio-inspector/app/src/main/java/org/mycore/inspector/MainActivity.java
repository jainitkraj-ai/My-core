package org.mycore.inspector;
import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.content.*;
import android.widget.*;
import android.view.*;
import java.net.NetworkInterface;
import java.util.*;
public class MainActivity extends Activity {
 public void onCreate(Bundle b) {
 super.onCreate(b);
 LinearLayout l=new LinearLayout(this); l.setOrientation(1); l.setPadding(24,64,24,32);
 TextView title=new TextView(this); title.setText("MyCore | Radio Inspector"); title.setTextSize(24); l.addView(title);
 Button scan=new Button(this); scan.setText("Inspect hardware"); l.addView(scan);
 Button copy=new Button(this); copy.setText("Copy report"); l.addView(copy);
 ScrollView s=new ScrollView(this); TextView report=new TextView(this); report.setTextIsSelectable(true); s.addView(report); l.addView(s,new LinearLayout.LayoutParams(-1,0,1)); setContentView(l);
 scan.setOnClickListener(v->report.setText(inspect()));
 copy.setOnClickListener(v->((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("MyCore report",report.getText())));
 report.setText(inspect());
 }
 String inspect(){
 StringBuilder s=new StringBuilder();
 s.append("Model: ").append(Build.MODEL).append("\nHardware: ").append(Build.HARDWARE).append("\nAndroid: ").append(Build.VERSION.RELEASE).append("\nBaseband: ").append(Build.getRadioVersion()).append("\n");
 if(Build.VERSION.SDK_INT>=31)s.append("SoC: ").append(Build.SOC_MANUFACTURER).append(" ").append(Build.SOC_MODEL).append("\n");
 s.append("ABIs: ").append(Arrays.toString(Build.SUPPORTED_ABIS)).append("\n");
 for(android.content.pm.FeatureInfo f:getPackageManager().getSystemAvailableFeatures()) if(f.name!=null && f.name.matches(".*(telephony|wifi|bluetooth|uwb).*"))s.append(f.name).append("\n");
 try { Enumeration<NetworkInterface> e=NetworkInterface.getNetworkInterfaces(); if(e!=null)while(e.hasMoreElements())s.append("Interface: ").append(e.nextElement().getName()).append("\n"); } catch(Exception e){s.append("Interface inventory unavailable\n");}
 for(String p:new String[]{"/dev/diag","/dev/qrtr","/dev/smd0","/dev/wwan0"}) {java.io.File f=new java.io.File(p);s.append(p).append(": ").append(f.canRead()?"readable":"not visible/readable").append("\n");}
 return s.append("\nPC5: UNKNOWN\nCustom RF: UNKNOWN\nTower routing: UNKNOWN\nRead-only inventory; no transmission attempted.").toString();
 }
}