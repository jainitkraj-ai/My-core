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
 TextView title=new TextView(this); title.setText("MyCore | Radio Inspector v0.2"); title.setTextSize(24); l.addView(title);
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

 s.append("\n--- v0.2 public API diagnostics ---\n");
 android.content.pm.PackageManager pm=getPackageManager();
 for(String feature:new String[]{"android.hardware.telephony.mbms","android.hardware.telephony.ims","android.hardware.telephony.radio.access","android.hardware.telephony.ims.singlereg","android.hardware.telephony.satellite","android.hardware.wifi.aware"})s.append(feature).append(": ").append(pm.hasSystemFeature(feature)).append("\n");
 for(String permission:new String[]{"android.permission.READ_PHONE_STATE","android.permission.READ_PRIVILEGED_PHONE_STATE","android.permission.MODIFY_PHONE_STATE","android.permission.ACCESS_NETWORK_STATE"})s.append(permission).append(": ").append(checkSelfPermission(permission)==android.content.pm.PackageManager.PERMISSION_GRANTED?"granted":"not granted").append("\n");
 android.telephony.TelephonyManager tm=getSystemService(android.telephony.TelephonyManager.class);
 if(tm!=null){
 try{s.append("Active modem count: ").append(Build.VERSION.SDK_INT>=30?tm.getActiveModemCount():tm.getPhoneCount()).append("\n");}catch(Exception e){s.append("Modem count: ").append(e.getClass().getSimpleName()).append("\n");}
 try{s.append("SIM state: ").append(tm.getSimState()).append("\n");}catch(Exception e){s.append("SIM state unavailable\n");}
 try{s.append("Carrier privileges: ").append(tm.hasCarrierPrivileges()).append("\n");}catch(Exception e){s.append("Carrier privileges unavailable\n");}
 }
 for(String action:new String[]{"android.telephony.action.EmbmsStreaming","android.telephony.action.EmbmsDownload","android.telephony.action.EmbmsGroupCall","android.telephony.ims.ImsService"}){
 try{s.append(action).append(": ").append(pm.queryIntentServices(new Intent(action),0).size()).append(" visible services (zero may mean package filtering)\n");}catch(Exception e){s.append(action).append(": unavailable\n");}
 }
 for(String cls:new String[]{"android.telephony.MbmsStreamingSession","android.telephony.MbmsDownloadSession","android.telephony.ims.ImsMmTelManager","android.telephony.ims.ImsRcsManager","android.telephony.satellite.SatelliteManager"}){
 try{Class.forName(cls,false,getClassLoader());s.append(cls).append(": API class present\n");}catch(ClassNotFoundException|LinkageError e){s.append(cls).append(": API class unavailable\n");}
 }
 s.append("MBMS operational status: UNKNOWN (no carrier session attempted)\nIMS registration: UNKNOWN (not queried)\nQualcomm vendor services: UNKNOWN (no privileged probing)\n");
 return s.append("\nPC5: UNKNOWN\nCustom RF: UNKNOWN\nTower routing: UNKNOWN\nRead-only inventory; no transmission attempted.").toString();
 }
}