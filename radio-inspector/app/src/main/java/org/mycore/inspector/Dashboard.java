package org.mycore.inspector;

import android.app.Activity;
import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;

/** Native controls, sized in dp and sp so labels can wrap at large font scales. */
final class Dashboard {
    private static final int BG=0xff090f1c, CARD=0xff121d31, LINE=0xff293956;
    private static final int WHITE=0xfff4f7ff, SOFT=0xffb3c3df, MINT=0xff74edd9, LILAC=0xffc3b8ff;
    private final Activity a;
    private final FrameLayout pages;
    private final ScrollView[] screens=new ScrollView[3];
    private final Button[] tabs=new Button[3];
    private final TextView state, detail, pending;
    private final ProgressBar working;
    private final LinearLayout pair;
    final Button local, discover, ping, save, recall, file, failed, nativeTest, stop, copy;
    final EditText key, pin, note;
    final TextView report;
    int selected;

    Dashboard(Activity activity) {
        a=activity;
        LinearLayout root=column();
        root.setBackgroundColor(BG);
        root.setFitsSystemWindows(true);
        root.setFocusableInTouchMode(true);
        LinearLayout top=row();
        top.setPadding(dp(18),dp(10),dp(18),dp(8));
        root.addView(top,full(0));
        ImageView logo=new ImageView(a);
        logo.setImageResource(R.drawable.mycore_logo);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        top.addView(logo,dp(46),dp(46));
        TextView brand=label("MyCore",22,WHITE,true);
        brand.setPadding(dp(10),0,0,0);
        top.addView(brand,flex());
        pending=label("",12,MINT,true);
        pending.setBackground(shape(0xff153137,18,0));
        pending.setPadding(dp(10),dp(7),dp(10),dp(7));
        pending.setMinimumHeight(dp(48));
        pending.setGravity(Gravity.CENTER);
        pending.setOnClickListener(v->show(2));
        top.addView(pending);
        pages=new FrameLayout(a);
        root.addView(pages,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout home=screen(0), memory=screen(1), activityLog=screen(2);

        LinearLayout hero=card(home,0);
        GradientDrawable sky=new GradientDrawable(GradientDrawable.Orientation.TL_BR,
                new int[]{0xff302861,0xff172d4c,0xff113443});
        sky.setCornerRadius(dp(22));
        sky.setStroke(dp(1),0xff414e7b);
        hero.setBackground(sky);
        LinearLayout summary=row(), info=column();
        hero.addView(summary,full(0));
        summary.addView(info,flex());
        info.addView(label("RECEIVER",11,MINT,true));
        state=label("Not checked",23,WHITE,true);
        state.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        info.addView(state,full(6));
        detail=label("Start discovery to find a nearby receiver.",14,SOFT,false);
        info.addView(detail,full(4));
        if(a.getResources().getConfiguration().screenWidthDp>=340 &&
                a.getResources().getConfiguration().fontScale<1.4f) {
            summary.addView(new SignalArt(),dp(86),dp(92));
        }
        working=new ProgressBar(a,null,android.R.attr.progressBarStyleHorizontal);
        working.setIndeterminate(true);
        working.setIndeterminateTintList(ColorStateList.valueOf(MINT));
        working.setVisibility(View.GONE);
        hero.addView(working,full(6));
        discover=button("Start discovery",true);
        hero.addView(discover,full(16));

        LinearLayout test=card(home,14);
        test.addView(label("ON THIS PHONE",11,LILAC,true));
        test.addView(label("Try a local transfer",19,WHITE,true),full(6));
        test.addView(label("Send 128 KiB of test data to Termux. No laptop needed.",14,SOFT,false),full(5));
        local=button("Test with Termux",false);
        test.addView(local,full(12));

        pair=card(home,14);
        pair.addView(label("Pair a receiver",19,WHITE,true));
        key=field(pair,"ASTRA pairing key","8+ characters",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        key.setText(KeystoreCredentialVault.loadPairingKey(a));
        pin=field(pair,"King Mode PIN · optional","Public if empty",InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        ping=button("Ping receiver",false);
        file=button("Send file",true);
        actions(pair,ping,file);
        stop=button("Stop background service",false);
        home.addView(stop,full(14));

        memory.addView(label("RAVAN memory",25,WHITE,true));
        memory.addView(label("Use the receiver key and optional PIN from Connect.",14,SOFT,false),full(6));
        LinearLayout editor=card(memory,18);
        note=field(editor,"Note or search","Type here",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        note.setMinLines(4);
        note.setGravity(Gravity.TOP|Gravity.START);
        save=button("Save note",true);
        recall=button("Recall",false);
        actions(editor,save,recall);

        activityLog.addView(label("Activity",25,WHITE,true));
        LinearLayout tools=card(activityLog,14);
        tools.addView(label("Diagnostics",18,WHITE,true));
        failed=button("Review failed commands",false);
        nativeTest=button("Run native self-test",false);
        tools.addView(failed,full(12));
        tools.addView(nativeTest,full(8));
        LinearLayout log=card(activityLog,14);
        log.addView(label("Execution log",18,WHITE,true));
        copy=button("Copy log",false);
        log.addView(copy,full(10));
        report=label("",13,SOFT,false);
        report.setTypeface(Typeface.MONOSPACE);
        report.setTextIsSelectable(true);
        report.setHint("Test results and transfer details appear here.");
        report.setHintTextColor(SOFT);
        report.setLineSpacing(dp(3),1);
        log.addView(report,full(14));

        LinearLayout nav=row();
        nav.setBackgroundColor(CARD);
        nav.setPadding(dp(6),dp(6),dp(6),dp(6));
        root.addView(nav,full(0));
        String[] names={"Connect","Memory","Activity"};
        for(int i=0;i<3;i++){
            final int index=i;
            Button tab=button(names[i],false);
            tab.setTextSize(14);
            tab.setPadding(dp(2),dp(10),dp(2),dp(10));
            tab.setOnClickListener(v->show(index));
            tabs[i]=tab;
            nav.addView(tab,flex());
        }
        a.setContentView(root);
        root.requestFocus();
        show(0);
    }

    void show(int index){
        selected=index;
        if(index==2)refreshQueue();
        for(int i=0;i<3;i++){
            boolean active=i==index;
            screens[i].setVisibility(active?View.VISIBLE:View.GONE);
            tabs[i].setSelected(active);
            tabs[i].setTextColor(active?MINT:SOFT);
            tabs[i].setBackground(shape(active?0xff203a49:CARD,14,0));
        }
    }

    void status(String title,String description,boolean busy){
        state.setText(title);
        detail.setText(description);
        working.setVisibility(busy?View.VISIBLE:View.GONE);
    }

    void refreshQueue(){
        AndroidDtnQueue q=new AndroidDtnQueue(a);
        try { pending.setText(q.countPending()+" queued"); }
        finally { q.close(); }
    }

    boolean ready(){
        if(key.getText().toString().trim().length()>=8)return true;
        show(0);
        key.requestFocus();
        key.setError("Enter the receiver’s ASTRA key (at least 8 characters).");
        screens[0].post(()->screens[0].smoothScrollTo(0,pair.getTop()));
        return false;
    }

    private int dp(int n){return Math.round(n*a.getResources().getDisplayMetrics().density);}
    private LinearLayout column(){LinearLayout l=new LinearLayout(a);l.setOrientation(LinearLayout.VERTICAL);return l;}
    private LinearLayout row(){LinearLayout l=new LinearLayout(a);l.setGravity(Gravity.CENTER_VERTICAL);return l;}
    private LinearLayout.LayoutParams full(int top){
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);
        p.topMargin=dp(top);
        return p;
    }
    private LinearLayout.LayoutParams flex(){return new LinearLayout.LayoutParams(0,-2,1);}
    private GradientDrawable shape(int color,int radius,int line){
        GradientDrawable d=new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radius));
        if(line!=0)d.setStroke(dp(1),line);
        return d;
    }
    private LinearLayout screen(int i){
        ScrollView sc=new ScrollView(a);
        screens[i]=sc;
        pages.addView(sc,new FrameLayout.LayoutParams(-1,-1));
        LinearLayout body=column();
        body.setPadding(dp(16),dp(10),dp(16),dp(24));
        sc.addView(body,new ScrollView.LayoutParams(-1,-2));
        return body;
    }
    private LinearLayout card(LinearLayout parent,int margin){
        LinearLayout box=column();
        box.setPadding(dp(17),dp(17),dp(17),dp(17));
        box.setBackground(shape(CARD,20,LINE));
        parent.addView(box,full(margin));
        return box;
    }
    private TextView label(String s,int size,int color,boolean bold){
        TextView t=new TextView(a);
        t.setText(s);t.setTextSize(size);t.setTextColor(color);
        if(bold)t.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        if(size==11)t.setLetterSpacing(.12f);
        return t;
    }
    private EditText field(LinearLayout box,String name,String hint,int type){
        TextView caption=label(name,14,SOFT,true);
        box.addView(caption,full(12));
        EditText e=new EditText(a);
        e.setId(View.generateViewId());
        e.setSaveEnabled(false);
        caption.setLabelFor(e.getId());
        e.setSingleLine((type&InputType.TYPE_TEXT_FLAG_MULTI_LINE)==0);
        e.setInputType(type);
        e.setTextSize(16);
        e.setTextColor(WHITE);
        e.setHint(hint);e.setHintTextColor(0xff91a3c1);
        e.setMinHeight(dp(50));
        StateListDrawable bg=new StateListDrawable();
        bg.addState(new int[]{android.R.attr.state_focused},shape(BG,12,MINT));
        bg.addState(new int[]{},shape(BG,12,LINE));
        e.setBackground(bg);
        e.setPadding(dp(12),dp(12),dp(12),dp(12));
        box.addView(e,full(6));
        return e;
    }
    private Button button(String name,boolean primary){
        Button b=new Button(a);
        b.setText(name);b.setAllCaps(false);b.setSingleLine(false);
        b.setTextSize(15);b.setTextColor(primary?BG:WHITE);
        b.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        b.setMinWidth(0);b.setMinimumWidth(0);b.setMinHeight(dp(48));
        b.setBackgroundTintList(null);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x338eaaff),
                shape(primary?MINT:0xff253454,13,primary?0:0xff3a4a70),null));
        b.setPadding(dp(10),dp(12),dp(10),dp(12));
        b.setStateListAnimator(null);
        return b;
    }
    private void actions(LinearLayout box,Button first,Button second){
        if(a.getResources().getConfiguration().fontScale>1.1f || a.getResources().getConfiguration().screenWidthDp<360){
            box.addView(first,full(12));box.addView(second,full(8));return;
        }
        LinearLayout line=row();
        line.addView(first,flex());
        LinearLayout.LayoutParams p=flex();p.leftMargin=dp(8);
        line.addView(second,p);box.addView(line,full(12));
    }

    private final class SignalArt extends View {
        private final Paint pen=new Paint(Paint.ANTI_ALIAS_FLAG);
        SignalArt(){super(Dashboard.this.a);}
        @Override protected void onDraw(Canvas c){
            c.translate(getWidth()/2f,getHeight()/2f);
            float unit=getWidth()/92f;
            c.scale(unit,unit);
            pen.setStyle(Paint.Style.STROKE);
            pen.setStrokeWidth(1.4f);
            for(int i=1;i<=3;i++){
                pen.setColor(0x446ae8ee);
                c.drawCircle(0,0,i*13,pen);
            }
            pen.setStrokeCap(Paint.Cap.ROUND);
            pen.setStrokeWidth(2.8f);
            pen.setColor(MINT);
            c.drawArc(-39,-39,39,39,203,80,false,pen);
            pen.setColor(LILAC);
            c.drawArc(-26,-26,26,26,-25,103,false,pen);
            pen.setStyle(Paint.Style.FILL);
            pen.setColor(MINT);
            c.drawCircle(0,0,6,pen);
            c.drawCircle(-31,24,3,pen);
            pen.setColor(WHITE);
            c.drawCircle(9,-38,3,pen);
        }
    }
}
