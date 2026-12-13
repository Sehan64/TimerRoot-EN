package com.kpgc.timerroot;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.ServiceConnection;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import android.os.Bundle;
import android.os.Handler;
import android.os.SystemClock;
import android.os.IBinder;
import android.os.Looper;
import android.text.InputFilter;
import android.text.TextUtils;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Toast;
import android.widget.TextView;

import java.io.File;
import java.util.regex.Pattern;
import java.util.regex.Matcher;
import java.io.InputStream;
import java.io.FileOutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Locale;

import com.kpgc.timerroot.adb.AdbFlow;
import com.kpgc.timerroot.adb.AdbLink;
import com.kpgc.timerroot.adb.PairingNotification;
import com.kpgc.timerroot.adb.PairingReceiver;

import io.github.muntashirakon.adb.android.AdbMdns;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import rikka.shizuku.Shizuku;

import java.lang.reflect.Method;

/**
 * Front end for CVE-2026-98260 (posix CPU timer UAF).
 *
 * The exploit cannot run in this process (an app is untrusted_app and cannot
 * read /sys/kernel/tracing), so it runs through a Shizuku user service that
 * Shizuku starts as the shell user (uid 2000, u:r:shell:s0).
 */
public class MainActivity extends Activity {

    private static final String TAG = "TimerRoot";
    public static final String ACTION_ADB_CONNECTED =
            "com.kpgc.timerroot.action.ADB_CONNECTED";
    private static final int REQUEST_CODE = 1001;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final SimpleDateFormat clock = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private IUserService service;
    private boolean bound;
    /** 准备阶段正在跑，防止自动+手动同时触发两次 install。 */
    private boolean preparing;
    /** 本次进程是否已经自动准备过（失败也置位，避免反复清后台）。 */
    private boolean autoPrepared;
    private volatile boolean shizukuPrepared;
    private volatile boolean adbPrepared;
    private boolean adbAutoPrepared;
    private boolean rootOpen;
    /** 用户点过"停掉 root"。内核里 park 的进程还在，但本进程不再声称已 root。 */
    private volatile boolean rootClosed;
    /** 启动时后台预准备：只做一次，预准备期间到来的重复触发直接丢掉。 */
    private boolean prewarmStarted;
    private volatile boolean prewarming;
    private volatile String prewarmState = "pending";
    private volatile String prewarmDetail = "";
    private TextView statusPrewarm;

    // ---- 状态总览卡 (A) ----
    private TextView statusTitle;
    private TextView statusSubtitle;
    private TextView statusSummary;

    // ---- 引导/依赖卡 (B) ----
    private LinearLayout guideCard;
    private TextView[] stepDots;
    private TextView[] stepLabels;
    private LinearLayout guideBanner;
    private TextView bannerText;
    private TextView guideActionBtn;

    // ---- 主操作区 (C) ----
    private LinearLayout actionsCard;
    private LinearLayout adbCard;
    private TextView adbStatus;
    private volatile boolean adbReadyCache;
    private volatile boolean adbPairingPending;
    private boolean adbWirelessHintActive;
    private volatile boolean adbInfoLoading;
    private final AtomicInteger adbStatusGeneration = new AtomicInteger();
    /** 本次无线调试引导走到了哪一级：wireless/devfragment/developer/settings/none。 */
    private volatile String adbGuideLevel = "";
    private volatile String adbGuideText = "";
    private boolean adbGuidePulseOn;
    private LinearLayout guideHLayout;
    private View guideHBullet;
    private TextView guideHText;
    /** 用户在配对时拒绝了通知权限，本次进程内不再自动弹。 */
    private boolean notifDeniedThisRun;
    /** 通知权限弹窗正在等结果，避免用户连点时叠两个 requestPermissions。 */
    private boolean notifRequestInFlight;
    private TextView adbDropBtn;
    private TextView actionShellOnlyBtn;
    private TextView actionShellOnlyHint;
    private TextView actionOneTapBtn;
    private TextView actionOneTapHint;
    private TextView actionStopBtn;

    /** SELinux 宽容模式开关（root 之后可点） */
    private TextView selinuxBtn;
    private TextView selinuxHint;
    private boolean selinuxPermissive;

    /** 本次连接是否已经自动切回过主界面（断开时重置） */
    private boolean adbReturnedToApp;

    /** 是否正在后台探测 su 状态（防止重复发起） */
    private boolean rootProbing;

    private volatile boolean rootOperationRunning;
    private LinearLayout rootProgressCard;
    private ProgressBar rootProgressBar;
    private TextView rootProgressStage;
    private TextView rootProgressPercentText;
    private TextView rootProgressElapsed;
    private TextView rootProgressLog;
    private final ArrayList<String> rootProgressLines = new ArrayList<>();
    private final AtomicLong logSequence = new AtomicLong();
    private long rootProgressStartedAt;
    private long lastRootOperationElapsedMs;
    private long rootProgressStageStartedAt;
    private String rootProgressStageName = "";
    private int rootProgressPercent;
    private boolean rootProgressIndeterminate;
    private final Runnable rootProgressTicker = new Runnable() {
        @Override
        public void run() {
            if (!rootOperationRunning || rootProgressCard == null
                    || rootProgressCard.getVisibility() != View.VISIBLE) {
                return;
            }
            refreshRootProgressElapsed();
            ui.postDelayed(this, 1000);
        }
    };

    // ---- 设备详情卡 (D) ----
    private LinearLayout detailBody;
    private TextView detailChevron;
    private TextView detailModel;
    private TextView detailKernel;
    private TextView detailKernelVer;
    private TextView detailKsud;
    private TextView detailKsu;
    private TextView detailMgr;
    private TextView detailVivo;
    private TextView detailLink;
    private TextView detailSelinux;
    private TextView detailSeccomp;
    private TextView detailRootState;

    // ---- 日志 (Log 页) ----
    private TextView logText;
    private LinearLayout homePage;
    private LinearLayout logPage;
    private TextView tabHome;
    private TextView tabLog;
    private ScrollView logScroll;
    private boolean autoScroll = true;
    private final Object uiLogLock = new Object();
    private final StringBuilder pendingUiLog = new StringBuilder();
    private boolean uiLogFlushQueued;
    private final ExecutorService logcatWriter = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "TimerRoot-Logcat");
        t.setDaemon(true);
        return t;
    });
    private static final int MAX_VISIBLE_LOG_CHARS = 512 * 1024;
    private TextView backToBottomBtn;
    private FrameLayout logContainer;

    private String ksud = "-";
    private String ksu = "unknown";
    private String mgr = "auto";
    private String selinux = "-";
    private String seccomp = "-";

    private int colorBg;
    private int colorTextPrimary;
    private int colorTextSecondary;
    private int colorTextWeak;
    private int colorGreen;
    private int colorRed;
    private int colorAmber;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = IUserService.Stub.asInterface(binder);
            bound = true;
            addLog("User service connected");
            pushVivoMode();
            refreshDetails();
            maybeAutoPrepare();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            bound = false;
            shizukuPrepared = false;
            addLog("User service disconnected");
            refreshDetails();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG, "onCreate");

        // 背景模糊：API 31+ 用窗口级模糊，API 30 降级为玻璃 solid alpha 提到 18%。
        // setBackgroundBlur* 是隐藏 API（@hide），不能直接引用（纯 SDK 编译会失败），
        // 故走反射，失败则静默降级为 solid alpha 玻璃。
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            applyBackgroundBlur();
        }

        loadColors();

        final FrameLayout root = new FrameLayout(this);
        // 背景：风景照（居中裁剪铺满），玻璃卡片叠在其上
        android.widget.ImageView bg = new android.widget.ImageView(this);
        bg.setScaleType(android.widget.ImageView.ScaleType.CENTER_CROP);
        bg.setImageResource(R.drawable.bg_landscape);
        bg.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        root.addView(bg, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(0, insets.getSystemWindowInsetTop(), 0,
                    insets.getSystemWindowInsetBottom());
            return insets;
        });

        homePage = buildHome();
        logPage = buildLog();
        logPage.setVisibility(View.GONE);

        FrameLayout.LayoutParams fill = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        fill.bottomMargin = dp(58);
        root.addView(homePage, fill);
        root.addView(logPage, fill);

        LinearLayout bottom = buildBottomBar();
        FrameLayout.LayoutParams barParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(58), Gravity.BOTTOM);
        root.addView(bottom, barParams);

        setContentView(root);
        showTab(0);
        refreshDetails();
        applyLinkMode();
        addLog("TimerRoot Next is ready");
        if (safePing() && safePermission() == 0) {
            bindService();
        }
        // 配对码要在通知栏里输入：打开应用就请求一次通知权限。
        ui.postDelayed(this::requestNotifPermissionOnLaunch, 400);
        // 启动即预准备：ADB 模式下一进应用就在后台部署 timer/conf，点一键 root 时直接复用。
        ui.postDelayed(this::startPrewarmIfPossible, 800);
        // 作者信息，每次启动弹一次
        ui.postDelayed(this::showAboutOnce, 200);
    }

    /**
     * 启动时的作者提示。
     *
     * 每次启动都弹，不做「只弹一次」——这是署名，不是打扰。
     * 用 postDelayed 让它排在界面首帧之后，避免和布局初始化抢时序。
     */
    private void showAboutOnce() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle(R.string.about_title)
                .setMessage(R.string.about_message)
                .setPositiveButton(R.string.about_ok, null)
                .setCancelable(true)
                .show();
    }

    private void loadColors() {
        colorBg = getResources().getColor(R.color.bg);
        colorTextPrimary = getResources().getColor(R.color.text_primary);
        colorTextSecondary = getResources().getColor(R.color.text_secondary);
        colorTextWeak = getResources().getColor(R.color.text_weak);
        colorGreen = getResources().getColor(R.color.state_green);
        colorRed = getResources().getColor(R.color.state_red);
        colorAmber = getResources().getColor(R.color.state_amber);
    }

    /** 反射调用 Window#setBackgroundBlurEnabled / setBackgroundBlurRadius（隐藏 API）。 */
    private void applyBackgroundBlur() {
        try {
            android.view.Window w = getWindow();
            Method enable = android.view.Window.class.getMethod("setBackgroundBlurEnabled", boolean.class);
            enable.invoke(w, true);
            Method radius = android.view.Window.class.getMethod("setBackgroundBlurRadius", int.class);
            radius.invoke(w, 64);
        } catch (Throwable t) {
            Log.i(TAG, "background blur unavailable (fallback to solid alpha): " + t);
        }
    }

    // ------------------------------------------------------------------ UI

    private LinearLayout buildHome() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(android.graphics.Color.TRANSPARENT);

        ScrollView scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(20), dp(12), dp(20), dp(20));
        scroll.addView(body);
        page.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // 大标题
        TextView title = new TextView(this);
        title.setText(R.string.title_home);
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setLineSpacing(0f, 1.3f);
        body.addView(title);
        body.addView(spacer(12));

        // ---- A 状态总览卡（置顶不折叠） ----
        body.addView(buildStatusCard());
        body.addView(spacer(12));

        // ---- B 引导/依赖卡 ----
        guideCard = buildGuideCard();
        body.addView(guideCard);
        body.addView(spacer(12));

        // Root progress stays in the page flow directly below the guide steps.
        rootProgressCard = buildRootProgressCard();
        body.addView(rootProgressCard);
        body.addView(spacer(12));

        // ---- C 主操作区 ----
        actionsCard = buildActionsCard();
        body.addView(actionsCard);
        body.addView(spacer(12));

        // ---- C2 ADB 直连（仅 ADB 模式显示） ----
        adbCard = buildAdbCard();
        body.addView(adbCard);
        body.addView(spacer(12));

        // ---- D 设备详情卡（默认折叠） ----
        body.addView(buildDetailsCard());
        body.addView(spacer(12));

        // ---- E 工具区 ----
        body.addView(buildToolsCard());

        return page;
    }

    private LinearLayout buildStatusCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        statusTitle = new TextView(this);
        statusTitle.setText(R.string.status_disconnected);
        statusTitle.setTextColor(colorTextPrimary);
        statusTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        statusTitle.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        statusTitle.setLineSpacing(0f, 1.3f);
        card.addView(statusTitle);

        statusSubtitle = new TextView(this);
        statusSubtitle.setText(R.string.status_disconnected);
        statusSubtitle.setTextColor(colorTextSecondary);
        statusSubtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        statusSubtitle.setLineSpacing(0f, 1.5f);
        card.addView(statusSubtitle);

        card.addView(spacer(8));

        // 预准备状态：ADB 模式 + 无线调试已授权密钥时，一打开应用就在后台部署
        // timer 与 conf；点「一键 root」时直接复用，省掉一次部署往返。
        statusPrewarm = new TextView(this);
        statusPrewarm.setTextColor(colorTextWeak);
        statusPrewarm.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusPrewarm.setLineSpacing(0f, 1.4f);
        statusPrewarm.setVisibility(View.GONE);
        card.addView(statusPrewarm);

        statusSummary = new TextView(this);
        statusSummary.setTextColor(colorTextWeak);
        statusSummary.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        statusSummary.setLineSpacing(0f, 1.5f);
        card.addView(statusSummary);

        return card;
    }

    private LinearLayout buildGuideCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        TextView title = new TextView(this);
        title.setText(R.string.guide_title);
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setLineSpacing(0f, 1.3f);
        card.addView(title);
        card.addView(spacer(12));

        // 3 步进度：当前连接方式 → 准备 → 一键 root + KernelSU
        String[] labels = {
                getString(R.string.step_shizuku),
                getString(R.string.step_prepare),
                getString(R.string.step_root)
        };
        stepDots = new TextView[labels.length];
        stepLabels = new TextView[labels.length];
        for (int i = 0; i < labels.length; i++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(6), 0, dp(6));

            TextView dot = new TextView(this);
            dot.setText("•");
            dot.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
            dot.setGravity(Gravity.CENTER);
            dot.setLayoutParams(new LinearLayout.LayoutParams(dp(24), dp(24)));
            dot.setTextColor(colorTextWeak);
            stepDots[i] = dot;
            row.addView(dot);

            TextView label = new TextView(this);
            label.setText(labels[i]);
            label.setTextColor(colorTextSecondary);
            label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
            label.setLineSpacing(0f, 1.5f);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            lp.leftMargin = dp(12);
            row.addView(label, lp);
            stepLabels[i] = label;

            card.addView(row);
        }

        card.addView(spacer(4));

        // 未授权时的琥珀提示条 + 去授权按钮（默认隐藏）
        guideBanner = new LinearLayout(this);
        guideBanner.setOrientation(LinearLayout.VERTICAL);
        guideBanner.setPadding(dp(12), dp(12), dp(12), dp(12));
        GradientDrawable bannerBg = new GradientDrawable();
        bannerBg.setColor(0x1AFFB020);
        bannerBg.setCornerRadius(dp(16));
        bannerBg.setStroke(dp(1), 0x33FFB020);
        guideBanner.setBackground(bannerBg);
        bannerText = new TextView(this);
        bannerText.setTextColor(colorAmber);
        bannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        bannerText.setLineSpacing(0f, 1.5f);
        guideBanner.addView(bannerText);
        guideBanner.addView(spacer(8));
        guideActionBtn = new TextView(this);
        guideActionBtn.setText(R.string.grant_shizuku);
        guideActionBtn.setTextColor(colorAmber);
        guideActionBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        guideActionBtn.setGravity(Gravity.CENTER);
        guideActionBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable grantBg = new GradientDrawable();
        grantBg.setColor(0x26FFB020);
        grantBg.setCornerRadius(dp(999));
        guideActionBtn.setBackground(grantBg);
        guideActionBtn.setOnClickListener(v -> {
            if (adbMode()) {
                startAdbPairing();
            } else {
                showShizuku();
            }
        });
        guideBanner.addView(guideActionBtn);
        guideBanner.setVisibility(View.GONE);
        card.addView(guideBanner);

        return card;
    }

    private LinearLayout buildRootProgressCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        card.setBackgroundResource(R.drawable.bg_glass_card);
        card.setVisibility(View.GONE);

        rootProgressStage = new TextView(this);
        rootProgressStage.setTextColor(colorTextPrimary);
        rootProgressStage.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        rootProgressStage.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        card.addView(rootProgressStage);

        // 阶段标题右边挂一个百分比，比只有一根进度条直观
        LinearLayout stageRow = new LinearLayout(this);
        stageRow.setOrientation(LinearLayout.HORIZONTAL);
        stageRow.setGravity(Gravity.CENTER_VERTICAL);
        card.removeView(rootProgressStage);
        stageRow.addView(rootProgressStage, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        rootProgressPercentText = new TextView(this);
        rootProgressPercentText.setText("0%");
        rootProgressPercentText.setTextColor(colorGreen);
        rootProgressPercentText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        rootProgressPercentText.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        stageRow.addView(rootProgressPercentText);
        card.addView(stageRow);

        rootProgressBar = new ProgressBar(this, null,
                android.R.attr.progressBarStyleHorizontal);
        rootProgressBar.setMax(100);
        if (Build.VERSION.SDK_INT >= 21) {
            rootProgressBar.setProgressTintList(
                    android.content.res.ColorStateList.valueOf(colorGreen));
            rootProgressBar.setIndeterminateTintList(
                    android.content.res.ColorStateList.valueOf(colorAmber));
        }
        LinearLayout.LayoutParams progressParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(14));
        progressParams.topMargin = dp(10);
        card.addView(rootProgressBar, progressParams);

        rootProgressElapsed = new TextView(this);
        rootProgressElapsed.setTextColor(colorTextWeak);
        rootProgressElapsed.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        rootProgressElapsed.setPadding(0, dp(5), 0, dp(8));
        card.addView(rootProgressElapsed);

        ScrollView details = new ScrollView(this);
        details.setFillViewport(false);
        details.setVerticalScrollBarEnabled(false);
        rootProgressLog = new TextView(this);
        rootProgressLog.setTextColor(colorTextSecondary);
        rootProgressLog.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        rootProgressLog.setLineSpacing(0f, 1.25f);
        rootProgressLog.setMinHeight(dp(48));
        rootProgressLog.setText("\u7b49\u5f85\u9636\u6bb5\u65e5\u5fd7...");
        details.addView(rootProgressLog);
        card.addView(details, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(180)));
        return card;
    }

    private LinearLayout buildActionsCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        // 主路径：一次跑完 提权 + KernelSU（fake cred 那条本来就自带 rootd）
        actionOneTapBtn = actionButton(R.string.action_ksu, true, v -> confirmOneTap());
        card.addView(actionOneTapBtn);
        actionOneTapHint = actionHint(R.string.action_ksu);
        card.addView(actionOneTapHint);
        card.addView(spacer(10));

        // 备选：只要一个 uid=0 的 shell，不碰 KernelSU（调试/排障用）
        actionShellOnlyBtn = secondaryButton(R.string.action_root, v -> confirmShellOnly());
        card.addView(actionShellOnlyBtn);
        actionShellOnlyHint = actionHint(R.string.action_root);
        card.addView(actionShellOnlyHint);
        card.addView(spacer(12));

        // 停止
        actionStopBtn = actionButton(R.string.action_stop, false, v -> stopRoot());
        card.addView(actionStopBtn);
        card.addView(spacer(12));

        // SELinux 宽容开
        selinuxBtn = secondaryButton(R.string.action_selinux, v -> toggleSelinux());
        card.addView(selinuxBtn);
        selinuxHint = actionHint(R.string.action_selinux_hint);
        card.addView(selinuxHint);
        card.addView(spacer(4));

        // 常驻风险提示
        TextView risk = new TextView(this);
        risk.setText(R.string.risk_hint);
        risk.setTextColor(colorTextWeak);
        risk.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        risk.setLineSpacing(0f, 1.5f);
        card.addView(risk);

        return card;
    }

    private TextView actionButton(int textRes, boolean primary, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(primary ? colorBg : 0xFFFFFFFF);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(16), dp(14), dp(16), dp(14));
        view.setMinimumHeight(dp(48));
        view.setBackgroundResource(primary
                ? R.drawable.bg_primary_btn_selector : R.drawable.bg_danger_btn);
        view.setOnClickListener(click);
        return view;
    }

    /** 次级按钮：玻璃胶囊底，字号小一号，用来放"备选路径"。 */
    private TextView secondaryButton(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextPrimary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(16), dp(12), dp(16), dp(12));
        view.setMinimumHeight(dp(48));
        view.setBackgroundResource(R.drawable.bg_glass_pill_selector);
        view.setOnClickListener(click);
        return view;
    }

    private TextView actionHint(int textRes) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextWeak);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setLineSpacing(0f, 1.5f);
        view.setPadding(0, dp(4), 0, 0);
        return view;
    }

    private LinearLayout buildAdbCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        TextView title = new TextView(this);
        title.setText("ADB direct");
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        card.addView(title);
        card.addView(spacer(6));

        TextView hint = new TextView(this);
        hint.setText("No Shizuku needed. Open Wireless debugging and the pairing dialog in Developer options, "
                + "then tap Pair and enter the 6-digit code from the notification. If notifications are off, enter the pairing port and code manually; "
                + "the connect port is discovered automatically.");
        hint.setTextColor(colorTextWeak);
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hint.setLineSpacing(0f, 1.5f);
        card.addView(hint);
        card.addView(spacer(10));

        adbStatus = new TextView(this);
        adbStatus.setTextColor(colorTextSecondary);
        adbStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        adbStatus.setText("Not connected");
        card.addView(adbStatus);
        card.addView(spacer(10));

        // 参照 Shizuku：跳系统设置之后，在应用内把"下一步点哪里"钉出来并呼吸闪烁，
        // 用户回来时不需要再翻日志确认自己走到了哪一层。
        guideHLayout = new LinearLayout(this);
        guideHLayout.setOrientation(LinearLayout.HORIZONTAL);
        guideHLayout.setGravity(Gravity.TOP);
        guideHLayout.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable hlBg = new GradientDrawable();
        hlBg.setColor(0x26FFB020);
        hlBg.setCornerRadius(dp(14));
        hlBg.setStroke(dp(2), 0xCCFFB020);
        guideHLayout.setBackground(hlBg);
        guideHBullet = new View(this);
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(0xFFFFB020);
        guideHBullet.setBackground(dot);
        LinearLayout.LayoutParams dotParams = new LinearLayout.LayoutParams(dp(10), dp(10));
        dotParams.topMargin = dp(5);
        dotParams.rightMargin = dp(10);
        guideHLayout.addView(guideHBullet, dotParams);
        guideHText = new TextView(this);
        guideHText.setTextColor(colorAmber);
        guideHText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        guideHText.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        guideHText.setLineSpacing(0f, 1.45f);
        guideHLayout.addView(guideHText, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        guideHLayout.setVisibility(View.GONE);
        card.addView(guideHLayout);
        card.addView(spacer(10));

        card.addView(actionButton(R.string.adb_pair, true, v -> startAdbPairing()));
        card.addView(spacer(10));

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.addView(toolPill(R.string.adb_manual, v -> showAdbPairDialog()), rowParams());
        row.addView(spacerX(8));
        adbDropBtn = toolPill(R.string.adb_drop, v -> new Thread(() -> {
            try {
                addLog(AdbFlow.closeRoot());
                AdbLink.get(this).drop();
                addLog("[adb] Disconnected");
            } catch (Throwable t) {
                addLog("[adb] Disconnect failed: " + t);
            }
            refreshAdbStatus();
        }).start());
        row.addView(adbDropBtn, rowParams());
        card.addView(row);

        return card;
    }

    private LinearLayout buildDetailsCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.bg_glass_card);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(16), dp(14), dp(16), dp(14));
        header.setMinimumHeight(dp(48));

        TextView title = new TextView(this);
        title.setText(R.string.detail_title);
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setLineSpacing(0f, 1.3f);
        header.addView(title, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        detailChevron = new TextView(this);
        detailChevron.setCompoundDrawablesWithIntrinsicBounds(0, 0, R.drawable.ic_chevron_down, 0);
        header.addView(detailChevron);

        header.setOnClickListener(v -> toggleDetails());
        card.addView(header);

        detailBody = new LinearLayout(this);
        detailBody.setOrientation(LinearLayout.VERTICAL);
        detailBody.setPadding(dp(16), 0, dp(16), dp(12));

        detailModel = addRow(detailBody, R.string.detail_model, "-");
        detailKernel = addRow(detailBody, R.string.detail_kernel, "-");
        detailKernelVer = addRow(detailBody, R.string.detail_kernel_ver, "-");
        detailKsud = addRow(detailBody, R.string.detail_ksud, "-");
        detailKsu = addRow(detailBody, R.string.detail_ksu, "-");
        detailSelinux = addRow(detailBody, R.string.detail_selinux, "-");
        detailSeccomp = addRow(detailBody, R.string.detail_seccomp, "-");
        detailRootState = addRow(detailBody, R.string.detail_root, "-");
        detailMgr = addRow(detailBody, R.string.detail_manager, "-");
        detailMgr.setText(describeManager());
        if (detailVivo != null) {
            detailVivo.setText(describeVivo());
        }
        ((View) detailMgr.getParent()).setOnClickListener(v -> showManagerPicker());

        detailVivo = addRow(detailBody, R.string.detail_vivo, "-");
        detailVivo.setText(describeVivo());
        ((View) detailVivo.getParent()).setOnClickListener(v -> showVivoPicker());

        detailLink = addRow(detailBody, R.string.detail_link, "-");
        detailLink.setText(adbMode() ? "ADB wireless debugging (tap to switch)" : "Shizuku (tap to switch)");
        ((View) detailLink.getParent()).setOnClickListener(v -> showLinkPicker());

        card.addView(detailBody);

        // 默认折叠
        detailBody.setVisibility(View.GONE);
        return card;
    }

    private void toggleDetails() {
        boolean visible = detailBody.getVisibility() == View.VISIBLE;
        detailBody.setVisibility(visible ? View.GONE : View.VISIBLE);
        detailChevron.setRotation(visible ? 0f : 180f);
    }

    private LinearLayout buildToolsCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackgroundResource(R.drawable.bg_glass_card);

        // 配置类
        card.addView(toolGroupTitle(R.string.tool_config));
        LinearLayout cfg = new LinearLayout(this);
        cfg.setOrientation(LinearLayout.HORIZONTAL);
        cfg.addView(toolPill(R.string.tool_import, v -> pickConf()), rowParams());
        cfg.addView(spacerX(8));
        cfg.addView(toolPill(R.string.tool_derive, v -> pickImage()), rowParams());
        card.addView(cfg);
        LinearLayout cfg2 = new LinearLayout(this);
        cfg2.setOrientation(LinearLayout.HORIZONTAL);
        cfg2.addView(toolPill(R.string.tool_derive_ota, v -> promptOtaUrl()), rowParams());
        card.addView(spacer(8));
        card.addView(cfg2);
        card.addView(spacer(12));

        // 诊断类：只留真正会改变状态的「重新准备」
        card.addView(toolGroupTitle(R.string.tool_diagnose));
        LinearLayout diag = new LinearLayout(this);
        diag.setOrientation(LinearLayout.HORIZONTAL);
        diag.addView(toolPill(R.string.tool_prepare, v -> prepare()), rowParams());
        diag.addView(spacerX(8));
        diag.addView(toolPill(R.string.tool_clean, v -> cleanupTemp()), rowParams());
        card.addView(diag);
        card.addView(spacer(8));

        // 配置类：本机跑通过的 conf 存档（跑通一次就存，省得再找全量包）
        LinearLayout arc = new LinearLayout(this);
        arc.setOrientation(LinearLayout.HORIZONTAL);
        arc.addView(toolPill(R.string.tool_archive, v -> showArchived()), rowParams());
        card.addView(arc);
        card.addView(spacer(12));

        // 日志类：上次日志才有用（当前日志在「日志」页）
        card.addView(toolGroupTitle(R.string.tool_log));
        LinearLayout lg = new LinearLayout(this);
        lg.setOrientation(LinearLayout.HORIZONTAL);
        lg.addView(toolPill(R.string.tool_lastlog, v -> showLastRun()), rowParams());
        lg.addView(spacerX(8));
        lg.addView(toolPill(R.string.tool_rootcmd, v -> rootdPrompt()), rowParams());
        card.addView(lg);

        return card;
    }

    private TextView toolGroupTitle(int textRes) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextWeak);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        view.setLineSpacing(0f, 1.3f);
        view.setPadding(0, 0, 0, dp(8));
        return view;
    }

    private TextView toolPill(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextSecondary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(8), dp(12), dp(8), dp(12));
        view.setMinimumHeight(dp(48));
        view.setBackgroundResource(R.drawable.bg_glass_pill_selector);
        view.setOnClickListener(click);
        return view;
    }

    private View spacerX(int heightDp) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(heightDp), 1));
        return v;
    }

    private LinearLayout buildLog() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(android.graphics.Color.TRANSPARENT);
        page.setPadding(dp(20), dp(12), dp(20), dp(12));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText(R.string.title_log);
        title.setTextColor(colorTextPrimary);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setLineSpacing(0f, 1.3f);
        header.addView(title, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(toolPill(R.string.log_share, v -> shareLog()));
        header.addView(spacerX(8));
        header.addView(toolPill(R.string.log_export, v -> exportLog()));
        header.addView(spacerX(8));
        header.addView(toolPill(R.string.log_copy, v -> copyLog()));
        header.addView(spacerX(8));
        header.addView(toolPill(R.string.log_clear, v -> confirmClearLog()));
        page.addView(header);
        page.addView(spacer(12));

        logContainer = new FrameLayout(this);

        logText = new TextView(this);
        logText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        logText.setTypeface(Typeface.MONOSPACE);
        logText.setTextColor(colorTextSecondary);
        logText.setTextIsSelectable(true);
        logText.setLineSpacing(0f, 1.4f);

        logScroll = new ScrollView(this);
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(14), dp(14), dp(14));
        card.setBackgroundResource(R.drawable.bg_glass_log);
        card.addView(logText);
        logScroll.addView(card);

        logScroll.setOnScrollChangeListener((v, sx, sy, osx, osy) -> {
            int diff = (logText.getHeight() - logScroll.getHeight() - sy);
            autoScroll = diff <= dp(40);
            backToBottomBtn.setVisibility(autoScroll ? View.GONE : View.VISIBLE);
        });

        logContainer.addView(logScroll, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // 「回到底部」浮钮
        backToBottomBtn = new TextView(this);
        backToBottomBtn.setText(R.string.log_back_bottom);
        backToBottomBtn.setTextColor(colorBg);
        backToBottomBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        backToBottomBtn.setGravity(Gravity.CENTER);
        backToBottomBtn.setPadding(dp(14), dp(8), dp(14), dp(8));
        GradientDrawable fbBg = new GradientDrawable();
        fbBg.setColor(0xCC2FD06B);
        fbBg.setCornerRadius(dp(999));
        backToBottomBtn.setBackground(fbBg);
        backToBottomBtn.setOnClickListener(v -> scrollToBottom());
        FrameLayout.LayoutParams fbLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        fbLp.bottomMargin = dp(12);
        backToBottomBtn.setVisibility(View.GONE);
        logContainer.addView(backToBottomBtn, fbLp);

        page.addView(logContainer, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return page;
    }

    private void scrollToBottom() {
        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        autoScroll = true;
        backToBottomBtn.setVisibility(View.GONE);
    }

    private void confirmClearLog() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.log_clear_title)
                .setMessage(R.string.log_clear_msg)
                .setPositiveButton(R.string.log_clear, (d, w) -> {
                    logText.setText("");
                    addLog(getString(R.string.log_clear_done));
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private LinearLayout buildBottomBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setBackgroundColor(0xD9FFFFFF);   // light frosted background; dark tab text remains readable
        bar.setGravity(Gravity.CENTER_VERTICAL);
        tabHome = tab(R.string.tab_home, v -> showTab(0));
        tabLog = tab(R.string.tab_log, v -> showTab(1));
        bar.addView(tabHome, rowParams());
        bar.addView(tabLog, rowParams());
        return bar;
    }

    private void showTab(int index) {
        homePage.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        logPage.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        tabHome.setTextColor(index == 0 ? colorGreen : colorTextWeak);
        tabLog.setTextColor(index == 1 ? colorGreen : colorTextWeak);
    }

    // ------------------------------------------------------------ widgets

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density);
    }

    private View spacer(int height) {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(height)));
        return view;
    }

    private LinearLayout.LayoutParams rowParams() {
        return new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
    }

    private TextView tab(int textRes, View.OnClickListener click) {
        TextView view = new TextView(this);
        view.setText(textRes);
        view.setTextColor(colorTextWeak);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        view.setGravity(Gravity.CENTER);
        view.setMinHeight(dp(48));
        view.setOnClickListener(click);
        return view;
    }

    private TextView addRow(LinearLayout parent, int labelRes, String value) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(8), 0, dp(8));

        TextView name = new TextView(this);
        name.setText(labelRes);
        name.setTextColor(colorTextWeak);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        name.setLineSpacing(0f, 1.5f);
        row.addView(name, new LinearLayout.LayoutParams(dp(88),
                ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView val = new TextView(this);
        val.setText(value);
        val.setTextColor(colorTextSecondary);
        val.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        val.setLineSpacing(0f, 1.5f);
        row.addView(val, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        parent.addView(row);
        return val;
    }

    // ------------------------------------------------------------- state

    private void refreshDetails() {
        detailModel.setText(Build.MODEL + " / " + Build.PRODUCT);
        detailKernel.setText(System.getProperty("os.version", "?"));
        detailKernelVer.setText(Build.VERSION.RELEASE);
        if (!adbMode() && service != null) {
            new Thread(() -> {
                try {
                    parseInfo(service.info());
                    ui.post(this::applyDetails);
                } catch (Throwable t) {
                    Log.i(TAG, "info failed: " + t);
                }
            }).start();
        }
        applyDetails();
        // root 是内核里的真实状态，跟 ADB 连没连没关系：
        // 每次进界面都在后台探一次 su，探到就把状态恢复回来。
        probeRootState();
    }

    /**
     * 后台探一次 root 状态。
     *
     * root 不会因为 App 重启、ADB 断开而消失 —— KSU 的 su 是内核在 execve
     * 时顶上去的，只要这次开机跑过漏洞就一直在。之前的 `clearAdbRuntimeState()`
     * 在 ADB 一断就把 rootOpen 置 false，于是界面显示“还没连”“先完成 ADB 配对”，
     * 明明 root 还在。
     *
     * 这里用 App 进程直接 su -c id 来判定，不依赖任何连接通道。
     */
    private void probeRootState() {
        if (rootProbing) {
            return;
        }
        rootProbing = true;
        new Thread(() -> {
            String out = runSuDirect("id");
            boolean rooted = out.contains("uid=0");
            boolean ksuDomain = out.contains("u:r:ksu:s0");
            final boolean r = rooted;
            final boolean k = ksuDomain;
            ui.post(() -> {
                rootProbing = false;
                if (r && !rootOpen) {
                    rootOpen = true;
                    if (k) {
                        ksu = "active";
                    }
                    addLog("[root] su still present (uid=0); root state restored");
                    applyDetails();
                    refreshSelinuxButton();
                } else if (r) {
                    /* 状态本来就是 root，只补上 ksu 域信息 */
                    if (k && !"active".equals(ksu)) {
                        ksu = "active";
                        applyDetails();
                    }
                }
            });
        }, "TimerRoot-RootProbe").start();
    }

    private String serviceBuild = "";

    private void parseInfo(String raw) {
        for (String line : raw.split("\n")) {
            int eq = line.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String key = line.substring(0, eq);
            String value = line.substring(eq + 1).trim();
            if (key.equals("selinux")) {
                selinux = value;
            } else if (key.equals("seccomp")) {
                seccomp = value;
            } else if (key.equals("ksud")) {
                ksud = value;
            } else if (key.equals("ksu")) {
                ksu = value;
            } else if (key.equals("mgr")) {
                mgr = value;
            } else if (key.equals("root") && "1".equals(value)) {
                rootOpen = true;
            } else if (key.equals("build") && !value.equals(serviceBuild)) {
                serviceBuild = value;
                addLog("User service version: " + value);
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        PairingReceiver.UI_LOG = this::addLog;
        PairingReceiver.UI_STATE_CHANGED = this::onAdbPairingFinished;
        refreshDetails();
        refreshAdbStatus();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent != null && ACTION_ADB_CONNECTED.equals(intent.getAction())) {
            adbPairingPending = false;
            /* PairingReceiver 已经用 shellReady() 确认成功，先把主卡片
             * 立即切成已连接；后台状态刷新随后补齐内核字段。 */
            adbReadyCache = true;
            showTab(0);
            addLog("[adb] Wireless debugging authorized; returned to main screen");
            applyDetails();
            refreshAdbStatus();
        }
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        boolean granted = results.length > 0
                && results[0] == android.content.pm.PackageManager.PERMISSION_GRANTED;
        getSharedPreferences("timer", MODE_PRIVATE).edit()
                .putBoolean(PREF_NOTIF_GRANTED, granted).apply();
        if (request == REQ_NOTIF_LAUNCH) {
            notifRequestInFlight = false;
            if (granted) {
                addLog("[notif] Notification permission granted: enter the pairing code in the notification");
            } else {
                notifDeniedThisRun = true;
                addLog("[notif] Notification permission denied: ADB pairing falls back to manual port + code entry");
            }
            return;
        }
        if (request == REQ_NOTIF) {
            if (granted) {
                startAdbPairing();
            } else {
                notifDeniedThisRun = true;
                toast("No notification permission; enter it manually");
                showAdbPairDialog();
                openDeveloperOptions();
            }
        }
    }

    @Override
    protected void onPause() {
        PairingReceiver.UI_LOG = null;
        PairingReceiver.UI_STATE_CHANGED = null;
        super.onPause();
    }

    private void applyDetails() {
        boolean shizuku = safePing();
        boolean authorized = shizuku && safePermission() == 0;

        detailKsud.setText("not loaded".equals(ksud) ? "Not loaded"
                : ("missing".equals(ksud) ? "Missing" : ksud));
        detailKsu.setText("active".equals(ksu) ? "Jailbreak mode (u:r:ksu:s0)" : "Not enabled");
        detailMgr.setText(describeManager());
        if (detailVivo != null) {
            detailVivo.setText(describeVivo());
        }
        detailSelinux.setText(selinux);
        detailSeccomp.setText(seccomp);
        boolean adb = adbMode();
        /*
         * root 状态：不再只看内存里的 rootOpen，而是三份证据合起来判。
         *   - ksu == active  ：su 真的返回过 u:r:ksu:s0
         *   - rootOpen       ：拿到过 uid=0 的 shell
         *   - rootClosed     ：用户点过"停掉 root"，这个进程里不该再显示已获取
         * 之前只认 rootOpen，停了 root 面板仍显示"uid=0"，看着像没生效。
         */
        if ("active".equals(ksu)) {
            detailRootState.setText("uid=0 · u:r:ksu:s0 · valid until reboot");
            detailRootState.setTextColor(colorGreen);
        } else if (rootOpen && !rootClosed) {
            detailRootState.setText("uid=0 · valid until reboot");
            detailRootState.setTextColor(colorGreen);
        } else if (rootClosed) {
            detailRootState.setText("Stopped (kernel changes persist until reboot)");
            detailRootState.setTextColor(colorTextWeak);
        } else if (adb) {
            detailRootState.setText("Not acquired");
            detailRootState.setTextColor(colorTextSecondary);
        } else {
            detailRootState.setText("Not connected");
            detailRootState.setTextColor(colorTextWeak);
        }

        // ---- A 状态总览 ----
        String summary = "Kernel " + System.getProperty("os.version", "?")
                + " · " + Build.MODEL;
        if (detailLink != null) {
            detailLink.setText(adb ? "ADB wireless debugging (tap to switch)" : "Shizuku (tap to switch)");
        }
        if ("active".equals(ksu)) {
            statusTitle.setText(R.string.status_rooted);
            statusTitle.setTextColor(colorGreen);
            statusSubtitle.setText("KernelSU loaded");
            summary += " · root acquired · valid until reboot";
        } else if (rootOpen) {
            statusTitle.setText(R.string.status_rooted);
            statusTitle.setTextColor(colorGreen);
            statusSubtitle.setText("Got a uid=0 shell");
            summary += " · root acquired · valid until reboot";
        } else if (adb) {
            statusTitle.setText(adbReadyCache ? "Wireless debugging connected"
                    : (adbPairingPending ? "Pairing" : "Not connected"));
            statusTitle.setTextColor(adbReadyCache ? colorGreen
                    : (adbPairingPending ? colorAmber : colorTextSecondary));
            statusSubtitle.setText(adbReadyCache
                    ? "Commands work, not rooted yet"
                    : (adbPairingPending ? "Waiting for pairing"
                    : "Enable Wireless debugging in Developer options"));
        } else if (shizuku && bound) {
            statusTitle.setText(R.string.status_ready);
            statusTitle.setTextColor(colorGreen);
            statusSubtitle.setText("Shizuku connected, not rooted yet");
        } else if (shizuku) {
            statusTitle.setText(R.string.status_connected);
            statusTitle.setTextColor(colorAmber);
            statusSubtitle.setText(authorized
                    ? "Shizuku is running · connecting..."
                    : "Shizuku is running · grant permission");
        } else {
            statusTitle.setText(R.string.status_disconnected);
            statusTitle.setTextColor(colorTextSecondary);
            statusSubtitle.setText("Start Shizuku first");
        }
        statusSummary.setText(summary);

        // ---- B 引导 4 步进度 ----
        updateSteps(authorized, bound, rootOpen);

        // ---- C 主操作区 ----
        updateActions(authorized, bound, rootOpen);
        updateAdbActionStates();
    }

    /** 3 步进度：连接方式 → 准备 → root + KernelSU。 */
    private void updateSteps(boolean authorized, boolean bound, boolean rooted) {
        boolean adb = adbMode();
        boolean connected = adb ? adbReadyCache : authorized && bound;
        boolean prepared = adb ? adbPrepared : bound && shizukuPrepared;
        boolean rootedState = rooted || "active".equals(ksu);
        boolean[] done = {connected, prepared, rootedState};
        // 当前高亮：第一个未完成的步骤
        int current = -1;
        for (int i = 0; i < done.length; i++) {
            if (!done[i]) {
                current = i;
                break;
            }
        }
        for (int i = 0; i < stepDots.length; i++) {
            if (done[i]) {
                stepDots[i].setText("✓");
                stepDots[i].setTextColor(colorGreen);
                stepLabels[i].setTextColor(colorTextSecondary);
            } else if (i == current) {
                stepDots[i].setText("•");
                stepDots[i].setTextColor(colorAmber);
                stepLabels[i].setTextColor(colorTextPrimary);
            } else {
                stepDots[i].setText("•");
                stepDots[i].setTextColor(colorTextWeak);
                stepLabels[i].setTextColor(colorTextWeak);
            }
        }

        if (adb) {
            stepLabels[0].setText("ADB wireless debugging paired and connected");
            stepLabels[1].setText("Prepare kernel exploit");
            stepLabels[2].setText("One tap: root + KernelSU");
        } else {
            stepLabels[0].setText(R.string.step_shizuku);
            stepLabels[1].setText(R.string.step_prepare);
            stepLabels[2].setText(R.string.step_root);
        }

        if (adb ? !connected : !authorized) {
            guideBanner.setVisibility(View.VISIBLE);
            if (adb) {
                bannerText.setText(adbPairingPending
                        ? "Waiting for wireless debugging pairing"
                        : "Enable Wireless debugging in Developer options, then pair and connect");
                guideActionBtn.setText("Start ADB pairing");
            } else {
                bannerText.setText(safePing()
                        ? "Shizuku is running, but this app is not authorized"
                        : "Shizuku is not running; start it and grant access");
                guideActionBtn.setText(R.string.grant_shizuku);
            }
        } else {
            guideBanner.setVisibility(View.GONE);
        }
    }

    private void updateActions(boolean authorized, boolean bound, boolean rooted) {
        boolean adb = adbMode();
        boolean connected = adb ? adbReadyCache : authorized && bound;
        boolean busy = preparing || rootOperationRunning;
        /*
         * 已 root 时不需要连接也能点：跑通之后 su 就在内核里，
         * 再点一次是复验 su / 改 SELinux，不该被「先完成 ADB 配对」挡住。
         */
        boolean canRun = (connected || rootOpen) && !busy;
        boolean hasRoot = rooted || "active".equals(ksu);

        actionOneTapBtn.setEnabled(canRun);
        actionOneTapBtn.setAlpha(canRun ? 1f : 0.45f);
        actionOneTapHint.setText(busy ? (rootOperationRunning ? "Rooting…" : "Preparing…")
                : ("active".equals(ksu)
                ? "Loaded (u:r:ksu:s0) · tapping again only rechecks su"
                : (canRun ? "One run: root + ksud late-load, about 15 s"
                : missingStep(authorized, bound))));

        actionShellOnlyBtn.setEnabled(canRun);
        actionShellOnlyBtn.setAlpha(canRun ? 1f : 0.45f);
        actionShellOnlyHint.setText(busy ? (rootOperationRunning ? "Rooting…" : "Preparing…")
                : (hasRoot
                ? "Root shell acquired (valid until reboot)"
                : (canRun ? "Root only, no KernelSU (troubleshooting)"
                : missingStep(authorized, bound))));
        actionStopBtn.setEnabled(rootOpen);
        actionStopBtn.setAlpha(rootOpen ? 1f : 0.45f);
        refreshSelinuxButton();
    }

    private String missingStep(boolean authorized, boolean bound) {
        /*
         * 已经 root 了就没什么缺的：root 是内核里的真实状态，跟 ADB 在不在无关。
         * 这里如果还报「需先完成 ADB 配对并连接」，就会出现「su 明明能用、
         * 按钮却灰着让人去配对」的矛盾提示。
         */
        if (rootOpen) {
            return "";
        }
        if (adbMode()) {
            return adbReadyCache ? "" : "Pair and connect ADB first";
        }
        if (!authorized) {
            return "Authorize Shizuku first";
        }
        if (!bound) {
            return "Connect the user service first";
        }
        return "";
    }

    private boolean safePing() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    private void showShizuku() {
        /*
         * 没在跑的时候，请求权限是空转（binder 都不在）。这一步真正有用的动作
         * 是把管理器拉起来，让人在"无线调试"里点 Start —— 少一步自己去桌面找。
         */
        if (!safePing()) {
            android.content.Intent i = getPackageManager()
                    .getLaunchIntentForPackage("moe.shizuku.privileged.api");
            if (i != null) {
                addLog("Shizuku is not running; opened manager: Wireless debugging → Start");
                try {
                    startActivity(i);
                    return;
                } catch (Throwable t) {
                    addLog("Failed to open Shizuku: " + t);
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        try {
            sb.append("running: ").append(Shizuku.pingBinder()).append('\n');
            sb.append("permission: ").append(Shizuku.checkSelfPermission()).append('\n');
            sb.append("pre-v11: ").append(Shizuku.isPreV11()).append('\n');
            sb.append("bound: ").append(bound);
        } catch (Throwable t) {
            sb.append("Shizuku not available: ").append(t);
        }
        addLog(sb.toString());
        if (safePing() && safePermission() != 0) {
            try {
                Shizuku.requestPermission(REQUEST_CODE);
                addLog("Permission requested");
            } catch (Throwable t) {
                addLog("Permission request failed: " + t);
            }
        } else if (safePing() && !bound) {
            bindService();
        }
    }

    private int safePermission() {
        try {
            return Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            return -1;
        }
    }

    /**
     * 在已打开的 root shell 里跑一组只读检查：caps、SELinux 域、/data 访问、
     * su / ksud 是否存在。用来判断这份 uid=0 到底能干什么，以及 KSU 链路的前置条件。
     */
    private static final int REQ_CONF = 0x0C0F;

    /**
     * 选一份 conf 导入。conf 由 PC 侧的 cve98260_auto.py 从 boot.img 生成，
     * 或者手工写；导入后下次「准备」按 release 匹配自动取用，不用重新打包 APK。
     */
    private static final int REQ_IMG = 0x0C10;

    /**
     * 选一份 boot.img，在设备上直接推导 conf（不用 PC）。
     *
     * 解析跑在 [com.kpgc.timerroot.ota.Deriver] 里（Kotlin，反射调用）：
     * carve → kallsyms → 反汇编 call site → BTF。推导结果和 PC 版
     * cve98260_auto.py 的 20 个字段逐项一致（多台 6.1 真机都对拍过）。
     */
    private void pickImage() {
        if (!adbMode() && service == null) {
            toast("Connect Shizuku first");
            return;
        }
        try {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, REQ_IMG);
        } catch (Throwable t) {
            addLog("Cannot open file picker: " + t);
        }
    }

    /** 本地镜像：先拷到缓存目录，再走统一的推导入口。 */
    private void deriveFromImage(Uri uri, String fileName) {
        new Thread(() -> {
            File tmp = new File(getCacheDir(), "boot.img");
            try {
                addLog("Reading " + fileName + " …");
                long total = 0;
                try (InputStream in = getContentResolver().openInputStream(uri);
                     FileOutputStream out = new FileOutputStream(tmp)) {
                    if (in == null) {
                        addLog("Derivation failed: cannot read file");
                        return;
                    }
                    byte[] buf = new byte[1 << 20];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                        total += n;
                        if (total > 512L * 1024 * 1024) {
                            addLog("Derivation failed: file exceeds 512 MB; not a boot.img");
                            return;
                        }
                    }
                }
                addLog("Image ready (" + total + " bytes); parsing now, this may take a few tens of seconds…");
                deriveFromFile(tmp, fileName);
            } catch (Throwable t) {
                addLog("Derivation failed: " + t);
            } finally {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }).start();
    }

    /** 输入 OTA 链接：只把 payload 里的 boot 分区按 Range 拉下来。 */
    private void promptOtaUrl() {
        final EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setHint("https://…/payload.bin or a direct OTA zip link");
        /*
         * 每次都从空开始。上一次的链接还留着（成功推过一次才存），但不自动填 ——
         * 过期链接带签名参数，直接塞进输入框很容易让人以为"这次用的是新的"。
         * 需要复用就点「上次」，不点就是干净的空框。
         */
        input.setText("");
        final String last = getSharedPreferences("timerroot", MODE_PRIVATE)
                .getString("ota_url", "");
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle("Derive from OTA link")
                .setMessage("Only the boot partition is downloaded (usually tens of MB), not the full multi-GB package.\n"
                        + "Supports direct payload.bin links and OTA zips that store payload.bin uncompressed.")
                .setView(input)
                .setPositiveButton("Start", (d, w) -> {
                    String url = input.getText().toString().trim();
                    if (!url.startsWith("http://") && !url.startsWith("https://")) {
                        toast("Enter an http/https link");
                        return;
                    }
                    showTab(1);
                    deriveFromOta(url);
                })
                .setNegativeButton("Cancel", null);
        if (!last.isEmpty()) {
            // 有记录才给这个按钮；点了只把文本填进去，不关对话框
            builder.setNeutralButton("Last", null);
        }
        AlertDialog dialog = builder.show();
        if (!last.isEmpty()) {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
                input.setText(last);
                input.setSelection(input.getText().length());
            });
        }
    }

    private void deriveFromOta(String url) {
        new Thread(() -> {
            File tmp = new File(getCacheDir(), "boot_ota.img");
            try {
                addLog("Fetching boot from OTA: " + url);
                Class<?> c = Class.forName("com.kpgc.timerroot.ota.OtaBoot");
                java.util.function.Consumer<String> sink = line -> addLog(line);
                Object r = c.getMethod("fetchBoot", String.class, File.class,
                                java.util.function.Consumer.class)
                        .invoke(null, url, tmp, sink);
                String err = String.valueOf(r);
                if (!err.isEmpty()) {
                    addLog("OTA fetch failed: " + err.replace("ERR:", "").trim());
                    ui.post(() -> toast("OTA fetch failed; check the log"));
                    return;
                }
                getSharedPreferences("timerroot", MODE_PRIVATE).edit()
                        .putString("ota_url", url).apply();
                addLog("Boot partition downloaded; parsing…");
                deriveFromFile(tmp, "OTA link");
            } catch (ClassNotFoundException e) {
                addLog("This build has no built-in OTA parser (kotlinc not found at build time)");
            } catch (Throwable t) {
                addLog("OTA derivation failed: " + t);
            } finally {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }).start();
    }

    /** 拿到 boot.img 之后的共同部分：解析 → 导入 → 自动重跑准备。 */
    private void deriveFromFile(File img, String label) {
        if (!adbMode() && service == null) {
            addLog("Connect Shizuku first (it writes the conf to /data/local/tmp/conf.d)");
            ui.post(() -> toast("Connect Shizuku first"));
            return;
        }
        try {
            Class<?> c = Class.forName("com.kpgc.timerroot.ota.Deriver");
            Object r = c.getMethod("derive", String.class).invoke(null, img.getAbsolutePath());
            String text = String.valueOf(r);
            if (text.startsWith("ERR:")) {
                addLog("Derivation failed: " + text.substring(4).trim());
                return;
            }
            Matcher m = Pattern.compile("(?m)^\\s*release\\s*=\\s*\"([^\"]+)\"")
                    .matcher(text);
            String rel = m.find() ? m.group(1) : "derived";
            String res = adbMode()
                    ? AdbFlow.importConf(this, rel + ".conf", text)
                    : service.importConf(rel + ".conf", text);
            addLog("Derivation complete (release=" + rel + "; source " + label + ")\n" + res);
            ui.post(() -> {
                toast("Generated and imported: " + rel);
                if (!res.startsWith("Import failed")) {
                    // 新 conf 已落地，自动重跑一次准备，换掉 /data/local/tmp/timer.conf
                    autoPrepared = false;
                    shizukuPrepared = false;
                    adbPrepared = false;
                    adbAutoPrepared = false;
                    maybeAutoPrepare();
                    maybeAutoPrepareAdb();
                }
            });
        } catch (ClassNotFoundException e) {
            addLog("This build has no built-in derivation (kotlinc not found at build time); "
                    + "generate one with cve98260_auto.py on a PC, then tap \"Import conf\"");
        } catch (Throwable t) {
            addLog("Derivation failed: " + t);
        }
    }

    private void pickConf() {
        if (!adbMode() && service == null) {
            toast("Connect Shizuku first");
            return;
        }
        try {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, REQ_CONF);
        } catch (Throwable t) {
            addLog("Cannot open file picker: " + t);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQ_GUIDE) {
            // 用户从系统设置回来了：系统页内没有可高亮的控件，改为应用内分步引导。
            long away = SystemClock.elapsedRealtime() - guideJumpAt;
            boolean wasPending = guideBackPending;
            guideBackPending = false;
            addLog("[adb] guide returned from settings: request=" + request
                    + " result=" + result + " away_ms=" + away
                    + " pending=" + wasPending);
            if (wasPending && away > 800) {
                showInAppGuidePanel(adbGuideLevel.isEmpty() ? "developer" : adbGuideLevel);
            }
            refreshAdbStatus();
            return;
        }
        if (request == REQUEST_CODE) {
            // 有的 Shizuku 版本授权后仍回 RESULT_CANCELED，以实际权限位为准
            if (result == RESULT_OK
                    || safePermission() == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                addLog("Shizuku authorized; preparing automatically");
                bindService();
            } else {
                addLog("Shizuku authorization denied — cannot create the working directory without it");
                toast("Authorize Shizuku first");
                refreshDetails();
            }
            return;
        }
        if ((request != REQ_CONF && request != REQ_IMG) || result != RESULT_OK
                || data == null || data.getData() == null) {
            return;
        }
        final Uri uri = data.getData();
        String name = "imported.conf";
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String s = c.getString(idx);
                    if (s != null && !s.isEmpty()) {
                        name = s;
                    }
                }
            }
        } catch (Throwable ignored) {
            // 名字拿不到就退回默认名，conf 里的 release 才是关键
        }
        final String fileName = name;
        if (request == REQ_IMG) {
            deriveFromImage(uri, fileName);
            return;
        }
        new Thread(() -> {
            try (java.io.InputStream in = getContentResolver().openInputStream(uri)) {
                if (in == null) {
                    addLog("Import failed: cannot read file");
                    return;
                }
                java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    bos.write(buf, 0, n);
                    if (bos.size() > 256 * 1024) {
                        addLog("Import failed: file exceeds 256 KB and does not look like a conf");
                        return;
                    }
                }
                String text = new String(bos.toByteArray(), "UTF-8");
                String r = adbMode()
                        ? AdbFlow.importConf(this, fileName, text)
                        : service.importConf(fileName, text);
                addLog(r);
                ui.post(() -> {
                    toast(r.split("\n")[0]);
                    if (!r.startsWith("Import failed")) {
                        autoPrepared = false;
                        shizukuPrepared = false;
                        adbPrepared = false;
                        adbAutoPrepared = false;
                        maybeAutoPrepare();
                        maybeAutoPrepareAdb();
                    }
                });
            } catch (Throwable t) {
                addLog("Import failed: " + t);
            }
        }).start();
    }

    /**
     * 读上一次运行的原生日志。走 App 私有外部目录，不需要 Shizuku、不需要权限，
     * 所以重启后第一件事就能看上一轮到底死在哪一行。
     */
    private void showLastRun() {
        File f = new File(getExternalFilesDir(null), "last-run.log");
        if (!f.isFile() || f.length() == 0) {
            addLog("No previous log (" + f.getAbsolutePath() + ")");
            return;
        }
        try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
            int len = (int) Math.min(f.length(), 256 * 1024);
            byte[] b = new byte[len];
            int n = 0;
            while (n < len) {
                int r = in.read(b, n, len - n);
                if (r <= 0) {
                    break;
                }
                n += r;
            }
            addLog("===== Previous run (" + f.length() + " bytes) =====");
            addLog(new String(b, 0, n, "UTF-8").trim());
        } catch (Throwable t) {
            addLog("Failed to read previous log: " + t);
        }
    }

    /** rootd 命令输入框：只对 fake 路线成功后的开机有效。 */
    private void rootdPrompt() {
        if (adbMode() ? !adbReadyCache : service == null) {
            toast(adbMode() ? "Pair and connect ADB first" : "Bind the service first");
            return;
        }
        final EditText input = new EditText(this);
        input.setText("id");
        input.setTextSize(14);
        new AlertDialog.Builder(this)
                .setTitle("Run via rootd")
                .setMessage("Valid only in the boot session where KernelSU loaded successfully; gone after reboot.")
                .setView(input)
                .setPositiveButton("Run", (d, w) -> runRootd(input.getText().toString()))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void runRootd(String cmd) {
        if (cmd == null || cmd.trim().isEmpty()) {
            return;
        }
        new Thread(() -> {
            try {
                String out = adbMode()
                        ? AdbFlow.rootdExec(this, cmd.trim())
                        : service.rootdExec(cmd.trim());
                addLog("$ " + cmd.trim() + "\n" + (out == null ? "" : out.trim()));
            } catch (Throwable t) {
                addLog("rootd failed: " + t);
            }
        }).start();
    }

    private void selfCheck() {
        if (!adbMode() && service == null) {
            toast("Connect Shizuku first");
            return;
        }
        new Thread(() -> {
            try {
                String command = "id;"
                        + " grep -E '^(Uid|Gid|Cap)' /proc/self/status;"
                        + " cat /proc/self/attr/current;"
                        + " echo '-- /data --'; ls -ld /data/data /data/adb 2>&1;"
                        + " echo '-- su --'; ls -l /system/bin/su /data/adb/ksu/bin/ksud 2>&1";
                String out = adbMode() ? AdbFlow.exec(this, command) : service.execRoot(command);
                addLog("Self-check result:\n" + out.trim());
                ui.post(() -> toast("Self-check finished; see the log"));
            } catch (Throwable t) {
                addLog("Self-check failed: " + t);
            }
        }).start();
    }

    /* ------------------------------------------------------------ vivo 适配
     *
     * 为什么要开关：vivo 的 sys_exit 回调表清零 + riskdetect 只对 OriginOS 有意义。
     * 其它机型跑同一份二进制时，App 会显式下发 TIMER_VIVO=0，二进制那边再要求
     * conf 里有 vivo_disarm=1 才动手 —— 两层都关着，等同于旧行为。
     *
     * 识别只认 Build.MANUFACTURER/BRAND，不读隐藏属性，避免被 Android 的
     * hidden-API 限制绊住。iQOO 的 manufacturer 同样是 vivo。
     */
    private static final String PREF_VIVO = "vivo_mode";   // auto | on | off

    private boolean detectedVivo() {
        String m = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.toLowerCase(Locale.US);
        String b = Build.BRAND == null ? "" : Build.BRAND.toLowerCase(Locale.US);
        return m.contains("vivo") || b.contains("vivo") || b.contains("iqoo");
    }

    private String vivoModePref() {
        return getSharedPreferences("timer", MODE_PRIVATE)
                .getString(PREF_VIVO, "auto");
    }

    /** 回给服务的值："1" 强制走、"0" 强制跳过。自动模式按机型判定。 */
    private String effectiveVivoMode() {
        String mode = vivoModePref();
        if ("on".equals(mode)) {
            return "1";
        }
        if ("off".equals(mode)) {
            return "0";
        }
        return detectedVivo() ? "1" : "0";
    }

    private String describeVivo() {
        String mode = vivoModePref();
        String who = detectedVivo() ? "vivo detected" : "Non-vivo device";
        String eff = "1".equals(effectiveVivoMode()) ? "Enabled" : "Skipped";
        if ("auto".equals(mode)) {
            return who + " · Auto (" + eff + ") · tap to change";
        }
        return who + " · Forced " + ("on".equals(mode) ? "on" : "off")
                + " (current: " + eff + ") · tap to change";
    }

    private void pushVivoMode() {
        if (service == null) {
            return;
        }
        new Thread(() -> {
            try {
                String r = service.setVivoMode(effectiveVivoMode());
                Log.i(TAG, "setVivoMode: " + r);
            } catch (Throwable t) {
                Log.i(TAG, "setVivoMode failed: " + t);
            }
        }).start();
    }

    private void showVivoPicker() {
        final String[] labels = {
                "Auto (enable only when vivo is detected)",
                "Force on (vivo tail: clear sys_exit callbacks + stop riskdetect)",
                "Force off (use this on other devices)"
        };
        final String[] vals = {"auto", "on", "off"};
        String cur = vivoModePref();
        int checked = 0;
        for (int i = 0; i < vals.length; i++) {
            if (vals[i].equals(cur)) {
                checked = i;
            }
        }
        new AlertDialog.Builder(this)
                .setTitle("vivo adaptation")
                .setSingleChoiceItems(labels, checked, (d, w) -> {
                    getSharedPreferences("timer", MODE_PRIVATE).edit()
                            .putString(PREF_VIVO, vals[w]).apply();
                    d.dismiss();
                    pushVivoMode();
                    applyDetails();
                    toast("vivo adaptation: " + labels[w]);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    /* ---------------------------------------------------------- 连接方式 */

    private static final String PREF_LINK = "link_mode";

    private boolean adbMode() {
        return "adb".equals(getSharedPreferences("timer", MODE_PRIVATE)
                .getString(PREF_LINK, "shizuku"));
    }

    private void setLinkMode(String mode) {
        getSharedPreferences("timer", MODE_PRIVATE).edit()
                .putString(PREF_LINK, mode).apply();
        applyLinkMode();
        applyDetails();
    }

    /** 连接卡切换；引导和主操作区在两种连接方式下共用。 */
    private void applyLinkMode() {
        boolean adb = adbMode();
        if (guideCard != null) {
            guideCard.setVisibility(View.VISIBLE);
        }
        if (actionsCard != null) {
            actionsCard.setVisibility(View.VISIBLE);
        }
        if (adbCard != null) {
            adbCard.setVisibility(adb ? View.VISIBLE : View.GONE);
        }
        if (detailLink != null) {
            detailLink.setText(adb ? "ADB wireless debugging (tap to switch)" : "Shizuku (tap to switch)");
        }
        refreshAdbStatus();
    }

    private void showLinkPicker() {
        final String[] labels = {
                "Shizuku (install Shizuku and authorize)",
                "ADB direct (wireless debugging, no Shizuku)"
        };
        final String[] vals = {"shizuku", "adb"};
        new AlertDialog.Builder(this)
                .setTitle("Connection")
                .setSingleChoiceItems(labels, adbMode() ? 1 : 0, (d, w) -> {
                    d.dismiss();
                    setLinkMode(vals[w]);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private static final int REQ_NOTIF = 0x0A11;

    /**
     * 配对入口：直接发一条带输入框的通知。
     *
     * 顺序很重要 —— 配对服务只在「使用配对码配对设备」弹窗打开时才广播，
     * 所以不能让用户先回 App 点按钮再回设置。正确姿势和 Shizuku 一样：
     *   先点这里发通知 → 去开发者选项打开配对弹窗 → 下拉通知栏输码。
     */
    private void startAdbPairing() {
        if (Build.VERSION.SDK_INT >= 33 && !notifPermissionGranted()) {
            // 通知被关掉时，直接走手动填端口 + 配对码，不让用户卡在权限弹窗上。
            if (notifDeniedThisRun) {
                toast("No notification permission; enter it manually");
                addLog("[adb] Notification permission denied; skipping notification pairing, using manual entry");
                showAdbPairDialog();
                openDeveloperOptions();
                return;
            }
            notifRequestInFlight = true;
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},
                    REQ_NOTIF);
            toast("Grant notification permission; the code is entered in the notification");
            return;
        }
        addLog("[adb] Starting pairing: prepare notification + open wireless debugging");
        if (!PairingNotification.canShow(this)) {
            toast("Notifications are off; enter the port and code manually");
            showAdbPairDialog();
            openDeveloperOptions();
            return;
        }
        // 提前盯着 mDNS：用户一打开配对弹窗就能抓到端口，不用等他输完码再等 25 秒
        adbPairingPending = true;
        try {
            AdbLink.startPairWatcher(this);
            PairingNotification.show(this);
            addLog("[adb] Notification posted: open \"Pair device with pairing code\" in wireless debugging, "
                    + "then enter the 6-digit code in the notification shade");
            refreshAdbStatus();
            openDeveloperOptions();
        } catch (Throwable t) {
            adbPairingPending = false;
            AdbLink.stopPairWatcher();
            addLog("[adb] Notification pairing unavailable; switching to manual entry: " + t);
            showAdbPairDialog();
            openDeveloperOptions();
        }
    }

    /**
     * 打开开发者选项，让系统设置自己滚动到「无线调试」并高亮。
     *
     * 照搬 Shizuku 的做法（manager/src/main/java/moe/shizuku/manager/adb/
     * AdbPairingTutorialActivity.kt）：
     *   Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
     *   + NEW_TASK | CLEAR_TASK
     *   + ":settings:fragment_args_key" = "toggle_adb_wireless"
     *
     * 高亮不是 App 画的，也不需要无障碍：AOSP SettingsActivity 收到这个 extra 后
     * 会把 DeveloperOptionsFragment 滚到对应 preference 并高亮。
     * 之前用 SubSettings + DevelopmentSettingsDashboardFragment 是错的——ColorOS 换掉了
     * fragment 类名，会直接落回设置首页，看起来就是"没高亮"。
     */
    private String openDeveloperOptions() {
        highlightWirelessDebuggingGuide();
        addLog("[adb] guide before jump: " + detectWirelessDebuggingShotOpen());
        Intent dev = new Intent(android.provider.Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS);
        dev.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        dev.putExtra(":settings:fragment_args_key", "toggle_adb_wireless");
        try {
            guideBackPending = true;
            guideJumpAt = SystemClock.elapsedRealtime();
            startActivity(dev);
            addLog("[adb] guide opened: android.settings.APPLICATION_DEVELOPMENT_SETTINGS"
                    + " fragment_args_key=toggle_adb_wireless (Settings should scroll to Wireless debugging)");
            return adbGuide("developer",
                    "Developer options opened · Settings will scroll to and highlight Wireless debugging: turn it on → open details → tap \"Pair device with pairing code\"");
        } catch (Throwable t) {
            addLog("[adb] guide devoptions failed: " + t);
            // 极少数 ROM 连开发者选项 action 都没有，退回设置首页，让用户自己走路径。
            try {
                Intent settings = new Intent(android.provider.Settings.ACTION_SETTINGS);
                settings.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(settings);
                return adbGuide("settings",
                        "Settings opened · go to System & updates › Developer options › Debugging › Wireless debugging");
            } catch (Throwable t2) {
                addLog("[adb] guide settings fallback failed: " + t2);
                adbGuideLevel = "none";
                adbGuideText = "Open manually: Settings › System & updates › Developer options › Debugging › Wireless debugging";
                addLog("[adb] guide level=none · " + adbGuideText);
                ui.post(this::startWirelessDebuggingGuideHighlight);
                return "none";
            }
        }
    }

    /** 落点探测：只读最近一条任务栈的 topActivity；读不到就写 inner=unknown，不当成失败。 */
    private String detectWirelessDebuggingShotOpen() {
        try {
            android.app.ActivityManager am = (android.app.ActivityManager)
                    getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) {
                return "inner=unknown";
            }
            java.util.List<android.app.ActivityManager.RunningTaskInfo> tasks =
                    am.getRunningTasks(1);
            if (tasks == null || tasks.isEmpty() || tasks.get(0) == null
                    || tasks.get(0).topActivity == null) {
                return "inner=unknown";
            }
            ComponentName top = tasks.get(0).topActivity;
            return "inner=" + top.flattenToShortString();
        } catch (Throwable t) {
            return "inner=unknown(" + t.getClass().getSimpleName() + ")";
        }
    }

    /** 把"下一步点哪里"钉到 ADB 卡里并开始呼吸闪烁（Shizuku 式引导）。 */
    private String adbGuide(String level, String text) {
        adbGuideLevel = level;
        adbGuideText = text;
        addLog("[adb] guide level=" + level + " · " + text);
        boolean adb = adbMode();
        ui.post(() -> {
            if (adbStatus != null) {
                adbStatus.setText("Jumped to Settings · " + text);
                adbStatus.setTextColor(colorAmber);
                adbStatus.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
                adbStatus.setPadding(dp(10), dp(8), dp(10), dp(8));
                GradientDrawable highlight = new GradientDrawable();
                highlight.setColor(0x26FFB020);
                highlight.setCornerRadius(dp(10));
                highlight.setStroke(dp(1), 0x99FFB020);
                adbStatus.setBackground(highlight);
                adbStatus.setContentDescription("Highlight hint: " + text);
            }
            if (guideHLayout != null) {
                guideHText.setText("Current level: " + level + "\n" + text);
                guideHLayout.setVisibility(View.VISIBLE);
                ui.removeCallbacks(adbGuidePulse);
                adbGuidePulseOn = false;
                ui.post(adbGuidePulse);
            }
            if (adb && adbCard != null && adbCard.getVisibility() == View.VISIBLE) {
                showTab(0);
            }
        });
        return level;
    }

    /** 550ms 一次呼吸：边框和圆点一起明暗，专门把"去开无线调试"这条钉住。 */
    private final Runnable adbGuidePulse = new Runnable() {
        @Override
        public void run() {
            if (!adbWirelessHintActive) {
                return;
            }
            adbGuidePulseOn = !adbGuidePulseOn;
            float alpha = adbGuidePulseOn ? 1f : 0.45f;
            if (guideHLayout != null) {
                guideHLayout.setAlpha(alpha);
            }
            if (guideHBullet != null) {
                guideHBullet.setAlpha(alpha);
            }
            if (adbStatus != null) {
                adbStatus.setAlpha(alpha);
            }
            ui.postDelayed(this, 550);
        }
    };

    private void startWirelessDebuggingGuideHighlight() {
        if (guideHLayout == null || adbWirelessHintActive) {
            return;
        }
        adbWirelessHintActive = true;
        if (adbGuideText.isEmpty()) {
            adbGuideText = "Tap \"Start ADB pairing\" → enable Wireless debugging in Settings → enter the 6-digit pairing code in the notification shade";
        }
        guideHText.setText((adbGuideLevel.isEmpty() ? "Guide" : "Current level: " + adbGuideLevel)
                + "\n" + adbGuideText);
        guideHLayout.setVisibility(adbMode() ? View.VISIBLE : View.GONE);
        ui.removeCallbacks(adbGuidePulse);
        ui.post(adbGuidePulse);
        addLog("[adb] guide highlight on (level="
                + (adbGuideLevel.isEmpty() ? "none" : adbGuideLevel) + ")");
    }

    private void stopWirelessDebuggingGuideHighlight() {
        ui.removeCallbacks(adbGuidePulse);
        adbGuidePulseOn = false;
        if (guideHLayout != null) {
            guideHLayout.setAlpha(1f);
            guideHLayout.setVisibility(View.GONE);
        }
        if (guideHBullet != null) {
            guideHBullet.setAlpha(1f);
        }
        if (adbStatus != null) {
            adbStatus.setAlpha(1f);
        }
        adbGuideLevel = "";
        adbGuideText = "";
    }

    private void highlightWirelessDebuggingGuide() {
        if (adbStatus == null || adbWirelessHintActive) {
            return;
        }
        adbWirelessHintActive = true;
        adbStatus.setTextColor(colorAmber);
        adbStatus.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        adbStatus.setPadding(dp(10), dp(8), dp(10), dp(8));
        GradientDrawable highlight = new GradientDrawable();
        highlight.setColor(0x26FFB020);
        highlight.setCornerRadius(dp(10));
        highlight.setStroke(dp(1), 0x99FFB020);
        adbStatus.setBackground(highlight);
        startWirelessDebuggingGuideHighlight();
    }

    private void clearWirelessDebuggingGuideHighlight() {
        if (adbStatus == null) {
            return;
        }
        stopWirelessDebuggingGuideHighlight();
        adbStatus.setBackground(null);
        adbStatus.setTextColor(colorTextSecondary);
        adbStatus.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        adbStatus.setPadding(0, 0, 0, 0);
        adbStatus.setContentDescription(null);
    }

    // ---- 通知权限：启动时自动请求一次 ----

    private boolean notifPermissionGranted() {
        if (Build.VERSION.SDK_INT < 33) {
            return true;
        }
        return checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    /**
     * 打开应用就请求通知权限。
     *
     * 配对码要在通知栏里输入，没有通知就只能退回手动填端口 + 码。
     * 只自动弹一次：拒绝或弹过就不再打扰，点配对按钮时再按需请求。
     */
    private void requestNotifPermissionOnLaunch() {
        if (Build.VERSION.SDK_INT < 33 || notifPermissionGranted() || notifRequestInFlight) {
            addLog("[notif] permission ok or not needed (sdk=" + Build.VERSION.SDK_INT + ")");
            return;
        }
        android.content.SharedPreferences prefs = getSharedPreferences("timer", MODE_PRIVATE);
        if (prefs.getBoolean(PREF_NOTIF_ASKED, false) && !prefs.getBoolean(PREF_NOTIF_GRANTED, false)) {
            addLog("[notif] Already requested and not granted; not asking again automatically (tap Pair to request again)");
            return;
        }
        notifRequestInFlight = true;
        prefs.edit().putBoolean(PREF_NOTIF_ASKED, true).apply();
        addLog("[notif] Requesting POST_NOTIFICATIONS (pairing code is entered in the notification)");
        requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},
                REQ_NOTIF_LAUNCH);
    }

    private static final String PREF_NOTIF_ASKED = "notif_asked";
    private static final String PREF_NOTIF_GRANTED = "notif_granted";
    private static final int REQ_NOTIF_LAUNCH = 0x0A12;
    /** 打开系统设置时的 requestCode；回来时靠它判断"刚从设置页回来"。 */
    private static final int REQ_GUIDE = 0x0A13;
    private boolean guideBackPending;
    private String guideBackLevel = "";
    private long guideJumpAt;

    /**
     * 跳系统设置后本应用无法高亮系统页里的任何控件（跨应用、无无障碍权限），
     * 能做的 Shizuku 式引导只有两块：①跳转前在本应用内高亮"下一步点哪里"；
     * ②用户回到本应用时弹一次分步引导。这里做第 ② 块。
     */
    private void showInAppGuidePanel(String level) {
        String steps;
        if ("wireless".equals(level)) {
            steps = "1. Turn on the \"Wireless debugging\" switch at the top of the page\n"
                    + "2. Tap \"Pair device with pairing code\"\n"
                    + "3. Pull down the notification shade and enter the 6-digit code in the \"TimerRoot pairing\" notification";
        } else if ("devfragment".equals(level) || "developer".equals(level)) {
            steps = "1. In Developer options, scroll down to the \"Debugging\" group\n"
                    + "2. Tap the \"Wireless debugging\" row → turn it on\n"
                    + "3. Open the Wireless debugging details → tap \"Pair device with pairing code\"\n"
                    + "4. Pull down the notification shade and enter the 6-digit code";
        } else if ("settings".equals(level)) {
            steps = "1. System & updates › Developer options (older versions: \"Other settings\")\n"
                    + "2. Scroll to \"Debugging\" → tap \"Wireless debugging\" → turn it on\n"
                    + "3. Open details → \"Pair device with pairing code\"\n"
                    + "4. Pull down the notification shade and enter the 6-digit code";
        } else {
            steps = "1. Settings › System & updates › Developer options\n"
                    + "2. Scroll to \"Debugging\" → \"Wireless debugging\" → turn it on\n"
                    + "3. \"Pair device with pairing code\" → enter the 6-digit code in the notification shade";
        }
        addLog("[adb] guide panel shown for level=" + level + " (cannot highlight inside the system page; using in-app guide)");
        ui.post(() -> {
            if (isFinishing()) {
                return;
            }
            new AlertDialog.Builder(this)
                    .setTitle("Where is Wireless debugging?")
                    .setMessage(steps + "\n\nIf you cannot find \"Wireless debugging\", connect to Wi-Fi; "
                            + "if Developer options is hidden, go to \"About phone › Version info\" and tap Build number 7 times.")
                    .setPositiveButton("Jump again", (d, w) -> {
                        String lvl = openDeveloperOptions();
                        addLog("[adb] guide retry -> " + lvl);
                    })
                    .setNegativeButton("Done", (d, w) -> refreshAdbStatus())
                    .show();
        });
    }

    private void showAdbPairDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);

        final EditText pairPort = new EditText(this);
        pairPort.setHint("Pairing port (from the pairing dialog)");
        pairPort.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        pairPort.setSingleLine(true);
        pairPort.setFilters(new InputFilter[]{new InputFilter.LengthFilter(5)});
        pairPort.setText(getSharedPreferences("timer", MODE_PRIVATE)
                .getString("adb_pair_port", ""));
        box.addView(pairPort);

        final EditText code = new EditText(this);
        code.setHint("6-digit pairing code");
        code.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        code.setSingleLine(true);
        code.setFilters(new InputFilter[]{new InputFilter.LengthFilter(6)});
        box.addView(code);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("ADB wireless debugging pairing")
                .setMessage("Enter only the port shown in the pairing dialog; the connect port is discovered automatically.")
                .setView(box)
                .setPositiveButton("Pair and connect", null)
                .setNegativeButton("Cancel", null)
                .create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String pp = pairPort.getText().toString().trim();
                    String cc = code.getText().toString().trim();
                    if (!validPairPort(pp)) {
                        pairPort.setError("Enter a port between 1 and 65535");
                        pairPort.requestFocus();
                        return;
                    }
                    if (!cc.matches("[0-9]{6}")) {
                        code.setError("Pairing code must be 6 digits");
                        code.requestFocus();
                        return;
                    }
                    getSharedPreferences("timer", MODE_PRIVATE).edit()
                            .putString("adb_pair_port", pp).apply();
                    dialog.dismiss();
                    doAdbPair(pp, cc);
                }));
        dialog.show();
    }

    private boolean validPairPort(String value) {
        try {
            int port = Integer.parseInt(value);
            return port >= 1 && port <= 65535;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void doAdbPair(String pairPort, String code) {
        final int pp;
        try {
            pp = Integer.parseInt(pairPort);
        } catch (Throwable t) {
            toast("Port must be a number");
            return;
        }
        if (pp < 1 || pp > 65535) {
            toast("Port must be between 1 and 65535");
            return;
        }
        if (code == null || !code.matches("[0-9]{6}")) {
            toast("Pairing code must be 6 digits");
            return;
        }
        adbPairingPending = true;
        refreshAdbStatus();
        addLog("[adb] Starting pairing: port " + pp);
        new Thread(() -> {
            try {
                AdbLink link = AdbLink.get(this);
                String pair = link.doPair(pp, code);
                addLog("[adb] " + pair);
                if (pair.startsWith("Paired successfully")) {
                    Thread.sleep(500);
                    // 配对刚完成用 fastConnect：没有缓存端点时会直接走 mDNS 发现。
                    String connection = link.fastConnect(15000);
                    addLog("[adb] " + connection);
                    if (link.shellReady()) {
                        ui.post(() -> {
                            showTab(0);
                            refreshAdbStatus();
                        });
                    }
                }
            } catch (Throwable t) {
                addLog("[adb] Pairing error: " + t);
            } finally {
                adbPairingPending = false;
                refreshAdbStatus();
            }
        }).start();
    }

    private void refreshAdbStatus() {
        if (adbStatus == null) {
            return;
        }
        final int generation = adbStatusGeneration.incrementAndGet();
        if (!adbMode()) {
            adbReadyCache = false;
            clearAdbRuntimeState();
            ui.post(() -> {
                if (generation != adbStatusGeneration.get() || adbStatus == null) {
                    return;
                }
                if (adbWirelessHintActive) {
                    adbWirelessHintActive = false;
                    clearWirelessDebuggingGuideHighlight();
                }
                adbStatus.setText("\u5f53\u524d\u662f Shizuku \u6a21\u5f0f");
                updateAdbActionStates();
                applyDetails();
            });
            return;
        }
        adbReadyCache = false;
        ui.post(() -> {
            if (generation == adbStatusGeneration.get() && adbMode() && adbStatus != null) {
                if (!adbWirelessHintActive) {
                    adbStatus.setText(adbPairingPending
                            ? "\u7b49\u5f85\u914d\u5bf9\u7801\u5e76\u8fde\u63a5..."
                            : "\u68c0\u67e5\u65e0\u7ebf\u8c03\u8bd5\u8fde\u63a5...");
                }
                updateAdbActionStates();
                applyDetails();
            }
        });
        new Thread(() -> {
            boolean ok;
            long probeT0 = SystemClock.elapsedRealtime();
            try {
                AdbLink link = AdbLink.get(this);
                // 先试缓存端点（一块 TLS 握手），失败才 mDNS 发现：开机重连从 1–3 秒压到 ~100 ms。
                // 只有确认已配对过（有缓存键）才自动重连；从没配对过的机器直接走 mDNS 会干等 4 秒。
                if (!link.ready() && AdbLink.hasCachedEndpoint(this)) {
                    String conn = link.fastConnect(4000);
                    addLog("[adb] status probe: " + conn);
                }
                ok = link.shellReady();
            } catch (Throwable t) {
                ok = false;
                addLog("[adb] shellReady probe failed: " + t);
            }
            addLog("[adb][timing] status_probe elapsed_ms="
                    + (SystemClock.elapsedRealtime() - probeT0) + " ok=" + ok);
            final boolean f = ok;
            ui.post(() -> {
                if (generation != adbStatusGeneration.get() || !adbMode() || adbStatus == null) {
                    return;
                }
                adbReadyCache = f;
                if (!f) {
                    clearAdbRuntimeState();
                }
                if (f && adbWirelessHintActive) {
                    adbWirelessHintActive = false;
                    clearWirelessDebuggingGuideHighlight();
                }
                if (!adbWirelessHintActive) {
                    adbStatus.setText(f ? "\u5df2\u8fde\u63a5 \u00b7 \u65e0\u7ebf\u8c03\u8bd5 \u53ef\u7528"
                            : (adbPairingPending
                            ? "\u7b49\u5f85\u914d\u5bf9\u7801\u5e76\u8fde\u63a5..."
                            : "\u672a\u8fde\u63a5\uff08\u5148\u914d\u5bf9\u5e76\u8fde\u63a5\uff09"));
                }
                updateAdbActionStates();
                applyDetails();
                if (f) {
                    refreshAdbRootState();
                    // startPrewarmIfPossible 自身带 prewarmStarted / adbPrepared 去重，
                    // 已经预准备过的不会再跑一次 prepare。
                    startPrewarmIfPossible();
                    /*
                     * 连接一成立就回主界面。
                     *
                     * 用户被引导跳到系统设置里开无线调试 / 点配对，开完人还停在
                     * 设置页；只要探测到 shell 可用，立刻把 App 拉回前台并切到
                     * 首页（showTab(0)），不给用户自己按返回的机会。
                     *
                     * 只在「第一次连上」时做一次：用 adbReturnedToApp 去重，
                     * 否则 refreshAdbStatus 每次轮询成功都会把用户从别的页面拽回来。
                     */
                    if (!adbReturnedToApp) {
                        adbReturnedToApp = true;
                        returnToAppHome();
                    }
                }
            });
        }, "TimerRoot-AdbStatus").start();
    }

    /**
     * 把 App 拉回前台并切到首页。
     *
     * 用户在系统设置页时，本 Activity 通常还在栈里（onStop 而非 onDestroy），
     * 用 REORDER_TO_FRONT 直接提上来，不会重建也不会丢状态。
     * 如果 Activity 已被回收，这个 Intent 会正常新建一个。
     */
    private void returnToAppHome() {
        try {
            showTab(0);
            Intent intent = new Intent(this, MainActivity.class);
            intent.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(intent);
            addLog("[adb] Wireless debugging connected; returned to main screen");
        } catch (Throwable t) {
            addLog("[adb] Failed to return to main screen: " + t);
        }
    }

    /**
     * ADB 断开时清运行态。
     *
     * 注意：**root 状态不在这里清**。root 是内核里真实存在的东西
     * （KSU 的 su + 这次开机注入的 cred），跟无线调试连没连毫无关系。
     * 以前这里把 rootOpen 置 false，导致用户关掉 ADB 再打开 App 就显示
     * “还没连 / 先完成 ADB 配对”，明明 su 还能用。
     *
     * 真正的 root 状态由 probeRootState() 在后台用 su -c id 探出来。
     * 这里只清「跟这次 ADB 会话绑定」的东西。
     */
    private void clearAdbRuntimeState() {
        adbPrepared = false;
        adbAutoPrepared = false;
        ksud = "-";
        mgr = "auto";
        seccomp = "-";
        /* 断开后允许下一次连上时再自动切回主界面 */
        adbReturnedToApp = false;
        /* ADB 断了就探一次 su，root 还在的话把状态恢复回来 */
        probeRootState();
    }

    private void onAdbPairingFinished() {
        adbPairingPending = false;
        adbWirelessHintActive = false;
        clearWirelessDebuggingGuideHighlight();
        showTab(0);
        // 配对刚完成，正好是预准备最值钱的时机：timer 先落地，点一键 root 就不用等部署。
        startPrewarmIfPossible();
        refreshAdbStatus();
    }

    private void updateAdbActionStates() {
        boolean enabled = adbMode() && adbReadyCache;
        setAdbActionEnabled(adbDropBtn, enabled);
    }

    private void refreshAdbRootState() {
        if (adbInfoLoading) {
            return;
        }
        adbInfoLoading = true;
        new Thread(() -> {
            String out;
            try {
                out = AdbFlow.info(this);
            } catch (Throwable t) {
                out = "ADB info failed: " + t;
            }
            final String result = out;
            ui.post(() -> {
                adbInfoLoading = false;
                if (!adbMode()) {
                    return;
                }
                parseInfo(result);
                applyDetails();
            });
        }).start();
    }

    private void maybeAutoPrepareAdb() {
        if (!adbMode() || !adbReadyCache || adbAutoPrepared || preparing || rootOperationRunning) {
            return;
        }
        prepareAdbInternal(true);
    }

    private static void setAdbActionEnabled(TextView view, boolean enabled) {
        if (view != null) {
            view.setEnabled(enabled);
            view.setAlpha(enabled ? 1f : 0.45f);
        }
    }

    private String describeManager() {
        if (mgr == null || mgr.isEmpty() || "auto".equals(mgr)) {
            return "Auto (tap to choose)";
        }
        if (mgr.startsWith("manual:")) {
            return mgr.substring(7) + " (tap to switch)";
        }
        if (mgr.startsWith("auto:")) {
            return mgr.substring(5) + " (tap to switch)";
        }
        return mgr + " (tap to switch)";
    }

    /** 列出设备上所有可用管理器，选一个写进覆盖文件。 */
    private void showManagerPicker() {
        if (adbMode() ? !adbReadyCache : service == null) {
            if (adbMode()) {
                toast("Pair and connect wireless debugging first");
                return;
            }
            toast("Connecting Shizuku…");
            bindService();
            return;
        }
        new Thread(() -> {
            String raw;
            try {
                raw = adbMode() ? AdbFlow.ksuManagers(this) : service.ksuManagers();
            } catch (Throwable t) {
                raw = "";
                addLog("Failed to list managers: " + t);
            }
            final String list = raw;
            ui.post(() -> {
                ArrayList<String> labels = new ArrayList<>();
                ArrayList<String> pkgs = new ArrayList<>();
                labels.add("Auto-detect (recommended)");
                pkgs.add("auto");
                for (String line : list.split("\n")) {
                    String s1 = line.trim();
                    if (s1.isEmpty()) {
                        continue;
                    }
                    String[] f = s1.split("\t");
                    if (f.length < 3) {
                        continue;
                    }
                    labels.add(f[0] + "   [" + f[2] + "]");
                    pkgs.add(f[0]);
                }
                if (labels.size() == 1) {
                    toast("No manager with libksud.so found");
                }
                new AlertDialog.Builder(this)
                        .setTitle("KernelSU manager")
                        .setItems(labels.toArray(new String[0]),
                                (d, which) -> applyManager(pkgs.get(which)))
                        .setNegativeButton("Cancel", null)
                        .show();
            });
        }).start();
    }

    private void applyManager(String pkg) {
        if (!adbMode() && service == null) {
            return;
        }
        toast("auto".equals(pkg) ? "Restoring auto-detect…" : "Selecting " + pkg + "…");
        new Thread(() -> {
            try {
                final String r = adbMode()
                        ? AdbFlow.setKsuManager(this, pkg)
                        : service.setKsuManager(pkg);
                addLog(r);
                boolean success = "auto".equals(pkg)
                        ? r.startsWith("Auto-detect restored")
                        : r.startsWith("Selected " + pkg + "\n");
                ui.post(() -> {
                    if (success) {
                        toast("auto".equals(pkg) ? "Auto-detect restored" : "Selected " + pkg);
                    } else {
                        toast(r.split("\\n", 2)[0]);
                    }
                    refreshDetails();
                });
            } catch (Throwable t) {
                addLog("Selection failed: " + t);
                ui.post(() -> toast("Selection failed: " + t));
            }
        }).start();
    }

    private void prepare() {
        prepareInternal(false);
    }

    // ---- 启动预准备（打开应用就在后台部署 timer 与 conf） ----

    /**
     * 一进应用就尝试预准备。
     *
     * 前提：ADB 模式。连接走 mDNS 自动发现，ADB 密钥在 11.0+ 是持久化的，
     * 之前配对过就能直接连上，不需要再一轮配对。真正为了省掉的是「部署
     * timer + conf + 匹配 release」那段（准备阶段），root 和 ksud late-load
     * 仍然留给用户点按钮触发 —— 那一段会清后台、改内核状态，不能替他按下。
     */
    private void startPrewarmIfPossible() {
        if (prewarmStarted || prewarming || preparing || rootOperationRunning || !adbMode()
                || adbPrepared) {
            return;
        }
        // 没配对过就别去 mDNS 里干等（12:xx 日志 #12→#13 白等 7.7 s）。
        if (!AdbLink.hasCachedEndpoint(this)) {
            setPrewarm("wait", "Wireless debugging has not been paired; prewarm starts automatically after pairing");
            return;
        }
        prewarmStarted = true;
        prewarming = true;
        setPrewarm("running", "Prewarming: connecting wireless debugging and deploying timer + conf in the background");
        addLog("[prewarm] Prewarm started (ADB mode, probing connection first)");
        final long t0 = SystemClock.elapsedRealtime();
        new Thread(() -> {
            try {
                AdbLink link = AdbLink.get(this);
                boolean ok = link.ready();
                long probeMs;
                if (!ok) {
                    /*
                     * 还连着就走 fastConnect 的缓存端点直连（~100 ms）；
                     * 立刻失败就说明端口变了，退到短 mDNS（2 s）而不是 6 s：
                     * 用户在配对流程里操作设置页时，长时间占着 WiFi 发现没意义，
                     * 下一次 refreshAdbStatus 的成功回调还会再触发一次预准备。
                     */
                    String conn = link.fastConnect(2000);
                    addLog("[prewarm] fast connect: " + conn);
                    ok = link.shellReady();
                } else {
                    ok = link.shellReady();
                }
                probeMs = SystemClock.elapsedRealtime() - t0;
                addLog("[prewarm][timing] connect_probe elapsed_ms=" + probeMs + " ok=" + ok);
                if (!ok) {
                    ui.post(() -> {
                        prewarming = false;
                        prewarmStarted = false;   // allow one retry after a successful connection
                        setPrewarm("noauth", "Prewarm skipped: wireless debugging is not connected ("
                                + probeMs + " ms); prewarm will start automatically once connected");
                    });
                    return;
                }
                ui.post(() -> {
                    adbReadyCache = true;
                    applyDetails();
                });
                if (preparing || rootOperationRunning) {
                    ui.post(() -> {
                        prewarming = false;
                        setPrewarm("skip", "Prewarm deferred: preparation or rooting is already running");
                    });
                    return;
                }
                preparing = true;
                adbAutoPrepared = true;
                final long prepT0 = SystemClock.elapsedRealtime();
                String result = AdbFlow.prepare(this, this::addLog);
                long prepMs = SystemClock.elapsedRealtime() - prepT0;
                boolean success = result.startsWith("Prepared: ");
                addLog("[prewarm][timing] prepare elapsed_ms=" + prepMs + " ok=" + success);
                final boolean okResult = success;
                final String first = result.split("\\n")[0];
                ui.post(() -> {
                    prewarming = false;
                    preparing = false;
                    adbPrepared = okResult;
                    setPrewarm(okResult ? "done" : "failed",
                            okResult
                                    ? "Prewarm complete · took " + prepMs + " ms · one-tap root will reuse it"
                                    : "Prewarm failed (" + prepMs + " ms): " + first);
                    applyDetails();
                });
            } catch (Throwable t) {
                addLog("[prewarm] Error: " + t);
                ui.post(() -> {
                    prewarming = false;
                    preparing = false;
                    setPrewarm("failed", "Prewarm error: " + t.getClass().getSimpleName());
                    applyDetails();
                });
            }
        }, "TimerRoot-Prewarm").start();
    }

    private static boolean prewarmKey(String state) {
        return "skip".equals(state) || "pending".equals(state);
    }

    private void setPrewarm(String state, String detail) {
        prewarmState = state;
        prewarmDetail = detail;
        if (statusPrewarm == null) {
            return;
        }
        statusPrewarm.setVisibility(prewarmKey(state) ? View.GONE : View.VISIBLE);
        String icon = "running".equals(state) ? "⏳ " : "done".equals(state) ? "✅ " : "⚠ ";
        statusPrewarm.setText(icon + detail);
        statusPrewarm.setTextColor("done".equals(state) ? colorGreen
                : "running".equals(state) ? colorAmber : colorTextWeak);
        addLog("[prewarm] state=" + state + " · " + detail);
    }

    /** 自动或手动执行准备阶段；auto=true 时不弹 toast 打断。 */
    private void prepareInternal(boolean auto) {
        if (adbMode()) {
            prepareAdbInternal(auto);
            return;
        }
        if (preparing || rootOperationRunning) {
            addLog("Preparation already running; ignoring this trigger");
            return;
        }
        if (!safePing()) {
            if (!auto) {
                new AlertDialog.Builder(this)
                        .setTitle("Shizuku is not running")
                        .setMessage("Start it in Shizuku (wireless debugging or USB), "
                                + "then come back and authorize; timer and the conf will be deployed automatically.")
                        .setPositiveButton("OK", null)
                        .show();
            }
            return;
        }
        if (service == null) {
            bindService();
            if (!auto) {
                toast("Connecting Shizuku…");
            }
            return;
        }
        preparing = true;
        addLog(auto ? "Shizuku authorized; preparing automatically" : "Preparing manually…");
        applyDetails();
        if (!auto) {
            toast("Deploying…");
        }
        new Thread(() -> {
            try {
                final String result = service.install(getPackageCodePath());
                addLog(result);
                ui.post(() -> {
                    preparing = false;
                    autoPrepared = true;
                    shizukuPrepared = !result.startsWith("Install failed")
                            && !result.contains("conf=none");
                    if (!auto) {
                        toast(result);
                    } else if (result.startsWith("Install failed") || result.contains("conf=none")) {
                        toast("Deployment failed; see the log");
                    }
                    refreshDetails();
                });
            } catch (Throwable t) {
                addLog("Preparation failed: " + t);
                ui.post(() -> {
                    preparing = false;
                    autoPrepared = true;
                    shizukuPrepared = false;
                    toast("Deployment failed: " + t);
                });
            }
        }).start();
    }

    private void prepareAdbInternal(boolean auto) {
        if (prewarming) {
            addLog("Prewarm already running; ignoring this trigger (its result will be reused)");
            return;
        }
        if (preparing || rootOperationRunning) {
            addLog("ADB preparation already running; ignoring this trigger");
            return;
        }
        if (!adbReadyCache) {
            if (!auto) {
                toast("Pair and connect wireless debugging first");
            }
            return;
        }
        preparing = true;
        adbAutoPrepared = true;
        addLog(auto ? "Wireless debugging connected; deploying files automatically" : "Deploying files manually…");
        applyDetails();
        if (!auto) {
            toast("Deploying…");
        }
        new Thread(() -> {
            String result = AdbFlow.prepare(this, this::addLog);
            addLog(result);
            boolean success = result.startsWith("Prepared: ");
            ui.post(() -> {
                preparing = false;
                adbPrepared = success;
                if (!auto) {
                    toast(result.split("\\n")[0]);
                } else if (!success) {
                    toast("Deployment failed; see the log");
                }
                applyDetails();
            });
        }).start();
    }

    /**
     * Shizuku 授权 + 用户服务连上之后自动跑一次准备。
     *
     * 只在本次进程里跑一次：失败也置位。install() 里含 am kill-all，每次都跑
     * 会把用户后台反复清掉，所以宁可让用户手动补一次，也不做无条件重试。
     */
    private void maybeAutoPrepare() {
        if (adbMode() || autoPrepared || preparing) {
            return;
        }
        if (!safePing()
                || safePermission() != android.content.pm.PackageManager.PERMISSION_GRANTED
                || service == null) {
            return;
        }
        prepareInternal(true);
    }

    /**
     * 手动清理 /data/local/tmp 下的临时残留。
     *
     * install() 入口已自动清一次，但那只在"准备"时生效；如果某个 timer.new
     * 属主是 root 或 SELinux 上下文不对，App 删不掉，需要用户主动触发并看到
     * 究竟是哪个文件名被挡住了。
     */
    private void cleanupTemp() {
        if (service == null) {
            toast("Service not connected; tap \"Start rooting\" or \"Prepare again\" first");
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Clean temporary files?")
                .setMessage("This deletes timer.new, timer.new.<pid>, "
                        + "and timer.<pid>.conf under /data/local/tmp.\n\n"
                        + "timer, timer.conf, run logs, and imported confs are left untouched.")
                .setPositiveButton("Clean", (d, w) -> {
                    try {
                        String r = service.cleanupTemp();
                        addLog("Clean: " + r);
                        toast(r);
                    } catch (Throwable t) {
                        toast("Clean failed: " + t);
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    /**
     * 本机已跑通的 conf 存档。
     *
     * 跑通（拿到 uid=0）那一刻，服务端会自动把生效的 conf 存进 App 私有目录，
     * 所以这里只是查看/导出。导出到 /sdcard/Download 是为了能把客户机上
     * 攒出来的 conf 回传，合进下一版内置包。
     */
    private void showArchived() {
        if (service == null) {
            toast("Service not connected; tap \"Start rooting\" or \"Prepare again\" first");
            return;
        }
        try {
            String raw = service.listArchived();
            if (raw == null || raw.trim().isEmpty()) {
                new AlertDialog.Builder(this)
                        .setTitle("Archived configs")
                        .setMessage("No archives yet.\n\n"
                                + "After root succeeds, the app saves the active conf to "
                                + "\nDownload/TimerRootConfs/.\n\n"
                                + "Next time it is reused directly, so you do not need the full OTA package link again.\n\n"
                                + "The folder is visible in a file manager; copy the files out to share them.")
                        .setPositiveButton("Got it", null)
                        .show();
                return;
            }
            String[] rows = raw.split("\n");
            String[] labels = new String[rows.length];
            final String[] releases = new String[rows.length];
            for (int i = 0; i < rows.length; i++) {
                String[] p = rows[i].split("\\|");
                releases[i] = p[0];
                String model = p.length > 1 ? p[1] : "";
                long saved = 0;
                if (p.length > 2) {
                    try {
                        saved = Long.parseLong(p[2]);
                    } catch (NumberFormatException ignored) {
                    }
                }
                String kb = p.length > 3 ? (Long.parseLong(p[3]) / 1024) + " KB" : "";
                String when = saved > 0
                        ? new java.text.SimpleDateFormat("MM-dd HH:mm", java.util.Locale.US)
                                .format(new java.util.Date(saved))
                        : "";
                labels[i] = p[0] + "\n" + model + "   " + when + "   " + kb;
            }
            new AlertDialog.Builder(this)
                    .setTitle("Working configs (tap to export to Download)")
                    .setItems(labels, (d, i) -> {
                        try {
                            String path = service.exportArchived(releases[i]);
                            addLog("Export archive: " + path);
                            toast(path);
                        } catch (Throwable t) {
                            toast("Export failed: " + t);
                        }
                    })
                    .setPositiveButton("Close", null)
                    .show();
        } catch (Throwable t) {
            toast("Failed to read archive: " + t);
        }
    }

    /**
     * 拿到 root 之后统一做一次 conf 存档（后台执行，失败不影响主流程）。
     *
     * 走 ADB 直连时 service 可能没起来，那就不存——不能为了存档去拉起服务。
     */
    private void archiveConfQuietly() {
        if (service == null) {
            return;
        }
        new Thread(() -> {
            try {
                String r = service.archiveConfNow();
                if (r != null && r.startsWith("Archived")) {
                    addLog("[conf] " + r);
                }
            } catch (Throwable ignored) {
            }
        }, "TimerRoot-Archive").start();
    }

    private void toast(String text) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
    }

    private void confirmShellOnly() {
        new AlertDialog.Builder(this)
                .setTitle("Root shell only?")
                .setMessage("Run CVE-2026-98260 once and leave a uid=0 shell available. "
                        + "KernelSU is not loaded.\n\n"
                        + "If it hangs, reboot. Do not touch the phone while it runs.")
                .setPositiveButton("Run", (d, w) -> runShellOnly())
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void beginRootOperation(String stage) {
        rootOperationRunning = true;
        rootProgressStartedAt = SystemClock.elapsedRealtime();
        rootProgressStageStartedAt = rootProgressStartedAt;
        rootProgressStageName = stage;
        rootProgressPercent = 2;
        rootProgressIndeterminate = false;
        rootProgressLines.clear();
        rootProgressStage.setText(stage);
        rootProgressBar.setIndeterminate(false);
        rootProgressBar.setProgress(rootProgressPercent);
        rootProgressPercentText.setText("2%");
        rootProgressElapsed.setText("Running…");
        rootProgressLog.setText("");
        rootProgressCard.setVisibility(View.VISIBLE);
        ui.removeCallbacks(rootProgressTicker);
        refreshRootProgressElapsed();
        ui.postDelayed(rootProgressTicker, 1000);
        addLog("[root] operation started: " + stage);
        addLog("[root][diag] sdk=" + Build.VERSION.SDK_INT
                + " release=" + Build.VERSION.RELEASE
                + " fingerprint=" + Build.FINGERPRINT
                + " abi=" + Build.SUPPORTED_ABIS[0]
                + " link=" + (adbMode() ? "adb" : "shizuku")
                + " adbPrepared=" + adbPrepared
                + " shizukuPrepared=" + shizukuPrepared
                + " adbConnected=" + adbReadyCache);
        applyDetails();
    }

    private void setRootProgress(String stage, int percent, boolean indeterminate) {
        Runnable update = () -> {
            if (rootProgressCard == null || rootProgressCard.getVisibility() != View.VISIBLE) {
                return;
            }
            rootProgressPercent = Math.max(rootProgressPercent, Math.min(100, percent));
            rootProgressIndeterminate = indeterminate;
            if (stage != null && !stage.equals(rootProgressStageName)) {
                long now = SystemClock.elapsedRealtime();
                long stageMs = Math.max(0, now - rootProgressStageStartedAt);
                addLog("[root][timing] stage=\"" + rootProgressStageName
                        + "\" elapsed_ms=" + stageMs + " next=\"" + stage + "\"");
                rootProgressStageName = stage;
                rootProgressStageStartedAt = now;
            }
            if (stage != null) {
                rootProgressStage.setText(stage);
            }
            rootProgressBar.setIndeterminate(indeterminate);
            if (!indeterminate) {
                rootProgressBar.setProgress(rootProgressPercent);
            }
            if (rootProgressPercentText != null) {
                rootProgressPercentText.setText(rootProgressPercent + "%");
            }
            refreshRootProgressElapsed();
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            update.run();
        } else {
            ui.post(update);
        }
    }

    private void rootProgressLog(String text) {
        if (text == null || text.trim().isEmpty()) {
            return;
        }
        addLog(text);
        Runnable update = () -> {
            if (rootProgressCard == null || rootProgressCard.getVisibility() != View.VISIBLE) {
                return;
            }
            long elapsed = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStartedAt);
            String marker = String.format(Locale.US, "+%02d:%02d.%03d ", elapsed / 60000,
                    (elapsed / 1000) % 60, elapsed % 1000);
            for (String raw : text.split("\n")) {
                String line = raw.trim();
                if (line.isEmpty()) {
                    continue;
                }
                if (line.length() > 220) {
                    line = line.substring(0, 217) + "...";
                }
                rootProgressLines.add(marker + line);
                while (rootProgressLines.size() > 60) {
                    rootProgressLines.remove(0);
                }
            }
            rootProgressLog.setText(String.join("\n", rootProgressLines));
            updateRootProgressFromLog(text);
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            update.run();
        } else {
            ui.post(update);
        }
    }

    /**
     * 从日志推阶段和百分比。
     *
     * 权重按实测耗时：放文件几乎瞬间，真正吃时间的是漏洞本身（约 18 s），
     * 所以前几步只给到 30%，漏洞阶段占 30–90%，后面收尾很快。
     */
    private void updateRootProgressFromLog(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("prepare kernel exploit") || lower.contains("deploying timer")) {
            setRootProgress("Deploying timer and conf", 8, false);
        } else if (lower.contains("in place") || lower.contains("reuse=1")) {
            setRootProgress("Config in place", 15, false);
        } else if (lower.contains("preparing kernelsu manager")) {
            setRootProgress("Identifying KernelSU manager", 20, false);
        } else if (lower.contains("cleaning background") || lower.contains("background cleanup dispatched")) {
            setRootProgress("Cleaning background", 25, false);
        } else if (lower.contains("started")) {
            setRootProgress("Exploit running", 30, false);
        } else if (lower.contains("plant1 target=")) {
            // 每命中一次 plant 推进一档，四步 plant 大约对应 35→85
            setRootProgress("Claiming kernel page, round " + Math.min(4, rootProgressPercent / 12), 35, false);
        } else if (lower.contains("free_seen")) {
            setRootProgress("Waiting for page release", 45, false);
        } else if (lower.contains("fake cred armed") || lower.contains("cred writes landed")) {
            setRootProgress("Fake cred written", 65, false);
        } else if (lower.contains("woke uid=")) {
            setRootProgress("Waking root child", 75, false);
        } else if (lower.contains("late-load") || lower.contains("ksud")) {
            setRootProgress("Installing KernelSU module", 82, false);
        } else if (lower.contains("ksu_loaded")) {
            setRootProgress("Module loaded", 90, false);
        } else if (lower.contains("su") && (lower.contains("verify") || lower.contains("path_su"))) {
            setRootProgress("Verifying su", 96, false);
        }
    }

    private void refreshRootProgressElapsed() {
        if (rootProgressElapsed == null) {
            return;
        }
        long elapsedMs = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStartedAt);
        long seconds = elapsedMs / 1000;
        String elapsed = String.format(Locale.US, "%02d:%02d.%03d",
                seconds / 60, seconds % 60, elapsedMs % 1000);
        String state = rootOperationRunning ? (rootProgressIndeterminate
                ? "\u5728\u8dd1 \u00b7 " + rootProgressPercent + "%" : "+\u4e00\u70b9 \u00b7 " + rootProgressPercent + "%")
                : "\u603b\u7528\u65f6";
        rootProgressElapsed.setText(state + " \u00b7 " + elapsed);
    }

    /**
     * 结账：打印耗时，然后过一会儿把进度卡收起来。
     *
     * 成功和失败都收，区别只在停留时间（成功 1.5 s，失败 4 s 留给人看原因），
     * 不再像以前那样一直占着页面。
     */
    private void finishRootOperation(boolean success) {
        Runnable finish = () -> {
            long elapsedMs = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStartedAt);
            long stageMs = Math.max(0, SystemClock.elapsedRealtime() - rootProgressStageStartedAt);
            lastRootOperationElapsedMs = elapsedMs;
            rootOperationRunning = false;
            ui.removeCallbacks(rootProgressTicker);
            ui.removeCallbacks(rootProgressDismiss);
            rootProgressIndeterminate = false;
            if (rootProgressBar != null) {
                rootProgressBar.setIndeterminate(false);
            }
            if (rootProgressStage != null) {
                rootProgressStage.setText(success ? "\u7ed3\u675f" : "\u6ca1\u6210");
            }
            if (rootProgressPercentText != null) {
                rootProgressPercentText.setText(success ? "100%" : rootProgressPercent + "%");
            }
            if (rootProgressBar != null) {
                int end = success ? 100 : rootProgressPercent;
                rootProgressBar.setProgress(end);
                rootProgressBar.setProgressTintList(android.content.res.ColorStateList.valueOf(
                        success ? colorGreen : colorRed));
            }
            if (rootProgressElapsed != null) {
                long seconds = elapsedMs / 1000;
                rootProgressElapsed.setText("\u603b\u7528\u65f6 " + String.format(Locale.US,
                        "%02d:%02d.%03d", seconds / 60, seconds % 60, elapsedMs % 1000));
            }
            addLog("[root][timing] stage=\"" + rootProgressStageName
                    + "\" elapsed_ms=" + stageMs + " result=finished");
            addLog("[root] operation finished elapsed_ms=" + elapsedMs
                    + " success=" + success
                    + " total=" + String.format(Locale.US, "%02d:%02d.%03d",
                    (elapsedMs / 1000) / 60, (elapsedMs / 1000) % 60, elapsedMs % 1000));
            applyDetails();
            ui.postDelayed(rootProgressDismiss, success ? 1500 : 4000);
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            finish.run();
        } else {
            ui.post(finish);
        }
    }

    /** 收尾用：默认按失败走（停留久一点）。 */
    private void finishRootOperation() {
        finishRootOperation(false);
    }

    /** 把进度卡折叠掉，并把进度条颜色还原成绿色，留给下次使用。 */
    private final Runnable rootProgressDismiss = () -> {
        if (rootProgressCard != null) {
            rootProgressCard.setVisibility(View.GONE);
        }
        rootProgressLines.clear();
        if (rootProgressLog != null) {
            rootProgressLog.setText("");
        }
        if (rootProgressBar != null) {
            rootProgressBar.setProgress(0);
            rootProgressBar.setProgressTintList(
                    android.content.res.ColorStateList.valueOf(colorGreen));
        }
        rootProgressPercent = 0;
        addLog("[root] progress card dismissed");
    };

    private void runShellOnly() {
        if (preparing || rootOperationRunning) {
            addLog("Preparation is running; not starting the root shell");
            return;
        }
        if (adbMode()) {
            if (!adbReadyCache) {
                toast("Pair and connect wireless debugging first");
                return;
            }
        beginRootOperation("Prepare kernel exploit");
            new Thread(() -> {
                String out = AdbFlow.openRoot(this, this::rootProgressLog, effectiveVivoMode(), adbPrepared);
                boolean ok = out.startsWith("Root acquired");
                if (ok) {
                    rootOpen = true;
                    adbPrepared = true;
                    archiveConfQuietly();
                } else if (out.startsWith("Root not acquired") || out.startsWith("Failed to open root shell")) {
                    rootOpen = false;
                }
                rootProgressLog(out);
                finishRootOperation(ok);
            }).start();
            return;
        }
        if (service == null) {
            addLog("Bind the service first");
            return;
        }
        beginRootOperation("Deploy timer, conf, and start root shell");
        setRootProgress("Shizuku user service preparing the rooting environment", 10, true);
        new Thread(() -> {
            try {
                if (shizukuPrepared) {
                    rootProgressLog("Reusing the prepared kernel exploit environment; skipping reinstall");
                } else {
                    String inst = service.install(getPackageCodePath());
                    rootProgressLog(inst);
                    if (inst.startsWith("Install failed") || inst.contains("conf=none")) {
                        rootProgressLog("Preparation incomplete; not starting root");
                        ui.post(() -> {
                            finishRootOperation();
                            toast(inst);
                            refreshDetails();
                        });
                        return;
                    }
                    shizukuPrepared = true;
                }
                setRootProgress("Running timer, waiting for uid=0", 35, false);
                String out = service.openRoot();
                rootOpen = out.startsWith("Root acquired");
                rootProgressLog(out);
                finishRootOperation(rootOpen);
                if (rootOpen && !"active".equals(ksu)) {
                    // 备选路径：只提权。要走 KernelSU 直接点上面那个一键按钮，
                    // 它会自己再跑一次（fake cred），不需要这里的 shell。
                    rootProgressLog("Root shell acquired — for KernelSU, tap \"One tap: root + KernelSU\"");
                }
            } catch (Throwable t) {
                rootProgressLog("Rooting failed: " + t);
                finishRootOperation();
            }
        }).start();
    }

    /**
     * 一键 root 入口：不再弹确认框，点了就跑。
     *
     * 之前每次都要先过一道「一键 root？」对话框，配对完本来就是要跑的，
     * 多这一下纯粹是浪费一次点击。现在直接进 runOneTap()。
     *
     * 保留的两道保护仍在 runOneTap 内部：
     *   - ksu 已 active 时再点 → verifySu()（复验 su，不重跑漏洞）
     *   - 两分钟内重复点击 → 忽略（防止重复 park）
     */
    private void confirmOneTap() {
        /*
         * 已经加载过就不要再跑一遍漏洞：fake cred 那次会把父进程 park 住，
         * 再跑只会多留一个僵尸，还得重启。这里改成"复验 su" —— 开机内随时能点。
         */
        if ("active".equals(ksu)) {
            verifySu();
            return;
        }
        runOneTap();
    }

    private long oneTapStartedAt;

    /** 单独复验 su，不碰内核 —— 已加载后想再确认一次时用。 */
    /**
     * 最近一次 su 验证的结果缓存（10 秒内复用）。
     *
     * 09:xx 的日志里 `#126 —— 快速验证 su ——` 和 `#130 —— 验证 su ——` 前后脚各跑一次，
     * 多一次 ADB 往返还多一段重复日志。刚验证过就直接用，不再打一遍。
     */
    private volatile long lastSuCheckedAt;
    private volatile boolean lastSuOk;

    private void verifySu() {
        long age = SystemClock.elapsedRealtime() - lastSuCheckedAt;
        if (lastSuCheckedAt > 0 && age < 10_000L) {
            addLog("—— Verify su —— reusing result from " + age + " ms ago (not running su again)");
            ui.post(() -> {
                ksu = lastSuOk ? "active" : "unknown";
                applyDetails();
                toast(lastSuOk ? "su works (u:r:ksu:s0)" : "su verification failed; see the log");
            });
            return;
        }
        new Thread(() -> {
            String out = "";
            String via = "";
            /*
             * 先走 App 进程直接 su —— 这条路不依赖 ADB，也不依赖 Shizuku，
             * root 在就一定能跑到。以前无条件走 AdbFlow.suCheck，无线调试一断
             * 就报 “ADB 未连接”，明明 su 好好的。
             */
            try {
                String direct = runSuDirect("id");
                if (direct.contains("uid=0")) {
                    out = direct;
                    via = "[app>su] ";
                }
            } catch (Throwable ignored) {
            }
            /* App 直接 su 没拿到才回退到 ADB / Shizuku 通道 */
            if (out.isEmpty()) {
                try {
                    if (adbMode() && adbReadyCache) {
                        out = AdbFlow.suCheck(this);
                        via = "[adb] ";
                    } else if (service != null) {
                        out = service.suCheck();
                        via = "[shizuku] ";
                    } else {
                        out = "ADB is not connected, and running su directly from the app did not return uid=0";
                        via = "[none] ";
                    }
                } catch (Throwable t) {
                    out = "su verification failed: " + t;
                    via = "[err] ";
                }
            }
            addLog("—— Verify su ——\n" + via + out.trim());
            final boolean ok = out.contains("u:r:ksu:s0");
            final boolean rooted = out.contains("uid=0");
            lastSuCheckedAt = SystemClock.elapsedRealtime();
            lastSuOk = ok;
            ui.post(() -> {
                ksu = ok ? "active" : "unknown";
                rootOpen = rooted;
                applyDetails();
                refreshSelinuxButton();
                toast(ok ? "su works (u:r:ksu:s0)"
                        : (rooted ? "su works (uid=0, but not in the ksu domain)" : "su verification failed; see the log"));
            });
        }).start();
    }

    private void runOneTap() {
        if (preparing || rootOperationRunning) {
            addLog("Preparation is running; not starting the KernelSU flow");
            return;
        }
        if (!adbMode() && service == null) {
            addLog("Bind the service first");
            return;
        }
        /*
         * 22:32 那次日志里出现了两条一模一样的流程（:27 和 :28）——
         * 重复点击会让两个 glk 进程各自 park，白白浪费一次开机。
         * 两分钟内直接忽略；但如果 ksu 已经 active，再点只是复验 su，不受这个限制。
         */
        if (!"active".equals(ksu) && System.currentTimeMillis() - oneTapStartedAt < 120_000L) {
            addLog("KernelSU flow just ran; ignoring this tap (reboot after a failure)");
            return;
        }
        oneTapStartedAt = System.currentTimeMillis();
        beginRootOperation("Preparing rooting environment");
        setRootProgress("Preparing kernel exploit: deploying timer and matching conf", 8, false);
        if (adbMode()) {
            runAdbOneTap();
            return;
        }
        new Thread(() -> {
            try {
                // The fake stage re-execs the binary from /data/local/tmp; if
                // Prepare already completed, reuse its deployed files.
                if (shizukuPrepared) {
                    rootProgressLog("Reusing the prepared kernel exploit environment and ksud; skipping reinstall");
                } else {
                    String inst = service.install(getPackageCodePath());
                    rootProgressLog(inst);
                    if (inst.startsWith("Install failed") || inst.contains("conf=none")) {
                        rootProgressLog("Preparation incomplete; not loading KernelSU");
                        finishRootOperation();
                        return;
                    }
                    shizukuPrepared = true;
                }
                setRootProgress("Starting fake-cred kernel exploit", 32, true);
                String first = service.runDetached("fake");
                rootProgressLog(first);
                // runDetached 只带回启动后的日志尾部；后续轮询也只取尾部，
                // 避免 Binder 每次传输整份原生日志。
                String seen = first;
                final long start = System.currentTimeMillis();
                boolean loaded = false;
                String failure = null;
                while (System.currentTimeMillis() - start < 90000) {
                    Thread.sleep(500);
                    String tail = service.readLogTail();
                    if (!tail.isEmpty() && !tail.equals(seen)) {
                        rootProgressLog(logDelta(seen, tail).trim());
                        seen = tail;
                    }
                    if (tail.contains("KSU_LOADED")) {
                        loaded = true;
                        break;
                    }
                    if (tail.contains("selinux write failed")) {
                        failure = "the selinux stage missed its race";
                        break;
                    }
                    if (tail.contains("parking without reap")) {
                        failure = "the exploit parked before loading ksud";
                        break;
                    }
                }
                if (!loaded && failure == null) {
                    failure = "timed out after 90s";
                }
                if (!loaded) {
                    // park 之后进程会一直挂着，先把 UI 日志 + 原生日志一起导出
                    rootProgressLog(service.exportLog(uiLogText()));
                }
                if (loaded) {
                    rootProgressLog("Kernel result confirmed; running quick su verification");
                }
                /*
                 * 只追加 seen 之后的部分。原来这里直接 addLog(readLog())，
                 * 会把整个文件再贴一遍 —— 23:21 / 23:22 的日志里整段重复
                 * 就是这个（同一个 pid 出现两次全流程）。
                 */
                String rest = service.readLogTail();
                if (!rest.isEmpty() && !rest.equals(seen)) {
                    rootProgressLog(logDelta(seen, rest).trim());
                    seen = rest;
                }
                setRootProgress("Verifying root and KernelSU state", 92, false);
                final String suOut = loaded ? service.suQuickCheck() : "";
                if (loaded) {
                    rootProgressLog("—— Verify su ——\n" + suOut.trim());
                }
                final boolean ok = loaded;
                final boolean suOk = suOut.contains("u:r:ksu:s0");
                final String reason = failure;
                /*
                 * 漏洞本身有没有成功，和 KSU 有没有装上，是两件事。
                 *
                 * K12x 实测（2026-12-06）：plant 全部命中、日志里明确打出
                 * `[+] child report uid=0 euid=0 resuid=0/0/0`、rootd 在监听，
                 * 但管理器提供的 ksud 没有 `late-load` 子命令，KSU 装不上。
                 * 原来这种情况一律走"失败"分支，用户看到「root失败」，
                 * 其实他手上已经有 root —— 只是没有 su。
                 */
                final boolean rootedAnyway = seen != null && seen.contains("uid=0(root)");
                ui.post(() -> {
                    if (ok) {
                        // fake 那条跑通就说明 rootd 已经在监听，root 是确实拿到的
                        rootOpen = true;
                        archiveConfQuietly();
                        applyDetails();
                        refreshDetails();
                        if (suOk) {
                            finishRootOperation(true);
                            showKsuReady();
                        } else {
                            finishRootOperation(false);
                            toast("Module installed, but su verification failed; see the log");
                        }
                    } else if (rootedAnyway) {
                        /* 拿到了 uid=0，只是 KSU 没起来：照实说明，别报"失败" */
                        rootOpen = true;
                        archiveConfQuietly();
                        applyDetails();
                        refreshDetails();
                        finishRootOperation(false);
                        statusTitle.setText("Rooted, KSU not loaded");
                        statusTitle.setTextColor(colorGreen);
                        statusSubtitle.setText("Exploit succeeded (uid=0), but the current manager's ksud "
                                + "does not support late-load. Switch to KernelSU Next / SukiSU"
                                + " and retry; if you only need a root shell, ignore this.");
                        toast("Rooted; KSU not loaded (manager does not support late-load)");
                        rootProgressLog("uid=0 acquired, but KSU not loaded: " + reason
                                + "\n—— the manager's ksud lacks the late-load subcommand, "
                                + "switch to KernelSU Next / SukiSU and retry");
                    } else if (reason != null && reason.contains("conf=none")) {
                        /*
                         * 内核没有对应配置。这不是"跑失败"，而是"没有可用的偏移表"——
                         * 落在"root失败"里会让用户以为设备不支持，只会反复重试。
                         * Ace 6 上就发生过：8 月构建（g93e223）只有 11 月（gb1422）
                         * 的 conf，点了十几次都失败。
                         */
                        finishRootOperation(false);
                        statusTitle.setText("Missing config for this kernel");
                        statusTitle.setTextColor(colorRed);
                        statusSubtitle.setText("No offset table exists for this kernel, so it cannot run safely."
                                + "\nPost the full OTA package link, or import a conf for this kernel and try again.");
                        toast("Missing config for this kernel; the device is not unsupported");
                        rootProgressLog("Not executed: no matching conf\n" + reason
                                + "\n—— a conf for this kernel is required (it can be derived from the OTA boot.img)");
                    } else {
                        finishRootOperation(false);
                        statusTitle.setText(R.string.status_failed);
                        statusTitle.setTextColor(colorRed);
                        statusSubtitle.setText(reason + "\u8bf7\u91cd\u542f\u4e00\u4e0b\u518d\u8bd5");
                        toast("\u6ca1\u6210\uff1a" + reason);
                        rootProgressLog("\u5931\u8d25\uff1a" + reason
                                + "\uff0c\u8fdb\u7a0b\u8fd8\u6302\u7740\uff0c\u91cd\u542f\u624d\u80fd\u6e05");
                    }
                });
            } catch (Throwable t) {
                rootProgressLog("\u51fa\u9519\u4e86\uff1a" + t);
                finishRootOperation(false);
            }
        }).start();
    }

    private void runAdbOneTap() {
        new Thread(() -> {
            String log = AdbFlow.oneTap(this, this::rootProgressLog, effectiveVivoMode(), adbPrepared);
            boolean prepOk = log.startsWith("PREPARED_OK\n");
            if (prepOk) {
                adbPrepared = true;
                adbAutoPrepared = true;
            }
            boolean loaded = log.contains("KSU_LOADED");
            setRootProgress("Verifying root and KernelSU state", 92, false);
            String suOut = loaded ? AdbFlow.suQuickCheck(this) : "";
            if (loaded) {
                rootProgressLog("—— Quick su verification ——\n" + suOut.trim());
            }
            boolean suOk = suOut.contains("u:r:ksu:s0");
            lastSuCheckedAt = SystemClock.elapsedRealtime();
            lastSuOk = suOk;
            if (loaded) {
                rootOpen = true;
                archiveConfQuietly();
                ksu = suOk ? "active" : "unknown";
            }
            /*
             * parking without reap 是 fake 路线成功后的收尾（timer.c:3732），
             * 不能当失败判据：只有 KSU_LOADED 没出现时它才说明中途挂了。
             */
            final String failure = log.contains("KSU_MISSING")
                    ? "ksud/module missing"
                    : (!loaded && log.contains("parking without reap"))
                    ? "exploit parked before loading ksud"
                    : "ADB KernelSU flow did not complete";
            ui.post(() -> {
                if (!loaded || !suOk) {
                    rootProgressLog(failure);
                }
                applyDetails();
                if (loaded && suOk) {
                    finishRootOperation(true);
                    showKsuReady();
                } else if (loaded) {
                    finishRootOperation(false);
                    toast("\u6a21\u5757\u88c5\u4e0a\u4e86\uff0c\u4f46 su \u8fd8\u6ca1\u901a\u8fc7\u9a8c\u8bc1\uff0c\u770b\u65e5\u5fd7");
                } else {
                    finishRootOperation(false);
                    statusTitle.setText(R.string.status_failed);
                    statusTitle.setTextColor(colorRed);
                    statusSubtitle.setText(failure + "\u8bf7\u91cd\u542f\u4e00\u4e0b\u518d\u8bd5");
                    toast("\u6ca1\u6210\uff1a" + failure);
                }
            });
        }).start();
    }

    /** 成功之后问一句：去管理器还是就放着。 */
    private void showKsuReady() {
        new AlertDialog.Builder(this)
                .setTitle("Root succeeded")
                .setMessage("su now runs as u:r:ksu:s0, took "
                        + String.format(Locale.US, "%d.%01d s",
                        lastRootOperationElapsedMs / 1000,
                        (lastRootOperationElapsedMs % 1000) / 100)
                        + ".\n\nOpen the manager to grant apps access; modules and superuser settings are there."
                        + "\n\nValid until reboot; it is gone afterward.")
                .setPositiveButton("Open manager", (d, w) -> openManager())
                .setNegativeButton("Got it", null)
                .show();
    }

    private void openManager() {
        String pkg = mgr == null ? "" : mgr.replaceFirst("^(auto|manual):", "");
        for (String cand : new String[]{pkg, "me.weishu.kernelsu", "me.weishu.kernelsu.next"}) {
            if (cand == null || cand.isEmpty()) {
                continue;
            }
            android.content.Intent i = getPackageManager().getLaunchIntentForPackage(cand);
            if (i != null) {
                startActivity(i);
                return;
            }
        }
        toast("No KSU manager found; install one first");
    }

    /**
     * 停掉 root。
     *
     * 关的是 App 侧那条 shell 流；rootd 和 park 住的 timer 进程还在内核里挂着，
     * 这点在弹窗里说清楚，免得用户以为按一下就把系统还原了。
     */
    private void stopRoot() {
        new AlertDialog.Builder(this)
                .setTitle("Stop root?")
                .setMessage("This closes the root shell. Parked background processes remain, "
                        + "so only a reboot fully cleans up.")
                .setPositiveButton("Stop", (d, w) -> new Thread(() -> {
                    try {
                        String result = adbMode() ? AdbFlow.closeRoot() : service.closeRoot();
                        addLog(result);
                        rootClosed = true;
                        rootOpen = false;
                        if ("active".equals(ksu)) {
                            ksu = "unknown";
                        }
                        ui.post(() -> {
                            applyDetails();
                            toast("Root shell stopped");
                        });
                    } catch (Throwable t) {
                        addLog("Stop failed: " + t);
                        ui.post(() -> toast("Failed to stop: " + t));
                    }
                }).start())
                .setNegativeButton("Cancel", null)
                .show();
    }

    /**
     * 在 App 自己的进程里直接跑一条 su 命令。
     *
     * 为什么需要这个：root 之后改 SELinux 不该再依赖无线调试。
     * KernelSU 的 su 是内核在 execve 里顶上去的，本 App 进程直接
     * fork 一个 /system/bin/su 就能拿到 uid=0，不需要 ADB shell 也不需要 Shizuku。
     *
     * 注意：UID 是 App 自己的（u0_aXXX），不是 shell(2000)，
     * 所以 KSU 会按包名授权 —— 第一次会弹授权框，之后走白名单。
     *
     * 返回 stdout+stderr 合并结果；执行失败返回空串。
     */
    private String runSuDirect(String cmd) {
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/su", "-c", cmd);
            pb.redirectErrorStream(true);
            p = pb.start();
            java.io.InputStream in = p.getInputStream();
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long deadline = System.currentTimeMillis() + 8000L;
            while (System.currentTimeMillis() < deadline) {
                int avail = in.available();
                if (avail > 0) {
                    int r = in.read(buf, 0, Math.min(avail, buf.length));
                    if (r > 0) {
                        bos.write(buf, 0, r);
                    }
                } else if (!p.isAlive()) {
                    break;
                } else {
                    Thread.sleep(20);
                }
            }
            return new String(bos.toByteArray(), "UTF-8").trim();
        } catch (Throwable t) {
            return "";
        } finally {
            if (p != null) {
                try {
                    p.destroy();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /**
     * 读当前 SELinux 状态并刷新那个开关按钮的文案。
     *
     * 判据只看 root：root 之后走的是 /system/bin/su 或 rootd.sock，
     * 两者都不依赖无线调试那条 ADB 连接。之前要求 adbReadyCache 是错的 ——
     * 用户拿完 root 常常断开 ADB，此时改 SELinux 完全不需要重连。
     */
    private void refreshSelinuxButton() {
        if (selinuxBtn == null) {
            return;
        }
        boolean canUse = rootOpen;
        selinuxBtn.setAlpha(canUse ? 1f : 0.45f);
        selinuxBtn.setText(selinuxPermissive
                ? R.string.action_selinux_on : R.string.action_selinux);
        if (selinuxHint != null) {
            selinuxHint.setText(canUse
                    ? R.string.action_selinux_hint
                    : R.string.action_selinux_needroot);
        }
    }

    /**
     * 点一下切换 SELinux 宽容 / 强制。
     *
     * 通道顺序：App 进程直接 su（不需要 ADB） → AdbFlow（ADB/rootd 兜底）。
     * 前一条命中就不用碰 ADB，断网、断无线调试都能改。
     */
    private void toggleSelinux() {
        if (!rootOpen) {
            toast("Run one-tap root first");
            return;
        }
        final boolean target = !selinuxPermissive;
        final String arg = target ? "0" : "1";
        final String want = target ? "Permissive" : "Enforcing";
        selinuxBtn.setEnabled(false);
        selinuxBtn.setAlpha(0.6f);
        new Thread(() -> {
            StringBuilder sb = new StringBuilder();
            boolean ok = false;

            /* ① 直接 su 写 sysfs —— 不依赖 ADB */
            String w1 = runSuDirect("echo " + arg + " > /sys/fs/selinux/enforce 2>&1; "
                    + "cat /sys/fs/selinux/enforce");
            sb.append("[app>su>sysfs] ").append(w1).append('\n');
            if (w1.contains(want.equals("Permissive") ? "0" : "1")) {
                ok = true;
            }

            /* ② 直接 su setenforce */
            if (!ok) {
                String w2 = runSuDirect("setenforce " + arg + " 2>&1; "
                        + "cat /sys/fs/selinux/enforce");
                sb.append("[app>su>setenforce] ").append(w2).append('\n');
                if (w2.contains(want.equals("Permissive") ? "0" : "1")) {
                    ok = true;
                }
            }

            /* ③ 回退到 AdbFlow（ADB shell / rootd） */
            if (!ok) {
                String r3 = AdbFlow.setSelinuxPermissive(this, target);
                sb.append(r3).append('\n');
                if (r3.contains("Result: " + want)) {
                    ok = true;
                }
            }

            /* 最后再确认一次真实状态 */
            String finalState = runSuDirect("cat /sys/fs/selinux/enforce").trim();
            if ("0".equals(finalState)) {
                ok = ok || want.equals("Permissive");
            } else if ("1".equals(finalState)) {
                ok = ok || want.equals("Enforcing");
            }
            sb.append("Result: ").append(
                    "0".equals(finalState) ? "Permissive"
                            : "1".equals(finalState) ? "Enforcing" : "Unreadable");

            final boolean success = ok;
            addLog("[selinux] set " + arg + "\n" + sb);
            if (success) {
                selinuxPermissive = target;
            }
            ui.post(() -> {
                selinuxBtn.setEnabled(true);
                if (success) {
                    toast(target ? "SELinux is now permissive" : "SELinux is now enforcing");
                } else {
                    toast("Change failed; see the log");
                }
                refreshSelinuxButton();
                applyDetails();
            });
        }).start();
    }

    private void reboot() {        new AlertDialog.Builder(this)
                .setTitle("Reboot device?")
                .setMessage("This is the only way to clean up parked processes.")
                .setPositiveButton("Reboot", (d, w) -> {
                    if (!adbMode() && service == null) {
                        toast("Connect Shizuku first");
                        return;
                    }
                    new Thread(() -> {
                        try {
                            final String result = adbMode()
                                    ? AdbFlow.exec(this, "/system/bin/svc power reboot")
                                    : service.rebootDevice();
                            ui.post(() -> toast(result));
                        } catch (Throwable t) {
                            ui.post(() -> toast("reboot failed: " + t));
                        }
                    }).start();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void run(String label, String args) {
        if (!adbMode() && service == null) {
            addLog("Bind the service first");
            return;
        }
        new Thread(() -> {
            try {
                String out = adbMode() ? AdbFlow.run(this, args) : service.run(args);
                addLog("[" + label + "]\n" + out);
            } catch (Throwable t) {
                addLog("[" + label + "] failed: " + t);
            }
        }).start();
    }

    // ------------------------------------------------------------ plumbing

    private void bindService() {
        try {
            // bindUserService() throws SecurityException while the permission
            // is still denied; ask for it instead of logging a failure.
            if (safePermission() != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                Shizuku.requestPermission(REQUEST_CODE);
                addLog("Permission requested; it connects automatically once granted");
                return;
            }
            Shizuku.bindUserService(serviceArgs(), connection);
            addLog("Connecting user service…");
        } catch (Throwable t) {
            addLog("Bind failed: " + t);
        }
    }

    private Shizuku.UserServiceArgs serviceArgs() {
        return new Shizuku.UserServiceArgs(
                new ComponentName(getPackageName(), UserService.class.getName()))
                .daemon(false)
                .processNameSuffix("timer")
                .debuggable(false)
                /*
                 * 每次改 IUserService 都要 +1：Shizuku 只按这个数字判断能不能复用
                 * 已经跑着的用户服务进程，数字不变就会拿到旧进程的 binder，
                 * 新加的 AIDL 方法在旧进程里不存在（表现为 unknown transaction）。
                 * 7 -> 8：importConf
                 * 8 -> 9：ksuManagers / setKsuManager
                 * 9 -> 10：内建 su 的验证方式（不再看 /system/bin/su 是否存在）
                 * 10 -> 11：setVivoMode（vivo 收尾开关）
                 * 11 -> 12：writeConf 先删再写（修 timer.conf EACCES）
                 * 12 -> 13：内置 6.1.157（X7U ColorOS 17）conf
                 * 13 -> 14：快速 su 验证 + 日志尾部轮询
                 * 14 -> 15：suQuickCheck(18) / readLogTail(19) / cleanupTemp(20)
                 *            / listArchived(21) / exportArchived(22) / archiveConfNow(23)
                 *            前几项当时漏加了，这里一次补齐——否则升级后手里还握着
                 *            旧 binder，调新方法直接 unknown transaction。
                 */
                .version(15);
    }

    /** 当前 UI 上的全部日志（导出和复制都用它）。 */
    private String uiLogText() {
        String text = logText == null ? "" : logText.getText().toString();
        // Binder 事务上限 1 MB，留一半余量
        return text.length() > 512 * 1024 ? text.substring(text.length() - 512 * 1024) : text;
    }

    /** 从两次日志尾部读取结果中只取新增部分，避免重复刷屏和 Binder 传输。 */
    private static String logDelta(String previous, String current) {
        if (current == null || current.isEmpty()) {
            return "";
        }
        if (previous == null || previous.isEmpty()) {
            return current;
        }
        if (current.startsWith(previous)) {
            return current.substring(previous.length());
        }
        int probeLength = Math.min(previous.length(), 4 * 1024);
        String suffix = previous.substring(previous.length() - probeLength);
        int offset = current.indexOf(suffix);
        if (offset >= 0) {
            return current.substring(offset + probeLength);
        }
        return current;
    }

    /**
     * 把当前日志打包成一个 txt，直接分享出去。
     *
     * 走自己的 ContentProvider（LogShareProvider）而不是 FileProvider：
     * 本工程没有 androidx 依赖，为一个分享引 core 不划算。
     *
     * 目标应用给三个选项：微信 / QQ / 其它。前两个用 setPackage 直接落到对方，
     * 少一步系统选择器；失败（没装）再提示。
     */
    private void shareLog() {
        final String text = uiLogText();
        if (text.trim().isEmpty()) {
            toast("No log to share yet");
            return;
        }
        try {
            String stamp = new java.text.SimpleDateFormat("yyyyMMdd-HHmmss",
                    java.util.Locale.US).format(new java.util.Date());
            String name = "timerroot-log-" + stamp + ".txt";
            File dir = LogShareProvider.sharesDir(this);
            File f = new File(dir, name);

            StringBuilder head = new StringBuilder();
            head.append("# TimerRoot log\n")
                    .append("Model: ").append(android.os.Build.MODEL).append('\n')
                    .append("Device: ").append(android.os.Build.DEVICE).append('\n')
                    .append("ROM: ").append(android.os.Build.DISPLAY).append('\n')
                    .append("Kernel: ").append(System.getProperty("os.version", "")).append('\n')
                    .append("App: ").append(serviceBuild).append('\n')
                    .append("Time: ").append(new java.text.SimpleDateFormat(
                            "yyyy-MM-dd HH:mm:ss", java.util.Locale.US)
                            .format(new java.util.Date())).append("\n\n");
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(f)) {
                out.write(head.toString().getBytes("UTF-8"));
                out.write(text.getBytes("UTF-8"));
            }
            pruneShares(dir, 8);

            final android.net.Uri uri = LogShareProvider.uriFor(name);
            final String summary = "TimerRoot log · " + android.os.Build.MODEL
                    + " · " + android.os.Build.DISPLAY;
            new AlertDialog.Builder(this)
                    .setTitle("Share log (" + (f.length() / 1024) + " KB)")
                    .setItems(new String[]{"WeChat", "QQ", "Other app…"}, (d, which) -> {
                        Intent i = new Intent(Intent.ACTION_SEND);
                        /*
                         * 类型用通配而不是 text/plain：
                         * 微信 / QQ 收到 text/plain + EXTRA_STREAM 时常直接回
                         * "暂不支持该类型"，通配类型才会当普通文件收下。
                         * 同时仍带 EXTRA_TEXT，个别客户端会退化成发文本。
                         */
                        i.setType(which == 2 ? "text/plain" : "*/*");
                        i.putExtra(Intent.EXTRA_STREAM, uri);
                        i.putExtra(Intent.EXTRA_TEXT, summary);
                        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        if (which == 0) {
                            i.setPackage("com.tencent.mm");
                        } else if (which == 1) {
                            i.setPackage("com.tencent.mobileqq");
                        }
                        try {
                            if (which == 2) {
                                startActivity(Intent.createChooser(i, "Share log"));
                            } else {
                                startActivity(i);
                            }
                            addLog("Log generated: " + f.getAbsolutePath());
                        } catch (Throwable t) {
                            toast("Cannot open that app; it may not be installed: " + t);
                        }
                    })
                    .setNegativeButton("Cancel", null)
                    .show();
        } catch (Throwable t) {
            toast("Share failed: " + t);
        }
    }

    /** 分享用的临时文件只留最近几份，避免 cache 越堆越大。 */
    private void pruneShares(File dir, int keep) {
        File[] fs = dir.listFiles((d, n) -> n.startsWith("timerroot-log-"));
        if (fs == null || fs.length <= keep) {
            return;
        }
        java.util.Arrays.sort(fs, (a, b) -> Long.compare(b.lastModified(), a.lastModified()));
        for (int i = keep; i < fs.length; i++) {
            fs[i].delete();
        }
    }

    private void exportLog() {        if (!adbMode() && service == null) {
            toast("Connect Shizuku first");
            return;
        }
        final String text = uiLogText();
        new Thread(() -> {
            try {
                String r = adbMode() ? AdbFlow.exportLog(this) : service.exportLog(text);
                addLog(r);
                ui.post(() -> toast(r));
            } catch (Throwable t) {
                addLog("Export failed: " + t);
            }
        }).start();
    }

    private void copyLog() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("TimerRoot", uiLogText()));
                addLog("log copied");
            }
        } catch (Throwable t) {
            addLog("copy failed: " + t);
        }
    }

    private void addLog(String text) {
        if (text == null) {
            text = "<null>";
        }
        final long eventUptime = SystemClock.elapsedRealtime();
        final String stamp = clock.format(new Date());
        final String thread = Thread.currentThread().getName();
        final String[] lines = text.split("\n", -1);
        StringBuilder sb = new StringBuilder(Math.max(64, text.length() + lines.length * 48));
        for (int i = 0; i < lines.length; i++) {
            if (i == lines.length - 1 && lines[i].isEmpty()) {
                continue;
            }
            long seq = logSequence.incrementAndGet();
            String line = String.format(Locale.US, "%s +%dms #%d [%s] %s\n",
                    stamp, eventUptime, seq, thread, lines[i]);
            sb.append(line);
        }
        final String formatted = sb.toString();
        if (formatted.isEmpty()) {
            return;
        }
        // 高频日志转到单线程队列，调用线程不再同步等待 logcat；队列保持事件顺序。
        logcatWriter.execute(() -> {
            for (String line : formatted.split("\\n")) {
                if (!line.isEmpty()) {
                    Log.i(TAG, line);
                }
            }
        });
        boolean scheduleFlush = false;
        synchronized (uiLogLock) {
            pendingUiLog.append(formatted);
            if (!uiLogFlushQueued) {
                uiLogFlushQueued = true;
                scheduleFlush = true;
            }
        }
        if (scheduleFlush) {
            ui.postDelayed(this::flushLogUi, 50);
        }
    }

    private void flushLogUi() {
        final String batch;
        synchronized (uiLogLock) {
            batch = pendingUiLog.toString();
            pendingUiLog.setLength(0);
            uiLogFlushQueued = false;
        }
        if (logText == null || batch.isEmpty()) {
            return;
        }
        logText.append(batch);
        int overflow = logText.length() - MAX_VISIBLE_LOG_CHARS;
        if (overflow > 0) {
            CharSequence current = logText.getText();
            int cut = Math.min(overflow, current.length());
            int newline = TextUtils.indexOf(current, '\n', cut);
            logText.setText("[Older entries may be in Android logcat; only recent entries are kept here]\n"
                    + current.subSequence(newline >= 0 ? newline + 1 : cut, current.length()));
        }
        if (autoScroll && logScroll != null) {
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        }
    }
}
