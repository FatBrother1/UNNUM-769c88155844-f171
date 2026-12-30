package com.fatbrother1.exprstr;

import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.system.Os;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import rikka.shizuku.Shizuku;

/**
 * ExprStr f171 — KLDA-style pixel dashboard, multi-chain.
 * Selectable chains on HONOR PTP-AN70 f171: CVE-2026-145930 DirtyWrap
 * (default, no Shizuku), expr_str tracefs hist overflow, CVE-2026-97935
 * tracefs UAF, CVE-2026-99235 hybrid chain, and UNNUM-769c synthetic-event
 * OOB chain (all except DirtyWrap via Shizuku shell).
 */
public class MainActivity extends Activity {
    private PixelUI.Palette pal;
    private FrameLayout root;
    private LinearLayout content;
    private TextView statusChip, heroHeadline, tempValue, kernValue, logView, logToggle, rootBadge;
    private ScrollView pageScroll;
    private View logPanelView;
    private volatile String failReason = "";
    private PixelUI.Panel logBox, runButton;
    private TextView runButtonText;
    private ScrollView logScroll;
    private final List<String> logs = new ArrayList<>();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean running = false;
    private int runState = 0; // 0 idle, 1 running, 2 done, 3 failed
    private boolean logExpanded = false;
    private String themeMode = "system";
    private SharedPreferences prefs;
    private Runnable statsTick;
    private long runStartMs = 0;
    private boolean pendingRun = false;
    private static final String CHAIN_DW = "dw";
    private static final String CHAIN_EXPR = "expr";
    private static final String CHAIN_97935 = "c97935";
    private static final String CHAIN_99235 = "c99235";
    private static final String CHAIN_UNNUM = "unnum";
    private String chainId = CHAIN_DW;
    private final Shizuku.OnRequestPermissionResultListener permListener =
            new Shizuku.OnRequestPermissionResultListener() {
        @Override public void onRequestPermissionResult(int requestCode, int grantResult) {
            final boolean ok = grantResult == PackageManager.PERMISSION_GRANTED;
            ui.post(new Runnable() { @Override public void run() {
                addLog("[shizuku] " + (ok ? "权限已授予" : "权限被拒绝"));
                if (ok && pendingRun) { pendingRun = false; startRun(); }
                else if (!ok) {
                    runState = 4;
                    applyRunState();
                    showPrecheckDialog("未获得 Shizuku 授权",
                            "当前链路需要 Shizuku 授权才能运行。\n\n请再次点「一键提权」并在弹出的窗口里点允许。",
                            null, null);
                }
            }});
        }
    };

    private int dp(float v) { return PixelUI.dp(this, v); }
    private float dpf(float v) { return PixelUI.dpf(this, v); }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("exprstr", MODE_PRIVATE);
        themeMode = prefs.getString("theme_mode", "system");
        chainId = prefs.getString("chain", CHAIN_DW);
        if (!isValidChain(chainId)) chainId = CHAIN_DW;
        if (Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);
        getWindow().setStatusBarColor(Color.TRANSPARENT);
        getWindow().setNavigationBarColor(Color.TRANSPARENT);
        buildUi();
        try { Shizuku.addRequestPermissionResultListener(permListener); } catch (Throwable ignored) {}
        if (logs.isEmpty()) {
            addLog("ExprStr · 多链路提权（5 条）");
            addLog("device: " + Build.MANUFACTURER + " " + Build.MODEL);
            addLog("kernel: " + System.getProperty("os.version"));
            addLog("默认链路：CVE-2026-145930 DirtyWrap（免 Shizuku）");
            addLog("就绪：按「开始前 3 步」确认后点「一键提权」");
        }
        startStats();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (statsTick != null) ui.removeCallbacks(statsTick);
        try { Shizuku.removeRequestPermissionResultListener(permListener); } catch (Throwable ignored) {}
    }

    private PixelUI.Palette resolvePalette() {
        boolean dark;
        if ("night".equals(themeMode)) dark = true;
        else if ("day".equals(themeMode)) dark = false;
        else {
            int m = getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
            dark = (m == Configuration.UI_MODE_NIGHT_YES);
        }
        return dark ? PixelUI.darkPalette() : PixelUI.lightPalette();
    }

    private String themeShort() {
        if ("night".equals(themeMode)) return "夜间";
        if ("day".equals(themeMode)) return "日间";
        return "跟随";
    }

    private String themeFull() {
        if ("night".equals(themeMode)) return "夜间模式";
        if ("day".equals(themeMode)) return "日间模式";
        return "跟随系统";
    }

    private static boolean isValidChain(String id) {
        return CHAIN_DW.equals(id) || CHAIN_EXPR.equals(id)
                || CHAIN_97935.equals(id) || CHAIN_99235.equals(id)
                || CHAIN_UNNUM.equals(id);
    }

    private boolean chainNeedsShizuku() { return !CHAIN_DW.equals(chainId); }

    private static String routeFor(String chain) {
        if (CHAIN_DW.equals(chain)) return "CVE-2026-145930 · DirtyWrap";
        if (CHAIN_EXPR.equals(chain)) return "expr_str · tracefs hist";
        if (CHAIN_97935.equals(chain)) return "CVE-2026-97935 · tracefs UAF";
        if (CHAIN_99235.equals(chain)) return "CVE-2026-99235 · 混合链";
        if (CHAIN_UNNUM.equals(chain)) return "UNNUM-769c · 合成事件 OOB";
        return "unknown";
    }

    private String chainRoute() { return routeFor(chainId); }

    private String chainShort() {
        if (CHAIN_DW.equals(chainId)) return "DirtyWrap · 优先";
        if (CHAIN_EXPR.equals(chainId)) return "expr_str · tracefs";
        if (CHAIN_97935.equals(chainId)) return "97935 · tracefs UAF";
        if (CHAIN_99235.equals(chainId)) return "99235 · 混合链";
        if (CHAIN_UNNUM.equals(chainId)) return "769c · 合成事件 OOB";
        return "DirtyWrap · 优先";
    }

    private String chainKicker() {
        if (CHAIN_DW.equals(chainId)) return "DIRTYWRAP / NO SHIZUKU";
        if (CHAIN_EXPR.equals(chainId)) return "TRACEFS HIST / ENFORCING";
        if (CHAIN_97935.equals(chainId)) return "TRACEFS UAF / ENFORCING";
        if (CHAIN_99235.equals(chainId)) return "HYBRID CHAIN / ENFORCING";
        if (CHAIN_UNNUM.equals(chainId)) return "SYNTH OOB / ENFORCING";
        return "MULTI CHAIN / F171";
    }

    private String chainHeroSub() {
        if (CHAIN_DW.equals(chainId)) return "免 Shizuku · 点一下就能 root";
        if (CHAIN_EXPR.equals(chainId)) return "需要 Shizuku · tracefs hist";
        if (CHAIN_97935.equals(chainId)) return "需要 Shizuku · tracefs UAF";
        if (CHAIN_99235.equals(chainId)) return "需要 Shizuku · 步骤较多稍慢";
        if (CHAIN_UNNUM.equals(chainId)) return "需要 Shizuku · tracefs 合成事件";
        return "一键临时 root";
    }

    private String chainSafetySub() {
        return "不写分区 · 重启后自动恢复";
    }

    private String chainSafetyWarn() {
        if (CHAIN_DW.equals(chainId)) return "! 本次开机若已 root 过，请先重启 · 仅限本人已备份设备";
        return "! 需先启动 Shizuku · 仅限本人已备份设备";
    }

    private String chainTip() {
        if (CHAIN_DW.equals(chainId)) {
            return "提示：不用开 Shizuku，也不用连电脑。若本次开机已经 root 过，先重启手机再点。运行中别锁屏或切走。";
        }
        if (CHAIN_99235.equals(chainId)) {
            return "提示：先在 Shizuku 里启动服务并允许授权；本链路步骤较多，可能稍慢。若本次开机已经 root 过，先重启手机再点，运行中别锁屏或切走。";
        }
        if (CHAIN_UNNUM.equals(chainId)) {
            return "提示：先在 Shizuku 里启动服务并允许授权；本链路使用 tracefs 合成事件与 uhid，约 1 秒内完成。若本次开机已经 root 过，先重启手机再点，运行中别锁屏或切走。";
        }
        return "提示：先在 Shizuku 里启动服务并允许授权，再点一键提权。若本次开机已经 root 过，先重启手机再点，运行中别锁屏或切走。";
    }

    private String chainFirstStep() {
        if (CHAIN_DW.equals(chainId)) return "1 先重启";
        return "1 启动 Shizuku";
    }

    private int withAlpha(int color, float a) {
        int al = Math.max(0, Math.min(255, Math.round(255f * a)));
        return (al << 24) | (color & 0x00ffffff);
    }

    /* ---------------- layout ---------------- */

    private void buildUi() {
        pal = resolvePalette();
        root = new FrameLayout(this);
        root.setBackground(new PixelUI.BackdropDrawable(this, pal.bg, pal.bgDot));
        pageScroll = new ScrollView(this);
        pageScroll.setFillViewport(true);
        pageScroll.setVerticalScrollBarEnabled(false);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(18), dp(16), dp(18), dp(32));
        pageScroll.addView(content, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(pageScroll, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override
            public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                Insets in = insets.getInsets(WindowInsets.Type.systemBars());
                content.setPadding(dp(18), in.top + dp(14), dp(18), in.bottom + dp(32));
                return insets;
            }
        });
        setContentView(root);
        if (Build.VERSION.SDK_INT >= 30 && getWindow().getInsetsController() != null) {
            int mask = android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                    | android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            getWindow().getInsetsController().setSystemBarsAppearance(pal.dark ? 0 : mask, mask);
        }

        content.addView(buildHeader());
        gap(content, 12);

        content.addView(buildHero());
        gap(content, 12);

        content.addView(buildStats());
        gap(content, 12);

        content.addView(buildPickersRow());
        gap(content, 10);

        content.addView(buildStartGuide());
        gap(content, 10);

        content.addView(buildActionsRow());
        gap(content, 8);

        content.addView(buildQuickButtonsRow());
        gap(content, 12);

        logPanelView = buildLogPanel();
        content.addView(logPanelView);
        gap(content, 12);

        content.addView(buildSafetyPanel());
        gap(content, 12);

        content.addView(buildTip());
        gap(content, 12);

        content.addView(buildUsage());
        gap(content, 12);

        TextView tempNote = PixelUI.text(this, "仅本次开机有效 · 重启后恢复", 10, pal.subtle, false, 0.04f);
        tempNote.setGravity(Gravity.CENTER);
        content.addView(tempNote, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        gap(content, 10);
        content.addView(buildFooter());

        applyRunState();
        refreshLogView();
        pageScroll.post(new Runnable() {
            @Override public void run() { pageScroll.scrollTo(0, 0); }
        });
    }

    private void gap(LinearLayout parent, int dp) {
        View v = new View(this);
        parent.addView(v, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(dp)));
    }

    private LinearLayout.LayoutParams lp(int w, int h, float weight) {
        return new LinearLayout.LayoutParams(w, h, weight);
    }

    private View buildHeader() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        PixelUI.Panel logo = new PixelUI.Panel(this, pal.coral, pal.border, pal.shadow);
        logo.shadowOffDp = 3f;
        logo.borderDp = 2f;
        logo.setGravity(Gravity.CENTER);
        TextView dw = PixelUI.text(this, "EX", 14, pal.heroText, true, 0f);
        dw.setGravity(Gravity.CENTER);
        logo.addView(dw, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(dp(40), dp(40));
        row.addView(logo, llp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        clp.leftMargin = dp(10);
        TextView title = PixelUI.text(this, "EXPRSTR", 26, pal.ink, true, 0f);
        TextView sub = PixelUI.text(this,
                "HONOR " + Build.MODEL + " · 多链路提权", 11, pal.muted, false, 0.04f);
        col.addView(title);
        col.addView(sub, topMargin(2));
        row.addView(col, clp);

        final TextView chip = PixelUI.chip(this, "主题·" + themeShort() + " v", pal.paperAlt,
                pal.border, pal.accent, 10, 1.5f);
        chip.setPadding(dp(10), dp(8), dp(10), dp(8));
        chip.setMinimumHeight(dp(40));
        chip.setGravity(Gravity.CENTER);
        chip.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showThemeDialog(); }
        });
        row.addView(chip);
        return row;
    }

    private LinearLayout.LayoutParams topMargin(int dp) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(dp);
        return p;
    }

    private View buildHero() {
        PixelUI.Panel hero = new PixelUI.Panel(this, pal.coral, pal.border, pal.shadow);
        hero.shadowOffDp = 3f;
        hero.borderDp = 2f;
        hero.setPadding(dp(16), dp(14), dp(16) + dp(3), dp(14) + dp(3));

        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        chips.setGravity(Gravity.CENTER_VERTICAL);
        statusChip = PixelUI.chip(this, "待机", pal.statusOffBg, pal.border,
                pal.statusOffFg, 11, 1.5f);
        chips.addView(statusChip);
        View sp = new View(this);
        chips.addView(sp, lp(0, 1, 1f));
        int chipFace = Color.argb(56, Color.red(pal.heroText), Color.green(pal.heroText),
                Color.blue(pal.heroText));
        rootBadge = PixelUI.chip(this, "未 root", chipFace, pal.heroText,
                pal.heroText, 11, 1.5f);
        chips.addView(rootBadge);
        hero.addView(chips);

        gap(hero, 10);
        TextView kicker = PixelUI.text(this, chainKicker(), 10,
                withAlpha(pal.heroSub, 0.85f), false, 0.08f);
        hero.addView(kicker);
        gap(hero, 3);
        heroHeadline = PixelUI.text(this, "准备就绪", 19, pal.heroText, true, 0f);
        hero.addView(heroHeadline);
        gap(hero, 2);
        hero.addView(PixelUI.text(this, chainHeroSub(), 13, pal.heroSub, false, 0f));
        gap(hero, 4);
        TextView dev = PixelUI.text(this,
                "HONOR " + Build.MODEL + " · " + System.getProperty("os.version"),
                11, pal.heroDevice, false, 0f);
        dev.setMaxLines(2);
        hero.addView(dev);
        return hero;
    }

    private View buildStats() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);

        PixelUI.Panel left = new PixelUI.Panel(this, pal.teal, pal.border, pal.shadow);
        left.shadowOffDp = 2f;
        left.borderDp = 2f;
        left.setPadding(dp(10), dp(9), dp(10) + dp(2), dp(9) + dp(2));
        left.addView(PixelUI.text(this, "温度", 11, pal.tempLabel, true, 0.04f));
        gap(left, 5);
        LinearLayout tv = new LinearLayout(this);
        tv.setOrientation(LinearLayout.HORIZONTAL);
        tv.setGravity(Gravity.BOTTOM);
        tempValue = PixelUI.text(this, "--", 20, pal.tempValue, true, 0f);
        tv.addView(tempValue);
        TextView deg = PixelUI.text(this, "°C", 11, pal.tempLabel, false, 0f);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        dlp.leftMargin = dp(2);
        dlp.bottomMargin = dp(2);
        tv.addView(deg, dlp);
        left.addView(tv);
        gap(left, 3);
        left.addView(PixelUI.text(this, "thermal zone / 每秒采样", 9, pal.tempSub, false, 0f));
        row.addView(left, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        View gap = new View(this);
        row.addView(gap, new LinearLayout.LayoutParams(dp(10), 1));

        PixelUI.Panel right = new PixelUI.Panel(this, pal.yellow, pal.border, pal.shadow);
        right.shadowOffDp = 2f;
        right.borderDp = 2f;
        right.setPadding(dp(10), dp(9), dp(10) + dp(2), dp(9) + dp(2));
        right.addView(PixelUI.text(this, "内核占用", 11, pal.kernLabel, true, 0.04f));
        gap(right, 5);
        LinearLayout kv = new LinearLayout(this);
        kv.setOrientation(LinearLayout.HORIZONTAL);
        kv.setGravity(Gravity.BOTTOM);
        kernValue = PixelUI.text(this, "--", 20, pal.kernValue, true, 0f);
        kv.addView(kernValue);
        TextView mb = PixelUI.text(this, "MB", 11, pal.kernLabel, false, 0f);
        LinearLayout.LayoutParams mlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        mlp.leftMargin = dp(2);
        mlp.bottomMargin = dp(2);
        kv.addView(mb, mlp);
        right.addView(kv);
        gap(right, 3);
        right.addView(PixelUI.text(this, "SUnreclaim", 9, pal.kernSub, false, 0f));
        row.addView(right, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        return row;
    }

    private TextView logAction(String label, final Runnable r) {
        TextView t = PixelUI.text(this, label, 12, pal.accent, false, 0.02f);
        t.setGravity(Gravity.CENTER);
        t.setPadding(dp(9), dp(8), dp(9), dp(8));
        t.setMinimumHeight(dp(42));
        t.setMinimumWidth(dp(44));
        t.setClickable(true);
        t.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { r.run(); }
        });
        return t;
    }

    private View buildLogPanel() {
        PixelUI.Panel panel = new PixelUI.Panel(this, pal.paper, pal.border, pal.shadow);
        panel.shadowOffDp = 3f;
        panel.borderDp = 2f;
        panel.setPadding(dp(12), dp(11), dp(12) + dp(3), dp(11) + dp(3));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = PixelUI.text(this, "运行日志", 13, pal.ink, true, 0.02f);
        header.addView(title, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(logAction("清空", new Runnable() {
            @Override public void run() {
                logs.clear();
                refreshLogView();
            }
        }));
        header.addView(logAction("全屏", new Runnable() {
            @Override public void run() { showFullLogDialog(); }
        }));
        logToggle = logAction("展开", new Runnable() {
            @Override public void run() {
                logExpanded = !logExpanded;
                logToggle.setText(logExpanded ? "收起" : "展开");
                ViewGroup.LayoutParams p = logBox.getLayoutParams();
                p.height = dp(logExpanded ? 300 : 160);
                logBox.setLayoutParams(p);
            }
        });
        header.addView(logToggle);
        panel.addView(header);
        gap(panel, 8);

        logBox = new PixelUI.Panel(this, pal.logInner, pal.border, pal.shadow);
        logBox.shadowOffDp = 2f;
        logBox.borderDp = 1.5f;
        logBox.setPadding(dp(8), dp(6), dp(8) + dp(2), dp(6) + dp(2));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(160));
        panel.addView(logBox, blp);

        logScroll = new ScrollView(this);
        logScroll.setVerticalScrollBarEnabled(false);
        logView = PixelUI.text(this, "", 11, pal.log, false, 0f);
        logView.setLineSpacing(0f, 1.22f);
        logView.setFocusable(false);
        logView.setFocusableInTouchMode(false);
        logScroll.addView(logView, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        logBox.addView(logScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        return panel;
    }

    private View buildSafetyPanel() {
        PixelUI.Panel panel = new PixelUI.Panel(this, pal.safety, pal.border, pal.shadow);
        panel.shadowOffDp = 3f;
        panel.borderDp = 2f;
        panel.setPadding(dp(12), dp(10), dp(12) + dp(3), dp(10) + dp(3));
        panel.addView(PixelUI.text(this, "安全边界", 12, pal.safetyText, true, 0.03f));
        gap(panel, 5);
        panel.addView(PixelUI.text(this, chainSafetySub(), 11,
                withAlpha(pal.safetyText, 0.9f), false, 0f));
        gap(panel, 6);
        int warnColor = pal.dark ? pal.warnFg : 0xffffd98a;
        TextView warn = PixelUI.text(this, chainSafetyWarn(), 11, warnColor, false, 0f);
        warn.setLineSpacing(0f, 1.25f);
        panel.addView(warn);
        return panel;
    }

    private View buildPicker(String title, String value, int face, int valueColor,
                             final Runnable onClick, boolean arrow) {
        PixelUI.Panel card = new PixelUI.Panel(this, face, pal.border, pal.shadow);
        card.shadowOffDp = 2f;
        card.borderDp = 2f;
        card.setPadding(dp(11), dp(10), dp(11) + dp(2), dp(10) + dp(2));
        card.setClickable(true);
        card.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onClick.run(); }
        });
        card.addView(PixelUI.text(this, title, 10, pal.muted, false, 0.04f));
        gap(card, 4);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.addView(PixelUI.text(this, value, 13, valueColor, true, 0f),
                lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        if (arrow) row.addView(PixelUI.text(this, "v", 12, valueColor, false, 0f));
        card.addView(row);
        return card;
    }

    private View buildPickersRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        View mgr = buildPicker("当前管理器", "KernelSU", pal.paperAlt, pal.managerText,
                new Runnable() { @Override public void run() {
                    showInfoDialog("关于 KernelSU 管理器",
                            "本工具使用官方 KernelSU 管理器（v3.3.2）。\n\n"
                                    + "APK 内置对应内核模块的修补器、伴生模块与 ksud；"
                                    + "提权成功后管理器会显示「工作中 [越狱模式]」。\n\n"
                                    + "点首页的「打开管理器」可直接启动。");
                }}, false);
        View chain = buildPicker("选择提权链路", chainShort(), pal.paperAlt, pal.chainText,
                new Runnable() { @Override public void run() { showChainDialog(); } }, true);
        row.addView(mgr, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        View gap = new View(this);
        row.addView(gap, new LinearLayout.LayoutParams(dp(10), 1));
        row.addView(chain, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        return row;
    }

    private View buildRunButton() {
        runButton = new PixelUI.Panel(this, pal.runBg, pal.border, pal.shadow);
        runButton.shadowOffDp = 3f;
        runButton.borderDp = 2f;
        runButton.setGravity(Gravity.CENTER);
        runButton.setClickable(true);
        runButton.setPadding(0, dp(2), dp(3), dp(2) + dp(3));
        runButtonText = PixelUI.text(this, "一键提权", 15, pal.runFg, true, 0.04f);
        runButtonText.setGravity(Gravity.CENTER);
        runButton.addView(runButtonText, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        runButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (runButtonText != null) { /* no-op */ }
                startRun();
            }
        });
        return runButton;
    }

    private View buildActionsRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.addView(buildRunButton(), lp(0, dp(52), 1f));
        View gp = new View(this);
        row.addView(gp, new LinearLayout.LayoutParams(dp(10), 1));
        row.addView(buildCheckButton(), lp(0, dp(52), 1f));
        return row;
    }

    private String shizukuStateShort() {
        if (!shizukuAlive()) return "未连接";
        if (!shizukuGranted()) return "已连接未授权";
        return "已授权";
    }

    private String guideStatusLine() {
        String sz = chainNeedsShizuku() ? ("Shizuku：" + shizukuStateShort()) : "Shizuku：不需要";
        String mgr = "管理器：" + (isPackageInstalled("me.weishu.kernelsu") ? "已安装" : "未安装");
        String boot = (rootRecordedThisBoot() || rootLikelyLoaded())
                ? "本次开机：已 root（需重启）" : "本次开机：未记录到提权";
        return sz + "  ·  " + mgr + "\n" + boot;
    }

    private View buildStartGuide() {
        PixelUI.Panel panel = new PixelUI.Panel(this, pal.paperAlt, pal.border, pal.shadow);
        panel.shadowOffDp = 2f;
        panel.borderDp = 2f;
        panel.setPadding(dp(12), dp(10), dp(12) + dp(2), dp(10) + dp(2));
        panel.addView(PixelUI.text(this, "开始前（3 步）", 12, pal.ink, true, 0.03f));
        gap(panel, 6);
        addGuideLine(panel, "1", "如果本次开机已经 root 过（任何工具），先重启手机");
        gap(panel, 4);
        addGuideLine(panel, "2", chainNeedsShizuku()
                ? "启动 Shizuku 并允许本应用授权" : "当前链路免 Shizuku，可直接下一步");
        gap(panel, 4);
        addGuideLine(panel, "3", "点「一键提权」，成功后点「打开管理器」");
        gap(panel, 7);
        TextView st = PixelUI.text(this, guideStatusLine(), 10, pal.muted, false, 0f);
        st.setLineSpacing(0f, 1.25f);
        panel.addView(st);
        return panel;
    }

    private void addGuideLine(LinearLayout parent, String num, String text) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.TOP);
        row.addView(PixelUI.text(this, num + ".", 11, pal.accent, true, 0f),
                new LinearLayout.LayoutParams(dp(18), ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView t = PixelUI.text(this, text, 11, pal.ink, false, 0f);
        t.setLineSpacing(0f, 1.2f);
        row.addView(t, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        parent.addView(row);
    }

    private View buildQuickButtonsRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.addView(buildQuickButton("打开 Shizuku", new Runnable() {
            @Override public void run() { openShizuku(); }
        }), lp(0, dp(44), 1f));
        View gp = new View(this);
        row.addView(gp, new LinearLayout.LayoutParams(dp(10), 1));
        row.addView(buildQuickButton("打开管理器", new Runnable() {
            @Override public void run() { openManager(); }
        }), lp(0, dp(44), 1f));
        return row;
    }

    private View buildQuickButton(String label, final Runnable onClick) {
        PixelUI.Panel btn = new PixelUI.Panel(this, pal.paperAlt, pal.border, pal.shadow);
        btn.shadowOffDp = 2f;
        btn.borderDp = 2f;
        btn.setGravity(Gravity.CENTER);
        btn.setClickable(true);
        btn.setPadding(0, dp(1), dp(2), dp(1) + dp(2));
        TextView t = PixelUI.text(this, label, 12, pal.ink, true, 0.03f);
        t.setGravity(Gravity.CENTER);
        btn.addView(t, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        btn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onClick.run(); }
        });
        return btn;
    }

    private boolean isPackageInstalled(String pkg) {
        try {
            getPackageManager().getPackageInfo(pkg, 0);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean launchApp(String pkg, String fallbackClass) {
        try {
            Intent intent = getPackageManager().getLaunchIntentForPackage(pkg);
            if (intent != null) {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                startActivity(intent);
                return true;
            }
        } catch (Throwable ignored) {}
        if (fallbackClass != null) {
            try {
                Intent i = new Intent();
                i.setClassName(pkg, fallbackClass);
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(i);
                return true;
            } catch (Throwable ignored) {}
        }
        return false;
    }

    private void openShizuku() {
        addLog("[*] 尝试打开 Shizuku…");
        if (launchApp("moe.shizuku.privileged.api", null)) {
            addLog("[*] 已打开 Shizuku");
        } else {
            addLog("[!] 未找到 Shizuku（moe.shizuku.privileged.api）");
            showPrecheckDialog("未安装 Shizuku",
                    "没有找到 Shizuku（moe.shizuku.privileged.api）。\n\n需要 Shizuku 的链路请先安装并启动 Shizuku。",
                    null, null);
        }
    }

    private View buildCheckButton() {
        PixelUI.Panel btn = new PixelUI.Panel(this, pal.paperAlt, pal.border, pal.shadow);
        btn.shadowOffDp = 3f;
        btn.borderDp = 2f;
        btn.setGravity(Gravity.CENTER);
        btn.setClickable(true);
        btn.setPadding(0, dp(1), dp(3), dp(1) + dp(3));
        TextView t = PixelUI.text(this, "环境检查", 12, pal.ink, true, 0.04f);
        t.setGravity(Gravity.CENTER);
        btn.addView(t, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        btn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { envCheck(); }
        });
        return btn;
    }

    private View buildTip() {
        TextView t = PixelUI.text(this, chainTip(), 11, pal.subtle, false, 0f);
        t.setLineSpacing(0f, 1.32f);
        return t;
    }

    private View buildUsage() {
        PixelUI.Panel panel = new PixelUI.Panel(this, pal.paper, pal.border, pal.shadow);
        panel.shadowOffDp = 2f;
        panel.borderDp = 2f;
        panel.setPadding(dp(11), dp(9), dp(11) + dp(2), dp(9) + dp(2));
        panel.addView(PixelUI.text(this, "使用顺序", 11, pal.ink, true, 0.04f));
        gap(panel, 7);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.addView(PixelUI.chip(this, chainFirstStep(), pal.selectBg, pal.border,
                pal.ink, 10, 1.2f));
        View g1 = new View(this);
        row.addView(g1, new LinearLayout.LayoutParams(dp(8), 1));
        row.addView(PixelUI.chip(this, "2 一键提权", pal.paperAlt, pal.border,
                pal.muted, 10, 1.2f));
        View g2 = new View(this);
        row.addView(g2, new LinearLayout.LayoutParams(dp(8), 1));
        row.addView(PixelUI.chip(this, "3 打开管理器", pal.paperAlt, pal.border,
                pal.muted, 10, 1.2f));
        panel.addView(row);
        return panel;
    }

    private View buildFooter() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView note = PixelUI.text(this, "* · 仅限本人设备授权测试", 10, pal.subtle, false, 0.02f);
        row.addView(note, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(logAction("复制日志", new Runnable() {
            @Override public void run() { copyLogs(); }
        }));
        return row;
    }

    /* ---------------- state / logs ---------------- */

    private void applyRunState() {
        if (statusChip == null) return;
        int bg, fg;
        String label, headline;
        if (runState == 0) {
            bg = pal.statusOffBg; fg = pal.statusOffFg; label = "待机"; headline = "准备就绪";
        } else if (runState == 1) {
            bg = pal.warnBg; fg = pal.warnFg; label = "运行中"; headline = "正在提权…";
        } else if (runState == 2) {
            bg = pal.okBg; fg = pal.okFg; label = "已完成"; headline = "提权完成";
        } else if (runState == 4) {
            bg = pal.warnBg; fg = pal.warnFg; label = "未就绪"; headline = "无法开始";
        } else {
            bg = pal.warnBg; fg = pal.warnFg; label = "失败"; headline = "提权失败";
        }
        statusChip.setText(label);
        statusChip.setTextColor(fg);
        statusChip.setBackground(PixelUI.faceBg(bg, pal.border, dpf(1.5f)));
        heroHeadline.setText(headline);
        if (rootBadge != null) rootBadge.setText(runState == 2 ? "已 root · 临时" : "未 root");
        if (runButton != null && runButtonText != null) {
            runButtonText.setText(running ? "运行中…" : "一键提权");
            runButton.setAlpha(running ? 0.55f : 1f);
            runButton.setClickable(!running);
        }
    }

    private String stamp() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }

    private void addLog(final String line) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            ui.post(new Runnable() {
                @Override public void run() { addLog(line); }
            });
            return;
        }
        logs.add("[" + stamp() + "] " + line);
        if (logs.size() > 800) logs.subList(0, logs.size() - 800).clear();
        refreshLogView();
    }

    private void refreshLogView() {
        if (logView == null) return;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < logs.size(); i++) {
            if (i > 0) sb.append('\n');
            sb.append(logs.get(i));
        }
        logView.setText(sb.toString());
        if (logScroll != null) {
            logScroll.post(new Runnable() {
                @Override public void run() { logScroll.fullScroll(View.FOCUS_DOWN); }
            });
        }
    }

    private void copyLogs() {
        StringBuilder sb = new StringBuilder();
        for (String l : logs) sb.append(l).append('\n');
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("ExprStr log", sb.toString()));
            addLog("日志已复制");
        } catch (Throwable t) {
            addLog("复制失败: " + t);
        }
    }

    /* ---------------- dialogs ---------------- */

    private PixelUI.Panel dialogPanel() {
        PixelUI.Panel p = new PixelUI.Panel(this, pal.paper, pal.border, pal.shadow);
        p.shadowOffDp = 3f;
        p.borderDp = 2f;
        p.setPadding(dp(16), dp(14), dp(16) + dp(3), dp(14) + dp(3));
        return p;
    }

    private Dialog baseDialog(View contentView) {
        Dialog d = new Dialog(this);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        FrameLayout wrap = new FrameLayout(this);
        int pad = dp(20);
        wrap.setPadding(pad, pad, pad, pad);
        wrap.addView(contentView);
        d.setContentView(wrap);
        Window w = d.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            w.setLayout((int) (getResources().getDisplayMetrics().widthPixels * 0.88f),
                    ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        return d;
    }

    private void showThemeDialog() {
        final PixelUI.Panel p = dialogPanel();
        p.addView(PixelUI.text(this, "显示模式", 13, pal.ink, true, 0.03f));
        gap(p, 8);
        final String[][] opts = {{"跟随系统", "system"}, {"日间模式", "day"}, {"夜间模式", "night"}};
        final Dialog d = baseDialog(p);
        for (final String[] o : opts) {
            boolean sel = themeMode.equals(o[1]);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(12), dp(11), dp(12), dp(11));
            row.setBackground(PixelUI.faceBg(sel ? pal.selectBg : pal.paperAlt,
                    pal.border, dpf(1.3f)));
            row.addView(PixelUI.text(this, o[0], 13, sel ? pal.ink : pal.muted,
                    sel, 0.02f), lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            if (sel) row.addView(PixelUI.text(this, "v", 13, pal.accent, true, 0f));
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    themeMode = o[1];
                    prefs.edit().putString("theme_mode", themeMode).apply();
                    d.dismiss();
                    buildUi();
                }
            });
            p.addView(row);
            gap(p, 6);
        }
        d.show();
    }

    private void showChainDialog() {
        final PixelUI.Panel p = dialogPanel();
        p.addView(PixelUI.text(this, "选择提权链路", 13, pal.ink, true, 0.03f));
        gap(p, 8);
        final String[][] opts = {
                {CHAIN_DW, "CVE-2026-145930 · DirtyWrap", "推荐：免 Shizuku，可直接点一键提权"},
                {CHAIN_EXPR, "expr_str · tracefs hist", "需要 Shizuku · 速度较快"},
                {CHAIN_97935, "CVE-2026-97935 · tracefs UAF", "需要 Shizuku · 速度较快"},
                {CHAIN_99235, "CVE-2026-99235 · 混合链", "需要 Shizuku · 步骤较多稍慢"},
                {CHAIN_UNNUM, "UNNUM-769c · 合成事件 OOB", "需要 Shizuku · tracefs 合成事件 / uhid"}
        };
        final Dialog d = baseDialog(p);
        for (final String[] o : opts) {
            boolean sel = chainId.equals(o[0]);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(dp(12), dp(9), dp(12), dp(9));
            row.setBackground(PixelUI.faceBg(sel ? pal.selectBg : pal.paperAlt,
                    pal.border, dpf(1.3f)));
            LinearLayout top = new LinearLayout(this);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);
            top.addView(PixelUI.text(this, o[1], 12, pal.ink, sel, 0.01f),
                    lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            if (sel) top.addView(PixelUI.text(this, "v", 12, pal.accent, true, 0f));
            row.addView(top);
            row.addView(PixelUI.text(this, o[2], 10, pal.muted, false, 0f), topMargin(2));
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    chainId = o[0];
                    prefs.edit().putString("chain", chainId).apply();
                    d.dismiss();
                    addLog("[*] 已切换提权链路: " + chainRoute());
                    buildUi();
                }
            });
            p.addView(row);
            gap(p, 6);
        }
        d.show();
    }

    private void showInfoDialog(String title, String message) {
        final PixelUI.Panel p = dialogPanel();
        p.addView(PixelUI.text(this, title, 13, pal.ink, true, 0.03f));
        gap(p, 8);
        TextView msg = PixelUI.text(this, message, 12, pal.ink, false, 0f);
        msg.setLineSpacing(0f, 1.3f);
        p.addView(msg);
        gap(p, 12);
        final Dialog d = baseDialog(p);
        PixelUI.Panel btn = new PixelUI.Panel(this, pal.runBg, pal.border, pal.shadow);
        btn.shadowOffDp = 2f;
        btn.borderDp = 2f;
        btn.setGravity(Gravity.CENTER);
        btn.setClickable(true);
        btn.setPadding(0, dp(1), dp(2), dp(1) + dp(2));
        TextView bt = PixelUI.text(this, "确定", 13, pal.runFg, true, 0.03f);
        bt.setGravity(Gravity.CENTER);
        btn.addView(bt, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        btn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { d.dismiss(); }
        });
        p.addView(btn, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(46)));
        d.show();
    }

    /* ---------------- precheck / failure dialogs ---------------- */

    private void showPrecheckDialog(String title, String message,
                                    final String actionLabel, final Runnable action) {
        final PixelUI.Panel p = dialogPanel();
        p.addView(PixelUI.text(this, title, 17, pal.ink, true, 0f));
        gap(p, 9);
        TextView msg = PixelUI.text(this, message, 12, pal.ink, false, 0f);
        msg.setLineSpacing(0f, 1.32f);
        p.addView(msg);
        gap(p, 14);
        final Dialog d = baseDialog(p);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        if (actionLabel != null && action != null) {
            PixelUI.Panel b1 = successButton("关闭", pal.paper, pal.ink, new Runnable() {
                @Override public void run() { d.dismiss(); }
            });
            row.addView(b1, lp(0, dp(46), 1f));
            View g = new View(this);
            row.addView(g, new LinearLayout.LayoutParams(dp(8), 1));
            PixelUI.Panel b2 = successButton(actionLabel, pal.coral, 0xfffff6e3, new Runnable() {
                @Override public void run() { d.dismiss(); action.run(); }
            });
            row.addView(b2, lp(0, dp(46), 1f));
        } else {
            PixelUI.Panel b1 = successButton("知道了", pal.coral, 0xfffff6e3, new Runnable() {
                @Override public void run() { d.dismiss(); }
            });
            row.addView(b1, lp(0, dp(46), 1f));
        }
        p.addView(row);
        d.show();
    }

    private void showFailureDialog(final String reason) {
        final PixelUI.Panel p = dialogPanel();
        p.addView(PixelUI.text(this, "提权失败", 17, pal.ink, true, 0f));
        gap(p, 9);
        TextView msg = PixelUI.text(this, "原因：" + reason, 12, pal.ink, false, 0f);
        msg.setLineSpacing(0f, 1.32f);
        p.addView(msg);
        gap(p, 8);
        p.addView(PixelUI.text(this, "详细日志已记录，可复制发给作者或点查看日志。",
                11, pal.muted, false, 0f));
        gap(p, 14);
        final Dialog d = baseDialog(p);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        PixelUI.Panel bClose = successButton("关闭", pal.paper, pal.ink, new Runnable() {
            @Override public void run() { d.dismiss(); }
        });
        row.addView(bClose, lp(0, dp(46), 1f));
        View g1 = new View(this);
        row.addView(g1, new LinearLayout.LayoutParams(dp(6), 1));
        PixelUI.Panel bCopy = successButton("复制日志", pal.paperAlt, pal.ink, new Runnable() {
            @Override public void run() { copyLogs(); }
        });
        row.addView(bCopy, lp(0, dp(46), 1f));
        View g2 = new View(this);
        row.addView(g2, new LinearLayout.LayoutParams(dp(6), 1));
        PixelUI.Panel bView = successButton("查看日志", pal.coral, 0xfffff6e3, new Runnable() {
            @Override public void run() { d.dismiss(); scrollToLog(); }
        });
        row.addView(bView, lp(0, dp(46), 1f));
        p.addView(row);
        d.show();
    }

    private void scrollToLog() {
        if (pageScroll == null || logPanelView == null) return;
        pageScroll.post(new Runnable() {
            @Override public void run() {
                pageScroll.smoothScrollTo(0, Math.max(0, logPanelView.getTop() - dp(8)));
            }
        });
    }

    private void showFullLogDialog() {
        final PixelUI.Panel p = dialogPanel();
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.addView(PixelUI.text(this, "运行日志", 13, pal.ink, true, 0.03f),
                lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        final Dialog d = baseDialog(p);
        header.addView(logAction("清空", new Runnable() {
            @Override public void run() { logs.clear(); refreshLogView(); d.dismiss(); }
        }));
        header.addView(logAction("复制日志", new Runnable() {
            @Override public void run() { copyLogs(); }
        }));
        header.addView(logAction("关闭", new Runnable() {
            @Override public void run() { d.dismiss(); }
        }));
        p.addView(header);
        gap(p, 8);
        PixelUI.Panel box = new PixelUI.Panel(this, pal.logInner, pal.border, pal.shadow);
        box.shadowOffDp = 2f;
        box.borderDp = 1.5f;
        box.setPadding(dp(8), dp(6), dp(8) + dp(2), dp(6) + dp(2));
        ScrollView sv = new ScrollView(this);
        sv.setVerticalScrollBarEnabled(false);
        TextView tv = PixelUI.text(this, logView != null ? logView.getText().toString() : "",
                11, pal.log, false, 0f);
        tv.setLineSpacing(0f, 1.22f);
        tv.setTextIsSelectable(true);
        sv.addView(tv, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        int h = (int) (getResources().getDisplayMetrics().heightPixels * 0.58f);
        box.addView(sv, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, h));
        p.addView(box);
        d.show();
    }

    /* ---------------- stats ---------------- */

    private void startStats() {
        statsTick = new Runnable() {
            @Override public void run() {
                updateStats();
                ui.postDelayed(this, 1000);
            }
        };
        ui.post(statsTick);
    }

    private void updateStats() {
        if (running && heroHeadline != null && runStartMs > 0) {
            long sec = Math.max(0, (System.currentTimeMillis() - runStartMs) / 1000);
            heroHeadline.setText("提权中 · 已用 " + sec + " 秒");
        }
        float t = readTemp();
        if (tempValue != null) {
            tempValue.setText(t > 0 ? String.format(Locale.US, "%.1f", t) : "--");
        }
        double sun = readSunreclaimMb();
        if (kernValue != null) {
            kernValue.setText(sun >= 0 ? String.format(Locale.US, "%.1f", sun) : "--");
        }
    }

    private float readTemp() {
        try {
            File dir = new File("/sys/class/thermal");
            File[] files = dir.listFiles();
            if (files != null) {
                for (File f : files) {
                    if (!f.getName().startsWith("thermal_zone")) continue;
                    File tf = new File(f, "temp");
                    if (!tf.canRead()) continue;
                    String s = readSmallFile(tf);
                    if (s == null) continue;
                    try {
                        int v = Integer.parseInt(s.trim());
                        if (v > 0 && v < 200000) return v / 1000f;
                    } catch (NumberFormatException ignored) {}
                }
            }
        } catch (Throwable ignored) {}
        return -1f;
    }

    private double readSunreclaimMb() {
        try {
            File f = new File("/proc/meminfo");
            BufferedReader r = new BufferedReader(new InputStreamReader(
                    new FileInputStream(f), StandardCharsets.UTF_8));
            try {
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.startsWith("SUnreclaim:")) {
                        String[] parts = line.trim().split("\\s+");
                        if (parts.length >= 2) {
                            return Long.parseLong(parts[1]) / 1024.0;
                        }
                    }
                }
            } finally {
                r.close();
            }
        } catch (Throwable ignored) {}
        return -1;
    }

    private static String readSmallFile(File f) {
        FileInputStream in = null;
        try {
            in = new FileInputStream(f);
            byte[] b = new byte[64];
            int n = in.read(b);
            if (n <= 0) return null;
            return new String(b, 0, n, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return null;
        } finally {
            if (in != null) try { in.close(); } catch (IOException ignored) {}
        }
    }

    /* ---------------- chain runner ---------------- */

    /* ---------------- Shizuku helpers ---------------- */

    private boolean shizukuAlive() {
        try { return Shizuku.pingBinder(); } catch (Throwable t) { return false; }
    }

    private boolean shizukuGranted() {
        try {
            return shizukuAlive()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private int shizukuVersion() {
        try { return Shizuku.getVersion(); } catch (Throwable t) { return -1; }
    }

    private void requestShizuku() {
        try {
            if (!shizukuAlive()) {
                addLog("[shizuku] 未连接，请先启动 Shizuku");
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                addLog("[shizuku] 已授权");
                return;
            }
            addLog("[shizuku] 请求权限…");
            Shizuku.requestPermission(1001);
        } catch (Throwable t) {
            addLog("[shizuku] 调用失败: " + t);
        }
    }

    private Process newShizukuProcess(String[] cmd) throws Exception {
        Method m = Shizuku.class.getDeclaredMethod("newProcess",
                String[].class, String[].class, String.class);
        m.setAccessible(true);
        Object r = m.invoke(null, cmd, null, null);
        if (r == null) throw new IOException("Shizuku.newProcess returned null");
        return (Process) r;
    }

    /* ---------------- environment check ---------------- */

    private void envCheck() {
        String rel = System.getProperty("os.version");
        addLog("环境检查:");
        addLog("  chain: " + chainRoute());
        addLog("  device: " + Build.MANUFACTURER + " " + Build.MODEL);
        addLog("  kernel: " + rel);
        addLog("  android: " + Build.VERSION.RELEASE + " (SDK " + Build.VERSION.SDK_INT + ")");
        addLog("  f171 match: " + (rel != null && rel.contains("gf171")));
        addLog("  root 状态: " + ((rootLikelyLoaded() || rootRecordedThisBoot())
                ? "本 boot 已加载过 KernelSU（需重启）"
                : "未记录到本应用提权（如已用其他工具 root 过，请先重启）"));
        final boolean alive = shizukuAlive();
        final boolean needSz = chainNeedsShizuku();
        addLog("  Shizuku: " + (needSz
                ? (alive ? "已连接 (API " + shizukuVersion() + ")" : "未连接，请先启动 Shizuku")
                : (alive ? "已连接（本链路不需要）" : "未使用（DirtyWrap 免 Shizuku）")));
        if (CHAIN_DW.equals(chainId)) {
            String nativeDir = getApplicationInfo().nativeLibraryDir;
            addLog("  libdw_f171: " + new File(nativeDir, "libdw_f171.so").exists());
            addLog("  librs: " + new File(nativeDir, "librs.so").exists());
            addLog("  ksu332_noforce.ko: " + assetPresent("route_dw/ksu332_noforce.ko"));
            addLog("  ksud332: " + assetPresent("route/bundle/ksud"));
            return;
        }
        if (CHAIN_UNNUM.equals(chainId)) {
            addLog("  fast769c_f171: " + assetPresent("route_unnum/fast769c_f171"));
        }
        if (!alive) return;
        final boolean granted = shizukuGranted();
        addLog("  Shizuku 授权: " + (granted ? "已授权" : "未授权（点一键提权可申请）"));
        if (!granted) return;
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    String cmd = "echo \"  uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null)\"; "
                            + "echo \"  perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid 2>&1)\"; "
                            + "[ -w /sys/kernel/tracing/events/kmem/rss_stat/trigger ] && echo '  tracefs trigger: 可写' || echo '  tracefs trigger: 不可写'; "
                            + "[ -e /sys/kernel/tracing/events/sched/sched_blocked_reason/enable ] && echo '  sched_blocked_reason: 存在' || echo '  sched_blocked_reason: 缺失'; "
                            + (CHAIN_UNNUM.equals(chainId)
                                ? "[ -r /dev/uhid ] && echo '  uhid: 可读' || echo '  uhid: 不可读'; "
                                  + "[ -r /sys/kernel/tracing/per_cpu/cpu6/trace_pipe_raw ] && echo '  trace_pipe_raw: 可读' || echo '  trace_pipe_raw: 不可读'; "
                                : "")
                            + "if [ -e /sys/module/kernelsu ] || grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo '  kernelsu: 已加载（需重启后再测）'; else echo '  kernelsu: 未加载（干净 boot）'; fi";
                    Process p = newShizukuProcess(new String[]{"sh", "-c", cmd});
                    BufferedReader r = new BufferedReader(
                            new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
                    try {
                        String line;
                        while ((line = r.readLine()) != null) addLog(line);
                    } finally {
                        r.close();
                    }
                    p.waitFor();
                } catch (Throwable t) {
                    addLog("  [!] " + t);
                }
            }
        }, "exprstr-env").start();
    }

    private static boolean rootLikelyLoaded() {
        return new File("/system/bin/su").exists() || new File("/system/bin/ksud").exists();
    }

    private String bootId() {
        String id = readSmallFile(new File("/proc/sys/kernel/random/boot_id"));
        return id == null ? "" : id.trim();
    }

    private boolean rootRecordedThisBoot() {
        String bid = bootId();
        return !bid.isEmpty() && bid.equals(prefs.getString("root_boot_id", ""));
    }

    private boolean assetPresent(String name) {
        try {
            InputStream in = getAssets().open(name);
            in.close();
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /* ---------------- chain runners ---------------- */

    private void startRun() {
        if (running) return;
        String rel = System.getProperty("os.version");
        if (rel == null || !rel.contains("gf171")) {
            addLog("[!] 当前内核不是 f171（" + rel + "），本工具仅适配 HONOR PTP-AN70 f171");
            runState = 4;
            applyRunState();
            showPrecheckDialog("无法开始",
                    "当前内核不是 f171。\n\n本工具只适配 HONOR PTP-AN70 f171。\n\n当前内核：" + rel,
                    null, null);
            return;
        }
        if (rootRecordedThisBoot()) {
            addLog("[!] 本 boot 已由本应用完成过提权，请重启手机后再试");
            runState = 4;
            applyRunState();
            showPrecheckDialog("需要先重启",
                    "本次开机已经由本应用提权过，KernelSU 不能在同一个开机里加载两次。\n\n请重启手机后再试。",
                    null, null);
            return;
        }
        if (chainNeedsShizuku()) {
            if (!shizukuAlive()) {
                addLog("[!] Shizuku 未连接：请先在 Shizuku 中启动服务（无线调试 / ADB）");
                runState = 4;
                applyRunState();
                showPrecheckDialog("需要先启动 Shizuku",
                        "当前链路需要 Shizuku 服务。\n\n请先打开 Shizuku 并启动服务（无线调试 / ADB），再回来点「一键提权」。",
                        "打开 Shizuku", new Runnable() {
                            @Override public void run() { openShizuku(); }
                        });
                return;
            }
            if (!shizukuGranted()) {
                addLog("[*] 需要 Shizuku 授权，正在请求…");
                pendingRun = true;
                requestShizuku();
                return;
            }
        }
        failReason = "";
        final String chain = chainId;
        running = true;
        runState = 1;
        runStartMs = System.currentTimeMillis();
        applyRunState();
        addLog("========== 开始一键提权（" + routeFor(chain) + "） ==========");
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        Thread t = new Thread(new Runnable() {
            @Override public void run() { runChain(chain); }
        }, "exprstr-run");
        t.start();
    }

    private File stageDir() {
        File ext = getExternalFilesDir("stage");
        return (ext != null) ? ext : new File(getFilesDir(), "stage");
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) for (File k : kids) deleteRecursive(k);
        }
        f.delete();
    }

    private void copyAsset(String name, File dst) throws IOException {
        File parent = dst.getParentFile();
        if (parent != null) parent.mkdirs();
        InputStream in = getAssets().open(name);
        try {
            OutputStream out = new FileOutputStream(dst);
            try {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            } finally {
                out.close();
            }
        } finally {
            in.close();
        }
    }

    private static void writeSmallFile(File f, String text) throws IOException {
        File parent = f.getParentFile();
        if (parent != null) parent.mkdirs();
        OutputStream out = new FileOutputStream(f);
        try {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } finally {
            out.close();
        }
    }

    private static void copyFileIfChanged(File src, File dst, int mode) throws Exception {
        if (!dst.exists() || dst.length() != src.length()
                || dst.lastModified() != src.lastModified()) {
            FileInputStream in = new FileInputStream(src);
            try {
                OutputStream out = new FileOutputStream(dst);
                try {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                } finally {
                    out.close();
                }
            } finally {
                in.close();
            }
            Os.chmod(dst.getAbsolutePath(), mode);
            dst.setLastModified(src.lastModified());
        } else {
            Os.chmod(dst.getAbsolutePath(), mode);
        }
    }

    private void extractGroup(File stage, String want, String markerName, File dir,
                              String[] assetFiles, String[] relPaths) throws IOException {
        File marker = new File(stage, markerName);
        boolean need = !dir.isDirectory() || !marker.exists();
        if (!need) {
            String got = readSmallFile(marker);
            need = got == null || !want.equals(got.trim());
        }
        if (!need) {
            for (String rel : relPaths) {
                if (!new File(dir, rel).exists()) { need = true; break; }
            }
        }
        if (need) {
            addLog("  解压内置资产: " + dir.getName() + "…");
            deleteRecursive(dir);
            if (!dir.mkdirs()) throw new IOException("mkdir " + dir);
            for (int i = 0; i < assetFiles.length; i++) {
                copyAsset(assetFiles[i], new File(dir, relPaths[i]));
            }
            writeSmallFile(marker, want);
        }
    }

    private File extractAssets(String chain) throws IOException {
        File stage = stageDir();
        if (!stage.exists() && !stage.mkdirs()) throw new IOException("mkdir " + stage);
        long apkVer = -1;
        try {
            apkVer = getPackageManager().getPackageInfo(getPackageName(), 0).lastUpdateTime;
        } catch (Throwable ignored) {}
        String want = apkVer + ":" + Build.VERSION.SDK_INT;
        if (CHAIN_EXPR.equals(chain) || CHAIN_97935.equals(chain)
                || CHAIN_UNNUM.equals(chain)) {
            extractGroup(stage, want, ".ver_bundle", new File(stage, "bundle"),
                    new String[]{"route/bundle/manager.ko", "route/bundle/meta",
                            "route/bundle/syms.txt", "route/bundle/kopatch",
                            "route/bundle/ksuhook.ko", "route/bundle/ksud"},
                    new String[]{"manager.ko", "meta", "syms.txt", "kopatch",
                            "ksuhook.ko", "ksud"});
        }
        if (CHAIN_EXPR.equals(chain)) {
            extractGroup(stage, want, ".ver_expr", new File(stage, "exprstr"),
                    new String[]{"route/expr_opt"}, new String[]{"expr_opt"});
        } else if (CHAIN_97935.equals(chain)) {
            extractGroup(stage, want, ".ver_97935", new File(stage, "c97935"),
                    new String[]{"route_97935/cve97935", "route_97935/kc_tee_guard-f171.ko"},
                    new String[]{"cve97935", "kc_tee_guard-f171.ko"});
        } else if (CHAIN_99235.equals(chain)) {
            String[] names = {"cve99235", "ko_patch", "ksud", "forker", "grab-slide.sh",
                    "base-kernelsu.ko", "syms-kernelsu.txt", "99235-f171.profile",
                    "ksuhook.ko", "NOTICE.txt"};
            String[] assets = new String[names.length];
            for (int i = 0; i < names.length; i++) assets[i] = "route_99235/" + names[i];
            extractGroup(stage, want, ".ver_99235", new File(stage, "c99235"), assets, names);
        } else if (CHAIN_UNNUM.equals(chain)) {
            extractGroup(stage, want, ".ver_unnum", new File(stage, "unnum"),
                    new String[]{"route_unnum/fast769c_f171", "route_unnum/syms_min.txt"},
                    new String[]{"fast769c_f171", "syms_min.txt"});
        }
        return stage;
    }

    private String buildScriptExpr(String stagePath) {
        String S = (stagePath + "/exprstr").replace("'", "'\\''");
        String B = (stagePath + "/bundle").replace("'", "'\\''");
        StringBuilder sb = new StringBuilder();
        sb.append("exec 2>&1\n");
        sb.append("set +e\n");
        sb.append("S='").append(S).append("'\n");
        sb.append("B='").append(B).append("'\n");
        sb.append("D=/data/local/tmp/exprf171\n");
        sb.append("echo \"[*] shell: uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null)\"\n");
        sb.append("if [ -e /sys/module/kernelsu ] || grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo '[!] 本 boot 已加载过 KernelSU 模块，请重启手机后再试'; echo EXPRSTR_RC=9; exit 9; fi\n");
        sb.append("rm -rf \"$D\" 2>/dev/null; mkdir -p \"$D/bundle\" \"$D/out\" || exit 1\n");
        sb.append("cp -f \"$S/expr_opt\" \"$D/expr_opt\" || { echo '[!] 拷贝 expr_opt 失败'; exit 1; }\n");
        sb.append("cp -f \"$B/\"* \"$D/bundle/\" || { echo '[!] 拷贝 bundle 失败'; exit 1; }\n");
        sb.append("chmod 755 \"$D/expr_opt\" \"$D/bundle/kopatch\" \"$D/bundle/ksud\"\n");
        sb.append("chmod 644 \"$D/bundle/manager.ko\" \"$D/bundle/meta\" \"$D/bundle/syms.txt\" \"$D/bundle/ksuhook.ko\"\n");
        sb.append("cd \"$D\" || exit 1\n");
        sb.append("./expr_opt --enfroute --bundle \"$D/bundle\" --out \"$D/out\" --xko-params allow_shell=1\n");
        sb.append("RC=$?\n");
        sb.append("echo \"EXPRSTR_RC=$RC\"\n");
        sb.append("i=0; while [ ! -f \"$D/out/.launched\" ] && [ $i -lt 400 ]; do sleep 0.005; i=$((i+1)); done\n");
        sb.append("if [ -f \"$D/out/fd.out\" ]; then echo \"KFD: $(cat \"$D/out/fd.out\")\"; else echo 'KFD: no fd.out'; fi\n");
        appendSuCheck(sb);
        sb.append("grep -E '^(kernelsu|ksuhook) ' /proc/modules 2>/dev/null | sed 's/^/MOD: /'\n");
        sb.append("exit $RC\n");
        return sb.toString();
    }

    private String buildScriptUnnum(String stagePath) {
        String S = (stagePath + "/unnum").replace("'", "'\\''");
        String B = (stagePath + "/bundle").replace("'", "'\\''");
        StringBuilder sb = new StringBuilder();
        sb.append("exec 2>&1\n");
        sb.append("set +e\n");
        sb.append("S='").append(S).append("'\n");
        sb.append("B='").append(B).append("'\n");
        sb.append("D=/data/local/tmp/unnumf171\n");
        sb.append("echo \"[*] shell: uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null)\"\n");
        sb.append("if [ -e /sys/module/kernelsu ] || grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo '[!] 本 boot 已加载过 KernelSU 模块，请重启手机后再试'; echo EXPRSTR_RC=9; exit 9; fi\n");
        sb.append("rm -rf \"$D\" 2>/dev/null; mkdir -p \"$D/bundle\" || exit 1\n");
        sb.append("cp -f \"$S/fast769c_f171\" \"$D/fast769c_f171\" || { echo '[!] 拷贝 fast769c_f171 失败'; exit 1; }\n");
        sb.append("cp -f \"$B/\"* \"$D/bundle/\" || { echo '[!] 拷贝 bundle 失败'; exit 1; }\n");
        sb.append("cp -f \"$S/syms_min.txt\" \"$D/bundle/syms_min.txt\" || { echo '[!] 拷贝 syms_min 失败'; exit 1; }\n");
        sb.append("chmod 755 \"$D\" \"$D/fast769c_f171\" \"$D/bundle/kopatch\" \"$D/bundle/ksud\"\n");
        sb.append("chmod 644 \"$D/bundle/manager.ko\" \"$D/bundle/meta\" \"$D/bundle/syms.txt\" \"$D/bundle/syms_min.txt\" \"$D/bundle/ksuhook.ko\"\n");
        sb.append("cd \"$D\" || exit 1\n");
        sb.append("UNNUM_BUNDLE=\"$D/bundle\" ./fast769c_f171\n");
        sb.append("RC=$?\n");
        sb.append("echo \"EXPRSTR_RC=$RC\"\n");
        appendSuCheck(sb);
        sb.append("grep -E '^(kernelsu|ksuhook) ' /proc/modules 2>/dev/null | sed 's/^/MOD: /'\n");
        sb.append("exit $RC\n");
        return sb.toString();
    }

    private void appendSuCheck(StringBuilder sb) {
        sb.append("ok=0; i=0; O=''\n");
        sb.append("while [ $i -lt 60 ]; do\n");
        sb.append("  O=$(/system/bin/timeout 3 /system/bin/su -c 'id; cat /sys/fs/selinux/enforce' 2>&1)\n");
        sb.append("  case \"$O\" in *'uid=0'*) echo \"SU_CHECK OK: $(printf '%s' \"$O\" | tr '\\n' ' ')\"; ok=1; break;; esac\n");
        sb.append("  sleep 0.05; i=$((i+1))\n");
        sb.append("done\n");
        sb.append("if [ $ok -ne 1 ]; then echo \"SU_CHECK FAILED: $(printf '%s' \"$O\" | tr '\\n' ' ')\"; fi\n");
    }

    private String buildScript97935(String stagePath) {
        String S = (stagePath + "/c97935").replace("'", "'\\''");
        String B = (stagePath + "/bundle").replace("'", "'\\''");
        StringBuilder sb = new StringBuilder();
        sb.append("exec 2>&1\n");
        sb.append("set +e\n");
        sb.append("S='").append(S).append("'\n");
        sb.append("B='").append(B).append("'\n");
        sb.append("D=/data/local/tmp/cve97935\n");
        sb.append("echo \"[*] shell: uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null)\"\n");
        sb.append("if [ -e /sys/module/kernelsu ] || grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo '[!] 本 boot 已加载过 KernelSU 模块，请重启手机后再试'; echo EXPRSTR_RC=9; exit 9; fi\n");
        sb.append("rm -rf \"$D\" 2>/dev/null; mkdir -p \"$D/bundle\" \"$D/out\" || exit 1\n");
        sb.append("cp -f \"$S/cve97935\" \"$D/cve97935\" || exit 1\n");
        sb.append("cp -f \"$S/kc_tee_guard-f171.ko\" \"$D/kc_tee_guard-f171.ko\" || exit 1\n");
        sb.append("cp -f \"$B/\"* \"$D/bundle/\" || exit 1\n");
        sb.append("chmod 755 \"$D/cve97935\" \"$D/bundle/kopatch\" \"$D/bundle/ksud\"\n");
        sb.append("chmod 644 \"$D/kc_tee_guard-f171.ko\" \"$D/bundle/manager.ko\" \"$D/bundle/meta\" \"$D/bundle/syms.txt\" \"$D/bundle/ksuhook.ko\"\n");
        sb.append("cd \"$D\" || exit 1\n");
        sb.append("CVE97935_ENFORCING=1 CVE97935_CPU_A=6 CVE97935_CPU_B=2 CVE97935_KSU_PARAM=allow_shell=1 CVE97935_TEE_KO=\"$D/kc_tee_guard-f171.ko\" ./cve97935 --bundle \"$D/bundle\" --out \"$D/out\"\n");
        sb.append("RC=$?\n");
        sb.append("echo \"EXPRSTR_RC=$RC\"\n");
        appendSuCheck(sb);
        sb.append("grep -E '^(kernelsu|ksuhook|kc_tee_guard) ' /proc/modules 2>/dev/null | sed 's/^/MOD: /'\n");
        sb.append("exit $RC\n");
        return sb.toString();
    }

    private String buildScript99235Capture(String stagePath) {
        String S = (stagePath + "/c99235").replace("'", "'\\''");
        StringBuilder sb = new StringBuilder();
        sb.append("exec 2>&1\n");
        sb.append("set +e\n");
        sb.append("S='").append(S).append("'\n");
        sb.append("D=/data/local/tmp/f171slide\n");
        sb.append("echo \"[*] shell: uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null)\"\n");
        sb.append("if [ -e /sys/module/kernelsu ] || grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo '[!] 本 boot 已加载过 KernelSU 模块，请重启手机后再试'; echo EXPRSTR_RC=9; exit 9; fi\n");
        sb.append("rm -rf \"$D\" 2>/dev/null; mkdir -p \"$D/slide\" || exit 1\n");
        sb.append("cp -f \"$S/\"* \"$D/\" || { echo '[!] 拷贝 99235 资产失败'; exit 1; }\n");
        sb.append("chmod 755 \"$D/cve99235\" \"$D/ko_patch\" \"$D/ksud\" \"$D/forker\"\n");
        sb.append("chmod 644 \"$D/base-kernelsu.ko\" \"$D/syms-kernelsu.txt\" \"$D/99235-f171.profile\" \"$D/grab-slide.sh\" \"$D/ksuhook.ko\" \"$D/NOTICE.txt\"\n");
        sb.append("chmod 755 \"$D\" \"$D/slide\"\n");
        sb.append("cd \"$D\" || exit 1\n");
        sb.append("FORKER=\"$D/forker\" sh \"$D/grab-slide.sh\" \"$D/slide\"\n");
        sb.append("RC=$?\n");
        sb.append("echo \"SLIDE_CAPTURE_RC=$RC\"\n");
        sb.append("chmod -R a+rX \"$D/slide\" 2>/dev/null\n");
        sb.append("ls -l \"$D/slide\"\n");
        sb.append("exit $RC\n");
        return sb.toString();
    }

    private String buildScript99235Run(String stagePath, String slideHex) {
        String S = (stagePath + "/c99235").replace("'", "'\\''");
        String REL = "6.6.118-android15-8-gf17133276a57-abogki518694926-4k";
        StringBuilder sb = new StringBuilder();
        sb.append("exec 2>&1\n");
        sb.append("set +e\n");
        sb.append("S='").append(S).append("'\n");
        sb.append("D=/data/local/tmp/f171slide\n");
        sb.append("SLIDE='").append(slideHex).append("'\n");
        sb.append("echo \"[*] shell: uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null) slide=$SLIDE\"\n");
        sb.append("if [ -e /sys/module/kernelsu ] || grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo '[!] 本 boot 已加载过 KernelSU 模块，请重启手机后再试'; echo EXPRSTR_RC=9; exit 9; fi\n");
        sb.append("cd \"$D\" || exit 1\n");
        sb.append("./ko_patch \"$D/base-kernelsu.ko\" \"$D/ksu-f171-patched.ko\" \"$D/syms-kernelsu.txt\" \"$SLIDE\" \"").append(REL).append("\" > \"$D/patch.log\" 2>&1\n");
        sb.append("PATCH_RC=$?\n");
        sb.append("cat \"$D/patch.log\"\n");
        sb.append("echo \"PATCH_RC=$PATCH_RC\"\n");
        sb.append("if [ -f \"$D/ksu-f171-patched.ko\" ]; then echo \"PATCHED_SIZE=$(wc -c < \"$D/ksu-f171-patched.ko\")\"; fi\n");
        sb.append("if [ $PATCH_RC -ne 0 ] || ! grep -q 'MISSING=0' \"$D/patch.log\"; then echo '[!] ko_patch 失败'; echo EXPRSTR_RC=1; exit 1; fi\n");
        sb.append("export CVE99235_PROFILE=\"$D/99235-f171.profile\" CVE99235_RELEASE=\"").append(REL).append("\"\n");
        sb.append("echo '== stage0 =='\n");
        sb.append("CVE99235_MODE=stage0 \"$D/cve99235\" \"$SLIDE\"\n");
        sb.append("RC0=$?\n");
        sb.append("echo \"STAGE0_RC=$RC0\"\n");
        sb.append("if [ $RC0 -ne 0 ]; then echo EXPRSTR_RC=$RC0; exit $RC0; fi\n");
        sb.append("echo '== stage1 =='\n");
        sb.append("CVE99235_MODE=stage1 \"$D/cve99235\" \"$SLIDE\"\n");
        sb.append("RC1=$?\n");
        sb.append("echo \"STAGE1_RC=$RC1\"\n");
        sb.append("case \"$RC1\" in 0) ;; *) echo EXPRSTR_RC=$RC1; exit $RC1;; esac\n");
        sb.append("echo '== stage3b =='\n");
        sb.append("CVE99235_MODE=stage3b CVE99235_LOADER=ksud CVE99235_KO=\"$D/ksu-f171-patched.ko\" CVE99235_KSUD=\"$D/ksud\" CVE99235_COMPANION=\"$D/ksuhook.ko\" CVE99235_PKG=me.weishu.kernelsu CVE99235_KSU_STAGE=1 \"$D/cve99235\" \"$SLIDE\"\n");
        sb.append("RC3=$?\n");
        sb.append("echo \"STAGE3B_RC=$RC3\"\n");
        appendSuCheck(sb);
        sb.append("grep -E '^(kernelsu|ksuhook) ' /proc/modules 2>/dev/null | sed 's/^/MOD: /'\n");
        sb.append("echo \"EXPRSTR_RC=$RC3\"\n");
        sb.append("exit $RC3\n");
        return sb.toString();
    }

    private static final class ScriptResult {
        int exit = -1;
        final StringBuilder out = new StringBuilder();
    }

    private ScriptResult runShizukuScript(String script) throws Exception {
        Process p = newShizukuProcess(new String[]{"sh", "-c", script});
        ScriptResult res = new ScriptResult();
        BufferedReader r = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = r.readLine()) != null) {
                res.out.append(line).append('\n');
                addLog(line);
            }
        } finally {
            r.close();
        }
        res.exit = p.waitFor();
        addLog("脚本退出码: " + res.exit);
        return res;
    }

    private boolean runDirtyWrap() throws Exception {
        addLog("[*] 链路：CVE-2026-145930 DirtyWrap（免 Shizuku）");
        if (rootLikelyLoaded() || rootRecordedThisBoot()) {
            addLog("[!] 当前 boot 已加载过 KernelSU（本应用已 root 或检测到 su）；请重启手机后再试");
            failReason = "当前开机已经加载过 KernelSU，请先重启手机再试。";
            return false;
        }
        File stage = getFilesDir();
        String nativeDir = getApplicationInfo().nativeLibraryDir;
        File driver = new File(nativeDir, "libdw_f171.so");
        File rsSrc = new File(nativeDir, "librs.so");
        if (!driver.exists() || !rsSrc.exists()) {
            addLog("[!] 缺少 DirtyWrap native 资产: " + nativeDir);
            failReason = "内置驱动文件缺失，APK 可能安装不完整，请重新安装。";
            return false;
        }
        addLog("[*] 准备内置资产…");
        copyFileIfChanged(rsSrc, new File(stage, "rs"), 0755);
        File koDst = new File(stage, "ksu332_noforce.ko");
        File ksudDst = new File(stage, "ksud332");
        long apkVer = -1;
        try {
            apkVer = getPackageManager().getPackageInfo(getPackageName(), 0).lastUpdateTime;
        } catch (Throwable ignored) {}
        String want = apkVer + ":" + Build.VERSION.SDK_INT;
        File marker = new File(stage, ".dw_ver");
        boolean need = !koDst.exists() || !ksudDst.exists() || !marker.exists();
        if (!need) {
            String got = readSmallFile(marker);
            need = got == null || !want.equals(got.trim());
        }
        if (need) {
            addLog("  解压 DirtyWrap 资产…");
            copyAsset("route_dw/ksu332_noforce.ko", koDst);
            copyAsset("route/bundle/ksud", ksudDst);
            writeSmallFile(marker, want);
        }
        Os.chmod(koDst.getAbsolutePath(), 0644);
        Os.chmod(ksudDst.getAbsolutePath(), 0755);
        addLog("[*] 启动驱动: " + driver.getAbsolutePath());
        ProcessBuilder pb = new ProcessBuilder(driver.getAbsolutePath(), stage.getAbsolutePath());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        BufferedReader r = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = r.readLine()) != null) addLog(line);
        } finally {
            r.close();
        }
        int code = p.waitFor();
        addLog("驱动退出码: " + code);
        if (code != 0) {
            failReason = "驱动返回错误（exit=" + code + "）。常见原因：本次开机已经 root 过，或系统状态不符；请重启手机后再试，详细原因见日志。";
        }
        return code == 0;
    }

    private boolean runChainFor(String chain) {
        failReason = "";
        try {
            if (CHAIN_DW.equals(chain)) return runDirtyWrap();
            File stage = extractAssets(chain);
            addLog("[*] stage: " + stage.getAbsolutePath());
            if (CHAIN_EXPR.equals(chain)) {
                ScriptResult r = runShizukuScript(buildScriptExpr(stage.getAbsolutePath()));
                boolean su = r.out.indexOf("SU_CHECK OK") >= 0;
                boolean ok = r.exit == 0 && su;
                if (r.exit == 9) addLog("[!] 本 boot 已加载过 KernelSU，请重启后再试");
                if (!su) addLog("[!] su 验证未通过");
                if (!ok) {
                    if (r.exit == 9 || r.out.indexOf("已加载过 KernelSU") >= 0) {
                        failReason = "本次开机已经加载过 KernelSU，请先重启手机再试。";
                    } else if (!su) {
                        failReason = "su 验证没通过。可能本次开机已经 root 过，或链路没有完成；请重启后再试，详细原因见日志。";
                    } else {
                        failReason = "引擎返回错误（exit=" + r.exit + "），请重启后再试并查看日志。";
                    }
                }
                return ok;
            }
            if (CHAIN_97935.equals(chain)) {
                ScriptResult r = runShizukuScript(buildScript97935(stage.getAbsolutePath()));
                boolean su = r.out.indexOf("SU_CHECK OK") >= 0;
                boolean root = r.out.indexOf("CVE97935_RESULT result=ROOT") >= 0;
                boolean ok = r.exit == 0 && su && root;
                if (r.exit == 9) addLog("[!] 本 boot 已加载过 KernelSU，请重启后再试");
                if (!root) addLog("[!] 引擎未输出 CVE97935_RESULT result=ROOT");
                if (!su) addLog("[!] su 验证未通过");
                if (!ok) {
                    if (r.exit == 9 || r.out.indexOf("已加载过 KernelSU") >= 0) {
                        failReason = "本次开机已经加载过 KernelSU，请先重启手机再试。";
                    } else if (!root) {
                        failReason = "97935 链路没有成功完成，请重启手机后再试，详细原因见日志。";
                    } else if (!su) {
                        failReason = "su 验证没通过，请重启手机后再试，详细原因见日志。";
                    } else {
                        failReason = "引擎返回错误（exit=" + r.exit + "），请重启后再试并查看日志。";
                    }
                }
                return ok;
            }
            if (CHAIN_99235.equals(chain)) {
                addLog("[*] 99235 阶段 1/2：采集 sched_blocked_reason…");
                ScriptResult r1 = runShizukuScript(buildScript99235Capture(stage.getAbsolutePath()));
                if (r1.exit == 9) {
                    addLog("[!] 本 boot 已加载过 KernelSU，请重启后再试");
                    failReason = "本次开机已经加载过 KernelSU，请先重启手机再试。";
                    return false;
                }
                if (r1.exit != 0) {
                    addLog("[!] slide 采集失败 exit=" + r1.exit);
                    failReason = "采集 KASLR slide 失败（可能是 tracefs 不可写或系统状态不符），请重启手机后再试。";
                    return false;
                }
                SlideSolver.Result sr = SlideSolver.solve(new File("/data/local/tmp/f171slide/slide"));
                addLog(sr.detail);
                if (sr.slide == null) {
                    addLog("[!] slide 求解失败");
                    failReason = "KASLR slide 求解失败，请重启手机后再试。";
                    return false;
                }
                final String slideHex = "0x" + Long.toHexString(sr.slide);
                addLog("[*] 99235 阶段 2/2：打补丁并执行多阶段…");
                ScriptResult r2 = runShizukuScript(
                        buildScript99235Run(stage.getAbsolutePath(), slideHex));
                boolean su = r2.out.indexOf("SU_CHECK OK") >= 0;
                boolean st0 = r2.out.indexOf("STAGE0=PASS") >= 0;
                boolean st1 = r2.out.indexOf("STAGE1=PASS") >= 0;
                boolean st3 = r2.out.indexOf("STAGE3B=PASS") >= 0;
                if (!st0) addLog("[!] STAGE0 未通过");
                if (!st1) addLog("[!] STAGE1 未通过");
                if (!st3) addLog("[!] STAGE3B 未通过");
                if (!su) addLog("[!] su 验证未通过（KernelSU 已加载时可在管理器中查看）");
                boolean ok = r2.exit == 0 && st0 && st1 && st3;
                if (!ok) {
                    if (r2.exit == 9 || r2.out.indexOf("已加载过 KernelSU") >= 0) {
                        failReason = "本次开机已经加载过 KernelSU，请先重启手机再试。";
                    } else {
                        StringBuilder sb = new StringBuilder();
                        if (!st0) sb.append("阶段0 ");
                        if (!st1) sb.append("阶段1 ");
                        if (!st3) sb.append("阶段3b ");
                        if (sb.length() == 0) sb.append("exit=" + r2.exit + " ");
                        failReason = "99235 多阶段未通过（" + sb.toString().trim() + "），请重启手机后再试，详细原因见日志。";
                    }
                }
                return ok;
            }
            if (CHAIN_UNNUM.equals(chain)) {
                ScriptResult r = runShizukuScript(buildScriptUnnum(stage.getAbsolutePath()));
                boolean su = r.out.indexOf("SU_CHECK OK") >= 0;
                boolean done = r.out.indexOf("RESULT fail_count=0") >= 0;
                boolean ok = r.exit == 0 && su && done;
                if (r.exit == 9) addLog("[!] 本 boot 已加载过 KernelSU，请重启后再试");
                if (!done) addLog("[!] 引擎未输出 RESULT fail_count=0");
                if (!su) addLog("[!] su 验证未通过");
                if (!ok) {
                    if (r.exit == 9 || r.out.indexOf("已加载过 KernelSU") >= 0) {
                        failReason = "本次开机已经加载过 KernelSU，请先重启手机再试。";
                    } else if (!done) {
                        failReason = "769c 链路没有成功完成，请重启手机后再试，详细原因见日志。";
                    } else if (!su) {
                        failReason = "su 验证没通过，请重启手机后再试，详细原因见日志。";
                    } else {
                        failReason = "引擎返回错误（exit=" + r.exit + "），请重启后再试并查看日志。";
                    }
                }
                return ok;
            }
            return false;
        } catch (Throwable e) {
            addLog("[!] " + e);
            failReason = "程序发生异常：" + e + "。请重启手机后再试，或把日志发给作者。";
            return false;
        }
    }

    private void runChain(final String chain) {
        final long t0 = System.nanoTime();
        boolean ok = false;
        try {
            ok = runChainFor(chain);
        } catch (Throwable e) {
            addLog("[!] " + e);
        }
        final boolean fok = ok;
        if (fok) {
            String bid = bootId();
            if (!bid.isEmpty()) prefs.edit().putString("root_boot_id", bid).commit();
        }
        final String reason = (failReason == null || failReason.isEmpty())
                ? "未知原因，请复制日志发给作者。" : failReason;
        final double elapsedSec = (System.nanoTime() - t0) / 1e9;
        final String route = routeFor(chain);
        ui.post(new Runnable() {
            @Override public void run() {
                running = false;
                runState = fok ? 2 : 3;
                if (fok) {
                    addLog(String.format(Locale.US, "完成：KernelSU 已加载，用时 %.1f 秒。", elapsedSec));
                    addLog("请打开 KernelSU 管理器查看「超级用户」。");
                    applyRunState();
                    getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                    showSuccessDialog(route, elapsedSec);
                } else {
                    addLog("失败：" + reason);
                    applyRunState();
                    getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                    showFailureDialog(reason);
                }
            }
        });
    }

    private PixelUI.Panel successButton(String label, int bg, int fg, final Runnable onClick) {
        PixelUI.Panel btn = new PixelUI.Panel(this, bg, pal.border, pal.shadow);
        btn.shadowOffDp = 2f;
        btn.borderDp = 2f;
        btn.setGravity(Gravity.CENTER);
        btn.setClickable(true);
        btn.setPadding(0, dp(1), dp(2), dp(1) + dp(2));
        TextView t = PixelUI.text(this, label, 14, fg, true, 0.02f);
        t.setGravity(Gravity.CENTER);
        btn.addView(t, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        btn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onClick.run(); }
        });
        return btn;
    }

    private void showSuccessDialog(final String route, final double seconds) {
        final Dialog d = new Dialog(this);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        PixelUI.Panel p = new PixelUI.Panel(this, pal.paper, pal.border, pal.shadow);
        p.shadowOffDp = 3f;
        p.borderDp = 2f;
        p.setPadding(dp(16), dp(16), dp(16) + dp(3), dp(16) + dp(3));

        LinearLayout hdr = new LinearLayout(this);
        hdr.setOrientation(LinearLayout.HORIZONTAL);
        hdr.setGravity(Gravity.CENTER_VERTICAL);
        hdr.addView(PixelUI.text(this, "提权成功", 18, pal.ink, true, 0f),
                lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        hdr.addView(logAction("复制日志", new Runnable() {
            @Override public void run() { copyLogs(); }
        }));
        p.addView(hdr);
        gap(p, 9);
        p.addView(PixelUI.text(this, "路线：" + route, 14, pal.ink, false, 0f));
        gap(p, 4);
        p.addView(PixelUI.text(this,
                "耗时：" + String.format(Locale.US, "%.1f", seconds) + " 秒",
                14, pal.ink, true, 0f));
        gap(p, 9);
        TextView msg = PixelUI.text(this,
                "已获得 root（临时，重启后恢复）。需要授权或管理模块时，可打开管理器。",
                13, pal.muted, false, 0f);
        msg.setLineSpacing(0f, 1.3f);
        p.addView(msg);
        gap(p, 14);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        PixelUI.Panel closeBtn = successButton("关闭", pal.paper, pal.ink, new Runnable() {
            @Override public void run() { d.dismiss(); }
        });
        row.addView(closeBtn, lp(0, dp(46), 1f));
        View g = new View(this);
        row.addView(g, new LinearLayout.LayoutParams(dp(8), 1));
        PixelUI.Panel openBtn = successButton("打开管理器", pal.coral, 0xfffff6e3,
                new Runnable() {
                    @Override public void run() {
                        d.dismiss();
                        openManager();
                    }
                });
        row.addView(openBtn, lp(0, dp(46), 1f));
        p.addView(row);

        FrameLayout wrap = new FrameLayout(this);
        int pad = dp(20);
        wrap.setPadding(pad, pad, pad, pad);
        wrap.addView(p, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        d.setContentView(wrap);
        Window w = d.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            w.setLayout((int) (getResources().getDisplayMetrics().widthPixels * 0.88f),
                    ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        d.show();
    }

    private void openManager() {
        final String pkg = "me.weishu.kernelsu";
        addLog("[*] 尝试打开管理器 " + pkg + "…");
        if (launchApp(pkg, "me.weishu.kernelsu.ui.MainActivity")) {
            addLog("[*] 已打开 " + pkg);
            return;
        }
        addLog("[!] 未找到管理器 " + pkg);
        showPrecheckDialog("未安装 KernelSU 管理器",
                "没有找到 KernelSU 管理器（me.weishu.kernelsu）。\n\n请先安装官方 KernelSU v3.3.2 管理器，再回来点「打开管理器」。",
                null, null);
    }
}
