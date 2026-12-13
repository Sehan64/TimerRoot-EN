package com.kpgc.timerroot.adb;

import android.content.Context;
import android.os.SystemClock;

import io.github.muntashirakon.adb.AdbStream;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class AdbFlow {

    public interface Sink {
        void log(String line);
    }

    private static final String TMP = "/data/local/tmp";
    private static final String KSUD = TMP + "/ksud";
    private static final String KSUD_OVERRIDE = TMP + "/ksud.pkg.override";
    private static final String[] KSU_PACKAGES = {
            "me.weishu.kernelsu", "me.weishu.kernelsu.pr", "me.weishu.kernelsu.next",
            "com.rifsxd.ksunext", "com.sukisu.ultra", "com.sukisu.nova",
            "com.resukisu.resukisu",
            "org.bakasu.bakasu", "me.yuki.fina", "com.kowx712.supermanager"
    };
    private static final Object ROOT_LOCK = new Object();
    private static AdbStream rootStream;
    private static StringBuilder rootOutput = new StringBuilder();
    private static boolean rootReaderFinished;
    private static boolean rootStarting;

    private AdbFlow() {
    }

    /**
     * 准备阶段：部署 timer 与匹配的 conf。
     *
     * 无线调试 TLS 通道上每条 shell 命令都是一次「发命令 → adbd fork → 等输出 → 关流」
     * 的往返，旧实现一次准备要发 5 条（uname / grep conf / 备份 / 部署 / cat）。
     * 现在把 1–4 步拼成交付到 /data/local/tmp 的单个脚本，local 侧只发一条命令，
     * 再用 ::BEGIN:REL:: / ::BEGIN:CONF:: / ::BEGIN:BACKUP:: / ::BEGIN:DEPLOY:: 切段回填。
     */
    public static String prepare(Context ctx, Sink sink) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell unavailable: pair and connect wireless debugging first";
            }
            long t0 = SystemClock.elapsedRealtime();

            byte[] bin = readAsset(ctx, "timer");
            if (bin == null) {
                return "APK has no assets/timer";
            }
            File ext = ctx.getExternalFilesDir(null);
            if (ext == null) {
                return "External directory unavailable; shell cannot access the binary";
            }
            File fb = new File(ext, "timer");
            File fc = new File(ext, "timer.conf");
            File oldLog = new File(ext, "last-run.log");

            // 应用导入的 conf 先挑同一份写到外部目录，供"远端没匹配到"时复用。
            File[] imported = new File(ctx.getFilesDir(), "conf.d")
                    .listFiles((parent, name) -> name.endsWith(".conf"));
            File firstImported = imported == null || imported.length == 0 ? null : imported[0];
            if (firstImported != null) {
                try (InputStream in = new FileInputStream(firstImported)) {
                    write(fc, readAll(in));
                }
            }

            // 落盘到外部目录（本机侧，~ms），只有"远端那份对不上"时才需要再 push 一次。
            write(fb, bin);
            String localMd5 = md5(bin);

            String staged = stagePrepare(ctx, fb, fc, oldLog, firstImported != null,
                    bin.length, localMd5);
            long localMs = SystemClock.elapsedRealtime() - t0;

            // 一条命令：校验远端是否已就位 → 不一致才 cp → 取 release / conf / 备份结果。
            String result = link.exec(staged, 12, "::BEGIN:END::");
            long totalMs = SystemClock.elapsedRealtime() - t0;
            String rel = seg(result, "REL");
            String confPath = seg(result, "CONF");
            String deploy = seg(result, "DEPLOY");
            boolean deployed = deploy.contains("TIMER_REUSE") || deploy.contains("TIMER_COPIED")
                    || deploy.contains("CONF_REUSE") || deploy.contains("CONF_COPIED");
            boolean reused = deploy.contains("TIMER_REUSE") && deploy.contains("CONF_REUSE");
            addLog(sink, "[adb][prepare] oneShot elapsed_ms=" + totalMs
                    + " local_ms=" + localMs + " reply_bytes=" + result.length()
                    + " deploy=" + (deployed ? "ok" : deploy.trim())
                    + " reuse=" + (reused ? 1 : 0)
                    + " md5=" + localMd5
                    + " conf=" + (confPath.isEmpty() ? "external-miss" : confPath));

            if (!looksLikeRelease(rel)) {
                return "Failed to get uname -r: " + (rel.isEmpty() ? result.trim() : rel);
            }
            if (!deployed) {
                return "Deployment failed: " + (deploy.isEmpty() ? result.trim() : deploy);
            }
            addLog(sink, "[adb] release=" + rel);
            addLog(sink, reused
                    ? "[adb] /data/local/tmp/timer and timer.conf already in place with matching md5; skipping push"
                    : "[adb] timer on /data/local/tmp differed from local; pushed again");

            byte[] conf = firstImported == null ? null : readBytes(firstImported);
            if (!confPath.isEmpty()) {
                // 远端 conf.d 里有 release 完全匹配的那份，优先用它（旧实现同样口径）。
                addLog(sink, "[adb] conf=" + confPath + " (externally imported)");
                if (deploy.contains("CONF_COPIED")) {
                    // 本次用应用导入的 conf 覆盖了远端 timer.conf，但那不是外部匹配那份：改回来。
                    String fix = link.exec("cp " + quote(confPath) + " " + TMP
                            + "/timer.conf.new && chmod 644 " + TMP
                            + "/timer.conf.new && mv -f " + TMP
                            + "/timer.conf.new " + TMP + "/timer.conf && echo CONF_OK", 8);
                    addLog(sink, "[adb] Remote timer.conf restored to the external matching file: "
                            + (fix.contains("CONF_OK") ? "ok" : fix.trim()));
                }
                conf = readBytes(new File(confPath));
            }
            if (confPath.isEmpty()) {
                // 外部 conf.d 没匹配：用应用导入（按 release 过一遍）或内置那份补一次 conf。
                if (conf == null) {
                    conf = pickLocalConf(ctx, rel);
                }
                if (conf == null) {
                    conf = localConf(ctx, rel);
                }
                if (conf == null) {
                    return "conf=none (" + rel + " has no matching config; import one or use a built-in config)";
                }
                write(fc, conf);
                String pr = link.exec("cp " + quote(fc.getAbsolutePath()) + " " + TMP
                        + "/timer.conf.new && chmod 644 " + TMP + "/timer.conf.new"
                        + " && mv -f " + TMP + "/timer.conf.new " + TMP + "/timer.conf"
                        + " && echo CONF_OK", 8);
                if (!pr.contains("CONF_OK")) {
                    return "Failed to deploy conf: " + pr.trim();
                }
                addLog(sink, "[adb] conf=" + fc.getAbsolutePath() + " (app import/built-in)");
            }
            boolean backedUp = result.contains("BACKUP_OK");
            addLog(sink, "[adb] timer " + bin.length + " B + conf "
                    + (conf != null ? conf.length + " B" : " (externally imported)") + " in place"
                    + (backedUp ? "; previous run log backed up to " + oldLog.getAbsolutePath()
                    : " (no previous log to back up)"));
            return "Prepared: release=" + rel + "; timer and conf required by the kernel exploit are in place";
        } catch (Throwable t) {
            return "Preparation failed: " + t;
        }
    }

    /**
     * 把「取 release、找外部 conf、备份、部署 timer（本地有 conf 时连 conf 一起）」
     * 打包成远端一条脚本，用 ::BEGIN:TAG:: 分段，收到后本地再切。
     *
     * 口径与旧实现一致：外部 /data/local/tmp/conf.d 里的 conf 优先（旧实现把它
     * cat 回来覆盖本地）；外部落空时才用应用导入 / 内置 conf 补位（见调用方）。
     */
    private static String stagePrepare(Context ctx, File fb, File fc, File oldLog,
                                       boolean haveLocalConf, long timerBytes, String timerMd5) {
        return "REL=$(uname -r); "
                + "echo '::BEGIN:REL::'; echo \"$REL\"; "
                + "echo '::BEGIN:CONF::'; "
                + "grep -l 'release *= *\"'\"$REL\"'\"' /data/local/tmp/conf.d/*.conf 2>/dev/null | head -1; "
                + "echo '::BEGIN:BACKUP::'; "
                + "if [ -s " + TMP + "/timer.log ]; then "
                + "toybox timeout 1 tail -c 262144 " + TMP + "/timer.log > "
                + quote(oldLog.getAbsolutePath()) + " 2>/dev/null && echo BACKUP_OK; fi; "
                // 远端已就位就跳过推送：文件在 /data 持久分区，重启后还在。
                + "echo '::BEGIN:DEPLOY::'; "
                + "T=" + TMP + "/timer; C=" + TMP + "/timer.conf; "
                + "NEED_T=1; "
                + "if [ -x \"$T\" ] && [ \"$(stat -c %s \"$T\" 2>/dev/null)\" = '" + timerBytes + "' ]"
                + " && [ \"$(md5sum \"$T\" 2>/dev/null | cut -d' ' -f1)\" = '" + timerMd5 + "' ]; then"
                + " NEED_T=0; fi; "
                + (haveLocalConf
                ? "NEED_C=1; "
                + "if [ -s \"$C\" ] && cmp -s " + quote(fc.getAbsolutePath()) + " \"$C\"; then"
                + " NEED_C=0; fi;"
                : "NEED_C=0;")
                + " "
                + "if [ $NEED_T = 0 ]; then echo TIMER_REUSE; else "
                + "cp " + quote(fb.getAbsolutePath()) + " " + TMP + "/timer.new"
                + " && chmod 755 " + TMP + "/timer.new"
                + " && mv -f " + TMP + "/timer.new " + TMP + "/timer"
                + " && echo TIMER_COPIED; fi; "
                + "if [ " + (haveLocalConf ? "$NEED_C" : "0") + " = 0 ]; then echo CONF_REUSE; else "
                + "cp " + quote(fc.getAbsolutePath()) + " " + TMP + "/timer.conf.new"
                + " && chmod 644 " + TMP + "/timer.conf.new"
                + " && mv -f " + TMP + "/timer.conf.new " + TMP + "/timer.conf"
                + " && echo CONF_COPIED; fi; "
                + "echo '::BEGIN:END::'";
    }

    /** 本地 timer 的 md5，用来和远端那份比对（大小相同也可能内容不同）。 */
    private static String md5(byte[] data) {
        try {
            java.security.MessageDigest d = java.security.MessageDigest.getInstance("MD5");
            byte[] sum = d.digest(data);
            StringBuilder sb = new StringBuilder(sum.length * 2);
            for (byte b : sum) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Throwable t) {
            return "";
        }
    }

    /** 应用导入的 conf：files/conf.d 里按文件名排序，取第一份 release 完全匹配的；没有就 null。 */
    private static byte[] pickLocalConf(Context ctx, String rel) throws Exception {
        File dir = new File(ctx.getFilesDir(), "conf.d");
        File[] local = dir.listFiles((parent, name) -> name.endsWith(".conf"));
        if (local == null || local.length == 0) {
            return null;
        }
        Arrays.sort(local, (a, b) -> a.getName().compareTo(b.getName()));
        for (File file : local) {
            try (InputStream in = new FileInputStream(file)) {
                byte[] data = readAll(in);
                if (rel.equals(confRelease(new String(data, "UTF-8")))) {
                    return data;
                }
            }
        }
        return null;
    }

    /** 外部 conf 落空时的本地兜底：内置 assets。 */
    private static byte[] localConf(Context ctx, String rel) throws Exception {
        if (rel == null || rel.isEmpty()) {
            return null;
        }
        try (InputStream in = ctx.getAssets().open("conf/" + rel + ".conf")) {
            return readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * 取某一段的内容：从 `::BEGIN:tag::` 到下一个 `::BEGIN:` 之间。
     *
     * 旧版用 `@@TAG@@` 作分隔，标记自己就含 `@@`，indexOf 永远找不到，
     * 结果 rel 为空、"部署失败：@@REL@@"。现在分隔符里不含 '@'，不会吞交叉。
     */
    private static String seg(String text, String tag) {
        if (text == null) {
            return "";
        }
        String key = "::BEGIN:" + tag + "::";
        int start = text.indexOf(key);
        if (start < 0) {
            return "";
        }
        start += key.length();
        int end = text.indexOf("::BEGIN:", start);
        if (end < 0) {
            end = text.length();
        }
        return text.substring(start, end).trim();
    }

    private static void addLog(Sink sink, String line) {
        if (sink != null) {
            sink.log(line);
        }
    }

    /**
     * 清后台。
     *
     * 旧实现同步等 `am kill-all` 跑完再收 PREP_DONE，实测耗 2,000 ms
     * （12:xx 日志 #36→#38）。清后台只是给漏洞一把更干净的锁，不需要等结果：
     * 改成子 shell 里丢到后台、立即返回，后面 oneTap 启动命令里本来就有 150 ms 间隔。
     */
    private static void prepareSystem(AdbLink link, Sink sink) {
        if (sink != null) {
            sink.log("[adb] Cleaning background (async, not waiting)");
        }
        long t0 = SystemClock.elapsedRealtime();
        String prep = link.exec(
                "( toybox timeout 1 am kill-all >/dev/null 2>&1 & ) ; echo PREP_DONE", 2);
        long ms = SystemClock.elapsedRealtime() - t0;
        if (sink != null) {
            sink.log("[adb] Background cleanup dispatched (" + ms + " ms)"
                    + (prep.contains("PREP_DONE") ? "" : ", returned: " + prep.trim()));
        }
    }

    public static String oneTap(Context ctx, Sink sink) {
        return oneTap(ctx, sink, "", false);
    }

    public static String oneTap(Context ctx, Sink sink, String vivoMode) {
        return oneTap(ctx, sink, vivoMode, false);
    }

    public static String oneTap(Context ctx, Sink sink, String vivoMode,
                                boolean preparedAlready) {
        try {
            if (!preparedAlready) {
                String prepared = prepare(ctx, sink);
                if (!prepared.startsWith("Prepared: ")) {
                    sink.log("[adb] " + prepared);
                    return prepared;
                }
            } else {
                sink.log("[adb] Reusing prepared kernel exploit environment; skipping redeploy");
            }

            AdbLink link = AdbLink.get(ctx);
            sink.log("[adb] Preparing KernelSU manager");
            sink.log("[adb] " + prepareKsudForRun(link));
            prepareSystem(link, sink);
            /*
             * 启动命令：整体塞进 `sh -c '<整段>'`，外层 shell 不再解析内部的
             * `>` / `&` / `)`。
             *
             * 演进过程：
             *   v1  `nohup … & echo STARTED`      → timer 继承 stream 写端，
             *                                        reader.join 等满 15 s（#25→#28 15,152 ms）
             *   v2  `{ … & }`                     → mksh 报 unexpected '}'（#36）
             *   v3  `( … & )`                     → 设备上手动回放正常（STARTED），
             *                                       但经 libadb shell 协议时被外层
             *                                       eval 再解析一次，报 unexpected '> '（#38）
             *   v4  `sh -c '<v3 整段>'`           → 仍报 unexpected '> '（#38 第二次）
             *   v5  本条：vivo 前缀赋值 `TIMER_VIVO=0` 改成 `env TIMER_VIVO=0`
             *
             * 根因（设备实测）：POSIX 的 "变量前缀赋值" 只能跟简单命令，不能跟 `(`。
             * `cd … && TIMER_VIVO=0 ( … )` 在 sh 里被拆成命令名 TIMER_VIVO=0 加参数
             * `(`，后面的 `>` 就成了 unexpected token。OPPO 上 detectedVivo() 也给
             * TIMER_VIVO=0（显式关闭），所以所有设备都会踩。
             * `env VAR=value cmd …` 是普通命令，位置任意合法。
             *
             * quote() 用单引号包整段并把内部 ' 转义成 '\''，所以内层拿到的就是原样的命令。
             */
            String inner = "cd " + TMP + " && "
                    + "( " + vivoEnvCommandForm(vivoMode)
                    + "setsid nohup ./timer --conf timer.conf fake"
                    + " >timer.log 2>&1 </dev/null & ) ; sleep 0.15 ; echo STARTED";
            String run = "sh -c " + quote(inner);
            long startT0 = SystemClock.elapsedRealtime();
            String rr = link.exec(run, 4);
            long startMs = SystemClock.elapsedRealtime() - startT0;
            addLog(sink, "[adb][timing] launch_exec elapsed_ms=" + startMs
                    + " started=" + rr.contains("STARTED") + " cmd_len=" + run.length()
                    + " reply=" + rr.trim());
            if (!rr.contains("STARTED")) {
                // 启动没成功就绝不能继续读 timer.log —— 那是上一轮的残留，
                // 会把上一轮的 KSU_LOADED 当成这一轮的结果。
                sink.log("[adb] Start failed; aborting this run: " + rr.trim());
                return "Start failed: " + rr.trim();
            }
            sink.log("[adb] Started; waiting for kernel log…");

            String log = "";
            String terminalMarker = "";
            long end = System.currentTimeMillis() + 90_000L;
            // 首轮 150 ms 就能命中 `[+] pid=`，不必等 700 ms；随后逐步放慢到 400 ms。
            long interval = 150;
            int polls = 0;
            long pollT0 = SystemClock.elapsedRealtime();
            while (System.currentTimeMillis() < end) {
                Thread.sleep(interval);
                interval = Math.min(400, interval + 50);
                polls++;
                String probe = link.exec("tail -c 32768 " + TMP + "/timer.log 2>/dev/null", 5);
                if (!probe.isEmpty() && !probe.equals(log)) {
                    String delta = logDelta(log, probe).trim();
                    if (!delta.isEmpty()) {
                        sink.log(delta);
                    }
                    log = probe;
                }
                if (log.contains("KSU_LOADED")) {
                    terminalMarker = "KSU_LOADED";
                    break;
                }
                if (log.contains("KSU_MISSING")) {
                    terminalMarker = "KSU_MISSING";
                    break;
                }
                /*
                 * parking without reap 不再当终态。
                 *
                 * timer.c:3732 的 park_forever("fake cred page held; reboot to clean")
                 * 是 fake 路线**成功之后**的必然收尾，日志里就是
                 * `-- parking without reap (zombie held)`。上一版把它当失败终态，
                 * 于是在 KSU_LOADED 之后立刻 break，UI 报"exploit parked"。
                 * 现在只记录，继续等 KSU_LOADED / KSU_MISSING。
                 */
                if (log.contains("selinux write failed")) {
                    terminalMarker = "selinux write failed";
                    break;
                }
                if (log.contains("fake cred write failed")) {
                    terminalMarker = "fake cred write failed";
                    break;
                }
            }
            addLog(sink, "[adb][timing] poll done elapsed_ms="
                    + (SystemClock.elapsedRealtime() - pollT0) + " polls=" + polls
                    + " interval_ms=[150..400] marker="
                    + (terminalMarker.isEmpty() ? "none" : terminalMarker));
            String finalLog = link.exec("tail -c 131072 " + TMP
                    + "/timer.log 2>/dev/null", 2);
            if (!finalLog.isEmpty()) {
                log = finalLog;
            }
            if (!terminalMarker.isEmpty() && !log.contains(terminalMarker)) {
                log += "\n" + terminalMarker;
            }
            return "PREPARED_OK\n" + log;
        } catch (Throwable t) {
            String error = "ADB execution failed: " + t;
            if (sink != null) {
                sink.log("[adb] " + error);
            }
            return error;
        }
    }

    public static String openRoot(Context ctx, Sink sink, String vivoMode) {
        return openRoot(ctx, sink, vivoMode, false);
    }

    public static String openRoot(Context ctx, Sink sink, String vivoMode,
                                  boolean preparedAlready) {
        synchronized (ROOT_LOCK) {
            if (rootStarting) {
                return "Root shell is starting";
            }
            if (rootStream != null && !rootStream.isClosed() && !rootReaderFinished) {
                return "Root acquired\nRoot shell is already open";
            }
            rootStarting = true;
        }

        try {
            if (!preparedAlready) {
                String prepared = prepare(ctx, sink);
                if (!prepared.startsWith("Prepared: ")) {
                    return prepared;
                }
            } else {
                sink.log("[adb] Reusing prepared kernel exploit environment; skipping redeploy");
            }

            AdbLink link = AdbLink.get(ctx);
            closeRoot();
            prepareSystem(link, sink);
            AdbStream stream = link.openStream("shell:cd " + TMP + " && "
                    + vivoEnv(vivoMode) + "exec ./timer --conf timer.conf shell");
            synchronized (ROOT_LOCK) {
                rootStream = stream;
                rootOutput = new StringBuilder();
                rootReaderFinished = false;
            }
            Thread reader = new Thread(() -> readRootStream(stream, sink), "TimerRoot-AdbRoot");
            reader.setDaemon(true);
            reader.start();

            long end = System.currentTimeMillis() + 60_000L;
            while (System.currentTimeMillis() < end) {
                String output = rootOutput();
                if (output.contains("uid=0")) {
                    Thread.sleep(600);
                    return "Root acquired\n";
                }
                if (output.contains("shell exec failed") || output.contains("child uid is not 0")
                        || output.contains("parking without reap")) {
                    closeRoot();
                    return "Root not acquired\n";
                }
                synchronized (ROOT_LOCK) {
                    if (rootReaderFinished) {
                        break;
                    }
                }
                Thread.sleep(200);
            }
            String output = rootOutput();
            closeRoot();
            return output.contains("uid=0") ? "Root acquired\n" : "Root not acquired\n";
        } catch (Throwable t) {
            closeRoot();
            return "Failed to open root shell: " + t;
        } finally {
            synchronized (ROOT_LOCK) {
                rootStarting = false;
            }
        }
    }

    public static String closeRoot() {
        AdbStream stream;
        synchronized (ROOT_LOCK) {
            stream = rootStream;
            rootStream = null;
            rootReaderFinished = true;
        }
        if (stream == null) {
            return "No active ADB root shell";
        }
        try {
            stream.close();
            return "ADB root shell closed";
        } catch (Throwable t) {
            return "Failed to close ADB root shell: " + t;
        }
    }

    public static String suCheck(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.ready()) {
                return "ADB not connected";
            }
            return runSuId(link, 15);
        } catch (Throwable t) {
            return "ADB execution failed: " + t;
        }
    }

    /**
     * 验证 su 是否可用。
     *
     * ksud late-load 刚返回 rc=0 时，su 往往还没落到 PATH 里，所以按 KSU 的几个实际位置
     * 逐个试，最后才退回裸 `su`。返回里带 PATH_SU= 行，便于日志定位是哪一份命中的。
     *
     * 0.86：/system/bin/su 排第一。实测它才是真正命中的那份（日志 PATH_SU=/system/bin/su），
     * 前面几个候选在 ColorOS 上根本不存在，白花了一次 timeout。快验证只有 5s 预算，
     * 一个不存在的路径就能吃掉 1s+。
     */
    private static String runSuId(AdbLink link, int timeoutSec) {
        String cmd = "for s in /system/bin/su /data/adb/ksu/bin/su /debug_ramdisk/su"
                + " /system/xbin/su /sbin/su; do "
                + "if [ -x \"$s\" ]; then echo PATH_SU=$s; toybox timeout 3 \"$s\" -c id 2>&1; exit 0; fi; "
                + "done; "
                + "echo PATH_SU=path; toybox timeout 3 su -c id 2>&1";
        String r = link.exec(cmd, timeoutSec).trim();
        return r.isEmpty() ? "su produced no output (not loaded)" : r;
    }

    /** 提权结果页只需一次轻量 su 验证，详细诊断留给手动复验按钮。 */
    public static String suQuickCheck(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.ready()) {
                return "ADB not connected";
            }
            return runSuId(link, 5);
        } catch (Throwable t) {
            return "ADB quick su verification failed: " + t;
        }
    }

    public static String info(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            /* refreshAdbStatus() 已经做过一次 shell 探测；这里仅检查连接，
             * 避免回到主界面时再开一条无意义的 echo 流。 */
            if (!link.ready()) {
                return "ADB not connected";
            }
            /* 所有卡片字段一次取回。旧版逐条开 ADB shell，su 和整份日志的
             * 超时会叠加到几十秒，尤其是在无线调试刚授权的瞬间。 */
            String raw = link.exec(
                    "printf '__TR_SELINUX__\\n'; getenforce 2>/dev/null; "
                    + "printf '__TR_SECCOMP__\\n'; "
                    + "grep -m1 Seccomp /proc/self/status | awk '{print $2}'; "
                    + "printf '__TR_SU__\\n'; toybox timeout 2 su -c id 2>&1; "
                    + "printf '__TR_LOG__\\n'; tail -c 32768 " + TMP
                    + "/timer.log 2>/dev/null; "
                    + "printf '__TR_OVERRIDE__\\n'; cat " + KSUD_OVERRIDE
                    + " 2>/dev/null; printf '__TR_PKG__\\n'; cat " + KSUD
                    + ".pkg 2>/dev/null; printf '__TR_END__\\n'", 8);
            String selinux = firstLine(section(raw, "__TR_SELINUX__", "__TR_SECCOMP__"));
            String seccomp = firstLine(section(raw, "__TR_SECCOMP__", "__TR_SU__"));
            String su = section(raw, "__TR_SU__", "__TR_LOG__").trim();
            String log = section(raw, "__TR_LOG__", "__TR_OVERRIDE__");
            String ksud = "not loaded";
            Matcher version = Pattern.compile("(?:version=|\\[ksu\\] ver=)([^\\n]*)")
                    .matcher(log);
            if (version.find()) {
                ksud = version.group(1).trim();
            } else if (selinux.contains("Permissive")) {
                ksud = "missing";
            }
            boolean rooted = su.contains("uid=0");
            boolean ksuActive = rooted && su.contains("u:r:ksu:s0");
            String manual = firstLine(section(raw, "__TR_OVERRIDE__", "__TR_PKG__"));
            String manager = manual;
            if (manager.isEmpty()) {
                manager = firstLine(section(raw, "__TR_PKG__", "__TR_END__"));
            }
            if (manager.isEmpty()) {
                manager = "auto";
            } else if (manual.isEmpty()) {
                manager = "auto:" + manager;
            } else {
                manager = "manual:" + manager;
            }
            return "build=0.84\nselinux=" + (selinux.isEmpty() ? "unknown" : selinux)
                    + "\nseccomp=" + (seccomp.isEmpty() ? "unknown" : seccomp)
                    + "\nksud=" + ksud + "\nksu=" + (ksuActive ? "active" : "not loaded")
                    + "\nmgr=" + manager + "\nroot=" + (rooted ? "1" : "0") + "\n";
        } catch (Throwable t) {
            return "ADB info failed: " + t;
        }
    }

    private static String section(String raw, String start, String end) {
        if (raw == null) {
            return "";
        }
        int a = raw.indexOf(start);
        if (a < 0) {
            return "";
        }
        a += start.length();
        while (a < raw.length() && (raw.charAt(a) == '\r' || raw.charAt(a) == '\n')) {
            a++;
        }
        int b = raw.indexOf(end, a);
        return (b < 0 ? raw.substring(a) : raw.substring(a, b)).trim();
    }

    public static String ksuManagers(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "";
            }
            StringBuilder result = new StringBuilder();
            for (String[] apk : listManagerApks(link)) {
                String source = managerSource(link, apk[0]);
                result.append(apk[1]).append('\t').append(apk[0]).append('\t')
                        .append(source).append('\n');
            }
            return result.toString();
        } catch (Throwable t) {
            return "";
        }
    }

    public static String setKsuManager(Context ctx, String pkg) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell unavailable";
            }
            if (pkg == null || pkg.isEmpty() || "auto".equals(pkg)) {
                link.exec("rm -f " + KSUD_OVERRIDE, 10);
                return "Auto-detect restored\n" + prepareKsud(link);
            }
            if (!pkg.matches("[A-Za-z0-9._]+")) {
                return "Invalid package name: " + pkg;
            }
            String apk = packageApk(link, pkg);
            if (apk.isEmpty()) {
                return "Selected " + pkg + " is not installed";
            }
            String copied = adoptKsud(link, apk, pkg);
            if (!copied.contains("KSUD_OK")) {
                return "Selected " + pkg + " has no usable libksud.so: " + copied.trim();
            }
            String saved = link.exec("printf '%s' " + quote(pkg) + " > "
                    + KSUD_OVERRIDE + " && echo OVERRIDE_OK", 10);
            return saved.contains("OVERRIDE_OK")
                    ? "Selected " + pkg + "\n" + copied.trim()
                    : "ksud updated, but failed to save the manager override: " + saved.trim();
        } catch (Throwable t) {
            return "Failed to select manager: " + t;
        }
    }

    public static String rootdExec(Context ctx, String cmd) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell unavailable";
            }
            String r = link.exec("cd " + TMP + " && ./timer rootd " + quote(cmd.trim()), 30).trim();
            return r.isEmpty() ? "rootd produced no output" : r;
        } catch (Throwable t) {
            return "rootd execution failed: " + t;
        }
    }

    /**
     * 读当前 SELinux 状态。
     *
     * 直接读 /sys/fs/selinux/enforce（内容是 0 / 1），比 getenforce 稳：
     *   - getenforce 要先 exec 一个二进制，su 域切了之后可能 EACCES
     *   - setenforce 1 之后 rootd 自己会失去权限，走 rootd 读会拿到空
     * 所以这里先试裸 shell（Enforcing 下 /sys/fs/selinux/enforce 是
     * 0644 root:root，shell 读不到），再试 su，最后才试 rootd。
     *
     * 返回 "Permissive" / "Enforcing" / "Disabled" / ""（读不到）。
     */
    public static String selinuxState(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "";
            }
            String r = link.exec("cat /sys/fs/selinux/enforce 2>&1", 6);
            String v = selFromEnforceFile(r);
            if (!v.isEmpty()) {
                return v;
            }
            r = link.exec("/system/bin/su -c 'cat /sys/fs/selinux/enforce' 2>&1", 8);
            v = selFromEnforceFile(r);
            if (!v.isEmpty()) {
                return v;
            }
            r = link.exec("cd " + TMP + " && ./timer rootd 'cat /sys/fs/selinux/enforce' 2>&1", 8);
            v = selFromEnforceFile(r);
            if (!v.isEmpty()) {
                return v;
            }
            return normalizeSel(link.exec("/system/bin/su -c getenforce 2>&1", 8));
        } catch (Throwable t) {
            return "";
        }
    }

    /** "/sys/fs/selinux/enforce" 的内容只有 0 或 1，带其他噪声时按行找。 */
    private static String selFromEnforceFile(String r) {
        if (r == null) {
            return "";
        }
        for (String line : r.split("\n")) {
            String s = line.trim();
            if ("0".equals(s)) {
                return "Permissive";
            }
            if ("1".equals(s)) {
                return "Enforcing";
            }
        }
        return "";
    }

    private static String normalizeSel(String r) {
        if (r == null) {
            return "";
        }
        if (r.contains("Permissive")) {
            return "Permissive";
        }
        if (r.contains("Enforcing")) {
            return "Enforcing";
        }
        if (r.contains("Disabled")) {
            return "Disabled";
        }
        return "";
    }

    /**
     * 切换 SELinux 宽容模式。
     *
     * 写法：su 直接写 /sys/fs/selinux/enforce（0/1），比 setenforce 少一层 exec。
     * 写完回读确认，读不到就重试几次（状态切换有微小延迟）。
     *
     * 返回可读结果；末尾一行固定是 "结果：<状态>"，调用方按 contains 判断。
     */
    public static String setSelinuxPermissive(Context ctx, boolean permissive) {
        String arg = permissive ? "0" : "1";
        String want = permissive ? "Permissive" : "Enforcing";
        StringBuilder sb = new StringBuilder();
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "Result: ADB shell unavailable";
            }
            /* ① su 直接写 sysfs —— 最直接，不依赖 rootd 活着 */
            String w1 = link.exec(
                    "/system/bin/su -c 'echo " + arg + " > /sys/fs/selinux/enforce' 2>&1", 10);
            sb.append("[su>sysfs] ").append(w1 == null ? "" : w1.trim()).append('\n');
            String after = waitSel(link, want, 5);
            if (want.equals(after)) {
                return sb + "Result: " + after;
            }
            /* ② su 调 setenforce */
            String w2 = link.exec("/system/bin/su -c 'setenforce " + arg + "' 2>&1", 10);
            sb.append("[su>setenforce] ").append(w2 == null ? "" : w2.trim()).append('\n');
            after = waitSel(link, want, 5);
            if (want.equals(after)) {
                return sb + "Result: " + after;
            }
            /* ③ rootd */
            String w3 = link.exec(
                    "cd " + TMP + " && ./timer rootd " + quote("setenforce " + arg) + " 2>&1", 10);
            sb.append("[rootd] ").append(w3 == null ? "" : w3.trim()).append('\n');
            after = waitSel(link, want, 5);
            if (want.equals(after)) {
                return sb + "Result: " + after;
            }
            sb.append("Result: ").append(after.isEmpty() ? "unreadable (no permission)" : after);
            return sb.toString();
        } catch (Throwable t) {
            return "Result: switch error " + t;
        }
    }

    /**
     * 轮询等 SELinux 状态变成 want，最多等 attempts 次（每次约 120ms）。
     * 读不到也继续等，避免写完后立刻读返回空就判定失败。
     */
    private static String waitSel(AdbLink link, String want, int attempts) {
        String last = "";
        for (int i = 0; i < attempts; i++) {
            try {
                String r = link.exec("/system/bin/su -c 'cat /sys/fs/selinux/enforce' 2>&1", 6);
                String v = selFromEnforceFile(r);
                if (v.isEmpty()) {
                    r = link.exec("cat /sys/fs/selinux/enforce 2>&1", 4);
                    v = selFromEnforceFile(r);
                }
                if (!v.isEmpty()) {
                    last = v;
                    if (want.equals(v)) {
                        return v;
                    }
                }
            } catch (Throwable ignored) {
                /* 继续重试 */
            }
            try {
                Thread.sleep(120);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return last;
    }

    public static String run(Context ctx, String args) {
        try {
            if (args == null || !args.trim().matches("[A-Za-z0-9_-]+(?:\\s+[0-9]+)?")) {
                return "Invalid timer arguments";
            }
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell unavailable";
            }
            return link.exec("cd " + TMP + " && ./timer --conf timer.conf " + args.trim(), 90);
        } catch (Throwable t) {
            return "ADB execution failed: " + t;
        }
    }

    public static String exec(Context ctx, String command) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell unavailable";
            }
            return link.exec(command, 30);
        } catch (Throwable t) {
            return "ADB execution failed: " + t;
        }
    }

    public static String exportLog(Context ctx) {
        try {
            AdbLink link = AdbLink.get(ctx);
            if (!link.shellReady()) {
                return "ADB shell unavailable";
            }
            File ext = ctx.getExternalFilesDir(null);
            if (ext == null) {
                return "External directory unavailable";
            }
            File out = new File(ext, "timer.log");
            String result = link.exec("cp -f " + TMP + "/timer.log "
                    + quote(out.getAbsolutePath()) + " && echo EXPORT_OK", 20);
            return result.contains("EXPORT_OK")
                    ? "Log exported: " + out.getAbsolutePath()
                    : "Log export failed: " + result.trim();
        } catch (Throwable t) {
            return "Log export failed: " + t;
        }
    }

    public static String importConf(Context ctx, String name, String text) {
        try {
            if (text == null || text.trim().isEmpty()) {
                return "Import failed: file is empty";
            }
            String rel = confRelease(text);
            if (rel == null) {
                return "Import failed: no 'release = \"…\"' line found; this does not look like a TimerUAF conf";
            }
            for (String key : new String[]{"timer_site", "selinux_state", "task_cred_off",
                    "copy_process_low21", "task_alloc_bytes", "ksu_kmi"}) {
                if (!Pattern.compile("(?m)^\\s*" + key + "\\s*=").matcher(text).find()) {
                    return "Import failed: missing required field " + key;
                }
            }

            File dir = new File(ctx.getFilesDir(), "conf.d");
            if (!dir.isDirectory() && !dir.mkdirs()) {
                return "Import failed: cannot create directory " + dir;
            }
            String safe = (name == null || name.trim().isEmpty() ? rel : name.trim())
                    .replaceAll("[^A-Za-z0-9._-]", "_");
            if (!safe.endsWith(".conf")) {
                safe += ".conf";
            }
            File out = new File(dir, safe);
            write(out, text.getBytes("UTF-8"));

            String release = "Not connected";
            try {
                AdbLink link = AdbLink.get(ctx);
                if (link.shellReady()) {
                    release = firstLine(link.exec("uname -r", 10));
                }
            } catch (Throwable ignored) {
            }
            return "Imported " + out.getAbsolutePath() + " (" + out.length() + " bytes)\n"
                    + "  release = " + rel + "\n"
                    + (rel.equals(release) ? "  matches this device; it will be used for preparation"
                    : "  This device is " + release + "; preparation matches by release");
        } catch (Throwable t) {
            return "Import failed: " + t;
        }
    }

    private static byte[] pickConf(Context ctx, AdbLink link, String rel, Sink sink)
            throws Exception {
        File dir = new File(ctx.getFilesDir(), "conf.d");
        File[] local = dir.listFiles((parent, name) -> name.endsWith(".conf"));
        if (local != null) {
            Arrays.sort(local, (a, b) -> a.getName().compareTo(b.getName()));
            for (File file : local) {
                try (InputStream in = new FileInputStream(file)) {
                    byte[] data = readAll(in);
                    if (rel.equals(confRelease(new String(data, "UTF-8")))) {
                        sink.log("[adb] conf=" + file.getName() + " (app import)");
                        return data;
                    }
                }
            }
        }

        String q = "grep -l 'release *= *\"" + rel + "\"' " + TMP
                + "/conf.d/*.conf 2>/dev/null | head -1";
        String path = firstLine(link.exec(q, 5));
        if (path.startsWith("/")) {
            String text = link.exec("cat " + quote(path), 5);
            if (rel.equals(confRelease(text))) {
                sink.log("[adb] conf=" + path + " (externally imported)");
                return text.getBytes("UTF-8");
            }
        }
        try (InputStream in = ctx.getAssets().open("conf/" + rel + ".conf")) {
            sink.log("[adb] conf=assets/conf/" + rel + ".conf (built-in)");
            return readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String confRelease(String text) {
        Matcher matcher = Pattern.compile("(?m)^\\s*release\\s*=\\s*\"([^\"]+)\"")
                .matcher(text == null ? "" : text);
        return matcher.find() ? matcher.group(1).trim() : null;
    }

    private static String prepareKsud(AdbLink link) {
        String override = firstLine(link.exec("cat " + KSUD_OVERRIDE + " 2>/dev/null", 10));
        if (!override.isEmpty()) {
            String apk = packageApk(link, override);
            if (apk.isEmpty()) {
                return "ksud=selected manager is not installed (" + override + "); "
                        + prepareKsudAuto(link);
            }
            String selected = adoptKsud(link, apk, override);
            if (selected.contains("KSUD_OK")) {
                return "ksud=" + KSUD + " (manually selected " + override + ")";
            }
            return "ksud=selected package has no libksud.so (" + override + "); " + prepareKsudAuto(link);
        }

        String cached = cachedKsud(link);
        if (!cached.isEmpty()) {
            return cached;
        }
        return prepareKsudAuto(link);
    }

    /** 默认提权不阻塞在 pm 全量扫描；无缓存时由 timer 的 late-load 自己识别。 */
    private static String prepareKsudForRun(AdbLink link) {
        String state = link.exec("if [ -s " + KSUD_OVERRIDE + " ]; then "
                + "echo OVERRIDE; cat " + KSUD_OVERRIDE
                + "; elif [ -s " + KSUD + " ] && [ -x " + KSUD + " ]; then "
                + "echo CACHE; cat " + KSUD + ".pkg 2>/dev/null; "
                + "else echo DEFER; fi", 3);
        String[] rows = state.split("\\n", 2);
        String kind = rows.length == 0 ? "" : rows[0].trim();
        if ("OVERRIDE".equals(kind)) {
            return prepareKsud(link);
        }
        if ("CACHE".equals(kind)) {
            String pkg = rows.length > 1 ? firstLine(rows[1]) : "";
            return "ksud=" + KSUD + " (reusing existing file"
                    + (pkg.isEmpty() ? "" : ", pkg=" + pkg) + ")";
        }
        return "ksud=deferred (handled by built-in late-load during kernel execution)";
    }

    /** 已经复制过的可执行 ksud 直接复用，避免每次提权重新扫 pm 包。 */
    private static String cachedKsud(AdbLink link) {
        String state = link.exec("if [ -s " + KSUD + " ] && [ -x " + KSUD
                + " ]; then echo KSUD_CACHE; cat " + KSUD
                + ".pkg 2>/dev/null; fi", 3);
        String[] rows = state.split("\\n", 2);
        if (rows.length == 0 || !"KSUD_CACHE".equals(rows[0].trim())) {
            return "";
        }
        String pkg = rows.length > 1 ? firstLine(rows[1]) : "";
        return "ksud=" + KSUD + " (reusing existing file"
                + (pkg.isEmpty() ? "" : ", pkg=" + pkg) + ")";
    }

    private static String prepareKsudAuto(AdbLink link) {
        for (String[] apk : listManagerApks(link)) {
            String selected = adoptKsud(link, apk[0], apk[1]);
            if (selected.contains("KSUD_OK")) {
                return "ksud=" + KSUD + " (auto-detected " + apk[1] + ")";
            }
        }
        return "ksud=none (no known manager with libksud.so found; auto-scan continues at runtime)";
    }

    private static List<String[]> listManagerApks(AdbLink link) {
        ArrayList<String[]> apks = new ArrayList<>();
        String listing = link.exec("pm list packages -f 2>/dev/null", 20);
        for (String line : listing.split("\\n")) {
            line = line.trim();
            if (!line.startsWith("package:")) {
                continue;
            }
            String body = line.substring(8);
            int equals = body.lastIndexOf('=');
            if (equals <= 0) {
                continue;
            }
            String apk = body.substring(0, equals);
            String pkg = body.substring(equals + 1);
            if (looksLikeManager(pkg)) {
                apks.add(new String[]{apk, pkg});
            }
        }
        Collections.sort(apks, (a, b) -> {
            int rank = Integer.compare(packageRank(a[1]), packageRank(b[1]));
            return rank != 0 ? rank : a[1].compareTo(b[1]);
        });
        return apks;
    }

    private static String packageApk(AdbLink link, String pkg) {
        for (String[] apk : listManagerApks(link)) {
            if (pkg.equals(apk[1])) {
                return apk[0];
            }
        }
        return "";
    }

    private static String managerSource(AdbLink link, String apk) {
        String command = "APK=" + quote(apk) + "; D=${APK%/*}; "
                + "for abi in arm64 arm; do "
                + "[ -s \"$D/lib/$abi/libksud.so\" ] && { echo lib/$abi; exit; }; "
                + "done; echo apk";
        return firstLine(link.exec(command, 10));
    }

    private static String adoptKsud(AdbLink link, String apk, String pkg) {
        String command = "APK=" + quote(apk) + "; PKG=" + quote(pkg) + "; D=${APK%/*}; T="
                + KSUD + "; "
                + "rm -f \"$T.new\"; "
                + "for f in \"$D/lib/arm64/libksud.so\" \"$D/lib/arm/libksud.so\"; do "
                + "if [ -s \"$f\" ]; then cp -f \"$f\" \"$T.new\" && break; fi; done; "
                + "if [ ! -s \"$T.new\" ]; then "
                + "for m in lib/arm64-v8a/libksud.so lib/armeabi-v7a/libksud.so "
                + "lib/arm64/libksud.so lib/arm/libksud.so; do "
                + "toybox unzip -p \"$APK\" \"$m\" > \"$T.new\" 2>/dev/null; "
                + "[ -s \"$T.new\" ] && break; "
                + "unzip -p \"$APK\" \"$m\" > \"$T.new\" 2>/dev/null; "
                + "[ -s \"$T.new\" ] && break; done; fi; "
                /*
                 * 名字不叫 libksud.so 的管理器：SukiSU Nova 把 ksud 混淆成
                 * liblaapkjdiji.so（6.8MB，内含 late-load / kernelsu.ko）。
                 * 按内容再找一遍：>1MB 且 grep 到 late-load 的 .so 就是它。
                 */
                + "if [ ! -s \"$T.new\" ]; then "
                + "for f in \"$D\"/lib/arm64/*.so \"$D\"/lib/arm/*.so; do "
                + "[ -s \"$f\" ] || continue; "
                + "sz=$(stat -c %s \"$f\" 2>/dev/null); [ \"${sz:-0}\" -gt 1000000 ] || continue; "
                + "grep -qa 'late-load' \"$f\" 2>/dev/null && { cp -f \"$f\" \"$T.new\"; break; }; "
                + "done; fi; "
                + "if [ -s \"$T.new\" ]; then chmod 755 \"$T.new\" && mv -f \"$T.new\" \"$T\" "
                + "&& printf '%s' \"$PKG\" > \"$T.pkg\" && echo KSUD_OK; "
                + "else rm -f \"$T.new\"; echo KSUD_MISSING; fi";
        return link.exec(command, 30);
    }

    private static boolean looksLikeManager(String pkg) {
        String value = pkg.toLowerCase(java.util.Locale.ROOT);
        return value.contains("ksu") || value.contains("sukisu") || value.contains("kernelsu")
                || value.contains("supermanager") || value.contains("bakasu")
                || value.contains("yuki.fina");
    }

    private static int packageRank(String pkg) {
        for (int i = 0; i < KSU_PACKAGES.length; i++) {
            if (KSU_PACKAGES[i].equals(pkg)) {
                return i;
            }
        }
        return KSU_PACKAGES.length;
    }

    private static String rootOutput() {
        synchronized (ROOT_LOCK) {
            return rootOutput.toString();
        }
    }

    private static void readRootStream(AdbStream stream, Sink sink) {
        byte[] buf = new byte[4096];
        try {
            int n;
            while ((n = stream.read(buf, 0, buf.length)) > 0) {
                String chunk = new String(buf, 0, n, "UTF-8");
                synchronized (ROOT_LOCK) {
                    if (rootStream == stream) {
                        rootOutput.append(chunk);
                        if (rootOutput.length() > 256 * 1024) {
                            rootOutput.delete(0, rootOutput.length() - 256 * 1024);
                        }
                    }
                }
                if (sink != null && !chunk.trim().isEmpty()) {
                    sink.log(chunk.trim());
                }
            }
        } catch (Throwable t) {
            if (sink != null && !stream.isClosed()) {
                sink.log("[adb] Root shell log stream interrupted: " + t);
            }
        } finally {
            synchronized (ROOT_LOCK) {
                if (rootStream == stream) {
                    rootReaderFinished = true;
                }
            }
        }
    }

    private static boolean looksLikeRelease(String s) {
        return s.matches("[0-9]+\\.[0-9]+\\.[0-9]+.*");
    }

    private static byte[] readBytes(File f) {
        try (InputStream in = new FileInputStream(f)) {
            return readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String firstLine(String s) {
        if (s == null) {
            return "";
        }
        for (String line : s.split("\\n")) {
            String t = line.trim();
            if (!t.isEmpty() && !t.startsWith("ADB_ERROR")) {
                return t;
            }
        }
        return "";
    }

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

    private static String vivoEnv(String mode) {
        return ("1".equals(mode) || "0".equals(mode)) ? "TIMER_VIVO=" + mode + " " : "";
    }

    /**
     * 同上，但用 `env VAR=value ` 的命令形式。
     *
     * 前缀赋值只能跟简单命令，跟在 `(` 或 `&&` 之后带括号的组合会解析错
     * （设备实测 `TIMER_VIVO=0 ( … )` → `syntax error: unexpected '> '`）。
     * 所有拼进带子 shell 的命令串都用这个形式。
     */
    private static String vivoEnvCommandForm(String mode) {
        return ("1".equals(mode) || "0".equals(mode)) ? "env TIMER_VIVO=" + mode + " " : "";
    }

    private static String quote(String text) {
        return "'" + text.replace("'", "'\\''") + "'";
    }

    private static byte[] readAsset(Context ctx, String name) {
        try (InputStream in = ctx.getAssets().open(name)) {
            return readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static void write(File f, byte[] data) throws Exception {
        File parent = f.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new IllegalStateException("Cannot create directory " + parent);
        }
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(data);
        }
    }
}
