package com.kpgc.timerroot;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.BufferedWriter;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Runs inside the process that Shizuku starts as the shell user (uid 2000,
 * u:r:shell:s0), which is what the exploit needs for tracefs.
 */
public class UserService extends IUserService.Stub {

    /** 服务端版本标记：用来判断当前跑的 UserService 是不是新装的那份。 */
    private static final String BUILD = "1.06";
    private static final String PKG = "com.kpgc.timerroot";
    private static final String BIN = "/data/local/tmp/timer";
    /** 默认 conf 路径；实际使用 confPath，写入失败时会换成备用名。 */
    private static final String CONF = "/data/local/tmp/timer.conf";
    /**
     * 当前实际生效的 conf 路径。
     *
     * 不能写死常量：/data/local/tmp 是全局目录，timer.conf 可能被别的身份
     * （比如某次用 root 跑出来的）创建成只读或别的属主。这时 shell 打开它
     * 会直接 EACCES，而目录本身是可写的 —— 删掉重建就行。删不掉就退到
     * 一个带 pid 的备用文件名，保证流程能继续。
     */
    private volatile String confPath = CONF;
    /** 导入的 conf 放这里：shell 可写，且重启后还在（不像 filesDir 只属于 app）。 */
    private static final String CONFDIR = "/data/local/tmp/conf.d";
    private static final String LOG = "/data/local/tmp/timer.log";
    /** Copied from whichever installed manager ships lib/arm64/libksud.so. */
    private static final String KSUD = "/data/local/tmp/ksud";
    /**
     * 手动指定的管理器包名；存在时优先于自动嗅探。
     * 自动嗅探已经能认任何带 libksud.so 的包，这里只是给"认错了"留一个出口：
     * 设备上同时装了两个管理器、或者某个普通 app 恰好打包了 libksud.so 时用得上。
     */
    private static final String KSU_OVERRIDE = "/data/local/tmp/ksud.pkg.override";
    private static final int MAX_OUTPUT = 20000;

    private Process rootProcess;
    private BufferedWriter rootInput;
    private final BlockingQueue<String> rootLines = new LinkedBlockingQueue<>();
    /** 最近一次成功采用的管理器包名，只用于 info() 展示。 */
    private String lastMgr = "";
    /**
     * vivo 收尾开关："1" 强制走、"0" 强制跳过、空 = 由 conf 的 vivo_disarm 决定。
     * 只影响 timer 的 TIMER_VIVO 环境变量；非 vivo 机型传 "0" 就完全等于旧行为。
     */
    private String vivoMode = "";

    public UserService() {
    }

    public UserService(android.content.Context context) {
    }

    @Override
    public void destroy() {
        closeRootInternal();
        System.exit(0);
    }

    @Override
    public void exit() {
        destroy();
    }

    @Override
    public String install(String apk) {
        try {
            // 准备阶段的必要前置：先清自己上次留下的临时文件。
            // 不清的话，timer.new 一旦被别的身份占用，本次写入就是 EACCES。
            // 这里不删 timer.log，用户还要看"上次运行日志"。
            cleanStaleTemp();
            String release = execOut("uname -r").trim();
            String confPicked = null;
            try (ZipFile zf = new ZipFile(apk)) {
                ZipEntry entry = zf.getEntry("assets/timer");
                if (entry == null) {
                    return "assets/timer not found in " + apk;
                }
                byte[] binData;
                try (InputStream in = zf.getInputStream(entry)) {
                    binData = readBytes(in);
                }
                String tmp = writeBinaryRobust(binData);
                // The old binary may still be mapped by a parked process; rename
                // over it instead of writing in place (ETXTBSY).
                Process move = Runtime.getRuntime().exec(new String[]{"/system/bin/sh",
                        "-c", "chmod 755 " + tmp + " && mv -f " + tmp + " " + BIN});
                move.waitFor();

                /*
                 * 选 conf 的优先级：
                 *   1) 用户导入的 /data/local/tmp/conf.d/<release>.conf
                 *   2) **本机跑通过的存档**（files/conf-archive/<release>.conf）
                 *   3) APK 内置的 assets/conf/
                 * 三者都要求 release 与 uname -r 逐字相同 —— 拿别的内核偏移
                 * 去写内存是 panic，不是"大概能用"。
                 *
                 * 第 2 条是 0.94 加的：推导一次、跑通一次，就把 conf 存下来，
                 * 以后同一台机器直接复用，不必再去找全量包链接。
                 */
                byte[] fallbackData = null;
                String builtinSeen = null;
                String imported = pickExternalConf(release);
                if (imported != null) {
                    try (FileInputStream in = new FileInputStream(imported)) {
                        fallbackData = readBytes(in);
                    }
                    if (fallbackData != null && fallbackData.length > 0) {
                        confPicked = imported;
                    }
                }
                if (confPicked == null) {
                    String archived = pickArchivedConf(release);
                    if (archived != null) {
                        /*
                         * 直接用 cp 落到标准路径，不经过 Java 读字符串：
                         * 用户导入的 conf 可能是 GBK 注释，走 String 会被改写。
                         */
                        String cp = shell("cp -f " + shq(archived) + " " + CONF
                                + " 2>&1; echo __cp:$?");
                        if (cp.contains("__cp:0")) {
                            confPath = CONF;
                            confPicked = "archived:" + archived;
                        }
                    }
                }
                java.util.Enumeration<? extends ZipEntry> en = zf.entries();
                while (confPicked == null && en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    // aapt2 on Windows may store nested asset paths with a
                    // backslash; normalize before matching.
                    String name = e.getName().replace('\\', '/');
                    if (!name.startsWith("assets/conf/") || !name.endsWith(".conf")) {
                        continue;
                    }
                    byte[] data;
                    try (InputStream in = zf.getInputStream(e)) {
                        data = readBytes(in);
                    }
                    // 记住第一份，只用于出错时报告"内置里有哪几份"
                    if (builtinSeen == null) {
                        builtinSeen = name;
                    }
                    String text = new String(data, "UTF-8");
                    Matcher m = Pattern.compile("(?m)^\\s*release\\s*=\\s*\"([^\"]+)\"")
                            .matcher(text);
                    if (m.find() && m.group(1).equals(release)) {
                        confPicked = name;
                        fallbackData = data;
                        break;
                    }
                }
                if (confPicked == null) {
                    /*
                     * No conf matches this release.  Writing the fallback would
                     * run the exploit with another kernel's offsets, which is
                     * how a run turns into a panic instead of a clean failure.
                     */
                    return "conf=none (no config matches release=" + release
                            + "; built-in " + (builtinSeen == null ? "none" : builtinSeen)
                            + "; use \"Import conf\" to add one)";
                }
                if (!confPicked.startsWith("archived:")) {
                    // 存档那份已经 cp 到 CONF 了，重复写会多一次失败窗口
                    confPath = writeConf(fallbackData);
                }
            }
            String carried = backupPreviousLog();
            return "Installed " + new File(BIN).length() + " bytes, release=" + release
                    + ", conf=" + (confPicked == null ? "none" : confPicked)
                    + " (uid=" + android.system.Os.getuid() + ")\n" + prepareKsudForInstall()
                    + "\n" + prepareSystem() + (carried.isEmpty() ? "" : "\n" + carried);
        } catch (Throwable t) {
            return "Install failed: " + t;
        }
    }

    @Override
    public String setVivoMode(String mode) {
        if ("1".equals(mode) || "0".equals(mode)) {
            vivoMode = mode;
        } else {
            vivoMode = "";
        }
        return "vivo=" + (vivoMode.isEmpty() ? "conf" : vivoMode);
    }

    /** 把开关塞进子进程环境；空串表示不下发，交给 conf。 */
    private void applyVivoEnv(ProcessBuilder pb) {
        if (!vivoMode.isEmpty()) {
            pb.environment().put("TIMER_VIVO", vivoMode);
        }
    }

    @Override
    public String run(String args) {
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    "/system/bin/sh", "-c",
                    BIN + " --conf " + confPath + " " + args + " 2>&1");
            pb.directory(new File("/data/local/tmp"));
            pb.redirectErrorStream(true);
            applyVivoEnv(pb);
            Process p = pb.start();
            String text = readAll(p.getInputStream());
            if (!p.waitFor(90, TimeUnit.SECONDS)) {
                return text + "\n[timeout] still running after 90 s — do not kill; reboot to clean up";
            }
            return text;
        } catch (Throwable t) {
            return "Run failed: " + t;
        }
    }

    @Override
    public String runDetached(String args) {
        try {
            String env = vivoMode.isEmpty() ? "" : "TIMER_VIVO=" + vivoMode + " ";
            String cmd = "cd /data/local/tmp && " + env + "setsid " + BIN + " --conf " + confPath
                    + " " + args + " >" + LOG + " 2>&1 </dev/null &";
            Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", cmd});
            Thread.sleep(500);
            return readLogTail();
        } catch (Throwable t) {
            return "Start failed: " + t;
        }
    }

    @Override
    public String readLog() {
        try (FileInputStream in = new FileInputStream(LOG)) {
            // 1 MB 上限：原来的 20 KB 只读了文件头，fake 路线最关键的结尾会被裁掉
            return readAll(in, 1024 * 1024);
        } catch (Throwable t) {
            return "";
        }
    }

    @Override
    public String readLogTail() {
        final int maxBytes = 32 * 1024;
        try {
            File file = new File(LOG);
            long length = file.length();
            long start = Math.max(0, length - maxBytes);
            try (FileInputStream in = new FileInputStream(file)) {
                long skipped = 0;
                while (skipped < start) {
                    long n = in.skip(start - skipped);
                    if (n <= 0) {
                        break;
                    }
                    skipped += n;
                }
                return readAll(in, maxBytes);
            }
        } catch (Throwable t) {
            return "";
        }
    }

    @Override
    public String suQuickCheck() {
        try {
            String first = shell("timeout 3 su -c id 2>&1").trim();
            if (first.contains("uid=0")) {
                return first;
            }
            String fallback = shell("timeout 3 /data/adb/ksu/bin/su -c id 2>&1").trim();
            return fallback.isEmpty() ? first : fallback;
        } catch (Throwable t) {
            return "Quick su verification failed: " + t;
        }
    }

    @Override
    public String openRoot() {
        if (rootProcess != null && rootProcess.isAlive()) {
            return "Root shell is already open";
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(BIN, "--conf", confPath, "shell");
            pb.directory(new File("/data/local/tmp"));
            pb.redirectErrorStream(true);
            applyVivoEnv(pb);
            rootProcess = pb.start();
            rootInput = new BufferedWriter(
                    new OutputStreamWriter(rootProcess.getOutputStream()));
            final BufferedReader reader = new BufferedReader(
                    new InputStreamReader(rootProcess.getInputStream()));
            rootLines.clear();
            Thread pump = new Thread(() -> {
                try {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        rootLines.offer(line);
                    }
                } catch (IOException ignored) {
                }
            });
            pump.setDaemon(true);
            pump.start();
            Thread.sleep(700);
            StringBuilder out = new StringBuilder();
            boolean rooted = false;
            long deadline = System.currentTimeMillis() + 60000;
            long grace = 0;
            while (System.currentTimeMillis() < deadline) {
                String line = rootLines.poll(200, TimeUnit.MILLISECONDS);
                if (line == null) {
                    if (rooted && grace > 0 && System.currentTimeMillis() > grace) {
                        break;
                    }
                    continue;
                }
                out.append(line).append('\n');
                if (!rooted && line.contains("uid=0(root)")) {
                    rooted = true;
                    // 到这里链路已经在这台机器上真实跑通了：把生效的 conf 存一份，
                    // 以后不用再推导、不用再找全量包。放在 break 之前，确保拿到。
                    archiveCurrentConf();
                    // shell 启动时紧接着还会打 Uid/Gid/Cap 和 SELinux 上下文，
                    // 立刻 break 会把这几行丢掉，留 1.2 秒收尾。
                    grace = System.currentTimeMillis() + 1200;
                    continue;
                }
                if (!rooted && (line.contains("shell exec failed")
                        || line.contains("parking without reap"))) {
                    break;
                }
            }
            return (rooted ? "Root acquired\n" : "Root not acquired\n")
                    + out.toString().trim();
        } catch (Throwable t) {
            return "Failed to open root shell: " + t;
        }
    }

    @Override
    public String execRoot(String cmd) {
        if (rootProcess == null || !rootProcess.isAlive()) {
            return "Root shell is not open";
        }
        try {
            rootInput.write(cmd + " 2>&1\necho __END__\n");
            rootInput.flush();
            StringBuilder sb = new StringBuilder();
            long deadline = System.currentTimeMillis() + 30000;
            while (System.currentTimeMillis() < deadline) {
                String line = rootLines.poll(200, TimeUnit.MILLISECONDS);
                if (line == null) {
                    continue;
                }
                if (line.equals("__END__")) {
                    break;
                }
                sb.append(line).append('\n');
            }
            return sb.toString();
        } catch (Throwable t) {
            return "Command failed: " + t;
        }
    }

    @Override
    public String closeRoot() {
        closeRootInternal();
        return "root shell closed";
    }

    /** SELinux / Seccomp / ksud, as shown on the home card. */
    @Override
    public String info() {
        String selinux = execOut("getenforce");
        String seccomp = execOut("grep -m1 Seccomp /proc/self/status | awk '{print $2}'");
        String ksud = "not loaded";
        Matcher m = Pattern.compile("(?:version=|\\[ksu\\] ver=)([^\\n]*)")
                .matcher(readLogTail());
        if (m.find()) {
            ksud = m.group(1).trim();
        } else if (selinux.contains("Permissive")) {
            ksud = "missing";
        }
        String ksu = suId() != null ? "active" : "not loaded";
        String manual = ksuOverride();
        String mgr = manual.isEmpty()
                ? (lastMgr.isEmpty() ? "auto" : "auto:" + lastMgr)
                : "manual:" + manual;
        return "build=" + BUILD + "\nselinux=" + selinux + "\nseccomp=" + seccomp
                + "\nksud=" + ksud + "\nksu=" + ksu + "\nmgr=" + mgr + "\n";
    }

    /**
     * 导出日志。优先写应用侧那份（所有路线都有：shell、诊断、KSU），
     * 再把 /data/local/tmp/timer.log 里的原生输出追加在后面。
     * shell 在 sdcard_rw 组里，可以直接写 FUSE 目录。
     */
    @Override
    public String exportLog(String uiText) {
        try {
            String ts = new java.text.SimpleDateFormat("MMdd-HHmmss", java.util.Locale.US)
                    .format(new java.util.Date());
            StringBuilder sb = new StringBuilder();
            if (uiText != null && !uiText.isEmpty()) {
                sb.append(uiText);
                if (!uiText.endsWith("\n")) {
                    sb.append('\n');
                }
            }
            String raw = "";
            File f = new File(LOG);
            if (f.isFile() && f.length() > 0) {
                sb.append("\n===== /data/local/tmp/timer.log =====\n");
                try (FileInputStream in = new FileInputStream(f)) {
                    sb.append(readAll(in, 1024 * 1024));
                }
            }
            byte[] data = sb.toString().getBytes("UTF-8");
            String[] dirs = {"/sdcard/Download", "/sdcard", "/data/local/tmp"};
            for (String d : dirs) {
                String out = d + "/timer-" + ts + ".log";
                try (FileOutputStream fo = new FileOutputStream(out)) {
                    fo.write(data);
                } catch (Throwable ignored) {
                    continue;
                }
                File o = new File(out);
                if (o.isFile() && o.length() > 0) {
                    return "Log exported: " + out + " (" + o.length() + " bytes)";
                }
            }
            return "Export failed: no writable directory; use adb pull " + LOG;
        } catch (Throwable t) {
            return "Export failed: " + t;
        }
    }

    /**
     * 通过 rootd 执行命令。
     *
     * rootd 的 socket 是 0600 / shell(2000)，所以 App 自己连不上 —— 必须由
     * 这个跑在 shell 域的用户服务代连。这也顺便把权限面收窄成"只有 shell"。
     */
    @Override
    public String rootdExec(String cmd) {
        android.net.LocalSocket sock = new android.net.LocalSocket();
        try {
            sock.connect(new android.net.LocalSocketAddress(
                    "/data/local/tmp/rootd.sock",
                    android.net.LocalSocketAddress.Namespace.FILESYSTEM));
            java.io.OutputStream os = sock.getOutputStream();
            os.write((cmd + "\n").getBytes("UTF-8"));
            os.flush();
            java.io.InputStream in = sock.getInputStream();
            byte[] buf = new byte[8192];
            StringBuilder sb = new StringBuilder();
            int n;
            while ((n = in.read(buf)) > 0) {
                sb.append(new String(buf, 0, n, "UTF-8"));
                int e = sb.indexOf("__END__\n");
                if (e >= 0) {
                    return sb.substring(0, e);
                }
                if (sb.length() > 262144) {
                    break;
                }
            }
            return sb.length() == 0 ? "" : sb.toString();
        } catch (Throwable t) {
            return "rootd unavailable: " + t;
        } finally {
            try {
                sock.close();
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * 在 /data/local/tmp/conf.d 里找 release 与 uname -r 完全一致的那份。
     * 用 grep 一次拿到「路径:声明」，避免逐个读文件。
     */
    /**
     * 已跑通的 conf 存档。
     *
     * 动机：推导一份 conf 必须拿到整包 OTA（几个 GB）或 boot.img，
     * 而那串链接会过期、也经常找不到。既然这台机器已经用某份 conf
     * 真实拿到了 uid=0，它就是这台机器最好的配置——存下来即可。
     *
     * 存到 App 私有目录（/data/user/0/<pkg>/files/conf-archive/），
     * 不受 /data/local/tmp 被清、被 restorecon、或 conf.d 丢失的影响。
     */
    /**
     * 已跑通的 conf 存档。
     *
     * 放在 /sdcard 而不是 App 私有目录，原因有两个：
     *   1. UserService 在 Shizuku 下以 shell(2000) 跑，连 /data/user/0/<pkg> 都进不去；
     *   2. 存档要能被再次读取（install 时选 conf），只有同一个 shell 身份能读写同一个位置。
     * 放 Download 下还有个好处：用户能直接把文件拷走回传，不用 adb pull。
     *
     * 主目录不可用时退回 /data/local/tmp（重启可能被清，聊胜于无）。
     */
    private static final String ARCHIVE_PRIMARY = "/sdcard/Download/TimerRootConfs";
    private static final String ARCHIVE_FALLBACK = "/data/local/tmp/conf-archive";

    /** 返回实际可用的存档目录（每次都探一次，/sdcard 可能还没挂载）。 */
    private String archiveDir() {
        String r = shell("mkdir -p " + ARCHIVE_PRIMARY + " 2>/dev/null; "
                + "[ -w " + ARCHIVE_PRIMARY + " ] && echo A || echo B");
        if (r.contains("A")) {
            return ARCHIVE_PRIMARY;
        }
        shell("mkdir -p " + ARCHIVE_FALLBACK + " 2>/dev/null");
        return ARCHIVE_FALLBACK;
    }

    private static String shq(String s) {
        return s == null ? "''" : "'" + s.replace("'", "'\\''") + "'";
    }

    /** 存档里有这个 release 就返回它的路径。 */
    private String pickArchivedConf(String release) {
        String dir = archiveDir();
        String path = dir + "/" + release + ".conf";
        String r = shell("[ -s " + shq(path) + " ] && echo __has");
        return r.contains("__has") ? path : null;
    }

    /**
     * 拿到 uid=0 之后调用：把当前生效的 conf 存一份。
     *
     * 只认 confPath 里真实存在的文件 —— 不做"从 assets 再复制一遍"，
     * 避免把没跑通的配置误标成已验证。
     */
    private void archiveCurrentConf() {
        try {
            String text = shell("cat " + confPath + " 2>/dev/null");
            Matcher m = Pattern.compile("(?m)^\\s*release\\s*=\\s*\"([^\"]+)\"").matcher(text);
            if (!m.find()) {
                return;
            }
            String release = m.group(1);
            String dir = archiveDir();
            String dst = dir + "/" + release + ".conf";
            String r = shell("cp -f " + confPath + " " + shq(dst) + " 2>&1; echo __cp:$?");
            if (!r.contains("__cp:0")) {
                android.util.Log.w("TimerRoot", "conf archive failed: " + r.trim());
                return;
            }
            String meta = "release=" + release
                    + "\nmodel=" + android.os.Build.MODEL
                    + "\nbuild=" + android.os.Build.DISPLAY
                    + "\nsaved_at=" + System.currentTimeMillis()
                    + "\nfrom=" + confPath + "\n";
            shell("printf '%s' " + shq(meta) + " > " + shq(dir + "/" + release + ".meta") + " 2>/dev/null");
            shell("ls -1t " + dir + "/*.conf 2>/dev/null | tail -n +21 | xargs -r rm -f 2>/dev/null");
            android.util.Log.i("TimerRoot", "conf archived: " + dst);
        } catch (Throwable t) {
            android.util.Log.w("TimerRoot", "conf archive failed: " + t);
        }
    }

    @Override
    public String listArchived() {
        String dir = archiveDir();
        String listing = shell("ls -1 " + dir + "/*.conf 2>/dev/null");
        if (listing.trim().isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (String path : listing.split("\n")) {
            path = path.trim();
            if (!path.endsWith(".conf")) {
                continue;
            }
            String name = path.substring(path.lastIndexOf('/') + 1);
            String release = name.substring(0, name.length() - ".conf".length());
            String meta = shell("cat " + shq(dir + "/" + release + ".meta") + " 2>/dev/null");
            String model = "";
            long saved = 0;
            for (String line : meta.split("\n")) {
                if (line.startsWith("model=")) {
                    model = line.substring(6).trim();
                } else if (line.startsWith("saved_at=")) {
                    try {
                        saved = Long.parseLong(line.substring(9).trim());
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
            String size = shell("stat -c %s " + shq(path) + " 2>/dev/null").trim();
            if (size.isEmpty()) {
                size = "0";
            }
            sb.append(release).append('|').append(model).append('|')
                    .append(saved).append('|').append(size).append('\n');
        }
        return sb.toString().trim();
    }

    @Override
    public String exportArchived(String release) {
        if (release == null || release.isEmpty() || release.contains("/")) {
            return "Invalid release";
        }
        String dir = archiveDir();
        String src = dir + "/" + release + ".conf";
        String dest = "/sdcard/Download/conf-" + release + ".conf";
        String r = shell("[ -s " + shq(src) + " ] && cp -f " + shq(src) + " " + shq(dest)
                + " 2>&1; echo __cp:$?");
        if (!r.contains("__cp:0")) {
            return "Export failed: " + r.trim();
        }
        return dest;
    }

    @Override
    public String archiveConfNow() {
        if (!new File(confPath).isFile()) {
            return "Skipped: no active conf";
        }
        archiveCurrentConf();
        String dir = archiveDir();
        String newest = shell("ls -1t " + dir + "/*.conf 2>/dev/null | head -n 1").trim();
        if (newest.isEmpty()) {
            return "Skipped: no usable file in the archive";
        }
        String name = newest.substring(newest.lastIndexOf('/') + 1);
        String size = shell("stat -c %s " + shq(newest) + " 2>/dev/null").trim();
        return "Archived " + name + " (" + size + " bytes)";
    }


    private String pickExternalConf(String release) {
        String listing = shell("mkdir -p " + CONFDIR + " 2>/dev/null; "
                + "grep -H '^[[:space:]]*release[[:space:]]*=' " + CONFDIR
                + "/*.conf 2>/dev/null");
        Pattern p = Pattern.compile("release\\s*=\\s*\"([^\"]+)\"");
        for (String line : listing.split("\n")) {
            int c = line.indexOf(':');
            if (c <= 0) {
                continue;
            }
            Matcher m = p.matcher(line.substring(c + 1));
            if (m.find() && m.group(1).equals(release)) {
                return line.substring(0, c).trim();
            }
        }
        return null;
    }

    /**
     * 导入一份 conf（文本由 App 侧从文件选择器读出后经 binder 传进来）。
     * 只做校验 + 落盘，不立刻生效 —— 下次「准备」时按 release 匹配取用。
     */
    @Override
    public String importConf(String name, String text) {
        try {
            if (text == null || text.trim().isEmpty()) {
                return "Import failed: file is empty";
            }
            Matcher m = Pattern.compile("(?m)^\\s*release\\s*=\\s*\"([^\"]+)\"")
                    .matcher(text);
            String rel = m.find() ? m.group(1).trim() : null;
            if (rel == null) {
                return "Import failed: no 'release = \"…\"' line found; this does not look like a TimerUAF conf";
            }
            for (String k : new String[]{"timer_site", "selinux_state", "task_cred_off",
                    "copy_process_low21", "task_alloc_bytes", "ksu_kmi"}) {
                if (!Pattern.compile("(?m)^\\s*" + k + "\\s*=").matcher(text).find()) {
                    return "Import failed: missing required field " + k + " (the binary will refuse to start)";
                }
            }
            File dir = new File(CONFDIR);
            if (!dir.isDirectory() && !dir.mkdirs()) {
                return "Import failed: cannot create directory " + CONFDIR;
            }
            /*
             * 0.81：conf.d 可能是之前 uid 0 提权时建的，owner 变成 root、
             * mode 0700/0755。本进程是 Shizuku 拉起的 uid 2000，既不是 owner
             * 也不是 group，open(O_WRONLY) 直接 EACCES——这就是日志里
             * `conf.d/xxx.conf: open failed: EACCES` 的来源，而且目录躺在
             * /data 分区，重启也不会消失，所以每次导入都撞同一堵墙。
             * 父目录 /data/local/tmp 的 owner 是 shell，删得掉这个子目录，
             * 所以先重建再写。
             */
            if (!dir.canWrite()) {
                String why = rebuildConfDir();

                if (why != null) {
                    return "Import failed: " + why;
                }
            }
            String safe = (name == null || name.trim().isEmpty() ? rel : name.trim())
                    .replaceAll("[^A-Za-z0-9._-]", "_");
            if (!safe.endsWith(".conf")) {
                safe += ".conf";
            }
            File out = new File(dir, safe);
            if (!writeConfText(out, text)) {
                /* 目录能写但文件写不进：旧文件是 root 建的，或目录刚被改回权限 */
                String why = rebuildConfDir();

                if (why != null || !writeConfText(out, text)) {
                    return "Import failed: cannot write to " + out
                            + (why != null ? " (" + why + ")" : "; still failing after recreating the directory");
                }
            }
            String uname = execOut("uname -r").trim();
            boolean match = rel.equals(uname);
            return "Imported " + out.getAbsolutePath() + " (" + out.length() + " bytes)\n"
                    + "  release = " + rel + "\n"
                    + (match ? "  matches this device; it will be used for preparation automatically"
                             : "  Note: this device is " + uname + "; it does not match and will not be used");
        } catch (Throwable t) {
            return "Import failed: " + t;
        }
    }

    /** 0.81：把文本写进 conf 文件。成功返回 true，任何异常都当失败。 */
    private static boolean writeConfText(File f, String text) {
        try (FileOutputStream fo = new FileOutputStream(f)) {
            fo.write(text.getBytes("UTF-8"));
            f.setReadable(true, false);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * 0.81：重建 /data/local/tmp/conf.d。
     *
     * 触发场景：目录是提权后 uid 0 的进程建的，owner=root，Shizuku 的 uid 2000
     * 写不进去。重建之所以可行，是因为父目录 /data/local/tmp 的 owner 是 shell，
     * 删子目录只看父目录的 w 权限，跟子目录自己的 owner 无关。
     *
     * 能读就先 cp 到 .bak，删干净重建，再把 .conf 搬回来；搬不回来也不报错，
     * 因为原目录本来就可能读不到。
     *
     * @return null 表示成功，否则是给人看的原因
     */
    private String rebuildConfDir() {
        String bak = CONFDIR + ".bak";

        shell("rm -rf " + bak + " 2>/dev/null");
        shell("cp -r " + CONFDIR + " " + bak + " 2>/dev/null");
        shell("rm -rf " + CONFDIR + " 2>/dev/null");
        File dir = new File(CONFDIR);
        boolean made = dir.isDirectory() || dir.mkdirs();

        if (!made) {
            /* Java 的 mkdir 对 0771 父目录偶尔判失败，交给 sh 再来一次 */
            shell("mkdir -p " + CONFDIR + " 2>/dev/null");
            made = dir.isDirectory();
        }
        if (!made) {
            return CONFDIR + " cannot be removed or created (were /data/local/tmp permissions changed?)";
        }
        dir.setReadable(true, false);
        dir.setWritable(true, false);
        dir.setExecutable(true, false);
        shell("cp " + bak + "/*.conf " + CONFDIR + "/ 2>/dev/null");
        shell("rm -rf " + bak + " 2>/dev/null");
        return null;
    }

    /**
     * 真的跑一次 su 并返回 id 输出；没拿到 uid=0 就返回 null。
     *
     * 本进程是 Shizuku 拉起来的 uid=2000 shell，所以「uid=0」只可能来自
     * KernelSU 的提权 —— 这就是它有没有生效的判据。特意不查
     * /system/bin/su 是否存在：内建 su 是内核在 execve 里顶上去的，磁盘上没这个文件，
     * 恰恰是没被 KSU 接管时才会露出一个真的（或无用的）存根。
     */
    private String suId() {
        String r = shell("timeout 2 su -c id 2>&1");
        if (r.contains("uid=0")) {
            return r;
        }
        r = shell("timeout 2 /data/adb/ksu/bin/su -c id 2>&1");
        if (r.contains("uid=0")) {
            return r;
        }
        return null;
    }

    /**
     * 端到端验证：以 shell(2000) 身份真的跑一次 su，看拿到的到底是不是 u:r:ksu:s0。
     *
     * 不能先看 /system/bin/su 在不在 —— KernelSU / KernelSU-Next 的 su 是内核
     * 内建的：sucompat 在 do_execveat_common 里把这条路径换成内核里的 blob，
     * 用 memfd 起进程（模块里的 "install su session fd failed" 就是这段），
     * 磁盘上根本没有这个文件。反过来，ColorOS 某些版本确实带了一个没用的
     * /system/bin/su 存根，文件在也不代表 hook 生效。所以只看执行结果。
     */
    @Override
    public String suCheck() {
        StringBuilder sb = new StringBuilder();
        String mods = execOut("grep '^kernelsu ' /proc/modules 2>/dev/null");
        sb.append("module: ")
                .append(mods.isEmpty() || "unknown".equals(mods) ? "Not loaded" : mods.trim())
                .append('\n');

        String hit = null;
        String via = null;
        String firstErr = null;
        for (String cand : new String[]{"su", "/system/bin/su",
                "/data/adb/ksu/bin/su", "/data/local/tmp/ksud su"}) {
            String r = shell("timeout 8 " + cand + " -c id 2>&1");
            if (r.contains("uid=0")) {
                hit = r;
                via = cand;
                break;
            }
            if (firstErr == null && !r.isEmpty()) {
                firstErr = cand + " -> " + r.trim();
            }
        }
        if (hit != null) {
            sb.append("via: ").append(via).append('\n');
            sb.append("id: ").append(hit.trim()).append('\n');
        } else {
            sb.append("id: failed (")
                    .append(firstErr == null ? "no output" : firstErr)
                    .append(")\n");
        }
        sb.append("getenforce: ").append(execOut("getenforce")).append('\n');
        // /data/adb 是 0700 root，shell 直接 ls 永远 Permission denied —— 必须借 su 才看得见
        String ksuDir = via == null ? "n/a (su unavailable)"
                : shell("timeout 6 " + via + " -c 'ls -ld /data/adb/ksu /data/adb/ksu/bin 2>&1'");
        sb.append("ksu_dir: ").append(ksuDir.trim().replace('\n', ' ')).append('\n');
        return sb.toString();
    }

    @Override
    public String rebootDevice() {
        int rc = execCode("/system/bin/svc power reboot");
        if (rc != 0) {
            rc = execCode("/system/bin/su -c reboot");
        }
        if (rc != 0) {
            rc = execCode("/system/bin/reboot");
        }
        return rc == 0 ? "rebooting" : "reboot failed (rc=" + rc + ")";
    }

    private int execCode(String cmd) {
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true).start();
            return p.waitFor();
        } catch (Throwable t) {
            return -1;
        }
    }

    /**
     * Finds a root manager by content, not by package name: any installed app
     * whose nativeLibraryDir holds libksud.so is a valid manager, so forks and
     * renamed builds work without a rebuild.  The first hit is copied to
     * /data/local/tmp/ksud, which is what the late-load stage prefers; an
     * existing copy (manual push, or a manager that was since uninstalled) is
     * kept.
     */
    /**
     * 跑漏洞前的固定步骤：清掉后台进程并刷盘。
     *
     * 抢页输掉的典型原因是"页刚释放就被别的分配拿走"，后台进程越少，
     * 竞态窗口里发生的分配就越少。am kill-all 走 binder，shell 有
     * KILL_BACKGROUND_PROCESSES 权限；失败了也继续跑，只是记一行警告。
     */
    /**
     * 上一次运行的原生日志在 /data/local/tmp/timer.log，重启后仍在，但只有 shell
     * 读得到；而重启后 Shizuku 一定是停的，App 根本连不上用户服务，也就导不出来。
     * 所以在每次开跑之前，先把它拷到 App 自己的外部目录（shell 可写、App 免权限可读），
     * 这样即使这次把内核跑崩，证据也留在了 /sdcard 上。
     */
    private String backupPreviousLog() {
        try {
            File log = new File(LOG);
            if (!log.isFile() || log.length() == 0) {
                return "";
            }
            long size = log.length();
            String dir = "/sdcard/Android/data/" + PKG + "/files";
            String dst = dir + "/last-run.log";
            /* 大日志只保留尾部，避免把 install() 的关键路径拖到几十秒。 */
            String r = shell("mkdir -p " + dir + " 2>/dev/null; "
                    + "toybox timeout 1 tail -c 262144 " + LOG + " > " + dst
                    + " 2>/dev/null; echo __bk=$?").trim();
            if (r.contains("__bk=0")) {
                return "Previous log tail backed up: " + dst + " (original file " + size + " bytes)";
            }
            /* 外部目录不可写时退回 /data/local/tmp，等 Shizuku 起来还能导 */
            shell("toybox timeout 1 tail -c 262144 " + LOG + " > " + LOG
                    + ".prev 2>/dev/null");
            return "Log backup failed (" + r + "); kept " + LOG + ".prev";
        } catch (Throwable t) {
            return "Log backup error: " + t;
        }
    }

    private String prepareSystem() {
        String r = shell("toybox timeout 1 am kill-all 2>&1; rc=$?; echo __prep_done:$rc");
        boolean ok = r.contains("__prep_done:0");
        return ok ? "Background cleanup completed (waited up to 1 s)"
                : "Background cleanup timed out or failed; continuing with the exploit";
    }

    /**
     * 找 root 管理器：按内容找 libksud.so，不看包名。
     *
     * /data/app 从 Android 11 起对 shell 是 0771（只有 x、没有 r），find 第一步
     * opendir 就 EACCES；但通过 pm 走 binder 列包、拿到完整 apk 路径之后直接
     * stat 是允许的。所以顺序是：
     *   1. pm list packages -f，逐个看 <apk 同目录>/lib/<abi>/libksud.so
     *   2. 没解压出来（extractNativeLibs=false）就从管理器 APK 里抽
     *   3. 老设备上 find /data/app 兜底
     */
    /** 已知的管理器包名，排在前面；其余带 libksud.so 的包只作后备。 */
    private static final String[] KSU_PACKAGES = {
            "me.weishu.kernelsu", "me.weishu.kernelsu.pr", "me.weishu.kernelsu.next",
            "com.rifsxd.ksunext", "com.sukisu.ultra", "com.sukisu.nova",
            "com.resukisu.resukisu",
            "org.bakasu.bakasu", "me.yuki.fina", "com.kowx712.supermanager"
    };

    private static int ksuRank(String pkg) {
        for (int i = 0; i < KSU_PACKAGES.length; i++) {
            if (KSU_PACKAGES[i].equals(pkg)) {
                return i;
            }
        }
        return KSU_PACKAGES.length;
    }

    private String prepareKsud() {
        String want = ksuOverride();

        if (!want.isEmpty()) {
            String forced = adoptFromApks(listApks(), want);
            if (forced != null) {
                return forced + " (manually selected " + want + ")";
            }
            return "Selected " + want + " has no libksud.so; falling back to auto\n"
                    + prepareKsudAuto();
        }

        String cached = cachedKsud();
        if (!cached.isEmpty()) {
            return cached;
        }
        return prepareKsudAuto();
    }

    /**
     * 安装阶段只复用现成 ksud；默认情况下让 timer 的 late-load 在内核执行阶段
     * 自己按已知管理器列表识别，避免把 pm 全量扫描和 APK 解压放在提权前。
     */
    private String prepareKsudForInstall() {
        String want = ksuOverride();
        if (!want.isEmpty()) {
            String forced = adoptFromApks(listApks(), want);
            if (forced != null) {
                return forced + " (manually selected " + want + ")";
            }
            return "Selected manager unavailable; built-in late-load will keep detecting: " + want;
        }
        /* native 阶段会优先复用 /data/local/tmp/ksud；这里不再启动额外
         * shell 检查，避免准备阶段被无意义的状态读取拖慢。 */
        return "ksud=deferred (handled by built-in late-load during kernel execution)";
    }

    /** 自动流程优先复用已复制的有效 ksud，避免每次提权都重新扫包/解压。 */
    private String cachedKsud() {
        File file = new File(KSUD);
        if (!isElf(file)) {
            return "";
        }
        String sidecar = readFirstLine(new File(KSUD + ".pkg"));
        String pkg = sidecar;
        int bar = sidecar.indexOf('|');
        if (bar > 0) {
            pkg = sidecar.substring(0, bar);
        }
        if (!pkg.isEmpty()) {
            lastMgr = pkg;
        }
        /*
         * 光"是 ELF"不够，还得真能 late-load。
         *
         * 实测（K12x 2026-12-06）：管理器 12-04 16:19 从 3.0.0-83 升到 3.3.1，
         * 但 /data/local/tmp/ksud 一直是 16:19 那份旧的，缓存只看包名
         * （ksud.pkg 里还是 me.weishu.kernelsu），于是天天复用一份没有
         * late-load 的 ksud —— KSU 永远装不上，而日志里只看得到
         * "unrecognized subcommand 'late-load'"。
         * 把能力探测放进缓存命中条件，换管理器后自然失效重取。
         */
        // 判据与 prepareKsudAuto 共用：能 late-load 才算可用。
        boolean canLateLoad = probeKsudUsable();
        if (!canLateLoad) {
            android.util.Log.w("TimerRoot", "Cached ksud does not support late-load; extracting from the manager again");
            return "";
        }
        return "ksud=" + KSUD + " (reusing existing file"
                + (pkg.isEmpty() ? "" : ", pkg=" + pkg) + ")";
    }

    private static boolean isElf(File file) {
        if (!file.isFile() || file.length() < 4) {
            return false;
        }
        try (FileInputStream in = new FileInputStream(file)) {
            return in.read() == 0x7f && in.read() == 'E'
                    && in.read() == 'L' && in.read() == 'F';
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String readFirstLine(File file) {
        if (!file.isFile()) {
            return "";
        }
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                new FileInputStream(file), "UTF-8"))) {
            String line = in.readLine();
            return line == null ? "" : line.trim();
        } catch (Throwable ignored) {
            return "";
        }
    }

    /** pm 列包并排序；prepareKsud 和管理器列表共用。 */
    private java.util.List<String[]> listApks() {
        java.util.ArrayList<String[]> apks = new java.util.ArrayList<>();
        String listing = shell("pm list packages -f 2>/dev/null");
        for (String line : listing.split("\n")) {
            line = line.trim();
            if (!line.startsWith("package:")) {
                continue;
            }
            String body = line.substring(8);
            int eq = body.lastIndexOf('=');
            if (eq <= 0) {
                continue;
            }
            apks.add(new String[]{body.substring(0, eq), body.substring(eq + 1)});
        }
        // pm 是按下标顺序输出的，com.* 会排在 me.* 前面；不排序就会选中
        // 某个碰巧带 libksud.so 的普通 app（实测选到了 com.sevenk.core）。
        apks.sort((a, b) -> Integer.compare(ksuRank(a[1]), ksuRank(b[1])));
        return apks;
    }

    /**
     * 自动挑一个能用的 ksud。
     *
     * 判断依据**不是包名**，而是能力：
     *   1) 该包的 lib/<abi>/libksud.so 真的存在（所有 KSU 管理器变体都靠它提供 ksud，
     *      KernelSU / Next / SukiSU Ultra / Nova / ReSukiSU / 以后新分叉都逃不掉这条）；
     *   2) 抽出来之后跑一次 `ksud late-load --help`，确认它真能 late-load
     *      —— 这一步能挡掉「碰巧带 libksud.so 的普通 app」和「过于老的管理器」。
     *
     * 排序只影响尝试顺序，不影响能否被选中：
     *   用户手动指定的包 > APK 最近安装/更新的 > 其它。
     * 所以新增管理器变体不需要改代码。
     */
    private String prepareKsudAuto() {
        java.util.List<String[]> apks = listApks();
        String override = ksuOverride();

        java.util.List<String[]> cands = new java.util.ArrayList<>();
        for (String[] a : apks) {
            File dir = new File(a[0]).getParentFile();
            if (dir == null) {
                continue;
            }
            for (String abi : new String[]{"arm64", "arm"}) {
                File c = new File(dir, "lib/" + abi + "/libksud.so");
                if (c.isFile()) {
                    cands.add(new String[]{c.getAbsolutePath(), a[1], srcSig(a[0])});
                    break;
                }
            }
        }
        /*
         * 名字不叫 libksud.so 的管理器：SukiSU Nova 把 ksud 混淆成了
         * liblaapkjdiji.so（6.8MB，内含 late-load / kernelsu.ko / boot-patch），
         * 光认文件名会一个都匹配不到。
         *
         * 这里按「内容」补一遍：单条 shell 里遍历所有包，取 >1MB 的 .so，
         * grep 到 late-load 就认定是 ksud。整条命令在设备侧跑，扫一百多个包
         * 也只占一次往返。
         */
        if (cands.isEmpty()) {
            String listing = shell(
                    "for l in $(pm list packages -f 2>/dev/null | sed 's/^package://'); do "
                            + "apk=${l%%=*}; pkg=${l##*=}; d=${apk%/*}; "
                            + "for f in \"$d\"/lib/arm64/*.so \"$d\"/lib/arm/*.so; do "
                            + "[ -s \"$f\" ] || continue; "
                            + "sz=$(stat -c %s \"$f\" 2>/dev/null); "
                            + "[ \"${sz:-0}\" -gt 1000000 ] || continue; "
                            + "grep -qa 'late-load' \"$f\" 2>/dev/null && { "
                            + "echo \"$pkg|$f|$(stat -c '%s:%Y' \"$apk\" 2>/dev/null)\"; break 2; }; "
                            + "done; done");
            for (String line : listing.split("\n")) {
                line = line.trim();
                if (line.split("\\|").length < 3) {
                    continue;
                }
                String[] parts = line.split("\\|", 3);
                cands.add(new String[]{parts[1], parts[0], parts[2]});
            }
        }
        cands.sort((x, y) -> {
            int ox = override.equals(x[1]) ? 0 : 1;
            int oy = override.equals(y[1]) ? 0 : 1;
            if (ox != oy) {
                return Integer.compare(ox, oy);
            }
            return Long.compare(stamp(y[2]), stamp(x[2]));
        });

        for (String[] c : cands) {
            adoptKsud(c[0], c[1], "lib");
            if (probeKsudUsable()) {
                return "ksud=" + KSUD + " (source=" + c[0] + ", pkg=" + c[1]
                        + ", ver=" + ksudVersion() + ")";
            }
            android.util.Log.w("TimerRoot", "Candidate ksud unavailable: " + c[0] + " ver=" + ksudVersion());
        }

        // lib 目录里没有（extractNativeLibs=false 的包只在 APK 内）：只打开名字像管理器的
        // 包，避免几百次解压；抽出来同样要过 late-load 探测。
        java.util.List<String[]> apkCands = new java.util.ArrayList<>();
        for (String[] a : apks) {
            if (!looksLikeManager(a[1])) {
                continue;
            }
            apkCands.add(new String[]{a[0], a[1], srcSig(a[0])});
        }
        apkCands.sort((x, y) -> Long.compare(stamp(y[2]), stamp(x[2])));
        for (String[] a : apkCands) {
            String r = extractKsud(a[0], a[1]);
            if (r != null && probeKsudUsable()) {
                return r;
            }
        }

        // 老设备/异常布局兜底
        String found = shell("find /data/app -name libksud.so -path '*/lib/arm64/*'"
                + " 2>/dev/null | head -1").trim();
        if (found.isEmpty()) {
            found = shell("find /data/app -name libksud.so 2>/dev/null | head -1").trim();
        }
        if (!found.isEmpty()) {
            adoptKsud(found, "", "find");
            if (probeKsudUsable()) {
                return "ksud=" + KSUD + " (source=" + found + ", ver=" + ksudVersion() + ")";
            }
        }
        return "ksud=none (scanned " + apks.size() + " packages; no libksud.so with late-load support; "
                + "no dynamically loadable manager is installed)";
    }

    /** sidecar 里的 "大小:修改时间" 取出 mtime，用于排序。 */
    private static long stamp(String sig) {
        int c = sig == null ? -1 : sig.indexOf(':');
        if (c < 0) {
            return 0;
        }
        try {
            return Long.parseLong(sig.substring(c + 1));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** 当前 KSUD 是否真能 late-load（能力探测，不认版本号也不认文件名）。 */
    private boolean probeKsudUsable() {
        try {
            String p = shell(KSUD + " late-load --help 2>&1 | head -4").trim();
            return p.contains("late-load") && !p.contains("unrecognized")
                    && (p.contains("kernelsu.ko") || p.contains("Usage: ksud"));
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean looksLikeManager(String pkg) {
        String p = pkg.toLowerCase();
        /* 只做"要不要打开 APK 抽一下"的粗筛，命中率不重要；
         * 真正的判据始终是包里有没有 libksud.so。 */
        return p.contains("ksu") || p.contains("sukisu") || p.contains("kernelsu")
                || p.contains("supermanager") || p.contains("bakasu")
                || p.contains("yuki.fina");
    }

    /** 手动指定：从指定包取 libksud.so，取不到返回 null（调用方回落自动）。 */
    private String adoptFromApks(java.util.List<String[]> apks, String pkg) {
        for (String[] a : apks) {
            if (!pkg.equals(a[1])) {
                continue;
            }
            File dir = new File(a[0]).getParentFile();
            if (dir != null) {
                for (String abi : new String[]{"arm64", "arm"}) {
                    File c = new File(dir, "lib/" + abi + "/libksud.so");
                    if (c.isFile()) {
                        return adoptKsud(c.getAbsolutePath(), pkg, "lib/" + abi);
                    }
                }
            }
            // extractNativeLibs=false：libksud.so 只在 APK 里
            return extractKsud(a[0], pkg);
        }
        return null;
    }

    private String ksuOverride() {
        String s = readFirstLine(new File(KSU_OVERRIDE));
        return s.contains(".") ? s : "";
    }

    /**
     * 列出可用的管理器，供界面手选。
     * 每行 "包名<TAB>apk 路径<TAB>来源"，只列真正带 libksud.so 的包，
     * 外加名字像管理器的包（它们的 libksud.so 可能在 APK 里，要抽才知道）。
     */
    @Override
    public String ksuManagers() {
        StringBuilder sb = new StringBuilder();
        for (String[] a : listApks()) {
            String how = "";
            File dir = new File(a[0]).getParentFile();
            if (dir != null) {
                for (String abi : new String[]{"arm64", "arm"}) {
                    if (new File(dir, "lib/" + abi + "/libksud.so").isFile()) {
                        how = "lib/" + abi;
                        break;
                    }
                }
            }
            if (how.isEmpty()) {
                if (!looksLikeManager(a[1])) {
                    continue;
                }
                how = "apk";
            }
            sb.append(a[1]).append('\t').append(a[0]).append('\t').append(how).append('\n');
        }
        return sb.toString();
    }

    /** 写/清覆盖文件，然后立刻按新选择重跑一次 ksud 定位。 */
    @Override
    public String setKsuManager(String pkg) {
        if (pkg == null || pkg.isEmpty() || "auto".equals(pkg)) {
            shell("rm -f " + KSU_OVERRIDE);
            return "Auto-detect restored\n" + prepareKsud();
        }
        if (!pkg.matches("[A-Za-z0-9._]+")) {
            return "Invalid package name: " + pkg;
        }
        shell("printf '%s' '" + pkg + "' > " + KSU_OVERRIDE);
        return "Selected " + pkg + "\n" + prepareKsud();
    }

    /** 复用已有副本（必须是真 ELF、且来自同一份源文件），否则从 src 复制并写 sidecar。 */
    private String adoptKsud(String src, String pkg, String how) {
        /*
         * sidecar 现在是 "包名|源文件大小:修改时间"。
         * 只比包名是不够的：管理器原地升级后包名不变，旧 ksud 会被一直沿用
         * （K12x 就是这样卡住的）。加上源文件指纹，管理器一换就会重取。
         */
        String sig = srcSig(src);
        String sidecar = readFirstLine(new File(KSUD + ".pkg"));
        String cachedPkg = sidecar;
        String cachedSig = "";
        int bar = sidecar.indexOf('|');
        if (bar > 0) {
            cachedPkg = sidecar.substring(0, bar);
            cachedSig = sidecar.substring(bar + 1);
        }
        boolean existing = isElf(new File(KSUD)) && pkg.equals(cachedPkg) && sig.equals(cachedSig);
        if (!pkg.isEmpty()) {
            lastMgr = pkg;
        }
        if (existing) {
            return "ksud=" + KSUD + " (reusing existing file, source=" + src
                    + ", method=" + how + ", ver=" + ksudVersion() + ")";
        }
        shell("cp '" + src + "' " + KSUD + ".new 2>&1; chmod 755 " + KSUD
                + ".new 2>/dev/null; mv -f " + KSUD + ".new " + KSUD);
        if (!new File(KSUD).isFile()) {
            return "ksud=copy failed, source " + src;
        }
        writePkgLine(pkg.isEmpty() ? "" : pkg + "|" + sig);
        return "ksud=" + KSUD + " (source=" + src + ", method=" + how
                + (pkg.isEmpty() ? "" : ", pkg=" + pkg)
                + ", ver=" + ksudVersion() + ")";
    }

    /** 源文件的 "大小:修改时间"，用来判断管理器是否换过。 */
    private String srcSig(String path) {
        try {
            String s = shell("stat -c '%s:%Y' '" + path + "' 2>/dev/null").trim();
            return s.isEmpty() ? "0:0" : s;
        } catch (Throwable t) {
            return "0:0";
        }
    }

    /** ksud 的版本串里带 KMI，准备阶段就能看出和内核是否匹配。 */
    private String ksudVersion() {
        String v = shell(KSUD + " --version 2>&1 | head -1").trim();
        return v.isEmpty() ? "unknown" : v;
    }

    /** libksud.so 打包在 APK 里时直接抽出来。 */
    private String extractKsud(String apk, String pkg) {
        try (ZipFile zf = new ZipFile(apk)) {
            ZipEntry e = zf.getEntry("lib/arm64/libksud.so");
            if (e == null) {
                e = zf.getEntry("lib/arm/libksud.so");
            }
            if (e == null) {
                return null;
            }
            String tmp = KSUD + ".new";
            try (InputStream in = zf.getInputStream(e);
                 FileOutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            shell("chmod 755 " + tmp + " 2>/dev/null; mv -f " + tmp + " " + KSUD);
            if (!new File(KSUD).isFile()) {
                return null;
            }
            writePkgLine(pkg.isEmpty() ? "" : pkg + "|" + srcSig(apk));
            return "ksud=" + KSUD + " (extracted from APK: " + apk + ", pkg=" + pkg + ")";
        } catch (Throwable t) {
            return null;
        }
    }

    private void writePkg(String pkg) {
        if (pkg == null || pkg.isEmpty() || !pkg.contains(".")) {
            return;
        }
        writePkgLine(pkg);
    }

    /** 原样写 sidecar（可带 "包名|指纹"），允许空串表示"来源未知但内容已就位"。 */
    private void writePkgLine(String line) {
        try (FileOutputStream out = new FileOutputStream(KSUD + ".pkg")) {
            out.write((line == null ? "" : line).getBytes("UTF-8"));
        } catch (Throwable ignored) {
        }
    }

    /** Shell output without the "unknown" placeholder execOut uses. */
    /**
     * 把 conf 落到磁盘，并返回真正生效的路径。
     *
     * 关键点：FileOutputStream 不会先删旧文件。目标已存在且不可写时
     * （只读、或属主是 root）会抛 FileNotFoundException/EACCES，这是
     * "安装失败：open failed: EACCES" 的唯一成因。所以这里：
     *   1) 先删；删不掉用 sh -c rm -f 再删
     *   2) 删完还写不进去，就换 /data/local/tmp/timer.<pid>.conf
     * 三条路径都会把文件设成 world-readable，保证 timer 进程（shell）能读。
     */
    private String writeConf(byte[] data) throws IOException {
        IOException last = null;

        for (int attempt = 0; attempt < 2; attempt++) {
            File target = new File(CONF);

            if (target.exists()) {
                if (!target.delete()) {
                    shell("rm -f " + CONF + " 2>&1");
                }
            }
            try (FileOutputStream out = new FileOutputStream(target)) {
                out.write(data);
            } catch (IOException e) {
                last = e;
                shell("rm -f " + CONF + " 2>&1");
                continue;
            }
            target.setReadable(true, false);
            return CONF;
        }

        File alt = new File("/data/local/tmp/timer."
                + android.os.Process.myPid() + ".conf");
        try (FileOutputStream out = new FileOutputStream(alt)) {
            out.write(data);
        }
        alt.setReadable(true, false);
        android.util.Log.w("TimerRoot", "timer.conf is not writable (" + last
                + "); using " + alt);
        return alt.getAbsolutePath();
    }

    /**
     * 判断某个 /data/local/tmp 下的文件名是否属于"本工具可清的临时残留"。
     *
     * 只认三类：
     *   timer.new              本次马上要重写的目标
     *   timer.new.<pid>        上次写不进去时回退用的唯一名
     *   timer.<pid>.conf       上次回退用的 conf 副本（当前进程自己那份除外）
     *
     * 明确不动：timer（还要按固定路径调用）、timer.conf（当前有效）、
     * timer.log（用户要看上次日志）、conf.d（用户导入的配置）、ksud*（late-load 要用）。
     */
    private boolean isTempArtifact(String name) {
        if ("timer.new".equals(name)) {
            return true;
        }
        if (name.startsWith("timer.new.")) {
            return true;
        }
        if (name.startsWith("timer.") && name.endsWith(".conf")) {
            /*
             * 注意 "timer.conf" 本身也满足上面两个条件，但它是**当前正在用的
             * conf**，不是残留。它长 10 个字符，减掉前缀 6 和后缀 5 之后是
             * substr(6, 5) —— 直接抛 StringIndexOutOfBoundsException
             * (begin 6, end 5, length 10)，把整个 install() 带崩。
             * 所以必须先判长度。
             */
            int from = "timer.".length();
            int to = name.length() - ".conf".length();
            if (to <= from) {
                return false;
            }
            String mid = name.substring(from, to);
            if (!mid.matches("\\d+")) {
                return false;
            }
            try {
                return Integer.parseInt(mid) != android.os.Process.myPid();
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return false;
    }

    /**
     * 准备阶段的前置清理：把会绊住本次写入的残留删掉。
     *
     * 时机必须在这里（install 入口）而不是 App 启动时：启动时还没拿到 shell
     * 身份，删不掉 root 属主的文件，而且会毁掉"上次运行日志"。
     */
    private void cleanStaleTemp() {
        File[] list = new File("/data/local/tmp").listFiles();
        if (list == null) {
            return;
        }
        for (File f : list) {
            if (!isTempArtifact(f.getName())) {
                continue;
            }
            if (!f.delete()) {
                shell("rm -f '" + f.getAbsolutePath() + "' 2>&1");
            }
            if (f.exists()) {
                android.util.Log.w("TimerRoot", "Cleanup failed (owner may be root): " + f);
            }
        }
    }

    @Override
    public String cleanupTemp() {
        File[] list = new File("/data/local/tmp").listFiles();
        if (list == null) {
            return "Cannot read /data/local/tmp";
        }
        int gone = 0;
        int stuck = 0;
        long freed = 0;
        StringBuilder stuckNames = new StringBuilder();
        for (File f : list) {
            if (!isTempArtifact(f.getName())) {
                continue;
            }
            long len = f.length();
            if (!f.delete()) {
                shell("rm -f '" + f.getAbsolutePath() + "' 2>&1");
            }
            if (f.exists()) {
                stuck++;
                stuckNames.append(' ').append(f.getName());
            } else {
                gone++;
                freed += len;
            }
        }
        String size = freed >= 1024 * 1024
                ? String.format(java.util.Locale.US, "%.1f MB", freed / 1048576.0)
                : (freed / 1024) + " KB";
        if (gone == 0 && stuck == 0) {
            return "No temporary files to clean";
        }
        String tail = stuck == 0
                ? ""
                : "; " + stuck + " could not be deleted (root required): " + stuckNames;
        return "Cleaned " + gone + " files, freed " + size + tail;
    }

    /**
     * 把 exploit 二进制落到 /data/local/tmp，返回实际写入的路径。
     *
     * 不能写死 timer.new：/data/local/tmp 是全局目录，它可能被别的身份
     * （上次 root 会话、旧版本残留、restorecon 改过上下文）占着，shell 打开
     * 就是 `open failed: EACCES`，而目录本身是可写的。所以先删，删不掉再
     * sh -c rm -f，仍失败就退到带 pid 的唯一名。调用方负责 chmod + mv。
     */
    private String writeBinaryRobust(byte[] data) throws IOException {
        IOException last = null;

        for (int attempt = 0; attempt < 2; attempt++) {
            File target = new File(BIN + ".new");

            if (target.exists()) {
                if (!target.delete()) {
                    shell("rm -f " + BIN + ".new 2>&1");
                }
            }
            try (FileOutputStream out = new FileOutputStream(target)) {
                out.write(data);
                out.getFD().sync();
            } catch (IOException e) {
                last = e;
                shell("rm -f " + BIN + ".new 2>&1");
                continue;
            }
            return target.getAbsolutePath();
        }

        File alt = new File(BIN + ".new." + android.os.Process.myPid());
        try (FileOutputStream out = new FileOutputStream(alt)) {
            out.write(data);
            out.getFD().sync();
        }
        android.util.Log.w("TimerRoot", BIN + ".new is not writable (" + last
                + "); using " + alt);
        return alt.getAbsolutePath();
    }

    private String shell(String cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            // pm list packages -f 能到几十 KB，这里不能用日志的 20 KB 上限
            String text = readAll(p.getInputStream(), 4 * 1024 * 1024).trim();
            p.waitFor();
            return text;
        } catch (Throwable t) {
            return "";
        }
    }

    private String execOut(String cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String text = readAll(p.getInputStream()).trim();
            p.waitFor();
            return text.isEmpty() ? "unknown" : text;
        } catch (Throwable t) {
            return "unknown";
        }
    }

    private void closeRootInternal() {
        try {
            if (rootInput != null) {
                rootInput.write("exit\n");
                rootInput.flush();
            }
        } catch (IOException ignored) {
        }
        if (rootProcess != null) {
            rootProcess.destroy();
            rootProcess = null;
        }
        rootInput = null;
    }

    private static byte[] readBytes(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    private static String readAll(InputStream in) throws IOException {
        return readAll(in, MAX_OUTPUT);
    }

    private static String readAll(InputStream in, int limit) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        int total = 0;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
            total += n;
            if (total > limit) {
                break;
            }
        }
        return bos.toString("UTF-8");
    }
}
