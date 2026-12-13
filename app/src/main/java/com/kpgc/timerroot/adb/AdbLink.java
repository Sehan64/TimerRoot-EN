package com.kpgc.timerroot.adb;

import android.content.Context;
import android.os.Build;
import android.os.SystemClock;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.util.Collections;
import java.security.PrivateKey;
import java.util.LinkedHashSet;
import java.security.cert.Certificate;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.github.muntashirakon.adb.AbsAdbConnectionManager;
import io.github.muntashirakon.adb.AdbStream;
import io.github.muntashirakon.adb.android.AdbMdns;

/**
 * 本机 adbd 的 ADB 客户端。
 *
 * 用途：不装 Shizuku 也能拿到 shell —— 用户在开发者选项里打开「无线调试」，
 * 把配对码和端口填进来，这里用 SPAKE2 + TLS 完成配对，之后 openStream("shell:…")
 * 就是 uid 2000 的 shell，和 Shizuku 的 UserService 等价。
 *
 * 只在 App 进程里跑；真正的攻击仍然由 /data/local/tmp/timer 执行，二进制不变。
 */
public final class AdbLink extends AbsAdbConnectionManager {

    private static final String TAG = "TimerRootAdb";

    private static AdbLink instance;

    private final Context appCtx;
    private final PrivateKey key;
    private final Certificate cert;

    private AdbLink(Context ctx) throws Exception {
        appCtx = ctx.getApplicationContext();
        AdbKeyStore ks = AdbKeyStore.load(ctx);
        key = ks.key;
        cert = ks.cert;
        setApi(Build.VERSION.SDK_INT);
        setTimeout(25, TimeUnit.SECONDS);
        setHostAddress("127.0.0.1");
        setThrowOnUnauthorised(false);
    }

    public static synchronized AdbLink get(Context ctx) throws Exception {
        if (instance == null) {
            instance = new AdbLink(ctx.getApplicationContext());
        }
        return instance;
    }

    @Override
    protected PrivateKey getPrivateKey() {
        return key;
    }

    @Override
    protected Certificate getCertificate() {
        return cert;
    }

    @Override
    protected String getDeviceName() {
        return "TimerRoot";
    }

    /**
     * mDNS 报出来的配对端点。
     *
     * host 不能写死 127.0.0.1：AOSP 的 pairing server 绑 INADDR_ANY，
     * loopback 能连；但不少厂商 ROM 只绑 wlan 地址，localhost 直接拒绝。
     * 这就是「自己手机能配对、别人手机一直失败」的根因。
     */
    static final class Endpoint {
        final String host;
        final int port;

        Endpoint(String host, int port) {
            this.host = host == null ? "" : host;
            this.port = port;
        }

        @Override
        public String toString() {
            return (host.isEmpty() ? "127.0.0.1" : host) + ":" + port;
        }
    }

    /** 配对弹窗一打开就盯着，别等用户输完码才去找端口。 */
    private static volatile AdbMdns pairWatcher;
    private static volatile Endpoint pairSeen;
    private static volatile long pairSeenAt;
    private static final AtomicInteger pairWatcherGeneration = new AtomicInteger();

    public static void startPairWatcher(Context ctx) {
        stopPairWatcher();
        final int generation = pairWatcherGeneration.get();
        try {
            AdbMdns m = new AdbMdns(ctx.getApplicationContext(),
                    AdbMdns.SERVICE_TYPE_TLS_PAIRING, (addr, p) -> {
                        if (generation == pairWatcherGeneration.get() && p > 0) {
                            pairSeen = new Endpoint(addr == null ? "" : addr.getHostAddress(), p);
                            pairSeenAt = System.currentTimeMillis();
                        }
                    });
            pairWatcher = m;
            m.start();
        } catch (Throwable t) {
            Log.w(TAG, "pair mDNS watcher failed", t);
        }
    }

    public static void stopPairWatcher() {
        pairWatcherGeneration.incrementAndGet();
        pairSeen = null;
        pairSeenAt = 0;
        AdbMdns m = pairWatcher;
        pairWatcher = null;
        if (m != null) {
            try {
                m.stop();
            } catch (Throwable ignored) {
            }
        }
    }

    /** 缓存超过这个时间就当没看见（配对端口每次开弹窗都会变）。 */
    private static final long PAIR_CACHE_MS = 120_000L;

    /**
     * 取配对端点：先用 watcher 的缓存，没有再现场找 seconds 秒。
     * 返回 null 表示没发现服务。
     */
    static Endpoint discoverPairing(Context ctx, int seconds) {
        Endpoint c = pairSeen;
        if (c != null && System.currentTimeMillis() - pairSeenAt < PAIR_CACHE_MS) {
            return c;
        }
        pairSeen = null;
        pairSeenAt = 0;
        final int generation = pairWatcherGeneration.get();
        final CountDownLatch latch = new CountDownLatch(1);
        AdbMdns m = null;
        try {
            m = new AdbMdns(ctx.getApplicationContext(),
                    AdbMdns.SERVICE_TYPE_TLS_PAIRING, (addr, p) -> {
                        if (generation == pairWatcherGeneration.get() && p > 0) {
                            pairSeen = new Endpoint(addr == null ? "" : addr.getHostAddress(), p);
                            pairSeenAt = System.currentTimeMillis();
                            latch.countDown();
                        }
                    });
            m.start();
            latch.await(seconds, TimeUnit.SECONDS);
        } catch (Throwable ignored) {
        } finally {
            if (m != null) {
                try {
                    m.stop();
                } catch (Throwable ignored) {
                }
            }
        }
        return generation == pairWatcherGeneration.get() ? pairSeen : null;
    }

    /** 3 秒内能建立 TCP 就算可达；用来把不可达的候选先筛掉，省得干等。 */
    private static boolean reachable(String host, int port, int ms) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), ms);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 配对端口和配对码都来自「无线调试 → 使用配对码配对设备」那个弹窗。 */
    public String doPair(int port, String code) {
        return doPair(new Endpoint("", port), code);
    }

    public String doPair(Endpoint ep, String code) {
        if (ep == null || ep.port < 1 || ep.port > 65535) {
            return "Pairing failed: pairing port must be between 1 and 65535";
        }
        if (code == null || !code.matches("[0-9]{6}")) {
            return "Pairing failed: pairing code must be 6 digits";
        }
        exemptHiddenApi();
        String pre = selfTest(appCtx);

        // 优先使用 mDNS 给出的地址；部分 ROM 的配对服务只绑定 WLAN 地址。
        LinkedHashSet<String> hosts = new LinkedHashSet<>();
        if (usableAddress(ep.host)) {
            hosts.add(ep.host);
        }
        hosts.add("127.0.0.1");
        // 手动填端口时 ep.host 是空的，mDNS 也可能被 ROM 掐掉；
        // 把本机可路由的 IPv4 / IPv6 地址也加入候选。
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) {
                    continue;
                }
                for (InetAddress ia : Collections.list(ni.getInetAddresses())) {
                    if (ia instanceof Inet4Address && !ia.isLoopbackAddress()) {
                        hosts.add(ia.getHostAddress());
                    } else if (ia instanceof Inet6Address && !ia.isLoopbackAddress()) {
                        Inet6Address v6 = (Inet6Address) ia;
                        if (!v6.isLinkLocalAddress() || v6.getScopeId() != 0) {
                            hosts.add(v6.getHostAddress());
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        StringBuilder tried = new StringBuilder();
        for (String h : hosts) {
            if (!reachable(h, ep.port, 3000)) {
                tried.append(h).append(": unreachable; ");
                continue;
            }
            try {
                boolean ok = pair(h, ep.port, code);
                if (ok) {
                    return "Paired successfully (" + h + ":" + ep.port + ")\nself-check " + pre;
                }
                tried.append(h).append(": rejected; ");
            } catch (Throwable t) {
                tried.append(h).append(": ").append(t.getClass().getSimpleName()).append("; ");
            }
        }
        return "Pairing failed: adbd rejected this pairing (wrong code/timeout/wrong port)\n"
                + "Tried " + tried + "\nself-check " + pre;
    }

    private static boolean usableAddress(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        if (!host.contains(":")) {
            return true;
        }
        if (host.contains("%")) {
            return true;
        }
        try {
            return !InetAddress.getByName(host).isLinkLocalAddress();
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * 配对前自检：把三层单独报出来。
     *
     * 0.70 在真机上只回一句 NoClassDefFoundError，看不出是证书生成、
     * BC 的 crypto 还是 SPAKE2 本身坏了。分开探一遍，失败就有明确落点。
     */
    /**
     * 打开 hidden API 豁免。
     *
     * libadb 的 PairingConnectionCtx 用反射调
     * {@code Conscrypt.exportKeyingMaterial(SSLSocket, String, byte[], int)}，
     * 这个方法是 core-platform 的 blocked API，反射一定被拒：
     *
     *   hiddenapi: ... api=blocked ... using reflection: denied
     *
     * 结果是 TLS 握手成功、SPAKE2 密钥却算不出来，服务端看到的是
     * SSL_ERROR_SYSCALL + Invalid PairingPacketHeader。
     *
     * 走 Class.forName / getDeclaredMethod 这条公开反射链拿到 VMRuntime，
     * 把所有 hidden API 放开。Shizuku 用的是直接字节码调用（不经过反射
     * 检查），我们改不了它的 jar，只能从这里绕。
     */
    private static volatile boolean hiddenApiTried;

    private static void exemptHiddenApi() {
        if (hiddenApiTried) {
            return;
        }
        hiddenApiTried = true;
        try {
            java.lang.reflect.Method forName =
                    Class.class.getDeclaredMethod("forName", String.class);
            java.lang.reflect.Method getDeclaredMethod =
                    Class.class.getDeclaredMethod("getDeclaredMethod", String.class, Class[].class);
            Class<?> vmRuntime = (Class<?>) forName.invoke(null, "dalvik.system.VMRuntime");
            java.lang.reflect.Method getRuntime = (java.lang.reflect.Method)
                    getDeclaredMethod.invoke(vmRuntime, "getRuntime", new Class<?>[0]);
            java.lang.reflect.Method setExemptions = (java.lang.reflect.Method)
                    getDeclaredMethod.invoke(vmRuntime, "setHiddenApiExemptions",
                            new Class[]{String[].class});
            Object rt = getRuntime.invoke(null);
            setExemptions.invoke(rt, (Object) new String[]{"L"});
            Log.i(TAG, "hidden api exemptions set");
        } catch (Throwable t) {
            Log.w(TAG, "hidden api exemption failed: " + t);
        }
    }

    static String selfTest(Context ctx) {
        exemptHiddenApi();
        StringBuilder sb = new StringBuilder();
        sb.append("bc=").append(probe("org.bouncycastle.crypto.digests.SHA256Digest"));
        try {
            AdbKeyStore ks = AdbKeyStore.load(ctx);
            sb.append(" cert=").append(ks.cert.getPublicKey().getAlgorithm())
                    .append('/').append(ks.cert.getSubjectX500Principal().getName());
        } catch (Throwable t) {
            sb.append(" cert=FAIL(").append(t).append(')');
        }
        sb.append(" spake2=").append(probe("io.github.muntashirakon.adb.PairingConnectionCtx"));
        // SPAKE2 是 JNI：libspake2.so 没打进去时这里会直接报 UnsatisfiedLinkError
        try {
            System.loadLibrary("spake2");
            sb.append(" so=ok");
        } catch (Throwable t) {
            sb.append(" so=FAIL(").append(t.getClass().getSimpleName()).append(')');
        }
        return sb.toString();
    }

    private static String probe(String cls) {
        try {
            Class.forName(cls);
            return "ok";
        } catch (Throwable t) {
            return "FAIL(" + t.getClass().getSimpleName() + ')';
        }
    }

    /** 连接端口是「无线调试」主界面显示的那个（和配对端口不是一个）。 */
    /**
     * 连接只能走 mDNS：LibADB 的 connect(host,port) 是明文 TCP，
     * 而 Android 11+ 的无线调试端口是 TLS，只有 autoConnect/connectTls 会做 TLS。
     */
    public String doConnect() {
        try {
            if (connectTls(appCtx, 15000)) {
                return "Connected (wireless debugging TLS, mDNS discovery)";
            }
        } catch (Throwable t) {
            return "Connection failed: " + t;
        }
        return "Connection failed: no wireless debugging service found (make sure Wireless debugging is on in Developer options)";
    }

    /** 限时版：预准备和状态探测不应该各等 15 秒。 */
    public String doConnect(long timeoutMs) {
        try {
            if (connectTls(appCtx, timeoutMs)) {
                return "Connected (wireless debugging TLS, mDNS discovery, " + timeoutMs + " ms limit)";
            }
        } catch (Throwable t) {
            return "Connection failed: " + t;
        }
        return "Connection failed: no wireless debugging service found (make sure Wireless debugging is on in Developer options)";
    }

    public boolean ready() {
        try {
            return isConnected();
        } catch (Throwable t) {
            return false;
        }
    }

    /** 上次成功的无线调试连接端点（端口重启后会变，但多数情况下同一开机周期内可复用）。 */
    private static volatile String lastConnectHost;
    private static volatile int lastConnectPort;
    private static final String PREF_HOST = "adb_last_host";
    private static final String PREF_PORT = "adb_last_port";

    /** connectTls/autoConnect 成功后调用；同时写进 SharedPreferences，重启后仍能先试老端口。 */
    public static void rememberEndpoint(Context ctx, String host, int port) {
        if (host == null || host.isEmpty() || port <= 0) {
            return;
        }
        lastConnectHost = host;
        lastConnectPort = port;
        try {
            ctx.getSharedPreferences("timer", Context.MODE_PRIVATE).edit()
                    .putString(PREF_HOST, host).putInt(PREF_PORT, port).apply();
        } catch (Throwable ignored) {
        }
    }

    /** 本机是否配对过（有缓存端点）。没配对过就别自动去 mDNS 发现，否则每次启动白等几秒。 */
    public static boolean hasCachedEndpoint(Context ctx) {
        try {
            String host = ctx.getSharedPreferences("timer", Context.MODE_PRIVATE)
                    .getString(PREF_HOST, "");
            return host != null && !host.isEmpty();
        } catch (Throwable t) {
            return false;
        }
    }

    /** 最近一次成功的连接端口（0 = 没缓存），日志用。 */
    public static int cachedPort() {
        return lastConnectPort;
    }

    private void loadCachedEndpoint() {
        if (lastConnectHost != null && lastConnectPort > 0) {
            return;
        }
        try {
            android.content.SharedPreferences prefs =
                    appCtx.getSharedPreferences("timer", Context.MODE_PRIVATE);
            String host = prefs.getString(PREF_HOST, "");
            int port = prefs.getInt(PREF_PORT, 0);
            if (host != null && !host.isEmpty() && port > 0) {
                lastConnectHost = host;
                lastConnectPort = port;
            }
        } catch (Throwable ignored) {
        }
    }

    /** mDNS 发现成功后从连接对象取实际端点（mHost / mPort 是私有字段，走反射读）。 */
    private void captureDiscoveredEndpoint() {
        try {
            io.github.muntashirakon.adb.AdbConnection conn = getAdbConnection();
            if (conn == null) {
                return;
            }
            java.lang.reflect.Field fh = conn.getClass().getDeclaredField("mHost");
            java.lang.reflect.Field fp = conn.getClass().getDeclaredField("mPort");
            fh.setAccessible(true);
            fp.setAccessible(true);
            Object h = fh.get(conn);
            Object p = fp.get(conn);
            if (h instanceof String && p instanceof Integer) {
                rememberEndpoint(appCtx, (String) h, (Integer) p);
                Log.i(TAG, "remembered endpoint " + h + ":" + p);
            }
        } catch (Throwable t) {
            Log.i(TAG, "capture endpoint unavailable: " + t.getClass().getSimpleName());
        }
    }

    /**
     * 快速连接：先试上次成功的 host:port 直连（一次 TLS 握手，~100ms），
     * 失败或被拒才开始 mDNS 发现（NsdManager 注册+解析，通常 1–3s）。
     *
     * 无线调试端口在同一开机周期内通常不变，重启后才会换，
     * 所以“先探老端口”比“每次都重新发现”快一个量级。
     */
    public String fastConnect(long totalTimeoutMs) {
        loadCachedEndpoint();
        final long deadline = SystemClock.elapsedRealtime() + totalTimeoutMs;
        long t0 = SystemClock.elapsedRealtime();
        String host = lastConnectHost;
        int port = lastConnectPort;
        if (host != null && port > 0) {
            try {
                boolean ok = connect(host, port);
                long ms = SystemClock.elapsedRealtime() - t0;
                Log.i(TAG, "fast connect cached=" + host + ":" + port + " ok=" + ok
                        + " elapsedMs=" + ms);
                if (ok) {
                    return "Connected (cached port " + host + ":" + port + ", " + ms + " ms)";
                }
            } catch (Throwable t) {
                Log.i(TAG, "fast connect cached failed elapsedMs="
                        + (SystemClock.elapsedRealtime() - t0) + " err=" + t);
            }
            try {
                disconnect();
            } catch (Throwable ignored) {
            }
        }
        long left = Math.max(2000, deadline - SystemClock.elapsedRealtime());
        String result = doConnect(left);
        if (result.startsWith("Connected")) {
            captureDiscoveredEndpoint();
        }
        return result;
    }

    public boolean shellReady() {
        if (!ready()) {
            return false;
        }
        // 复用链路直接下发 shell 流，不走 exec() 的阻塞式输出收集；
        // 主机侧 exec() 遇到常驻子进程会一直读到超时才返回（见 exec）。
        try {
            return openStream("shell:echo __TIMERROOT_ADB_READY__") != null;
        } catch (Throwable t) {
            Log.w(TAG, "shellReady probe failed", t);
            return false;
        }
    }

    public void drop() {
        try {
            disconnect();
        } catch (Throwable ignored) {
        }
    }

    /**
     * 跑一条 shell 命令，收全部输出。超时只影响读取，不杀远端进程 ——
     * 攻击本身是 setsid 起的，跟这条流无关。
     */
    public String exec(String cmd, int timeoutSec) {
        return exec(cmd, timeoutSec, null);
    }

    /**
     * 收到完整结束标记后即停止读取，避免部分 ROM 上 shell stream 不及时 EOF
     * 导致 reader.join 一直等到 timeoutSec。
     */
    public String exec(String cmd, int timeoutSec, String completionMarker) {
        final long startedAt = SystemClock.elapsedRealtime();
        AdbStream stream = null;
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            stream = openStream("shell:" + cmd);
            final AdbStream s = stream;
            Thread reader = new Thread(() -> {
                byte[] buf = new byte[4096];
                try {
                    int n;
                    while ((n = s.read(buf, 0, buf.length)) > 0) {
                        out.write(buf, 0, n);
                        if (completionMarker != null && !completionMarker.isEmpty()
                                && out.toString("UTF-8").contains(completionMarker)) {
                            break;
                        }
                    }
                } catch (Throwable ignored) {
                }
            });
            reader.setDaemon(true);
            reader.start();
            reader.join(Math.max(1, timeoutSec) * 1000L);
        } catch (Throwable t) {
            long elapsedMs = SystemClock.elapsedRealtime() - startedAt;
            Log.w(TAG, "shell exec failed elapsedMs=" + elapsedMs + " timeoutSec=" + timeoutSec
                    + " command=" + abbreviate(cmd, 180), t);
            return "ADB_ERROR:" + t;
        } finally {
            if (stream != null) {
                try {
                    stream.close();
                } catch (Throwable ignored) {
                }
            }
        }
        try {
            String result = out.toString("UTF-8");
            long elapsedMs = SystemClock.elapsedRealtime() - startedAt;
            Log.i(TAG, "shell exec elapsedMs=" + elapsedMs + " timeoutSec=" + timeoutSec
                    + " command=" + abbreviate(cmd, 180) + " resultBytes=" + out.size()
                    + " result=" + abbreviate(result.replace('\n', ' '), 240));
            return result;
        } catch (Throwable t) {
            Log.w(TAG, "shell exec decode failed elapsedMs="
                    + (SystemClock.elapsedRealtime() - startedAt) + " command=" + abbreviate(cmd, 180), t);
            return "";
        }
    }

    private static String abbreviate(String value, int maxLength) {
        if (value == null) {
            return "<null>";
        }
        String flat = value.replace('\r', ' ').replace('\n', ' ');
        return flat.length() <= maxLength ? flat : flat.substring(0, maxLength) + "...";
    }
}
