package com.kpgc.timerroot.adb;

import android.app.RemoteInput;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

import com.kpgc.timerroot.MainActivity;

import java.util.function.Consumer;

/**
 * 接住通知栏里输入的配对码，配对完成后自动连接。
 *
 * 结果除了更新通知，还会通过 UI_LOG 回传给正在运行的 Activity（如果它在），
 * 这样日志页能直接看到 [adb] 那几行。
 */
public class PairingReceiver extends BroadcastReceiver {

    private static final String TAG = "TimerRootPair";

    public static final String ACTION_PAIR = "com.kpgc.timerroot.action.PAIR";
    public static final String KEY_CODE = "pair_code";
    private static final int PAIR_TIMEOUT_SEC = 12;

    /** Activity 在前台时挂上来收日志；为 null 就只写通知。 */
    public static volatile Consumer<String> UI_LOG;
    public static volatile Runnable UI_STATE_CHANGED;

    @Override
    public void onReceive(Context context, Intent intent) {
        Bundle results = RemoteInput.getResultsFromIntent(intent);
        CharSequence raw = results == null ? null : results.getCharSequence(KEY_CODE);
        if (raw == null) {
            raw = intent.getCharSequenceExtra(KEY_CODE);
        }
        final String code = raw == null ? "" : raw.toString().trim();
        if (code.isEmpty()) {
            log("[adb] Pairing code is empty");
            Log.w(TAG, "empty pairing code, intent=" + intent);
            PairingNotification.show(context);
            return;
        }
        if (!code.matches("[0-9]{6}")) {
            log("[adb] Pairing code must be 6 digits");
            PairingNotification.result(context, false, false, "Pairing code must be 6 digits; try again");
            AdbLink.stopPairWatcher();
            notifyUiStateChanged();
            return;
        }
        Log.i(TAG, "got code len=" + code.length());

        final Context app = context.getApplicationContext();
        final PendingResult pending = goAsync();
        new Thread(() -> {
            String pair = "Pairing error";
            String conn = "";
            boolean paired = false;
            boolean connected = false;
            try {
                // watcher 在点「配对并连接」时就起来了，正常会有缓存；
                // 没缓存（用户直接开弹窗再输码）才现场等
                Log.i(TAG, "discovering pairing endpoint…");
                AdbLink.Endpoint ep = AdbLink.discoverPairing(app, PAIR_TIMEOUT_SEC);
                Log.i(TAG, "endpoint=" + ep);
                if (ep == null) {
                    pair = "No pairing service found: make sure the pairing dialog is still open.\n"
                            + "You can also return to the app, tap \"Enter port manually\", and enter the port shown in the dialog.";
                } else {
                    log("[adb] Pairing endpoint " + ep);
                    AdbLink link = AdbLink.get(app);
                    Log.i(TAG, "pairing against " + ep);
                    pair = link.doPair(ep, code);
                    paired = pair.startsWith("Paired successfully");
                    Log.i(TAG, "pair result: " + pair);
                    if (paired) {
                        Thread.sleep(500);
                        conn = link.doConnect();
                        connected = link.shellReady();
                    }
                }
            } catch (Throwable t) {
                pair = "Pairing error: " + t;
                Log.e(TAG, "pairing failed", t);
            } finally {
                log("[adb] " + pair);
                if (!conn.isEmpty()) {
                    log("[adb] " + conn);
                }
                String result = pair + (conn.isEmpty() ? "" : "\n" + conn);
                try {
                    PairingNotification.result(app, connected, paired, result);
                } catch (Throwable t) {
                    Log.w(TAG, "could not publish pairing result", t);
                }
                if (connected) {
                    bringMainToFront(app);
                }
                try {
                    AdbLink.stopPairWatcher();
                    notifyUiStateChanged();
                } finally {
                    pending.finish();
                }
            }
        }).start();
    }

    private static void bringMainToFront(Context context) {
        try {
            Intent i = new Intent(context, MainActivity.class)
                    .setAction(MainActivity.ACTION_ADB_CONNECTED)
                    .setPackage(context.getPackageName())
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                            | Intent.FLAG_ACTIVITY_CLEAR_TOP
                            | Intent.FLAG_ACTIVITY_SINGLE_TOP
                            | Intent.FLAG_ACTIVITY_REORDER_TO_FRONT);
            context.startActivity(i);
        } catch (Throwable t) {
            Log.w(TAG, "could not return to main activity", t);
        }
    }

    private static void notifyUiStateChanged() {
        Runnable callback = UI_STATE_CHANGED;
        if (callback != null) {
            callback.run();
        }
    }

    private static void log(String s) {
        Consumer<String> sink = UI_LOG;
        if (sink != null) {
            sink.accept(s);
        }
    }
}
