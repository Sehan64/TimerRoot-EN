package com.kpgc.timerroot.adb;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.RemoteInput;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

/**
 * 配对码输入走通知栏，和 Shizuku 一样。
 *
 * 原因：开发者选项里的「使用配对码配对设备」是个系统对话框，切到 App 去输码
 * 很容易把它顶掉（各家 ROM 行为不一样）；而下拉通知栏不会离开那个界面，
 * 在通知里直接输入 6 位数字，配对在后台完成。
 */
public final class PairingNotification {

    static final String CHANNEL = "adb_pairing";
    static final int ID = 0xADB01;

    private PairingNotification() {
    }

    public static boolean canShow(Context ctx) {
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        if (nm == null || !nm.areNotificationsEnabled()) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = nm.getNotificationChannel(CHANNEL);
            return channel == null || channel.getImportance() != NotificationManager.IMPORTANCE_NONE;
        }
        return true;
    }

    public static void show(Context ctx) {
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        if (nm == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "Wireless debugging pairing",
                    NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("Enter the 6-digit pairing code");
            nm.createNotificationChannel(ch);
        }

        Notification.Action action = inputAction(ctx);

        Notification n = new Notification.Builder(ctx, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Enter wireless debugging pairing code")
                .setContentText("Open \"Pair device with pairing code\" in Wireless debugging, then enter the 6-digit code in the notification shade")
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .addAction(action)
                .build();
        nm.notify(ID, n);
    }

    private static Notification.Action inputAction(Context ctx) {
        RemoteInput input = new RemoteInput.Builder(PairingReceiver.KEY_CODE)
                .setLabel("6-digit pairing code")
                .build();
        Intent i = new Intent(ctx, PairingReceiver.class)
                .setAction(PairingReceiver.ACTION_PAIR);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            flags |= PendingIntent.FLAG_MUTABLE;
        }
        PendingIntent pi = PendingIntent.getBroadcast(ctx, 1, i, flags);
        return new Notification.Action.Builder(
                android.graphics.drawable.Icon.createWithResource(ctx,
                        android.R.drawable.ic_lock_lock),
                "Enter pairing code", pi)
                .addRemoteInput(input)
                .build();
    }

    public static void result(Context ctx, boolean connected, boolean paired, String text) {
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        if (nm == null) {
            return;
        }
        Notification.Builder builder = new Notification.Builder(ctx, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(connected ? "ADB connected"
                        : (paired ? "Paired, connection failed" : "Pairing failed"))
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setAutoCancel(true);
        if (!connected) {
            builder.addAction(inputAction(ctx));
        }
        Notification n = builder.build();
        nm.notify(ID, n);
    }
}
