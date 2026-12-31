package app.shieldscan

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import app.shieldscan.capture.CaptureService
import app.shieldscan.scan.AppReport
import app.shieldscan.scan.ThreatMatch

object Notifications {
    const val CAPTURE_ID = 1
    const val GUARD_ID = 2
    private const val GUARD = "guard"
    private const val ALERTS = "alerts"
    private const val CAPTURE = "capture"

    fun createChannels(c: Context) = c.getSystemService(NotificationManager::class.java).createNotificationChannels(listOf(
        NotificationChannel(ALERTS, "Threat alerts", NotificationManager.IMPORTANCE_HIGH),
        NotificationChannel(GUARD, "Real-time protection", NotificationManager.IMPORTANCE_MIN),
        NotificationChannel(CAPTURE, "Network capture", NotificationManager.IMPORTANCE_LOW)))

    private fun open(c: Context, pkg: String? = null, tab: Int = 0): PendingIntent = PendingIntent.getActivity(c, (pkg ?: "tab$tab").hashCode(),
        Intent(c, MainActivity::class.java).putExtra(MainActivity.EXTRA_PACKAGE, pkg).putExtra(MainActivity.EXTRA_TAB, tab),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

    private fun base(c: Context, channel: String, title: String, text: String) = Notification.Builder(c, channel)
        .setSmallIcon(R.drawable.ic_shield).setColor(c.getColor(R.color.launcher_bg)).setContentTitle(title).setContentText(text)
        .setStyle(Notification.BigTextStyle().bigText(text))

    fun capture(c: Context): Notification = base(c, CAPTURE, "Capturing network traffic", "Tap to see which apps are connecting.")
        .setOngoing(true).setContentIntent(open(c, tab = MainActivity.NETWORK))
        .addAction(Notification.Action.Builder(null, "Stop", PendingIntent.getService(c, 0, CaptureService.stopIntent(c), PendingIntent.FLAG_IMMUTABLE)).build())
        .build()

    fun guard(c: Context): Notification = base(c, GUARD, "Real-time protection is on", "New and updated apps are checked as soon as they are installed.")
        .setOngoing(true).setContentIntent(open(c)).build()

    fun appAlert(c: Context, r: AppReport) = post(c, r.packageName.hashCode(), base(c, ALERTS, "${r.label}: ${r.verdict.label.lowercase()}",
        r.findings.firstOrNull()?.title ?: "Tap for details").setContentIntent(open(c, r.packageName)).setAutoCancel(true).build())

    fun networkAlert(c: Context, app: String, t: ThreatMatch, blocked: Boolean) = post(c, (app + t.value).hashCode(),
        base(c, ALERTS, if (blocked) "Blocked a dangerous connection" else "Dangerous connection", "$app contacted ${t.value}. ${t.label} (${t.source}).")
            .setContentIntent(open(c, tab = MainActivity.NETWORK)).setAutoCancel(true).build())

    private fun post(c: Context, id: Int, n: Notification) {
        if (Build.VERSION.SDK_INT < 33 || c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED)
            c.getSystemService(NotificationManager::class.java).notify(id, n)
    }
}
