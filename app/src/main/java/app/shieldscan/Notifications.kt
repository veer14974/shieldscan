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
import app.shieldscan.links.LinkReport
import app.shieldscan.links.Risk
import app.shieldscan.scan.AppReport
import app.shieldscan.scan.SensitiveAccess
import app.shieldscan.scan.ThreatMatch
import app.shieldscan.watch.Event
import app.shieldscan.watch.Watch

object Notifications {
    const val CAPTURE_ID = 1
    const val GUARD_ID = 2
    private const val GUARD = "guard"
    private const val NEW_APPS = "new"
    private const val ALERTS = "alerts"
    private const val CAPTURE = "capture"

    fun createChannels(c: Context) = c.getSystemService(NotificationManager::class.java).createNotificationChannels(listOf(
        NotificationChannel(ALERTS, "Threat alerts", NotificationManager.IMPORTANCE_HIGH),
        NotificationChannel(NEW_APPS, "New apps", NotificationManager.IMPORTANCE_DEFAULT),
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

    /** Shown while only new apps and browsers are checked. It has no Stop button: the switches are on the Home screen. */
    fun watching(c: Context, names: List<String>, web: Boolean): Notification = when {
        names.isEmpty() -> base(c, CAPTURE, "Blocking known phishing sites", "Sites are checked as your browser opens them. Other apps are not affected.")
        else -> base(c, CAPTURE, "Watching ${names.joinToString()}", "Its network traffic is recorded for 24 hours after installation." + if (web) " Known phishing sites are blocked in your browser too." else " Other apps are not affected.")
    }
        .setOngoing(true).setContentIntent(open(c)).build()

    /** The result of the check on a new app, with the choice to remove it. */
    fun installed(c: Context, r: AppReport, watched: Boolean) {
        val can = SensitiveAccess.sentence(r.sensitive)
        val text = listOfNotNull(r.findings.firstOrNull()?.title?.takeIf { r.needsAttention }?.let { "$it." },
            if (can.isEmpty()) "It asks for no sensitive permissions." else "It can ask for: $can.",
            if (watched) "ShieldScan is watching it for 24 hours." else null).joinToString(" ")
        val uninstall = PendingIntent.getActivity(c, ("del" + r.packageName).hashCode(), Intent(Intent.ACTION_DELETE, android.net.Uri.fromParts("package", r.packageName, null)), PendingIntent.FLAG_IMMUTABLE)
        post(c, r.packageName.hashCode(), base(c, if (r.needsAttention) ALERTS else NEW_APPS, "${r.label} installed: ${r.verdict.label.lowercase()}", text)
            .setContentIntent(open(c, r.packageName)).setAutoCancel(true)
            .addAction(Notification.Action.Builder(null, "Uninstall", uninstall).build())
            .addAction(Notification.Action.Builder(null, "Details", open(c, r.packageName)).build()).build())
    }

    fun watchAlert(c: Context, w: Watch, e: Event) = post(c, (w.id + e.text).hashCode(), base(c, ALERTS, "${w.label}: suspicious activity", e.text)
        .setContentIntent(open(c, w.pkg)).setAutoCancel(true).build())

    fun watchDone(c: Context, w: Watch) = post(c, (w.id + "done").hashCode(), base(c, NEW_APPS, "${w.label}: 24-hour watch finished",
        (if (w.alerts == 0) "Nothing suspicious was seen. " else "${w.alerts} suspicious ${if (w.alerts == 1) "event" else "events"}. ") +
            "It contacted ${w.hosts.size} ${if (w.hosts.size == 1) "address" else "addresses"} and sent ${android.text.format.Formatter.formatShortFileSize(c, w.up)}.")
        .setContentIntent(open(c, w.pkg)).setAutoCancel(true).build())

    fun guard(c: Context): Notification = base(c, GUARD, "Real-time protection is on", "New and updated apps are checked as soon as they are installed.")
        .setOngoing(true).setContentIntent(open(c)).build()

    fun appAlert(c: Context, r: AppReport) = post(c, r.packageName.hashCode(), base(c, ALERTS, "${r.label}: ${r.verdict.label.lowercase()}",
        r.findings.firstOrNull()?.title ?: "Tap for details").setContentIntent(open(c, r.packageName)).setAutoCancel(true).build())

    /** Tapping it shows the check, never the link itself. */
    fun link(c: Context, r: LinkReport, app: String) = post(c, ("link" + r.url).hashCode(), base(c, ALERTS,
        if (r.risk == Risk.DANGEROUS) "Phishing link in $app" else "Suspicious link in $app", "Do not open ${r.url.substringAfter("://").take(60)}. ${r.reasons.take(2).joinToString(" ")}")
        .setContentIntent(link(c, r)).setAutoCancel(true).build())

    private fun link(c: Context, r: LinkReport) = PendingIntent.getActivity(c, r.url.hashCode(), LinkActivity.show(c, r.url), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

    fun site(c: Context, r: LinkReport) = post(c, ("site" + r.host).hashCode(), base(c, ALERTS, "Careful: this site looks like phishing",
        "${r.host}. ${r.reasons.take(2).joinToString(" ")} Do not enter passwords, codes or card numbers. Tap to see why.").setContentIntent(link(c, r)).setAutoCancel(true).build())

    fun siteBlocked(c: Context, t: ThreatMatch, blocked: Boolean) = post(c, ("site" + t.value).hashCode(), base(c, ALERTS,
        if (blocked) "Dangerous site blocked" else "Dangerous site: leave this page", "${t.value}. ${t.label} (${t.source}).").setContentIntent(open(c)).setAutoCancel(true).build())

    fun networkAlert(c: Context, app: String, t: ThreatMatch, blocked: Boolean) = post(c, (app + t.value).hashCode(),
        base(c, ALERTS, if (blocked) "Blocked a dangerous connection" else "Dangerous connection", "$app contacted ${t.value}. ${t.label} (${t.source}).")
            .setContentIntent(open(c, tab = MainActivity.NETWORK)).setAutoCancel(true).build())

    private fun post(c: Context, id: Int, n: Notification) {
        if (Build.VERSION.SDK_INT < 33 || c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED)
            c.getSystemService(NotificationManager::class.java).notify(id, n)
    }
}
