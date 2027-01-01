package app.shieldscan

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.content.ContextCompat
import app.shieldscan.links.OnDemand
import app.shieldscan.threat.Settings
import app.shieldscan.watch.Watches
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Real-time protection. Android only announces new apps to an app that is running, so this keeps
 * ShieldScan alive. Between installs it only looks at watched apps, every five minutes,
 * and at which app is open if the user wants links checked ([OnDemand]).
 */
class GuardService : Service() {
    private val scope = CoroutineScope(Dispatchers.IO)
    private val installs = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) { Watches.syncAsync(); ScanRepository.catchUp() } // the capture first, then the scan
    }

    override fun onCreate() {
        super.onCreate()
        val n = Notifications.guard(this)
        if (Build.VERSION.SDK_INT >= 34) startForeground(Notifications.GUARD_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(Notifications.GUARD_ID, n)
        ContextCompat.registerReceiver(this, installs, IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED); addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED); addDataScheme("package")
        }, ContextCompat.RECEIVER_NOT_EXPORTED) // PACKAGE_ADDED is a protected system broadcast; no app can forge it
        ScanRepository.catchUp()
        scope.launch { while (true) { Watches.syncAsync(); delay(CHECK) } }
        scope.launch { OnDemand.run(this@GuardService) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) = START_STICKY
    override fun onDestroy() { scope.cancel(); unregisterReceiver(installs); super.onDestroy() }
    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val CHECK = 5 * 60_000L
        fun set(c: Context, on: Boolean) { Settings.setGuard(c, on); if (on) start(c) else { c.stopService(Intent(c, GuardService::class.java)); Watches.syncAsync() } }
        fun start(c: Context) {
            if (!Settings.guard(c)) return
            val i = Intent(c, GuardService::class.java)
            // A plain start has no deadline. A foreground start closes the app if it takes over ten seconds, so it is only the second choice.
            try { c.startService(i) } catch (e: IllegalStateException) {
                try { ContextCompat.startForegroundService(c, i) }
                catch (e: IllegalStateException) { Log.w("Guard", "Not allowed to start now; the 15-minute check still runs", e) }
            }
        }
    }
}

/** Brings real-time protection back after a restart or an update of ShieldScan. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        if (i.action == Intent.ACTION_BOOT_COMPLETED || i.action == Intent.ACTION_MY_PACKAGE_REPLACED) GuardService.start(c)
    }
}
