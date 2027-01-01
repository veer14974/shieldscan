package app.shieldscan.links

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.PowerManager
import android.os.Process
import android.util.Log
import app.shieldscan.capture.Captures
import app.shieldscan.threat.Settings
import app.shieldscan.watch.Watches
import kotlinx.coroutines.delay

/**
 * Connects the VPN for link checks only while it can be of use: while a browser, a messenger or a mail app is on
 * screen. Messengers count because the site is looked up within moments of the tap, too soon to connect then.
 * Needs usage access. Without it the VPN stays connected, because silently checking nothing would be worse.
 */
object OnDemand {
    @Volatile private var needed = false
    @Volatile private var apps = emptySet<String>()

    fun allowed(c: Context) = runCatching {
        c.getSystemService(AppOpsManager::class.java).unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), c.packageName) == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    /** True while link checks can do without the VPN. */
    fun idle(c: Context) = !needed && allowed(c)

    /** Looks up again which apps matter. Called every few minutes and after each installation. */
    fun refresh(c: Context) { apps = if (Settings.web(c)) Links.browsers().toSet() + Links.inAppBrowsers() + Links.senders() - Settings.excluded(c) else emptySet() }

    /** Runs as long as real-time protection does. Only the newest app switches are read, and nothing is kept. */
    suspend fun run(c: Context) {
        val power = c.getSystemService(PowerManager::class.java)
        val usage = c.getSystemService(UsageStatsManager::class.java)
        val screen = Screen()
        var from = System.currentTimeMillis() - 3_600_000
        var lastUse = -LINGER
        var tries = 0
        try {
            while (true) {
                if (!Settings.web(c) || !allowed(c)) { needed = false; delay(3000); continue }
                val clock = android.os.SystemClock.elapsedRealtime()
                val on = power.isInteractive
                try {
                    if (apps.isEmpty()) refresh(c)
                    val now = System.currentTimeMillis()
                    if (from > now) from = now - 60_000 // the clock was set back
                    val e = usage.queryEvents(from, now + 1000)
                    val ev = UsageEvents.Event()
                    while (e != null && e.getNextEvent(ev)) { screen.event(ev.eventType, ev.packageName.orEmpty(), ev.className.orEmpty()); from = maxOf(from, ev.timeStamp) }
                    if (on && screen.shows(apps)) lastUse = clock
                    needed = on && clock - lastUse < LINGER
                    val state = Captures.state.value
                    val want = needed || Watches.toCapture().isNotEmpty()
                    // Tried again every few seconds if it did not work, for example because the last connection was still closing.
                    if (state.running || want == state.web) tries = 0 else if (tries++ % 3 == 0) Watches.syncCapture()
                } catch (e: Exception) { if (e is kotlinx.coroutines.CancellationException) throw e; Log.w("OnDemand", "Could not see which app is open", e) }
                delay(if (on) 700 else 2000)
            }
        } finally { needed = false }
    }

    /** Which activities are on screen, from the system's own list of switches. */
    internal class Screen {
        private val open = HashSet<String>()
        fun event(type: Int, pkg: String, activity: String) {
            val k = "$pkg/$activity"
            when (type) {
                UsageEvents.Event.ACTIVITY_RESUMED -> open += k
                UsageEvents.Event.ACTIVITY_PAUSED, UsageEvents.Event.ACTIVITY_STOPPED, DESTROYED -> open -= k
                UsageEvents.Event.SCREEN_NON_INTERACTIVE, UsageEvents.Event.DEVICE_SHUTDOWN, UsageEvents.Event.DEVICE_STARTUP -> open.clear()
            }
        }
        fun shows(apps: Set<String>) = open.any { it.substringBefore('/') in apps }
    }
    private const val DESTROYED = 24 // not public, but reported
    /** Long enough to switch to another app and back without reconnecting. */
    private const val LINGER = 15_000L
}
