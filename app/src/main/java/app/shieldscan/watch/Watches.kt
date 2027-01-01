package app.shieldscan.watch

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.VpnService
import android.provider.Settings.Secure
import android.util.Log
import android.view.accessibility.AccessibilityManager
import app.shieldscan.Notifications
import app.shieldscan.capture.CaptureService
import app.shieldscan.links.Links
import app.shieldscan.links.OnDemand
import app.shieldscan.scan.Partners
import app.shieldscan.scan.SensitiveAccess
import app.shieldscan.threat.Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONArray
import java.io.File

/**
 * Follows every newly installed app for 24 hours: its traffic (through [CaptureService], for that app only)
 * and the special access it gains. Everything stays on the phone.
 */
object Watches {
    private val flow = MutableStateFlow<List<Watch>>(emptyList())
    val state = flow.asStateFlow()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var ctx: Context
    private val file get() = File(ctx.filesDir, "watches.json")
    @Volatile private var savedAt = 0L

    fun init(c: Context) {
        ctx = c.applicationContext
        flow.value = runCatching { JSONArray(file.readText()).run { List(length()) { Watch.read(getJSONObject(it)) } } }.getOrDefault(emptyList())
    }

    fun active() = flow.value.filter { !it.done }
    fun isActive(pkg: String) = active().any { it.pkg == pkg }

    /** The apps whose traffic should go through the capture now, with their user ids. */
    fun toCapture(): Map<String, Int> = Settings.excluded(ctx).let { out -> active().filter { it.pkg !in out }.associate { it.pkg to it.uid } }

    /** The browsers to protect now, if the user wants that. While a new app is recorded, the VPN is connected anyway. */
    fun webApps(): Set<String> = if (Settings.web(ctx) && (toCapture().isNotEmpty() || !OnDemand.idle(ctx))) Links.browsers().toSet() - Settings.excluded(ctx) else emptySet()

    fun recording(w: Watch) = File(File(ctx.filesDir, "captures").apply { mkdirs() }, "watch-${w.pkg}-${w.start / 1000}.pcap")

    fun set(on: Boolean) { Settings.setWatch(ctx, on, System.currentTimeMillis()); syncAsync() }
    fun syncAsync() { scope.launch { runCatching { sync() }.onFailure { Log.e("Watch", "Check failed", it) } } }

    /** Starts, checks and ends watches, and keeps the capture in step. Safe to call at any time. */
    @Synchronized fun sync(now: Long = System.currentTimeMillis()) {
        val pm = ctx.packageManager
        val on = Settings.watch(ctx)
        val installed = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).associateBy { it.packageName }
        val special = specialAccess()
        val finished = ArrayList<Watch>()
        val alerts = ArrayList<Pair<Watch, Event>>()
        change { list ->
            finished.clear(); alerts.clear()
            val next = list.map { w ->
                val p = installed[w.pkg]
                when {
                    w.done -> w
                    p == null || p.firstInstallTime != w.start -> w.event(now, "The app was uninstalled", false).copy(done = true)
                    !on -> w.event(now, "The watch was switched off", false).copy(done = true)
                    else -> {
                        val a = w.access(granted(p), special[w.pkg].orEmpty(), now)
                        a.events.drop(w.events.size).filter { it.alert }.forEach { alerts += a to it }
                        if (now >= w.end) a.copy(done = true).also { finished += it } else a
                    }
                }
            }.toMutableList()
            if (on) for (p in installed.values) {
                val app = p.applicationInfo ?: continue
                val t = p.firstInstallTime
                if (p.packageName == ctx.packageName || app.flags and ApplicationInfo.FLAG_SYSTEM != 0) continue
                if (t < Settings.watchSince(ctx) || now !in t until t + PERIOD || next.any { it.pkg == p.packageName && it.start == t }) continue
                next += Watch(p.packageName, app.loadLabel(pm).toString(), app.uid, t, t + PERIOD, granted = granted(p), special = special[p.packageName].orEmpty())
            }
            val gone = next.filter { it.done && now - it.end > KEEP }
            gone.forEach { recording(it).delete() }
            next - gone.toSet()
        }
        save()
        alerts.forEach { (w, e) -> Notifications.watchAlert(ctx, w, e) }
        finished.forEach { Notifications.watchDone(ctx, it) }
        OnDemand.refresh(ctx)
        syncCapture()
    }

    /** Connects or disconnects the VPN, whichever is needed now. */
    fun syncCapture() = CaptureService.syncWatch(ctx, toCapture().isNotEmpty() || webApps().isNotEmpty())

    /** Ends one watch early. */
    fun stop(w: Watch) { scope.launch {
        change { l -> l.map { if (it.id == w.id && !it.done) it.event(System.currentTimeMillis(), "You ended the watch", false).copy(done = true) else it } }
        save(); sync()
    } }

    /** Called by the capture about once a second with what is new. */
    fun traffic(uid: Int, news: List<HostUse>, elapsedMs: Long) {
        var alerts = emptyList<Pair<Watch, Event>>()
        change { l -> alerts = emptyList(); l.map { w ->
            if (w.done || w.uid != uid) w else news.fold(w) { a, u -> a.traffic(u) }.let { it.copy(capturedMs = it.capturedMs + elapsedMs) }.also { a ->
                // The capture itself reports dangerous addresses at once.
                alerts = a.events.drop(w.events.size).filter { it.alert && "dangerous address" !in it.text }.map { a to it }
            }
        } }
        alerts.forEach { (w, e) -> Notifications.watchAlert(ctx, w, e) }
        if (System.currentTimeMillis() - savedAt > 15_000) save()
    }

    /** True if Android lets ShieldScan capture now: allowed once by the user, and no other VPN in use.
     * The other VPN is looked for first, because asking Android with prepare() would already switch it off. */
    fun canCapture() = runCatching { !Partners.otherVpn(ctx) && VpnService.prepare(ctx) == null }.getOrDefault(false)

    private inline fun change(f: (List<Watch>) -> List<Watch>) { while (true) { val a = flow.value; if (flow.compareAndSet(a, f(a))) return } }

    @Synchronized fun save() {
        savedAt = System.currentTimeMillis()
        val tmp = File(ctx.filesDir, "watches.tmp")
        tmp.writeText(JSONArray(flow.value.map(Watch::json)).toString()); tmp.renameTo(file)
    }

    private fun granted(p: PackageInfo): Set<String> = p.requestedPermissions.orEmpty()
        .filterIndexed { i, _ -> (p.requestedPermissionsFlags?.getOrNull(i) ?: 0) and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }
        // These two are switched on in special screens; the flag above says nothing about them.
        .filterNot { it.endsWith("SYSTEM_ALERT_WINDOW") || it.endsWith("REQUEST_INSTALL_PACKAGES") || it.endsWith("MANAGE_EXTERNAL_STORAGE") }
        .let { SensitiveAccess.of(SensitiveAccess.keys(it)).map { s -> s.short }.toSet() }

    private fun specialAccess(): Map<String, Set<String>> {
        val out = HashMap<String, MutableSet<String>>()
        fun add(p: String?, what: String) { if (p != null) out.getOrPut(p) { LinkedHashSet() } += what }
        ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().forEach { add(it.packageName, "Became a device administrator, which can lock or wipe the phone") }
        ctx.getSystemService(AccessibilityManager::class.java).getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .forEach { add(it.resolveInfo?.serviceInfo?.packageName, "Was given accessibility control, so it can read the screen and tap for you") }
        Secure.getString(ctx.contentResolver, "enabled_notification_listeners").orEmpty().split(':').filter { it.isNotEmpty() }
            .forEach { add(it.substringBefore('/'), "Was given access to all your notifications") }
        return out
    }

    const val PERIOD = 24 * 3_600_000L
    private const val KEEP = 7 * 24 * 3_600_000L
}
