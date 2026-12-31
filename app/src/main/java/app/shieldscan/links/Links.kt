package app.shieldscan.links

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import app.shieldscan.Notifications
import app.shieldscan.ScanRepository
import app.shieldscan.threat.Settings
import app.shieldscan.threat.ThreatDb
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** A warning that was shown. Only the site's name is kept, never the message or the full link. */
data class LinkWarning(val at: Long, val host: String, val source: String, val dangerous: Boolean, val reason: String)

/** Link checks with everything Android needs around them. All of it happens on the phone. */
object Links {
    private val flow = MutableStateFlow<List<LinkWarning>>(emptyList())
    val warnings = flow.asStateFlow()
    private lateinit var ctx: Context
    private val file get() = File(ctx.filesDir, "links.json")
    private val told = object : LinkedHashMap<String, Long>() { override fun removeEldestEntry(e: Map.Entry<String, Long>?) = size > 500 }

    fun init(c: Context) {
        ctx = c.applicationContext
        flow.value = runCatching { JSONArray(file.readText()).run { List(length()) { getJSONObject(it).run { LinkWarning(getLong("t"), getString("h"), getString("s"), getBoolean("d"), getString("r")) } } } }.getOrDefault(emptyList())
    }

    fun protecting() = LinkListener.allowed(ctx) || BrowserGuard.on(ctx) || Settings.web(ctx)

    private fun known(host: String) = ThreatDb.matchHost(host)?.run { "$label ($source)" }
    fun check(url: String, message: String = "") = LinkCheck.check(url, message, ::known)
    /** Waits for the threat lists, but not long: a link should open without a noticeable delay. */
    suspend fun checkNow(url: String, message: String = ""): LinkReport { withTimeoutOrNull(4000) { ScanRepository.state.first { it.loaded } }; if (ThreatDb.phishingAge() == Long.MAX_VALUE) ScanRepository.updateDbAsync(); return check(url, message) }

    /** Records a warning. Returns false if the same one was already given in the last hour. */
    @Synchronized private fun add(r: LinkReport, source: String): Boolean {
        val now = System.currentTimeMillis(); val key = "$source/${r.url}"
        if (now - (told[key] ?: 0) in 0 until 3_600_000) return false
        told[key] = now
        flow.value = (listOf(LinkWarning(now, r.host, source, r.risk == Risk.DANGEROUS, r.reasons.firstOrNull().orEmpty())) + flow.value).take(30)
        runCatching { file.writeText(JSONArray(flow.value.map { JSONObject().put("t", it.at).put("h", it.host).put("s", it.source).put("d", it.dangerous).put("r", it.reason) }).toString()) }
        return true
    }
    @Synchronized fun clear() { flow.value = emptyList(); file.delete() }

    /** Checks every link in a message that arrived as a notification from [app]. */
    fun message(text: String, app: String) {
        for (u in LinkCheck.find(text)) {
            val r = check(u, text)
            if (r.risk != Risk.NONE && add(r, app)) Notifications.link(ctx, r, app)
        }
    }

    /** Called when a browser looks up [host]. Listed sites are reported by the capture itself. */
    fun visited(host: String) {
        if (BrowserGuard.on(ctx) && BrowserGuard.supported.containsAll(browsers())) return // that one warns on the page itself
        val r = LinkCheck.check("https://$host/", "") { null }
        if (r.risk != Risk.NONE && add(r, BROWSER)) Notifications.site(ctx, r)
    }
    fun blocked(host: String, why: String) { add(LinkReport(host, host, Risk.DANGEROUS, listOf(why)), BROWSER) }
    /** Warned about by [BrowserGuard], on a screen of its own. */
    fun onPage(r: LinkReport) { add(r, BROWSER) }
    const val BROWSER = "Browser"

    // ---------- Browsers ----------

    /** Apps that open any web address, without ShieldScan itself. The address used does not exist, so apps for single sites are left out. */
    fun browsers(): List<String> = ctx.packageManager.queryIntentActivities(web(), PackageManager.MATCH_ALL)
        .map { it.activityInfo.packageName }.distinct().filter { it != ctx.packageName }
    private fun web() = Intent(Intent.ACTION_VIEW, Uri.parse("https://shieldscan.invalid/")).addCategory(Intent.CATEGORY_BROWSABLE)
}
