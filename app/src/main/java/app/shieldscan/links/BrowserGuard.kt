package app.shieldscan.links

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import android.view.accessibility.AccessibilityNodeInfo
import app.shieldscan.BuildConfig
import app.shieldscan.LinkActivity
import app.shieldscan.ScanRepository
import kotlin.concurrent.thread

/**
 * Works like a browser add-on: reads the address bar and warns before the user trusts a phishing page.
 * Android only sends it events from the browsers named in res/xml/browser_guard.xml. It reads nothing but the
 * address bar, and keeps no address unless there is a warning.
 */
class BrowserGuard : AccessibilityService() {
    private val ui = Handler(Looper.getMainLooper())
    private var pending = false
    private var last = ""
    private var pkg = ""

    override fun onServiceConnected() { service = this }
    override fun onInterrupt() {}
    override fun onDestroy() { if (service === this) service = null; ui.removeCallbacksAndMessages(null); super.onDestroy() }

    override fun onAccessibilityEvent(e: AccessibilityEvent) {
        val p = e.packageName?.toString() ?: return
        if (p !in BARS) return
        pkg = p
        // Pages change many times a second while loading, so look at most three times a second.
        if (!pending) { pending = true; ui.postDelayed({ pending = false; look() }, 350) }
    }

    /** The address shown now, or null while the user is typing or none is visible. */
    private fun address(): String? {
        val root = rootInActiveWindow ?: return null
        val p = root.packageName?.toString() ?: return null
        for (id in BARS[p] ?: return null) {
            val bar: AccessibilityNodeInfo = root.findAccessibilityNodeInfosByViewId("$p:id/$id").firstOrNull() ?: continue
            if (bar.isFocused) return null
            return clean(bar.text?.toString().orEmpty())
        }
        return null
    }

    private fun look() {
        val a = try { address() } catch (e: RuntimeException) { Log.w("Browser", "Could not read the address", e); null } ?: return
        if (a == last) return
        last = a
        if (!ScanRepository.state.value.loaded) { last = ""; ui.postDelayed(::look, 1000); return }
        thread(name = "link-check") {
            val r = Links.check(if ("://" in a) a else "https://$a")
            ui.post { if (r.risk != Risk.NONE && r.host !in stay && last == a) warn(r) }
        }
    }

    private fun warn(r: LinkReport) {
        Links.onPage(r)
        startActivity(LinkActivity.page(this, r.url).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        // If the user walks away without an answer, warn again when they come back to the page.
        val shown = last
        ui.postDelayed({ if (last == shown) last = "" }, 3000)
    }

    /** Goes back from the page. If that does not help, for example because the page was the first one, goes Home. */
    private fun leavePage(host: String) {
        last = ""
        ui.postDelayed({
            if (host(address()) == host) performGlobalAction(GLOBAL_ACTION_BACK)
            ui.postDelayed({ if (host(address()) == host) performGlobalAction(GLOBAL_ACTION_HOME) }, 1500)
        }, 700)
    }
    private fun host(a: String?) = a?.let(LinkCheck::host)

    companion object {
        /** The address bar of each browser. Must list the same apps as res/xml/browser_guard.xml. */
        private val BARS = buildMap {
            for (p in listOf("com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "com.brave.browser", "com.microsoft.emmx", "com.vivaldi.browser", "com.kiwibrowser.browser", "org.chromium.chrome")) put(p, listOf("url_bar"))
            for (p in listOf("com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta")) put(p, listOf("location_bar_edit_text"))
            for (p in listOf("org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus")) put(p, listOf("mozac_browser_toolbar_url_view", "mozac_browser_toolbar_origin_view", "url_bar_title"))
            for (p in listOf("com.opera.browser", "com.opera.mini.native")) put(p, listOf("url_field"))
            put("com.duckduckgo.mobile.android", listOf("omnibarTextInput"))
            put("org.chromium.webview_shell", listOf("url_field")) // Android's own test browser
        }
        val supported: Set<String> get() = BARS.keys
        @Volatile private var service: BrowserGuard? = null
        /** Sites the user chose to stay on, until the service restarts. */
        private val stay: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
        fun stayOn(host: String) { if (BuildConfig.FULL) stay += host }
        fun leave(host: String) { service?.leavePage(host) }

        /** An address as shown in the bar, or null if it is a search or empty. */
        internal fun clean(shown: String): String? = shown.filter { Character.getType(it) != Character.FORMAT.toInt() }.trim()
            .takeIf { it.isNotEmpty() && it.none(Char::isWhitespace) && ('.' in it || ':' in it) && ("://" !in it || it.startsWith("http", true)) }

        fun component(c: Context) = ComponentName(c, BrowserGuard::class.java)
        fun on(c: Context) = BuildConfig.FULL && c.getSystemService(AccessibilityManager::class.java).getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .any { it.resolveInfo?.serviceInfo?.run { packageName == c.packageName && name == BrowserGuard::class.java.name } == true }
    }
}
