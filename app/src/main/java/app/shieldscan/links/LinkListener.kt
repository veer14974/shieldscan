package app.shieldscan.links

import android.app.Notification
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.text.Spanned
import android.text.style.URLSpan
import android.util.Log
import app.shieldscan.BuildConfig
import app.shieldscan.ScanRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/** Looks for phishing links in notifications as they arrive. The text is checked on the phone and then forgotten. */
class LinkListener : NotificationListenerService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default.limitedParallelism(1))

    override fun onNotificationPosted(n: StatusBarNotification) {
        if (n.packageName == packageName) return
        val text = try { text(n.notification.extras) } catch (e: RuntimeException) { Log.w("Links", "Unreadable notification", e); return }
        if ('.' !in text) return
        val pkg = n.packageName
        scope.launch {
            ScanRepository.state.first { it.loaded }
            Links.message(text, runCatching { packageManager.getApplicationInfo(pkg, 0).loadLabel(packageManager).toString() }.getOrDefault(pkg))
        }
    }
    override fun onDestroy() { scope.cancel(); super.onDestroy() }

    companion object {
        internal fun text(x: Bundle): String {
            val parts = LinkedHashSet<String>()
            fun add(t: CharSequence?) {
                if (t.isNullOrBlank()) return
                parts += t.toString()
                // A link can hide behind other words.
                if (t is Spanned) t.getSpans(0, t.length, URLSpan::class.java).forEach { it.url?.let(parts::add) }
            }
            for (k in listOf(Notification.EXTRA_TITLE, Notification.EXTRA_TEXT, Notification.EXTRA_BIG_TEXT, Notification.EXTRA_SUB_TEXT, Notification.EXTRA_SUMMARY_TEXT)) add(x.getCharSequence(k))
            x.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach(::add)
            @Suppress("DEPRECATION") x.getParcelableArray(Notification.EXTRA_MESSAGES)?.forEach { add((it as? Bundle)?.getCharSequence("text")) }
            return parts.joinToString("\n")
        }
        fun component(c: Context) = ComponentName(c, LinkListener::class.java)
        fun allowed(c: Context) = BuildConfig.FULL && c.getSystemService(NotificationManager::class.java).isNotificationListenerAccessGranted(component(c))
    }
}
