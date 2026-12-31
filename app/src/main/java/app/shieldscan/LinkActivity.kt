package app.shieldscan

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.lifecycleScope
import app.shieldscan.links.BrowserGuard
import app.shieldscan.links.LinkCheck
import app.shieldscan.links.LinkReport
import app.shieldscan.links.Links
import app.shieldscan.ui.LinkScreen
import app.shieldscan.ui.ShieldTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Shows the check of a shared, selected or pasted link, or warns about the page that is open in the browser. */
class LinkActivity : ComponentActivity() {
    private var job: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT))
        handle(intent)
    }
    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); setIntent(intent); handle(intent) }

    private fun handle(i: Intent) {
        val text = (if (i.action == Intent.ACTION_PROCESS_TEXT) i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString() else i.getStringExtra(Intent.EXTRA_TEXT)).orEmpty()
        val page = BuildConfig.FULL && i.action == PAGE
        val url = if (page) text else LinkCheck.find(text).firstOrNull()
        job?.cancel()
        if (url.isNullOrEmpty()) { Toast.makeText(this, "There is no web link in this text", Toast.LENGTH_LONG).show(); finish(); return }
        job = lifecycleScope.launch {
            // The words around a link matter too, for a pasted or shared message.
            val r = withContext(Dispatchers.IO) { Links.checkNow(url, if (page) "" else text) }
            setContent { ShieldTheme {
                if (page) LinkScreen(r, true, { BrowserGuard.stayOn(r.host); finish() }, { BrowserGuard.leave(r.host); finish() })
                else LinkScreen(r, false, { open(r); finish() }, ::finish)
            } }
        }
    }

    private fun open(r: LinkReport) {
        val full = if (r.url.startsWith("http://", true) || r.url.startsWith("https://", true)) r.url else "https://${r.url}"
        BrowserGuard.stayOn(r.host) // The user has read this warning already.
        try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(full)).addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        catch (e: ActivityNotFoundException) { Toast.makeText(this, "There is no browser on this phone", Toast.LENGTH_LONG).show() }
    }

    companion object {
        private const val PAGE = "app.shieldscan.PAGE"
        fun show(c: Context, text: String): Intent = Intent(c, LinkActivity::class.java).setAction(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, text)
        fun page(c: Context, url: String): Intent = Intent(c, LinkActivity::class.java).setAction(PAGE).putExtra(Intent.EXTRA_TEXT, url)
    }
}
