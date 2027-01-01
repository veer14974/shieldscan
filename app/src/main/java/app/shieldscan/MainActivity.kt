package app.shieldscan

import android.content.Intent
import android.os.Bundle
import android.graphics.Color
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.core.content.IntentCompat
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.shieldscan.ui.App
import app.shieldscan.ui.ShieldTheme

class MainActivity : ComponentActivity() {
    private var tab by mutableIntStateOf(0)
    private var selected by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)) // every screen has a dark header
        if (savedInstanceState != null) { tab = savedInstanceState.getInt(EXTRA_TAB); selected = savedInstanceState.getString(EXTRA_PACKAGE) }
        else handle(intent)
        setContent { ShieldTheme { App(tab, { tab = it }, selected, { selected = it }) } }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(EXTRA_TAB, tab); outState.putString(EXTRA_PACKAGE, selected)
    }

    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); handle(intent) }

    override fun onResume() { super.onResume(); ScanRepository.catchUp() }

    private fun handle(i: Intent) {
        if (i.action == Intent.ACTION_SEND) {
            IntentCompat.getParcelableExtra(i, Intent.EXTRA_STREAM, Uri::class.java)?.let { selected = null; tab = 0; ScanRepository.scanFile(it) }
            return
        }
        if (i.action == Intent.ACTION_VIEW) { i.data?.takeIf { it.scheme == "content" }?.let { selected = null; tab = 0; ScanRepository.scanFile(it) }; return }
        if (!i.hasExtra(EXTRA_TAB)) return
        tab = i.getIntExtra(EXTRA_TAB, 0).coerceIn(0, 3)
        selected = i.getStringExtra(EXTRA_PACKAGE)
    }

    companion object { const val EXTRA_PACKAGE = "package"; const val EXTRA_TAB = "tab"; const val NETWORK = 2 }
}
