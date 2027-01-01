package app.shieldscan.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.widget.Toast
import android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS
import android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS
import android.provider.Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS
import android.provider.Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS
import android.provider.Settings.ACTION_USAGE_ACCESS_SETTINGS
import android.provider.Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.shieldscan.BuildConfig
import app.shieldscan.LinkActivity
import app.shieldscan.ScanRepository
import app.shieldscan.links.BrowserGuard
import app.shieldscan.links.LinkListener
import app.shieldscan.links.LinkReport
import app.shieldscan.links.Links
import app.shieldscan.links.OnDemand
import app.shieldscan.links.Risk
import app.shieldscan.scan.Partner
import app.shieldscan.scan.Partners
import app.shieldscan.scan.Verdict
import app.shieldscan.threat.Settings
import app.shieldscan.threat.ThreatDb
import app.shieldscan.watch.Watches

/** The result of a link check. With [page], the site is already open in the browser. For a link with a problem, leaving is the prominent choice. */
@Composable fun LinkScreen(r: LinkReport, page: Boolean, open: () -> Unit, back: () -> Unit) = Surface(color = MaterialTheme.colorScheme.background) {
    BackHandler(onBack = back)
    val mood = when (r.risk) { Risk.DANGEROUS -> Mood.DANGER; Risk.SUSPICIOUS -> Mood.WARN; Risk.NONE -> Mood.SAFE }
    Page(mood) {
        item { Hero(mood, when (r.risk) { Risk.DANGEROUS -> if (page) "Dangerous site" else "Dangerous link"; Risk.SUSPICIOUS -> "This may be phishing"; Risk.NONE -> "No problem found" },
            when (r.risk) { Risk.DANGEROUS -> if (page) "Leave ${r.host} now. Do not enter anything." else "Do not open ${r.host}."; Risk.SUSPICIOUS -> if (page) "Do not enter passwords, codes or card numbers on ${r.host}." else "Be careful with ${r.host}."; Risk.NONE -> "${r.host} shows no signs of phishing. That is no guarantee." }) {
            if (r.risk == Risk.NONE) { HeroButton("Open in browser", onClick = open); HeroOutline("Close", back) }
            else { HeroButton(if (page) "Leave this site" else "Do not open", onClick = back); HeroOutline(if (page) "Stay anyway" else "Open anyway", open) }
        } }
        if (r.reasons.isNotEmpty()) item { Panel { Title(if (r.risk == Risk.NONE) "Good to know" else "Why"); r.reasons.forEach { Text(it, style = MaterialTheme.typography.bodyLarge) } } }
        if (r.risk != Risk.NONE) item { Panel { Title("What to do"); Quiet("If the message claims to be from your bank, a delivery service or an office, open their app or type their address yourself. Never share a one-time code, PIN or password through a link.") } }
        item { Panel { Title("Full link"); Quiet(r.url.take(600)) } }
        item { Spacer(Modifier.navigationBarsPadding()) }
    }
}

@Composable internal fun PhishingPanel(needGuard: () -> Unit) = Panel {
    val c = LocalContext.current
    var messages by remember { mutableStateOf(LinkListener.allowed(c)) }
    var pages by remember { mutableStateOf(BrowserGuard.on(c)) }
    var web by remember { mutableStateOf(Settings.web(c)) }
    var always by remember { mutableStateOf(!OnDemand.allowed(c)) }
    LifecycleResumeEffect(Unit) { messages = LinkListener.allowed(c); pages = BrowserGuard.on(c); web = Settings.web(c); always = !OnDemand.allowed(c); ScanRepository.freshListsAsync(); onPauseOrDispose { } }
    val lists by ThreatDb.state.collectAsStateWithLifecycle()
    val noList = (messages || pages || web) && lists.sources.any { it.source.id == "phishing" && it.count == 0 }
    val warnings by Links.warnings.collectAsStateWithLifecycle()
    val vpn = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode != android.app.Activity.RESULT_OK) { web = false; Settings.setWeb(c, false) }
        Watches.syncAsync()
    }
    Title("Phishing protection")
    if (BuildConfig.FULL) {
        Toggle("Check links in notifications", "Warns you when a message, SMS or mail notification contains a phishing link. The text is checked on this phone and not kept.", messages) {
            val detail = if (Build.VERSION.SDK_INT >= 30) Intent(ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS).putExtra(EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME, LinkListener.component(c).flattenToString()) else null
            try { c.startActivity(detail ?: Intent(ACTION_NOTIFICATION_LISTENER_SETTINGS)) } catch (e: ActivityNotFoundException) { start(c, Intent(ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
            if (it) needGuard()
        }
        Toggle("Check sites in your browser", "Works like a browser add-on: reads the address bar and shows a warning when a page looks like phishing. Works in Chrome, Samsung Internet, Firefox, Edge, Brave, Opera and others. It reads nothing else.", pages) {
            start(c, Intent(ACTION_ACCESSIBILITY_SETTINGS))
            if (it) { Toast.makeText(c, "Choose \"ShieldScan browser check\" and turn it on", Toast.LENGTH_LONG).show(); needGuard() }
        }
        if ((!messages || !pages) && Build.VERSION.SDK_INT >= 33) {
            Quiet("If Android calls one of these a restricted setting, open App info, tap the three dots at the top, choose \"Allow restricted settings\", then try again.")
            TextButton({ start(c, Intent(ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", c.packageName, null))) }) { Text("App info") }
        }
    }
    Toggle(if (BuildConfig.FULL) "Block known phishing sites" else "Check every link you open",
"Checks links when you tap them in WhatsApp, SMS, mail, Instagram, Facebook, Telegram and most other apps. Known phishing sites are blocked, and you are warned about lookalikes. Your messages are not read. While a new app is being watched, pages that open inside Instagram and similar apps are not checked. Uses Android's VPN feature on this phone only.", web) {
        web = it; Settings.setWeb(c, it)
        if (it) { needGuard(); ScanRepository.freshListsAsync() }
        val ask = if (it && !Partners.otherVpn(c)) VpnService.prepare(c) else null
        if (ask != null) vpn.launch(ask) else Watches.syncAsync()
    }
    if (web) { if (always) OnDemandAsk() else Quiet("The VPN connects only while a browser, messenger or mail app is open, or a new app is being watched.") }
    if (noList) Quiet(if (lists.updating) "Downloading the lists of known phishing sites\u2026" else "The lists of known phishing sites are not on this phone yet. ShieldScan tries again by itself; until then it only spots lookalikes.")
    var text by rememberSaveable { mutableStateOf("") }
    fun check() { if (text.isNotBlank()) c.startActivity(LinkActivity.show(c, text)) }
    OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text("Paste a link or message to check") }, maxLines = 3,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Go), keyboardActions = KeyboardActions(onGo = { check() }))
    OutlinedButton(::check, Modifier.fillMaxWidth(), enabled = text.isNotBlank()) { Text("Check link") }

    Quiet("Before opening a link: select a link or message, then choose \"Check link with ShieldScan\" in the menu, or share it to ShieldScan.")

    if (warnings.isNotEmpty()) {
        Text("Recent warnings", style = MaterialTheme.typography.titleSmall)
        warnings.take(5).forEach { w -> Column {
            Text(w.host, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyLarge, color = if (w.dangerous) MaterialTheme.colorScheme.error else Verdict.REVIEW.color())
            Quiet("${w.source}, ${ago(w.at)}. ${w.reason}")
        } }
        TextButton(Links::clear) { Text("Clear warnings") }
    }
}

/** Asks for usage access, which lets the VPN disconnect when nothing needs it. */
@Composable internal fun OnDemandAsk() {
    val c = LocalContext.current
    Quiet("The VPN is always connected now. Allow usage access, and it connects only while a browser, messenger or mail app is open. ShieldScan uses this only to see which app is open, and keeps no record of it.")
    OutlinedButton({
        try { c.startActivity(Intent(ACTION_USAGE_ACCESS_SETTINGS, Uri.fromParts("package", c.packageName, null))) } catch (e: Exception) { start(c, Intent(ACTION_USAGE_ACCESS_SETTINGS)) }
        Toast.makeText(c, "Turn on usage access for ShieldScan", Toast.LENGTH_LONG).show()
    }, Modifier.fillMaxWidth()) { Text("Connect only when needed") }
    if (Build.VERSION.SDK_INT >= 33) {
        Quiet("If Android calls this a restricted setting, open App info, tap the three dots at the top, choose \"Allow restricted settings\", then try again.")
        TextButton({ start(c, Intent(ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", c.packageName, null))) }) { Text("App info") }
    }
}

@Composable internal fun PartnerPanel(all: List<Partner>) {
    val c = LocalContext.current
    Panel {
        Title("Other protection on this phone")
        Quiet("ShieldScan works alongside these and does not replace them. Keep them on.")
        all.forEach { p ->
            Row(Modifier.fillMaxWidth().let { m -> p.open?.let { i -> m.clickable { open(c, i) } } ?: m }, Arrangement.spacedBy(14.dp), Alignment.CenterVertically) {
                Icon(when (p.on) { true -> Icons.Default.CheckCircle; false -> Icons.Default.Warning; null -> Icons.Default.Info }, null, Modifier.size(24.dp),
                    when (p.on) { true -> Verdict.CLEAN.color(); false -> Verdict.REVIEW.color(); null -> MaterialTheme.colorScheme.onSurfaceVariant })
                Column(Modifier.weight(1f)) { Text(p.name, style = MaterialTheme.typography.bodyLarge); Quiet(p.detail) }
                if (p.open != null) Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, "Open", tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}
private fun open(c: Context, i: Intent) = try { c.startActivity(i) } catch (e: Exception) { start(c, Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS)) }
