package app.shieldscan.ui

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS
import android.text.format.DateUtils
import android.text.format.Formatter
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import android.animation.ValueAnimator
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.shieldscan.R
import app.shieldscan.AdminReceiver
import app.shieldscan.FileScan
import app.shieldscan.Integrity
import app.shieldscan.GuardService
import app.shieldscan.ScanRepository
import app.shieldscan.ScanState
import app.shieldscan.capture.*
import app.shieldscan.scan.*
import app.shieldscan.links.OnDemand
import app.shieldscan.threat.Settings
import app.shieldscan.threat.ThreatDb
import app.shieldscan.watch.Watch
import app.shieldscan.watch.Watches
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

private enum class Tab(val label: String, val icon: Int) {
    HOME("Home", R.drawable.nav_shield), APPS("Apps", R.drawable.nav_apps),
    NETWORK("Network", R.drawable.nav_net), DATABASES("Databases", R.drawable.nav_db)
}

/** The look of the header: a 3D shield on a dark ground whose colour follows the state of the phone. */
internal enum class Mood(val shield: Int, val top: Color, val bottom: Color, val glow: Color) {
    IDLE(R.drawable.shield_lock, Color(0xFF123F3A), Color(0xFF061A1B), Color(0xFF3FC9A8)),
    SAFE(R.drawable.shield_safe, Color(0xFF0D4B3C), Color(0xFF041C18), Color(0xFF3FE0B0)),
    WARN(R.drawable.shield_warn, Color(0xFF5B3508), Color(0xFF1E1105), Color(0xFFFFB04A)),
    DANGER(R.drawable.shield_danger, Color(0xFF65131C), Color(0xFF210609), Color(0xFFFF6B70)),
}
private fun Verdict.mood() = when (this) { Verdict.CLEAN -> Mood.SAFE; Verdict.MALICIOUS -> Mood.DANGER; else -> Mood.WARN }

@Composable
fun App(tab: Int, setTab: (Int) -> Unit, selected: String?, select: (String?) -> Unit) {
    val scan by ScanRepository.state.collectAsStateWithLifecycle()
    val report = selected?.let { p -> scan.reports.firstOrNull { it.packageName == p } }
    if (report != null) {
        BackHandler { select(null) }
        AppScreen(report) { select(null) }
        return
    }
    if (scan.file != FileScan.None) {
        BackHandler { ScanRepository.closeFile() }
        when (val f = scan.file) {
            is FileScan.Done -> AppScreen(f.report, f) { ScanRepository.closeFile(); if (f.message == ScanRepository.INSTALLED) select(f.report.packageName) }
            is FileScan.Failed -> Notice(Mood.WARN, "The file could not be checked", f.why, false) { HeroButton("Close") { ScanRepository.closeFile() } }
            else -> Notice(Mood.IDLE, "Checking the file", "Reading its code and permissions. The app is not being run.", true) {}
        }
        return
    }
    var privacy by rememberSaveable { mutableStateOf(false) }
    if (privacy) { PrivacyScreen { privacy = false }; return }
    BackHandler(tab != 0) { setTab(0) }
    Scaffold(contentWindowInsets = WindowInsets(0), bottomBar = {
        NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
            Tab.entries.forEachIndexed { i, t ->
                NavigationBarItem(tab == i, { setTab(i) }, { Icon(painterResource(t.icon), null, Modifier.size(24.dp)) }, label = { Text(t.label) },
                    colors = NavigationBarItemDefaults.colors(selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                        indicatorColor = MaterialTheme.colorScheme.primaryContainer, selectedTextColor = MaterialTheme.colorScheme.primary))
            }
        }
    }) { pad ->
        Box(Modifier.padding(pad).consumeWindowInsets(pad)) {
            when (Tab.entries[tab]) {
                Tab.HOME -> HomeScreen(scan, { select(it) }, { setTab(1) }, { privacy = true })
                Tab.APPS -> AppsScreen(scan) { select(it) }
                Tab.NETWORK -> NetworkScreen()
                Tab.DATABASES -> DatabaseScreen()
            }
        }
    }
}

// ---------- Building blocks ----------

@Composable internal fun Title(t: String) = Text(t, style = MaterialTheme.typography.titleMedium)
@Composable internal fun Quiet(t: String, m: Modifier = Modifier) = Text(t, m, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
@Composable internal fun Panel(content: @Composable ColumnScope.() -> Unit) = Surface(
    Modifier.fillMaxWidth().padding(horizontal = 16.dp), RoundedCornerShape(24.dp), MaterialTheme.colorScheme.surfaceContainerLow) {
    Column(Modifier.padding(20.dp), Arrangement.spacedBy(12.dp), content = content)
}
internal fun ago(t: Long) = if (System.currentTimeMillis() - t < 60_000) "just now"
    else DateUtils.getRelativeTimeSpanString(t, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS).toString().lowercase()
private fun plural(n: Int, one: String, many: String = one + "s") = "%,d %s".format(n, if (n == 1) one else many)
private fun short(n: Int) = if (n >= 10_000) "${n / 1000}K" else "%,d".format(n)

/** A page that scrolls under a dark status bar strip, starting with a header. */
@Composable internal fun Page(mood: Mood, content: androidx.compose.foundation.lazy.LazyListScope.() -> Unit) = Box(Modifier.fillMaxSize().imePadding()) {
    val top by animateColorAsState(mood.top, label = "top")
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
    Box(Modifier.fillMaxWidth().windowInsetsTopHeight(WindowInsets.statusBars).background(top))
}

@Composable internal fun Hero(mood: Mood, title: String, text: String, shieldSize: Int = 172, spinning: Boolean = false, progress: Float? = null,
                             onBack: (() -> Unit)? = null, extra: @Composable ColumnScope.() -> Unit = {}) {
    val top by animateColorAsState(mood.top, label = "top"); val bottom by animateColorAsState(mood.bottom, label = "bottom")
    val glow by animateColorAsState(mood.glow, label = "glow")
    Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(bottomStart = 32.dp, bottomEnd = 32.dp)).background(Brush.verticalGradient(listOf(top, bottom)))) {
        onBack?.let { IconButton(it, Modifier.statusBarsPadding().padding(4.dp)) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back", tint = Color.White) } }
        Column(Modifier.fillMaxWidth().statusBarsPadding().padding(24.dp, 16.dp, 24.dp, 24.dp), Arrangement.spacedBy(8.dp), Alignment.CenterHorizontally) {
            Shield3D(mood, glow, shieldSize, spinning, progress)
            Text(title, color = Color.White, style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center)
            Text(text, color = Color.White.copy(alpha = .78f), style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
            extra()
        }
    }
}

@Composable private fun Shield3D(mood: Mood, glow: Color, size: Int, spinning: Boolean, progress: Float?) {
    val animate = spinning && remember { ValueAnimator.areAnimatorsEnabled() }
    val turn = if (animate) rememberInfiniteTransition(label = "turn").animateFloat(-32f, 32f,
        infiniteRepeatable(tween(1500, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "turn") else null
    val shown by animateFloatAsState(progress ?: 0f, label = "progress")
    Box(Modifier.size(size.dp), Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            drawCircle(Brush.radialGradient(listOf(glow.copy(alpha = .38f), Color.Transparent)), radius = this.size.minDimension * .62f)
            if (spinning) {
                val w = 5.dp.toPx(); val s = Size(this.size.width - w, this.size.height - w); val o = Offset(w / 2, w / 2)
                drawArc(Color.White.copy(alpha = .14f), 0f, 360f, false, o, s, style = Stroke(w))
                drawArc(glow, -90f, 360f * shown, false, o, s, style = Stroke(w, cap = StrokeCap.Round))
            }
        }
        Image(painterResource(mood.shield), null, Modifier.fillMaxSize(if (spinning) .74f else .92f).graphicsLayer {
            rotationY = turn?.value ?: 0f; cameraDistance = 9 * density
        })
    }
}

@Composable internal fun HeroButton(label: String, enabled: Boolean = true, onClick: () -> Unit) = Button(onClick, Modifier.fillMaxWidth().padding(top = 8.dp).height(52.dp), enabled,
    colors = ButtonDefaults.buttonColors(Color.White, Color(0xFF07352B), Color.White.copy(alpha = .3f), Color.White.copy(alpha = .8f))) { Text(label, style = MaterialTheme.typography.titleSmall) }
@Composable internal fun HeroOutline(label: String, onClick: () -> Unit) = OutlinedButton(onClick, Modifier.fillMaxWidth().height(48.dp),
    colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White), border = androidx.compose.foundation.BorderStroke(1.dp, Color.White.copy(alpha = .4f))) { Text(label) }

@Composable private fun Stats(vararg s: Pair<String, String>) = Row(Modifier.fillMaxWidth().padding(top = 12.dp)) {
    s.forEach { (n, l) -> Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(n, color = Color.White, style = MaterialTheme.typography.titleLarge)
        Text(l, color = Color.White.copy(alpha = .72f), style = MaterialTheme.typography.labelMedium, textAlign = TextAlign.Center)
    } }
}

@Composable internal fun Toggle(title: String, detail: String, on: Boolean, set: (Boolean) -> Unit) = Row(
    Modifier.fillMaxWidth().toggleable(on, role = Role.Switch, onValueChange = set), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
    Column(Modifier.weight(1f)) { Text(title, style = MaterialTheme.typography.bodyLarge); Quiet(detail) }
    Switch(on, null)
}

@Composable private fun AppIcon(pkg: String?, size: Int = 44) {
    val c = LocalContext.current
    val icon by produceState<android.graphics.Bitmap?>(null, pkg) {
        value = withContext(Dispatchers.IO) { pkg?.let { runCatching { c.packageManager.getApplicationIcon(it).toBitmap(128, 128) }.getOrNull() } }
    }
    val bitmap = icon
    if (bitmap != null) Image(bitmap.asImageBitmap(), null, Modifier.size(size.dp).clip(RoundedCornerShape(12.dp)))
    else Surface(Modifier.size(size.dp), RoundedCornerShape(12.dp), MaterialTheme.colorScheme.surfaceContainerHighest) {
        Box(contentAlignment = Alignment.Center) { Icon(painterResource(R.drawable.nav_apps), null, Modifier.size((size / 2).dp), MaterialTheme.colorScheme.onSurfaceVariant) }
    }
}

@Composable private fun Badge(text: String, color: Color) = Surface(shape = RoundedCornerShape(50), color = color.copy(alpha = .14f)) {
    Text(text, Modifier.padding(10.dp, 4.dp), color, style = MaterialTheme.typography.labelMedium)
}

@Composable private fun AppRow(r: AppReport, showRoot: Boolean, open: () -> Unit) = Row(
    Modifier.fillMaxWidth().clickable(onClick = open).padding(20.dp, 8.dp), Arrangement.spacedBy(14.dp), Alignment.CenterVertically) {
    AppIcon(r.packageName)
    Column(Modifier.weight(1f)) {
        Text(r.label, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyLarge)
        Text(if (showRoot) r.root.label else if (r.verdict == Verdict.CLEAN) "No threats found" else r.findings.firstOrNull()?.title ?: r.verdict.label,
            maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    val trusted = r.trusted && r.verdict != Verdict.MALICIOUS
    if (r.verdict != Verdict.CLEAN) Badge(if (trusted) "Trusted" else r.verdict.label, if (trusted) MaterialTheme.colorScheme.onSurfaceVariant else r.verdict.color())
}

/** A whole-screen message with the shield. */
@Composable private fun Notice(mood: Mood, title: String, text: String, busy: Boolean, extra: @Composable ColumnScope.() -> Unit) =
    Surface(color = MaterialTheme.colorScheme.background) { Page(mood) { item { Hero(mood, title, text, spinning = busy, extra = extra) } } }

/** What an app may ask for, in plain words. */
@Composable private fun AccessPanel(r: AppReport) = Panel {
    val all = SensitiveAccess.of(r.sensitive)
    Title(if (r.isFile) "What it will be able to ask for" else "Sensitive access it can ask for")
    if (all.isEmpty()) Quiet("Nothing sensitive.")
    all.forEach { Column { Text(it.short.replaceFirstChar(Char::uppercase), style = MaterialTheme.typography.bodyLarge); Quiet(it.meaning) } }
    if (all.isNotEmpty()) Quiet("Android asks you before an app can use most of these. Say no to anything the app has no reason to need.")
}

private fun left(w: Watch): String = ((w.end - System.currentTimeMillis()).coerceAtLeast(0) / 60_000).let { m -> if (m >= 60) "${m / 60} h left" else "$m min left" }
private fun duration(ms: Long): String = (ms / 60_000).let { m -> if (m >= 60) "${m / 60} h ${m % 60} min" else "$m min" }
private fun summary(w: Watch) = "${plural(w.hosts.size, "address", "addresses")}, " + if (w.alerts == 0) "nothing suspicious" else plural(w.alerts, "warning")

@Composable private fun WatchPanel(w: Watch, c: Context) = Panel {
    Title(if (w.done) "24-hour watch: ended" else "24-hour watch: ${left(w)}")
    val skipped = w.pkg in Settings.excluded(c)
    if (!w.done && (skipped || !Watches.canCapture())) Text(
        if (skipped) "Its traffic is not recorded, because you left this app out of capture." else "Its traffic is not recorded right now. Another VPN is in use, or ShieldScan has not been allowed to capture.",
        color = Verdict.REVIEW.color(), style = MaterialTheme.typography.bodyMedium)
    Quiet("Traffic recorded for ${duration(w.capturedMs)}. Sent ${Formatter.formatShortFileSize(c, w.up)}, received ${Formatter.formatShortFileSize(c, w.down)}.")
    if (w.events.isEmpty()) Quiet("Nothing suspicious so far.".takeIf { !w.done } ?: "Nothing suspicious was seen.")
    w.events.sortedByDescending { it.at }.take(12).forEach { e -> Column {
        Text(e.text, style = MaterialTheme.typography.bodyMedium, color = if (e.alert) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
        Quiet(DateUtils.formatDateTime(c, e.at, DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_ABBREV_ALL))
    } }
    if (w.hosts.isNotEmpty()) {
        var all by rememberSaveable { mutableStateOf(false) }
        Text("Addresses it contacted", style = MaterialTheme.typography.titleSmall)
        w.hosts.sortedWith(compareByDescending<app.shieldscan.watch.HostUse> { it.threat != null }.thenByDescending { it.up + it.down }).take(if (all) 400 else 6).forEach { h ->
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(1f)) {
                    Text(h.host, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyMedium)
                    h.threat?.let { Text((if (h.blocked) "Blocked. " else "") + it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                    if (h.notes.isNotEmpty()) Text(h.notes.joinToString(), color = Verdict.REVIEW.color(), style = MaterialTheme.typography.bodySmall)
                }
                Quiet("↑ ${Formatter.formatShortFileSize(c, h.up)}  ↓ ${Formatter.formatShortFileSize(c, h.down)}")
            }
        }
        if (w.hosts.size > 6) TextButton({ all = !all }) { Text(if (all) "Show fewer" else "Show all ${w.hosts.size}") }
    }
    val rec = Watches.recording(w)
    if (w.capturedMs > 0 && rec.exists()) OutlinedButton({ share(c, rec.path) }, Modifier.fillMaxWidth()) { Text("Share recording (.pcap)") }
    if (!w.done) TextButton({ Watches.stop(w) }, Modifier.fillMaxWidth()) { Text("End the watch now") }
}

// ---------- Home ----------

@Composable private fun HomeScreen(s: ScanState, open: (String) -> Unit, showApps: () -> Unit, showPrivacy: () -> Unit) {
    val c = LocalContext.current
    val db by ThreatDb.state.collectAsStateWithLifecycle()
    val bad = s.reports.filter { it.needsAttention }
    val mood = when {
        s.scanning || s.scannedAt == 0L -> Mood.IDLE
        bad.any { it.verdict == Verdict.MALICIOUS } -> Mood.DANGER
        bad.isNotEmpty() -> Mood.WARN
        else -> Mood.SAFE
    }
    val askNotify = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    fun notify() { if (Build.VERSION.SDK_INT >= 33) askNotify.launch(Manifest.permission.POST_NOTIFICATIONS) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { it?.let(ScanRepository::scanFile) }
    var guard by remember { mutableStateOf(Settings.guard(c)) }
    var deep by remember { mutableStateOf(Settings.deep(c)) }
    var watch by remember { mutableStateOf(Settings.watch(c)) }
    val watches by Watches.state.collectAsStateWithLifecycle()
    var admin by remember { mutableStateOf(AdminReceiver.on(c)) }
    var partners by remember { mutableStateOf(emptyList<Partner>()) }
    var always by remember { mutableStateOf(false) }
    androidx.lifecycle.compose.LifecycleResumeEffect(Unit) { partners = Partners.find(c); admin = AdminReceiver.on(c); always = Settings.web(c) && !OnDemand.allowed(c); onPauseOrDispose { } }
    // Without this consent the watch still follows permissions, only not traffic, so it is switched on either way.
    val vpn = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { Watches.syncAsync() }
    fun setWatch(on: Boolean) {
        watch = on
        if (on) { if (!guard) { guard = true; GuardService.set(c, true) }; notify() }
        Watches.set(on)
        if (on && !Partners.otherVpn(c)) VpnService.prepare(c)?.let(vpn::launch) // asking would switch another VPN off
    }
    val genuine = remember { Integrity.verified(c) }
    Page(mood) {
        if (!genuine) item { Surface(Modifier.fillMaxWidth().padding(16.dp), RoundedCornerShape(20.dp), MaterialTheme.colorScheme.errorContainer) {
            Column(Modifier.padding(20.dp), Arrangement.spacedBy(4.dp)) {
                Text("This copy has been modified", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onErrorContainer)
                Text("It was not signed by its author. Online lookups and capture are turned off. Reinstall the official build.",
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onErrorContainer)
            } } }
        item {
            Hero(mood, when {
                s.scanning -> "Scanning your apps"
                s.scannedAt == 0L -> "Ready to scan"
                bad.isEmpty() -> "No threats found"
                else -> plural(bad.size, "app needs", "apps need") + " attention"
            }, when {
                s.scanning -> s.phase!! + if (s.total > 0) ", ${s.done} of ${s.total}" else ""
                s.scannedAt == 0L -> "The first scan downloads the threat lists and reads every app."
                else -> "Last scan ${ago(s.scannedAt)}"
            }, spinning = s.scanning, progress = if (s.total > 0) s.done.toFloat() / s.total else 0f) {
                HeroButton(if (s.scanning) "Scanning" else if (s.scannedAt == 0L) "Scan now" else "Scan again", s.loaded && !s.scanning) { notify(); ScanRepository.scanAllAsync() }
                if (s.scannedAt != 0L) Stats("${s.reports.size}" to "Apps checked", short(db.total) to "Known threats", "${s.reports.count { it.verdict != Verdict.CLEAN }}" to "Flagged")
            }
        }
        if (db.total == 0 && s.scannedAt != 0L && !s.scanning) item { Panel {
            Title("The threat databases are empty"); Quiet("Only app behaviour was checked. Connect to the internet and scan again.") } }
        if (bad.isNotEmpty() && !s.scanning) item { Surface(Modifier.fillMaxWidth().padding(horizontal = 16.dp), RoundedCornerShape(24.dp), MaterialTheme.colorScheme.surfaceContainerLow) {
            Column(Modifier.padding(vertical = 12.dp)) {
                bad.take(4).forEach { r -> AppRow(r, false) { open(r.packageName) } }
                if (bad.size > 4) TextButton(showApps, Modifier.padding(horizontal = 12.dp)) { Text("Show all ${bad.size}") }
            }
        } }
        val now = watches.filter { !it.done }
        if (now.isNotEmpty()) item { Panel {
            Title("New apps being watched")
            now.forEach { w -> Row(Modifier.fillMaxWidth().clickable { open(w.pkg) }, Arrangement.spacedBy(14.dp), Alignment.CenterVertically) {
                AppIcon(w.pkg)
                Column(Modifier.weight(1f)) { Text(w.label, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis); Quiet("${left(w)}, ${summary(w)}") }
                if (w.alerts > 0) Badge("Check", Verdict.SUSPICIOUS.color())
            } }
        } }
        if (always) item { Panel { Title("Keep the VPN off until it is needed"); OnDemandAsk() } }
        if (!watch && !Settings.watchChosen(c)) item { Panel {
            Title("New apps are not watched yet")
            Quiet("ShieldScan can monitor every app you install for its first 24 hours. Only that one app is monitored, never the others.")
            OutlinedButton({ setWatch(true) }, Modifier.fillMaxWidth()) { Text("Watch every new app") }
        } }
        item { Panel {
            Title("Protection")
            Toggle("Real-time protection", "Checks apps the moment they are installed. Keeps a silent notification.", guard) {
                guard = it; if (it) notify(); GuardService.set(c, it); watch = Settings.watch(c)
                if (it && !Settings.watchChosen(c)) setWatch(true) // both belong together, unless the user decided otherwise
            }
            Toggle("Watch every new app for 24 hours", "Each app you install is monitored on its own: only its traffic is recorded, and you are warned about suspicious activity. All other apps are left out. The VPN stays connected for those 24 hours, so no other VPN can run meanwhile.", watch, ::setWatch)
            Toggle("Protect ShieldScan from removal", "Makes it a device administrator, so nothing can uninstall it until you switch this off. It gets no other control over your phone.", admin) {
                if (it) start(c, AdminReceiver.ask(c)) else { AdminReceiver.off(c); admin = false }
            }
            Toggle("Deep scan", "Also reads the code of preinstalled apps. Scans take longer.", deep) { deep = it; Settings.setDeep(c, it) }
        } }
        item { PhishingPanel { if (!guard) { guard = true; GuardService.set(c, true) }; notify() } }
        item { Panel {
            Title("Check a file before installing")
            Quiet("Pick a downloaded .apk, or choose ShieldScan when you open one. You see what it can access, then decide whether to install it.")
            OutlinedButton({ try { pick.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) } catch (e: ActivityNotFoundException) {
                Toast.makeText(c, "This phone has no file picker", Toast.LENGTH_LONG).show() } }, Modifier.fillMaxWidth()) { Text("Choose a file") }
        } }
        if (partners.isNotEmpty()) item { PartnerPanel(partners) }
        item { PhonePanel(s, c) }
        if (s.unreadable.isNotEmpty()) item { Panel { Title("Not scanned"); Quiet("These apps could not be read: ${s.unreadable.joinToString()}") } }
        item { TextButton(showPrivacy, Modifier.fillMaxWidth()) { Text("Privacy policy") } }
    }
}

@Composable private fun PhonePanel(s: ScanState, c: Context) = Panel {
    Title("This phone")
    CheckRow("Root", if (!s.device.rooted) "Not rooted, so no app can get root access" else s.device.signs.joinToString("\n"), !s.device.rooted, null)
    if (s.device.rooted) {
        OutlinedButton({ ScanRepository.checkRootGrants { ok -> Toast.makeText(c, if (ok) "Root permissions read" else "Root access was refused, or Magisk is not in use", Toast.LENGTH_LONG).show() } }, Modifier.fillMaxWidth()) { Text("Check which apps were given root") }
        s.rootGrants?.let { Quiet(if (it.isEmpty()) "No app has been given root." else "Given root: ${it.joinToString()}") }
    }
    s.checks.forEach { CheckRow(it.title, it.detail, it.ok) { start(c, Intent(it.action)) } }
}

@Composable internal fun CheckRow(title: String, detail: String, ok: Boolean, fix: (() -> Unit)?) = Row(
    Modifier.fillMaxWidth().let { m -> if (!ok && fix != null) m.clickable(onClick = fix) else m }, Arrangement.spacedBy(14.dp), Alignment.CenterVertically) {
    Icon(if (ok) Icons.Default.CheckCircle else Icons.Default.Warning, if (ok) "Fine" else "Needs a look", Modifier.size(24.dp), (if (ok) Verdict.CLEAN else Verdict.REVIEW).color())
    Column(Modifier.weight(1f)) { Text(title, style = MaterialTheme.typography.bodyLarge); Quiet(detail) }
    if (!ok && fix != null) Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, "Open settings", tint = MaterialTheme.colorScheme.onSurfaceVariant)
}

// ---------- Apps ----------

private enum class Filter(val label: String, val test: (AppReport) -> Boolean) {
    INSTALLED("Installed", { !it.isSystem || it.verdict != Verdict.CLEAN }),
    FLAGGED("Flagged", { it.verdict != Verdict.CLEAN }),
    ROOT("Root", { it.root != RootUse.NONE }),
    ALL("All", { true }),
}

@Composable private fun AppsScreen(s: ScanState, open: (String) -> Unit) {
    var filter by rememberSaveable { mutableStateOf(Filter.INSTALLED) }
    var query by rememberSaveable { mutableStateOf("") }
    val shown = remember(s.reports, filter, query) { s.reports.filter { filter.test(it) && (query.isBlank() || it.label.contains(query.trim(), true) || it.packageName.contains(query.trim(), true)) } }
    Page(Mood.IDLE) {
        item { Bar("Apps", if (s.reports.isEmpty()) "Scan first to see your apps here." else "${plural(s.reports.size, "app")} checked") }
        if (s.reports.isNotEmpty()) {
            item { OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth().padding(horizontal = 16.dp), placeholder = { Text("Search apps") }, singleLine = true, shape = RoundedCornerShape(16.dp),
                leadingIcon = { Icon(Icons.Default.Search, null) }, trailingIcon = { if (query.isNotEmpty()) IconButton({ query = "" }) { Icon(Icons.Default.Close, "Clear search") } }) }
            item { Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp), Arrangement.spacedBy(8.dp)) {
                Filter.entries.forEach { f -> FilterChip(filter == f, { filter = f }, { Text("${f.label} ${s.reports.count(f.test)}") }) }
            } }
            if (shown.isEmpty()) item { Quiet(if (query.isNotBlank()) "No app matches \"${query.trim()}\"." else if (filter == Filter.ROOT) "No app contains root code." else "No apps here.", Modifier.padding(horizontal = 20.dp)) }
            items(shown, key = { it.packageName }) { AppRow(it, filter == Filter.ROOT) { open(it.packageName) } }
        }
    }
}

/** The compact header of the pages that have no status of their own. */
@Composable private fun Bar(title: String, text: String, mood: Mood = Mood.IDLE, extra: @Composable ColumnScope.() -> Unit = {}) = Column(
    Modifier.fillMaxWidth().clip(RoundedCornerShape(bottomStart = 32.dp, bottomEnd = 32.dp)).background(Brush.verticalGradient(listOf(mood.top, mood.bottom)))
        .statusBarsPadding().padding(24.dp, 20.dp, 24.dp, 24.dp), Arrangement.spacedBy(6.dp)) {
    Text(title, color = Color.White, style = MaterialTheme.typography.headlineMedium)
    Text(text, color = Color.White.copy(alpha = .78f), style = MaterialTheme.typography.bodyMedium)
    extra()
}

/** Go ahead or stop. Only Android itself can install, so it asks once more afterwards. */
@Composable private fun InstallChoice(r: AppReport, f: FileScan.Done, back: () -> Unit) {
    val c = LocalContext.current
    val allow = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { if (c.packageManager.canRequestPackageInstalls()) ScanRepository.installFile() }
    fun install() { if (c.packageManager.canRequestPackageInstalls()) ScanRepository.installFile()
        else try { ScanRepository.keepFileForRestart(); allow.launch(Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.fromParts("package", c.packageName, null))) }
        catch (e: ActivityNotFoundException) { ScanRepository.installFailed("This phone does not let ShieldScan install apps.") } }
    if (f.message == ScanRepository.INSTALLED) { HeroButton("Installed. Show details", onClick = back); return }
    Text(when { r.verdict >= Verdict.SUSPICIOUS -> "We advise against installing this."
        r.verdict == Verdict.REVIEW -> "Read the reasons below before you decide."
        else -> "Nothing suspicious was found. Still, only install files from sources you trust." }, color = Color.White, style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center)
    val can = SensitiveAccess.sentence(r.sensitive)
    Text(if (can.isEmpty()) "It asks for no sensitive permissions." else "It can ask for: $can.", color = Color.White.copy(alpha = .85f), style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
    f.message?.let { Text(it, color = Color(0xFFFFC9C5), style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center) }
    val go = if (f.installing) "Waiting for Android" else if (r.verdict >= Verdict.SUSPICIOUS) "Install anyway" else "Install"
    if (r.verdict >= Verdict.SUSPICIOUS) { HeroButton("Don't install", onClick = back); HeroOutline(go) { if (!f.installing) install() } }
    else { HeroButton(go, !f.installing) { install() }; HeroOutline("Don't install", back) }
}

@Composable private fun AppScreen(r: AppReport, file: FileScan.Done? = null, back: () -> Unit) {
    val c = LocalContext.current; val scope = rememberCoroutineScope()
    val watches by Watches.state.collectAsStateWithLifecycle()
    var online by remember { mutableStateOf<List<String>?>(null) }
    var busy by remember { mutableStateOf(false) }
    Surface(color = MaterialTheme.colorScheme.background) { Page(r.verdict.mood()) {
        item { Hero(r.verdict.mood(), r.label, "${r.verdict.label}. Risk score ${r.score} of 100.", 120, onBack = back) {
            when {
                file != null -> InstallChoice(r, file, back)
                r.isSystem -> {
                    Text("This app came with the phone, so it can't be uninstalled. You can disable it in its settings.", color = Color.White.copy(alpha = .78f), style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                    HeroButton("Open app settings") { openSettings(c, r.packageName) }
                }
                else -> {
                    if (r.adminOn) {
                        Text("This app is a device administrator, which blocks removal. Switch that off first.", color = Color.White, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                        HeroOutline("Switch off administrator access") { openAdmins(c) }
                    }
                    HeroButton("Uninstall") { uninstall(c, r.packageName) }
                    if (r.verdict == Verdict.REVIEW || r.verdict == Verdict.SUSPICIOUS) HeroOutline(if (r.trusted) "Stop trusting this app" else "I trust this app") { ScanRepository.setTrusted(r, !r.trusted) }
                }
            }
        } }
        if (file == null) watches.filter { it.pkg == r.packageName }.maxByOrNull { it.start }?.let { item { WatchPanel(it, c) } }
        item { AccessPanel(r) }
        if (r.findings.isNotEmpty()) item { Panel { Title("Why"); r.findings.forEach { FindingRow(it) } } }
        item { Panel {
            Title("Root access"); Text(r.root.label, style = MaterialTheme.typography.bodyLarge)
            if (r.root == RootUse.CHECKS) Quiet("Banking and payment apps do this to refuse to run on rooted phones.")
        } }
        item { Panel {
            Title("Online lookup")
            Quiet("Sends this app's fingerprint, not the app, to VirusTotal and MalwareBazaar.")
            val hasKey = remember { Settings.vtKey(c).isNotEmpty() || Settings.abuseKey(c).isNotEmpty() }
            if (!hasKey) Quiet("Add a free key on the Databases tab to use this.")
            else OutlinedButton({ busy = true; scope.launch { online = ScanRepository.lookup(r); busy = false } }, Modifier.fillMaxWidth(), enabled = !busy) { Text(if (busy) "Asking" else "Look up") }
            online?.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
        } }
        item { Panel {
            Title("What its code does")
            Quiet(if (r.methodsRead > 0) "Read ${plural(r.methodsRead, "method")} and found ${plural(r.hostCount, "address", "addresses")} in the code."
                else if (r.isSystem) "Code was not read. Switch on Deep scan to read preinstalled apps, though some keep their code where no app can read it."
                else "This app contains no readable code.")
            r.abilities.forEach { FindingRow(it) }
        } }
        if (!r.isFile) item { Panel { Title("Permissions it has now"); Quiet(r.permissions.joinToString("\n") { it.lowercase().replace('_', ' ').replaceFirstChar(Char::uppercase) }.ifEmpty { "None" }) } }
        item { Panel {
            Title("Details")
            SelectionContainer { Text("${r.packageName}\nVersion ${r.version}\nInstalled from: ${r.installer}\n\nFile SHA-256\n${r.sha256}\n\nCertificate SHA-256\n${r.cert.ifEmpty { "Not readable" }}",
                style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) }
        } }
        item { Spacer(Modifier.navigationBarsPadding()) }
    } }
}

@Composable private fun FindingRow(f: Finding) = Column {
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(f.title, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        if (f.points > 0) Text("+${f.points}", color = (if (f.points >= 25) Verdict.SUSPICIOUS else Verdict.REVIEW).color(), style = MaterialTheme.typography.labelLarge)
    }
    Quiet(f.detail)
}

internal fun start(c: Context, i: Intent) = try { c.startActivity(i) } catch (e: ActivityNotFoundException) {
    Toast.makeText(c, "This phone has no screen for that", Toast.LENGTH_LONG).show() }
private fun openSettings(c: Context, p: String) = start(c, Intent(ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", p, null)))
private fun uninstall(c: Context, p: String) = start(c, Intent(Intent.ACTION_DELETE, Uri.fromParts("package", p, null)))
private fun openAdmins(c: Context) {
    val i = Intent().setComponent(ComponentName("com.android.settings", "com.android.settings.DeviceAdminSettings"))
    try { c.startActivity(i) } catch (e: Exception) { start(c, Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS)) }
}

// ---------- Network ----------

private data class PickApp(val pkg: String, val label: String)

@Composable private fun ExcludePanel(c: Context) {
    var show by remember { mutableStateOf(false) }
    var excluded by remember { mutableStateOf(Settings.excluded(c)) }
    Panel {
        Title("Leave apps out of capture")
        Quiet(if (excluded.isEmpty()) "Some apps (calls, a few messengers) can misbehave while captured. Pick any to skip the capture so they keep working normally. They won't appear in the list."
            else "${plural(excluded.size, "app")} will skip the capture: " + excluded.mapNotNull { runCatching { c.packageManager.getApplicationInfo(it, 0).loadLabel(c.packageManager).toString() }.getOrNull() }.sorted().joinToString())
        OutlinedButton({ show = true }, Modifier.fillMaxWidth()) { Text("Choose apps") }
        Quiet("A change takes effect the next time you start the capture.")
    }
    if (show) ExcludeDialog(c, excluded, { excluded = it }) { show = false }
}

@Composable private fun ExcludeDialog(c: Context, excluded: Set<String>, onChange: (Set<String>) -> Unit, dismiss: () -> Unit) {
    val apps by produceState<List<PickApp>?>(null) {
        value = withContext(Dispatchers.IO) {
            val pm = c.packageManager
            pm.getInstalledPackages(0).asSequence()
                .filter { it.packageName != c.packageName && pm.getLaunchIntentForPackage(it.packageName) != null }
                .map { PickApp(it.packageName, it.applicationInfo?.loadLabel(pm)?.toString() ?: it.packageName) }
                .sortedBy { it.label.lowercase() }.toList()
        }
    }
    AlertDialog(onDismissRequest = dismiss, confirmButton = { TextButton(dismiss) { Text("Done") } },
        title = { Text("Leave out of capture") },
        text = {
            val list = apps
            if (list == null) Box(Modifier.fillMaxWidth().padding(24.dp), Alignment.Center) { CircularProgressIndicator() }
            else LazyColumn(Modifier.heightIn(max = 420.dp)) {
                items(list, key = { it.pkg }) { a ->
                    val on = a.pkg in excluded
                    Row(Modifier.fillMaxWidth().toggleable(on, role = Role.Checkbox) {
                        Settings.setExcluded(c, a.pkg, it); onChange(Settings.excluded(c))
                    }.padding(vertical = 10.dp), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
                        AppIcon(a.pkg, 36)
                        Text(a.label, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Checkbox(on, null)
                    }
                }
            }
        })
}

@Composable private fun NetworkScreen() {
    val s by Captures.state.collectAsStateWithLifecycle()
    val c = LocalContext.current
    var block by remember { mutableStateOf(Settings.block(c)) }
    var flaggedOnly by rememberSaveable { mutableStateOf(false) }
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == android.app.Activity.RESULT_OK) CaptureService.start(c)
    }
    val threats = s.connections.filter { Flag.THREAT in it.flags }
    val used = s.running || s.connections.isNotEmpty()
    val mood = if (threats.any { !it.blocked }) Mood.DANGER else if (threats.isNotEmpty()) Mood.WARN else Mood.IDLE
    Page(mood) {
        item { Bar(when {
            threats.isNotEmpty() -> plural(threats.size, "dangerous address", "dangerous addresses") + if (threats.all { it.blocked }) " blocked" else ""
            s.running -> "Capturing"
            s.watching.isNotEmpty() -> "Watching ${plural(s.watching.size, "new app")}"
            s.web -> "Blocking known phishing sites"
            else -> "Capture is off"
        }, if (s.watching.isNotEmpty() && !used) "Only new apps are recorded. Start a full capture to see every app." else if (s.web && !used) "Only the sites your browsers open are checked. Start a full capture to see every app." else if (used) "Watching which app connects where." + if (s.fileFull) " The recording is full, but connections are still checked." else ""
            else "See which app connects where, and check each address against the threat databases. Nothing is uploaded.", mood) {
            s.error?.let { Text(it, color = Color(0xFFFFC9C5), style = MaterialTheme.typography.bodyMedium) }
            if (used) Stats("${s.connections.map { it.uid }.distinct().size}" to "Apps", "${s.connections.size}" to "Addresses", Formatter.formatShortFileSize(c, s.connections.sumOf { it.up + it.down }) to "Traffic")
            HeroButton(if (s.running) "Stop capture" else "Start capture") { if (s.running) CaptureService.stop(c) else {
                val ask = VpnService.prepare(c)
                if (ask != null) consent.launch(ask) else CaptureService.start(c)
            } }
            s.file?.takeIf { !s.running }?.let { HeroOutline("Share recording (.pcap)") { share(c, it) } }
        } }
        item { Panel { Toggle("Block known threats", "Cuts connections to addresses in the threat databases.", block) { block = it; Settings.setBlock(c, it) } } }
        item { ExcludePanel(c) }
        if (s.connections.isNotEmpty()) {
            item { FilterChip(flaggedOnly, { flaggedOnly = !flaggedOnly }, { Text("Only flagged ${s.connections.count { it.flags.isNotEmpty() }}") }, Modifier.padding(horizontal = 16.dp)) }
            items(s.connections.filter { !flaggedOnly || it.flags.isNotEmpty() }, key = { it.id }) { ConnectionRow(it, c) }
        }
    }
}

@Composable private fun ConnectionRow(x: Connection, c: Context) = Row(Modifier.fillMaxWidth().padding(20.dp, 6.dp), Arrangement.spacedBy(14.dp)) {
    AppIcon(x.packageName, 40)
    Column(Modifier.weight(1f)) {
        Text(x.host ?: x.ip, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Quiet("${x.app}, ${if (x.proto == TCP) "TCP" else "UDP"} port ${x.port}")
        x.threat?.let { Text("${if (x.blocked) "Blocked. " else ""}${it.label} (${it.source})", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
        val other = x.flags - Flag.THREAT
        if (other.isNotEmpty()) Text(other.joinToString { it.label }, color = Verdict.REVIEW.color(), style = MaterialTheme.typography.bodyMedium)
    }
    Column(horizontalAlignment = Alignment.End) {
        Quiet("↑ ${Formatter.formatShortFileSize(c, x.up)}"); Quiet("↓ ${Formatter.formatShortFileSize(c, x.down)}")
    }
}

private fun share(c: Context, path: String) {
    val uri = FileProvider.getUriForFile(c, "app.shieldscan.files", File(path))
    start(c, Intent.createChooser(Intent(Intent.ACTION_SEND).setType("application/vnd.tcpdump.pcap").putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), null))
}

// ---------- Databases ----------

@Composable private fun DatabaseScreen() {
    val db by ThreatDb.state.collectAsStateWithLifecycle()
    val c = LocalContext.current
    var abuse by rememberSaveable { mutableStateOf(Settings.abuseKey(c)) }
    var vt by rememberSaveable { mutableStateOf(Settings.vtKey(c)) }
    Page(Mood.IDLE) {
        item { Bar(plural(db.total, "known threat"), if (db.updated == 0L) "Never updated" else "Updated ${ago(db.updated)}. Updates daily by itself.") {
            if (db.updating) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 8.dp), color = Mood.SAFE.glow, trackColor = Color.White.copy(alpha = .15f))
            HeroButton(if (db.updating) "Updating" else "Update now", !db.updating) { ScanRepository.updateDbAsync() }
        } }
        item { Panel { db.sources.forEach { s ->
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(1f)) {
                    Text(s.source.name, style = MaterialTheme.typography.bodyLarge)
                    Quiet(s.source.about)
                    s.error?.let { Text(it + if (s.count > 0) ". Using the copy from ${ago(s.updated)}." else "", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
                }
                if (s.count > 0) Text("%,d".format(s.count), color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.titleSmall)
                else Quiet(if (s.source.needsKey && abuse.isEmpty()) "Needs key" else "Empty")
            }
        } } }
        item { Panel {
            Title("Add more databases")
            Quiet("These keys are free for personal use and stay on this phone.")
            OutlinedTextField(abuse, { abuse = it }, Modifier.fillMaxWidth(), label = { Text("abuse.ch Auth-Key") }, singleLine = true, shape = RoundedCornerShape(16.dp), visualTransformation = PasswordVisualTransformation())
            TextButton({ start(c, Intent(Intent.ACTION_VIEW, Uri.parse("https://auth.abuse.ch/"))) }) { Text("Get a key at auth.abuse.ch") }
            OutlinedTextField(vt, { vt = it }, Modifier.fillMaxWidth(), label = { Text("VirusTotal API key") }, singleLine = true, shape = RoundedCornerShape(16.dp), visualTransformation = PasswordVisualTransformation())
            TextButton({ start(c, Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/my-apikey"))) }) { Text("Get a key at virustotal.com") }
            Button({ Settings.setKeys(c, abuse, vt); ScanRepository.updateDbAsync(); Toast.makeText(c, "Keys saved", Toast.LENGTH_SHORT).show() }, Modifier.fillMaxWidth()) { Text("Save keys") }
        } }
    }
}
