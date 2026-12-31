package app.shieldscan

import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
import app.shieldscan.links.Links
import app.shieldscan.scan.AppReport
import app.shieldscan.scan.DeviceCheck
import app.shieldscan.scan.DeviceRoot
import app.shieldscan.scan.PhoneCheck
import app.shieldscan.scan.Finding
import app.shieldscan.scan.RootInspector
import app.shieldscan.scan.RootUse
import app.shieldscan.scan.Scanner
import app.shieldscan.scan.Verdict
import app.shieldscan.threat.Http
import app.shieldscan.threat.Reputation
import app.shieldscan.threat.Settings
import app.shieldscan.threat.ThreatDb
import app.shieldscan.watch.Watches
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

data class ScanState(
    val loaded: Boolean = false, val phase: String? = null, val done: Int = 0, val total: Int = 0,
    val reports: List<AppReport> = emptyList(), val scannedAt: Long = 0, val device: DeviceRoot = DeviceRoot(emptyList()),
    val rootGrants: Set<String>? = null, val unreadable: List<String> = emptyList(),
    val checks: List<PhoneCheck> = emptyList(), val file: FileScan = FileScan.None,
) { val scanning get() = phase != null }

sealed interface FileScan {
    data object None : FileScan
    class Working : FileScan
    /** [apk] is our own copy; [message] tells how installing it went. */
    data class Done(val report: AppReport, val apk: File, val installing: Boolean = false, val message: String? = null) : FileScan
    data class Failed(val why: String) : FileScan
}

object ScanRepository {
    /** Raise this when the scanner or scoring changes, so that saved results are checked again. */
    private const val ENGINE = 3

    private val _state = MutableStateFlow(ScanState())
    val state = _state.asStateFlow()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val lock = Mutex()
    private lateinit var ctx: Context
    private val file get() = File(ctx.filesDir, "scan.json")

    private const val HALF_DAY = 12 * 3_600_000L
    fun init(context: Context) {
        ctx = context.applicationContext
        val resume = File(ctx.cacheDir, RESUME).takeIf { System.currentTimeMillis() - it.lastModified() < 15 * 60_000 }?.let { runCatching { File(ctx.cacheDir, it.readText()) }.getOrNull() }?.takeIf { it.isFile }
        File(ctx.cacheDir, RESUME).delete()
        ctx.cacheDir.listFiles { f -> f.name.startsWith("check") && f != resume }.orEmpty().forEach { it.delete() } // left from an earlier run
        if (resume != null) checkFile { resume }
        scope.launch(Dispatchers.IO) { lock.withLock {
            ThreatDb.load(ctx)
            val (at, saved) = runCatching { read(file.readText()) }.getOrDefault(0L to emptyList())
            _state.update { it.copy(loaded = true, scannedAt = at, reports = saved.filter { r -> installed(r.packageName) }, device = RootInspector.device(ctx), checks = DeviceCheck.run(ctx)) }
        } }
    }

    fun scanAllAsync() { if (!state.value.scanning) scope.launch { scanAll(true) } }
    fun updateDbAsync(force: Boolean = false) { scope.launch { awaitLoaded(); ThreatDb.update(ctx, if (force) 0 else 30 * 60_000L) } }
    /** Phishing sites come and go fast, so the lists are fetched when missing or half a day old. Does nothing if no phishing protection is on. */
    suspend fun freshLists() {
        awaitLoaded()
        if (Links.protecting() && ThreatDb.phishingAge() > HALF_DAY) ThreatDb.update(ctx, HALF_DAY)
    }
    fun freshListsAsync() { scope.launch { freshLists() } }
    private suspend fun awaitLoaded() { state.first { it.loaded } }

    /** Scans everything. [refreshDb] first brings the threat databases up to date. Returns newly flagged apps. */
    suspend fun scanAll(refreshDb: Boolean): List<AppReport> {
        awaitLoaded()
        return lock.withLock { fullScan(refreshDb) }
    }

    private suspend fun fullScan(refreshDb: Boolean): List<AppReport> {
        try {
            if (refreshDb) { _state.update { it.copy(phase = "Updating threat databases", done = 0, total = 0) }; ThreatDb.update(ctx) }
            val names = ctx.packageManager.getInstalledPackages(0).map { it.packageName }.filter { it != ctx.packageName }
            _state.update { it.copy(phase = "Reading app code", total = names.size) }
            val (reports, failed) = scan(names, true)
            val before = state.value.reports.filter { it.needsAttention }.map { it.packageName }.toSet()
            _state.update { it.copy(reports = sort(reports), scannedAt = System.currentTimeMillis(), device = RootInspector.device(ctx), unreadable = failed) }
            save()
            return reports.filter { it.needsAttention && it.packageName !in before }.onEach { Notifications.appAlert(ctx, it) }
        } finally { _state.update { it.copy(phase = null) } }
    }

    /** Scans only apps installed or updated since they were last read. Returns those that need attention. */
    suspend fun scanChanged(): List<AppReport> { awaitLoaded(); return lock.withLock { changedScan() } }

    private suspend fun changedScan(): List<AppReport> {
        val known = state.value.reports.associate { it.packageName to it.updated }
        val all = ctx.packageManager.getInstalledPackages(0)
        // Until the first full scan there is nothing to compare with, so only watched new apps are read.
        val first = state.value.scannedAt == 0L
        val changed = all.filter { it.packageName != ctx.packageName && known[it.packageName] != it.lastUpdateTime && (!first || Watches.isActive(it.packageName)) }.map { it.packageName }
        val names = all.map { it.packageName }.toSet()
        val before = state.value.reports.filter { it.needsAttention }.map { it.packageName }.toSet()
        if (changed.isEmpty() && known.keys.all { it in names }) return emptyList()
        if (changed.isNotEmpty() && ThreatDb.state.value.total == 0) ThreatDb.update(ctx)
        val (fresh, _) = scan(changed, false)
        _state.update { s -> s.copy(reports = sort(s.reports.filter { it.packageName in names && it.packageName !in changed } + fresh)) }
        save()
        val new = if (Settings.guard(ctx)) fresh.filter { it.packageName !in known && !it.isSystem } else emptyList()
        new.forEach { Notifications.installed(ctx, it, Watches.isActive(it.packageName)) }
        return fresh.filter { it.needsAttention && it.packageName !in before }.onEach { if (it !in new) Notifications.appAlert(ctx, it) }
    }

    private suspend fun scan(names: List<String>, progress: Boolean): Pair<List<AppReport>, List<String>> = withContext(Dispatchers.IO) {
        val scanner = Scanner(ctx, state.value.rootGrants.orEmpty())
        val old = state.value.reports.associateBy { it.packageName }
        val done = AtomicInteger()
        val gate = Semaphore(Runtime.getRuntime().availableProcessors().coerceIn(1, 3)) // each app may need tens of MB
        val failed = java.util.Collections.synchronizedList(ArrayList<String>())
        coroutineScope {
            names.map { n -> async { gate.withPermit {
                val r = try { scanner.scan(n)?.let { keepOnline(old[n], it) } } catch (e: Throwable) { // one bad app, even one too big for memory, must not stop the scan
                    Log.w("Scan", "Could not scan $n", e); failed += n; null
                }
                if (progress) _state.update { it.copy(done = done.incrementAndGet()) }
                r
            } } }.awaitAll().filterNotNull()
        } to failed
    }

    /** Called whenever the app comes to the front: drops uninstalled apps and scans new ones. */
    fun catchUp() {
        scope.launch(Dispatchers.IO) { awaitLoaded(); val c = DeviceCheck.run(ctx); _state.update { it.copy(checks = c) } }
        if (!state.value.scanning) scope.launch { scanChanged() }
    }

    /** Checks an app file the user picked or shared, before it is installed. */
    fun scanFile(uri: android.net.Uri) {
        checkFile {
            File.createTempFile("check", ".apk", ctx.cacheDir).also { tmp -> try {
                val input = ctx.contentResolver.openInputStream(uri) ?: throw java.io.IOException("The file could not be opened")
                input.use { i -> tmp.outputStream().use { o ->
                    val buf = ByteArray(1 shl 16); var n = 0L
                    while (true) { val k = i.read(buf); if (k < 0) break; n += k; if (n > MAX_FILE) throw java.io.IOException("The file is larger than 1 GB"); o.write(buf, 0, k) }
                } }
            } catch (e: Throwable) { tmp.delete(); throw e } }
        }
    }

    /** [get] supplies our own copy of the file, which is deleted unless it ends up in the report on screen. */
    private fun checkFile(get: () -> File) {
        closeFile()
        val mine = FileScan.Working()
        _state.update { it.copy(file = mine) }
        scope.launch(Dispatchers.IO) {
            awaitLoaded()
            var tmp: File? = null
            val result = try {
                tmp = get()
                if (ThreatDb.state.value.total == 0) ThreatDb.update(ctx)
                Scanner(ctx).scanFile(tmp, "An app file, not installed")?.let { FileScan.Done(it, tmp) } ?: FileScan.Failed("This file is not an Android app, or it is damaged.")
            } catch (e: Throwable) { Log.w("Scan", "Could not check a file", e); FileScan.Failed(if (e is SecurityException) "The other app did not give ShieldScan access to this file. Use \"Choose a file\" on the Home screen instead." else "The file could not be read.") }
            // The user may have closed this check or started another one meanwhile.
            val shown = _state.updateAndGet { if (it.file === mine) it.copy(file = result) else it }.file === result
            if (result !is FileScan.Done || !shown) tmp?.delete()
        }
    }
    /** Android restarts ShieldScan when the user lets it install apps. The report then comes back by itself. */
    fun keepFileForRestart() { (state.value.file as? FileScan.Done)?.let { runCatching { File(ctx.cacheDir, RESUME).writeText(it.apk.name) } } }
    private const val RESUME = "resume"
    fun closeFile() { (state.value.file as? FileScan.Done)?.apk?.delete(); _state.update { it.copy(file = FileScan.None) } }

    /** Goes ahead with the file that was just checked. Android asks for a last confirmation. */
    fun installFile() {
        val f = state.value.file as? FileScan.Done ?: return
        onFile { it.copy(installing = true, message = null) }
        scope.launch(Dispatchers.IO) { try { Installer.install(ctx, f.apk) } catch (e: Exception) { Log.e("Install", "Failed", e); installFailed(e.message ?: "Android refused the file.") } }
    }
    fun installed() = onFile { it.copy(installing = false, message = INSTALLED) }
    fun installFailed(why: String) = onFile { it.copy(installing = false, message = why) }
    private fun onFile(f: (FileScan.Done) -> FileScan.Done) = _state.update { s -> (s.file as? FileScan.Done)?.let { s.copy(file = f(it)) } ?: s }
    const val INSTALLED = "Installed"
    private const val MAX_FILE = 1L shl 30

    fun setTrusted(r: AppReport, on: Boolean) { scope.launch(Dispatchers.IO) { lock.withLock {
        Settings.setTrusted(ctx, r.trustKey, on)
        replace(r.packageName) { it.copy(trusted = on) }
    } } }

    fun checkRootGrants(done: (Boolean) -> Unit) { scope.launch(Dispatchers.IO) {
        val g = RootInspector.grantedApps(ctx)
        _state.update { it.copy(rootGrants = g) }
        if (g != null) lock.withLock { g.filter { it != ctx.packageName }.forEach { p ->
            Scanner(ctx, g).scan(p)?.let { new -> replace(p) { new } }
        } }
        withContext(Dispatchers.Main) { done(g != null) }
    } }

    /** Looks one app up online and folds a bad result into its report. */
    suspend fun lookup(r: AppReport): List<String> = withContext(Dispatchers.IO) {
        if (!Integrity.verified(ctx)) return@withContext listOf(TAMPERED)
        val vt = Settings.vtKey(ctx); val abuse = Settings.abuseKey(ctx)
        buildList {
            for ((name, key, call) in listOf<Triple<String, String, (String, String) -> Reputation.Result>>(
                Triple("VirusTotal", vt, Reputation::virusTotal), Triple("MalwareBazaar", abuse, Reputation::malwareBazaar))) {
                if (key.isEmpty()) continue
                val res = try { call(r.sha256, key) } catch (e: Exception) { add("$name: ${Http.explain(e)}"); continue }
                add("${res.service}: ${res.text}")
                if (res.malicious || res.suspicious) {
                    val f = Finding(ONLINE + res.service, res.text, if (res.malicious) 100 else 30)
                    if (r.isFile) _state.update { s -> (s.file as? FileScan.Done)?.let { s.copy(file = it.copy(report = addOnline(it.report, f))) } ?: s }
                    else lock.withLock { replace(r.packageName) { addOnline(it, f) } }
                }
            }
        }
    }

    private const val ONLINE = "Flagged by "
    private const val TAMPERED = "This copy of ShieldScan has been modified, so online lookups are turned off for safety."
    private fun addOnline(r: AppReport, f: Finding) = r.copy(
        verdict = maxOf(r.verdict, if (f.points >= 100) Verdict.MALICIOUS else Verdict.REVIEW),
        score = maxOf(r.score, f.points), findings = listOf(f) + r.findings.filter { it.title != f.title })

    /** A scan can't see what an online service said earlier about the very same file, so carry it over. */
    internal fun keepOnline(old: AppReport?, new: AppReport): AppReport =
        if (old == null || old.sha256 != new.sha256) new
        else old.findings.filter { it.title.startsWith(ONLINE) }.fold(new, ::addOnline)

    private fun replace(p: String, f: (AppReport) -> AppReport) {
        _state.update { s -> s.copy(reports = sort(s.reports.map { if (it.packageName == p) f(it) else it })) }
        save()
    }

    private fun sort(l: List<AppReport>) = l.sortedWith(compareByDescending<AppReport> { it.verdict }.thenByDescending { it.score }.thenBy { it.label.lowercase() })
    private fun installed(p: String) = try { ctx.packageManager.getPackageInfo(p, 0); true } catch (e: PackageManager.NameNotFoundException) { false }

    private fun save() {
        val tmp = File(ctx.filesDir, "scan.tmp")
        tmp.writeText(write(state.value.scannedAt, state.value.reports))
        tmp.renameTo(file)
    }

    private fun List<Finding>.json() = JSONArray(map { JSONArray(listOf(it.title, it.detail, it.points)) })
    private fun JSONArray.findings() = List(length()) { getJSONArray(it).run { Finding(getString(0), getString(1), getInt(2)) } }

    internal fun write(at: Long, reports: List<AppReport>): String = JSONObject().put("at", at).put("engine", ENGINE).put("apps", JSONArray(reports.map { r ->
        JSONObject().put("p", r.packageName).put("l", r.label).put("v", r.version).put("s", r.isSystem).put("i", r.installer)
            .put("u", r.updated).put("h", r.sha256).put("c", r.cert).put("ve", r.verdict.name).put("sc", r.score).put("r", r.root.name)
            .put("f", r.findings.json()).put("a", r.abilities.json()).put("pe", JSONArray(r.permissions)).put("hc", r.hostCount)
            .put("m", r.methodsRead).put("se", JSONArray(r.sensitive)).put("t", r.trusted).put("ad", r.adminOn)
    })).toString()

    internal fun read(json: String): Pair<Long, List<AppReport>> {
        val o = JSONObject(json); val a = o.getJSONArray("apps")
        val current = o.optInt("engine") == ENGINE
        return o.getLong("at") to List(a.length()) { a.getJSONObject(it).run {
            AppReport(getString("p"), getString("l"), getString("v"), getBoolean("s"), getString("i"), if (current) getLong("u") else 0, getString("h"), getString("c"),
                Verdict.valueOf(getString("ve")), getInt("sc"), RootUse.valueOf(getString("r")), getJSONArray("f").findings(), getJSONArray("a").findings(),
                getJSONArray("pe").run { List(length(), ::getString) }, getInt("hc"), getInt("m"), getBoolean("t"), getBoolean("ad"),
                sensitive = optJSONArray("se")?.run { List(length(), ::getString) }.orEmpty())
        } }
    }
}
