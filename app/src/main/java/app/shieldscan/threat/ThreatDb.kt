package app.shieldscan.threat

import android.content.Context
import app.shieldscan.scan.ThreatMatch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException

class Source(
    val id: String, val name: String, val about: String, val needsKey: Boolean = false,
    val load: (key: String, out: IndicatorBuilder) -> Unit,
)

data class SourceStatus(val source: Source, val count: Int = 0, val updated: Long = 0, val error: String? = null)

data class DbState(val sources: List<SourceStatus>, val updating: Boolean = false) {
    val total get() = sources.sumOf { it.count }
    val updated get() = sources.maxOf { it.updated }
}

/** Local copies of the public threat databases. A feed that fails keeps its last good copy. */
object ThreatDb {
    private const val GH = "https://raw.githubusercontent.com"

    val sources = listOf(
        Source("stalkerware", "Stalkerware indicators", "Echap: spyware used to stalk partners and family") { _, out ->
            Http.lines("$GH/AssoEchap/stalkerware-indicators/master/ioc.yaml") { Feeds.stalkerwareYaml(it, out) }
            Http.lines("$GH/AssoEchap/stalkerware-indicators/master/samples.csv") { Feeds.stalkerwareSamples(it, out) }
        },
        Source("mvt", "Mercenary spyware", "Amnesty and MVT: Pegasus, Predator and similar") { _, out ->
            val files = Feeds.mvtIndex(Http.text("$GH/mvt-project/mvt-indicators/main/indicators.yaml"))
            if (files.isEmpty()) throw IOException("The index format has changed")
            var failed = 0
            for (f in files) try { Feeds.stix(Http.text(f.url), f.name, out) } catch (e: IOException) { failed++ }
            if (failed > files.size / 2) throw IOException("$failed of ${files.size} files could not be downloaded")
        },
        Source("urlhaus", "URLhaus malware sites", "Sites currently serving malware, via malware-filter") { _, out ->
            Http.lines("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt") { Feeds.hosts(it, "Malware download site", out) }
        },
        Source("feodo", "Feodo Tracker", "abuse.ch: botnet control servers") { _, out ->
            Http.lines("https://feodotracker.abuse.ch/downloads/ipblocklist.txt") { Feeds.ips(it, "Botnet control server", out) }
        },
        Source("drop", "Spamhaus DROP", "Networks run by criminals") { _, out ->
            Http.lines("https://www.spamhaus.org/drop/drop.txt") { Feeds.spamhausDrop(it, "Criminal-run network", out) }
        },
        Source("phishing", "Phishing Army", "Phishing sites") { _, out ->
            Http.lines("https://phishing.army/download/phishing_army_blocklist.txt") { Feeds.hosts(it, "Phishing site", out) }
        },
        Source("bazaar", "MalwareBazaar", "abuse.ch: the latest 1,000 Android malware files", needsKey = true) { key, out ->
            Feeds.malwareBazaar(Http.postForm("https://mb-api.abuse.ch/api/v1/",
                mapOf("query" to "get_file_type", "file_type" to "apk", "limit" to "1000"), mapOf("Auth-Key" to key)), out)
        },
        Source("threatfox", "ThreatFox", "abuse.ch: malware addresses and files from the last 7 days", needsKey = true) { key, out ->
            Feeds.threatFox(Http.postJson("https://threatfox-api.abuse.ch/api/v1/",
                """{"query":"get_iocs","days":7}""", mapOf("Auth-Key" to key)), out)
        },
    )

    private val _state = MutableStateFlow(DbState(sources.map { SourceStatus(it) }))
    val state = _state.asStateFlow()

    @Volatile private var sets: Map<String, IndicatorSet> = emptyMap()
    private lateinit var dir: File
    private val lock = Mutex()

    fun load(context: Context) {
        dir = File(context.filesDir, "threatdb").apply { mkdirs() }
        val meta = runCatching { JSONObject(File(dir, "status.json").readText()) }.getOrDefault(JSONObject())
        val loaded = HashMap<String, IndicatorSet>()
        val statuses = sources.map { s ->
            val set = runCatching {
                DataInputStream(File(dir, "${s.id}.bin").inputStream().buffered(1 shl 16)).use(IndicatorSet::read)
            }.getOrNull()
            if (set != null) loaded[s.id] = set
            val m = meta.optJSONObject(s.id)
            SourceStatus(s, set?.size ?: 0, if (set == null) 0 else m?.optLong("updated") ?: 0,
                m?.optString("error")?.ifEmpty { null })
        }
        sets = loaded
        _state.value = DbState(statuses)
    }

    /** Downloads every feed at once. Feeds fetched within the last [minAgeMs] are left alone, as their owners ask. */
    suspend fun update(context: Context, minAgeMs: Long = 30 * 60_000L) {
        if (!lock.tryLock()) { lock.lock(); lock.unlock(); return } // Someone else is updating: wait for them.
        try {
            _state.value = _state.value.copy(updating = true)
            val key = Settings.abuseKey(context)
            withContext(Dispatchers.IO) {
                coroutineScope {
                    sources.map { s -> async { refresh(s, key, minAgeMs) } }.awaitAll()
                }
                saveStatus()
            }
        } finally {
            _state.value = _state.value.copy(updating = false)
            lock.unlock()
        }
    }

    private fun refresh(s: Source, key: String, minAgeMs: Long) {
        val old = _state.value.sources.first { it.source.id == s.id }
        if (s.needsKey && key.isEmpty()) return
        if (old.error == null && old.count > 0 && System.currentTimeMillis() - old.updated in 0 until minAgeMs) return
        val status = try {
            val b = IndicatorBuilder()
            s.load(key, b)
            if (b.size == 0) throw IOException("The list was empty")
            val set = b.build()
            val tmp = File(dir, "${s.id}.tmp")
            DataOutputStream(tmp.outputStream().buffered(1 shl 16)).use(set::write)
            if (!tmp.renameTo(File(dir, "${s.id}.bin"))) throw IOException("Could not save the list")
            synchronized(this) { sets = sets + (s.id to set) }
            SourceStatus(s, set.size, System.currentTimeMillis())
        } catch (e: Exception) {
            old.copy(error = Http.explain(e))
        }
        synchronized(this) {
            _state.value = _state.value.run { copy(sources = sources.map { if (it.source.id == s.id) status else it }) }
        }
    }

    /** How long ago the list of phishing sites was fetched, or a very long time if it is missing. */
    fun phishingAge(): Long = _state.value.sources.first { it.source.id == "phishing" }.let { if (it.count == 0) Long.MAX_VALUE else System.currentTimeMillis() - it.updated }

    private fun saveStatus() {
        val o = JSONObject()
        _state.value.sources.forEach { o.put(it.source.id, JSONObject().put("updated", it.updated).put("error", it.error ?: "")) }
        File(dir, "status.json").writeText(o.toString())
    }

    private fun find(type: IocType, v: String): Pair<String, String>? {
        for (s in sources) sets[s.id]?.find(type, v)?.let { return it to s.name }
        return null
    }

    fun matchFile(sha256: String) = find(IocType.FILE_SHA256, sha256)
        ?.let { ThreatMatch(ThreatMatch.Kind.FILE_HASH, sha256, it.first, it.second) }

    fun matchCert(hash: String) = Indicators.normalize(IocType.CERT, hash)?.let { find(IocType.CERT, it) }
        ?.let { ThreatMatch(ThreatMatch.Kind.CERTIFICATE, hash, it.first, it.second) }

    fun matchPackage(name: String) = find(IocType.PACKAGE, name)
        ?.let { ThreatMatch(ThreatMatch.Kind.PACKAGE_NAME, name, it.first, it.second) }

    /** A listed domain covers its subdomains too. */
    fun matchHost(host: String): ThreatMatch? {
        if (Indicators.ipv4(host) != null) return matchIp(host)
        var h = Indicators.normalize(IocType.DOMAIN, host) ?: return null
        while (h.contains('.')) {
            find(IocType.DOMAIN, h)?.let { return ThreatMatch(ThreatMatch.Kind.NETWORK, host, it.first, it.second) }
            h = h.substringAfter('.')
        }
        return null
    }

    fun matchIp(ip: String): ThreatMatch? {
        val n = Indicators.ipv4(ip)?.takeIf(Indicators::isPublic) ?: return null
        val hit = find(IocType.IP, ip) ?: sources.firstNotNullOfOrNull { s -> sets[s.id]?.findNet(n)?.let { it to s.name } }
        return hit?.let { ThreatMatch(ThreatMatch.Kind.NETWORK, ip, it.first, it.second) }
    }
}
