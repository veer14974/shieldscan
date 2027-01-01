package app.shieldscan.capture

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import androidx.core.content.ContextCompat
import app.shieldscan.Integrity
import app.shieldscan.Notifications
import app.shieldscan.ScanRepository
import app.shieldscan.scan.ThreatMatch
import app.shieldscan.threat.Settings
import app.shieldscan.threat.ThreatDb
import app.shieldscan.links.Links
import app.shieldscan.links.OnDemand
import app.shieldscan.watch.HostUse
import app.shieldscan.watch.Watches
import kotlinx.coroutines.flow.update
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.concurrent.thread

/** A VPN that goes nowhere: traffic is recorded and checked on the phone, then sent on its normal way. */
class CaptureService : VpnService() {
    private var session: Session? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val plan = plan()
        when (intent?.action) {
            // Stopping a full capture goes back to watching new apps, if there are any.
            ACTION_STOP -> if (plan.empty || !Watches.canCapture()) quit() else switchTo(false, plan)
            ACTION_WATCH -> {
                val now = session
                if (now?.full == true) return START_NOT_STICKY // it covers every app already
                if (plan.empty || !Watches.canCapture()) quit()
                else if (now?.plan != plan) switchTo(false, plan)
            }
            else -> if (session?.full != true) switchTo(true, plan)
        }
        return START_NOT_STICKY
    }

    /**
     * What to do while no full capture runs. With [namesOnly], only name lookups pass through ShieldScan and the
     * pages themselves take their normal way, which is as fast as without it. That is not possible while an app is
     * being recorded, or if the user has set a private DNS server, because lookups then go elsewhere.
     */
    private data class Plan(val watched: Map<String, Int>, val web: Set<String>, val namesOnly: Boolean) { val empty get() = watched.isEmpty() && web.isEmpty() }
    private fun plan(): Plan {
        val watched = Watches.toCapture()
        val cm = getSystemService(ConnectivityManager::class.java)
        val namesOnly = watched.isEmpty() && cm.getLinkProperties(cm.activeNetwork)?.privateDnsServerName == null
        val browsers = Watches.webApps()
        // Chat apps join only while nothing but name lookups passes, so that their messages and calls are never touched.
        val chats = if (namesOnly && browsers.isNotEmpty()) Links.inAppBrowsers() - Settings.excluded(this) else emptySet()
        return Plan(watched, browsers + chats, namesOnly)
    }

    private fun foreground(full: Boolean, plan: Plan) {
        val watched = plan.watched
        // A connection that comes and goes with the browser needs no notification: real-time protection already has one.
        if (!full && watched.isEmpty() && OnDemand.allowed(this)) return stopForeground(Service.STOP_FOREGROUND_REMOVE)
        val n = if (full) Notifications.capture(this) else Notifications.watching(this, Watches.active().filter { it.pkg in watched }.map { it.label }, plan.web.isNotEmpty())
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(Notifications.CAPTURE_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            else startForeground(Notifications.CAPTURE_ID, n)
        } catch (e: IllegalStateException) {
            // Newer Android may refuse this while the app is in the background. The capture can still run:
            // real-time protection keeps the app alive, and Android itself holds on to an active VPN.
            if (full) throw e
            Log.w(TAG, "Watching without a notification of its own", e)
        }
    }

    private fun switchTo(full: Boolean, plan: Plan) {
        val old = session
        try {
            check(Integrity.verified(this)) { "This copy of ShieldScan has been modified and will not run." }
            foreground(full, plan)
            session = Session(full, plan) // Android swaps the VPNs, so there is no gap
            old?.close()
        } catch (e: Exception) {
            Log.e(TAG, "Capture could not start", e)
            if (full) Captures.flow.value = Captures.state.value.copy(error = e.message ?: e.javaClass.simpleName)
            quit()
        }
    }

    private fun quit() {
        session?.close(); session = null
        stopForeground(Service.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() = quit() // another VPN took over
    override fun onDestroy() { session?.close(); session = null; super.onDestroy() }

    /** One VPN and its threads. A full capture takes every app; otherwise only those in [plan] go through it. */
    private inner class Session(val full: Boolean, val plan: Plan) {
        val watched = plan.watched
        @Volatile var active = true; private set
        private val fd: ParcelFileDescriptor
        private val pcap: Pcap?
        private val watcher: Watcher
        private val forwarder: Forwarder

        init {
            // IPv6 is carried when the phone has it. Otherwise it stays unrouted, so apps use IPv4 at once.
            val cm = getSystemService(ConnectivityManager::class.java)
            val v6 = cm.getLinkProperties(cm.activeNetwork)?.routes.orEmpty().any { it.isDefaultRoute && it.destination.address.address.size == 16 }
            val b = Builder().setSession("ShieldScan capture").setMtu(Forwarder.MTU)
                .addAddress(TUN_ADDRESS, 30).addDnsServer(TUN_DNS)
                .setBlocking(false).setMetered(false)
            if (!full && plan.namesOnly) b.addRoute(TUN_DNS, 32).allowFamily(OsConstants.AF_INET6)
            else b.addRoute("0.0.0.0", 0)
            if (v6 && (full || !plan.namesOnly)) b.addAddress(TUN_ADDRESS6, 126).addRoute("::", 0)
            if (full) {
                b.addDisallowedApplication(packageName) // our own downloads and forwarding sockets go out directly
                // Apps the user left out keep their normal connection and do not appear in the list.
                for (pkg in Settings.excluded(this@CaptureService)) runCatching { b.addDisallowedApplication(pkg) }
            } else {
                // Without a single allowed app Android would send everything here, so that must never happen.
                val n = (watched.keys + plan.web).count { runCatching { b.addAllowedApplication(it) }.isSuccess }
                if (n == 0) throw IOException("The apps to protect are gone")
            }
            fd = b.establish() ?: throw IOException("Android did not allow the capture VPN")
            val dir = File(filesDir, "captures").apply { mkdirs() }
            pcap = if (!full) null else {
                dir.listFiles { f -> f.name.startsWith("capture-") }.orEmpty().sortedByDescending { it.name }.drop(KEEP - 1).forEach { it.delete() }
                Pcap(File(dir, "capture-${SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())}.pcap"), PCAP_LIMIT)
            }
            watcher = Watcher(this, pcap, FileOutputStream(fd.fileDescriptor))
            forwarder = Forwarder(watcher, VIRTUAL_DNS)
            Captures.owner = this
            if (full) Captures.flow.value = CaptureState(running = true, file = pcap!!.file.path)
            else Captures.flow.value = Captures.state.value.copy(watching = watched.keys, web = plan.web.isNotEmpty())

            thread(name = "forwarder") {
                try { forwarder.run() } catch (e: Exception) { Log.e(TAG, "Forwarder failed", e); fail(e) }
            }
            thread(name = "tun-reader") {
                // Polling, not a blocking read: a read in progress would keep the VPN up after Stop.
                val poll = arrayOf(StructPollfd().apply { this.fd = this@Session.fd.fileDescriptor; events = OsConstants.POLLIN.toShort() })
                val buf = ByteArray(32_768)
                try {
                    while (active) {
                        if (Os.poll(poll, 1000) == 0) continue
                        val n = try { Os.read(fd.fileDescriptor, buf, 0, buf.size) }
                            catch (e: ErrnoException) { if (e.errno == OsConstants.EAGAIN) continue else throw e }
                        if (n <= 0) continue
                        val p = buf.copyOf(n)
                        pcap?.add(p)
                        forwarder.offer(p)
                    }
                } catch (e: ErrnoException) { if (active) fail(e) }
                finally { runCatching { fd.close() } }
            }
            thread(name = "capture-ui") {
                while (active) { Thread.sleep(1000); watcher.publish() }
                watcher.publish(); watcher.close()
            }
        }

        private fun fail(e: Exception) {
            if (!active) return
            val mine = this
            android.os.Handler(mainLooper).post {
                if (session !== mine) return@post
                quit()
                if (full) Captures.flow.value = Captures.state.value.copy(error = "Capture stopped: ${e.message}")
            }
        }

        fun close() {
            if (!active) return
            active = false
            forwarder.stop()
            val newest = Captures.owner === this // a later session may have taken over
            if (newest) Captures.owner = null
            // The reader thread closes the tunnel, and the last publish closes the recordings.
            Captures.flow.update { if (full) it.copy(running = false) else if (newest) it.copy(watching = emptySet(), web = false) else it }
        }
    }

    /** Runs on the forwarder thread, apart from [publish]. */
    private inner class Watcher(private val session: Session, private val file: Pcap?, private val out: FileOutputStream) : Host {
        private val cm = getSystemService(ConnectivityManager::class.java)
        private val block get() = Settings.block(this@CaptureService)
        private val names = object : LinkedHashMap<InetAddress, String>(256, .75f, true) {
            override fun removeEldestEntry(e: Map.Entry<InetAddress, String>?) = size > 4096
        }
        private val seen = LinkedHashMap<List<Any?>, Entry>()
        private val alerted = HashSet<String>()
        private val apps = HashMap<Int, Pair<String, String?>>()
        private val flagged = ScanRepository.state.value.reports.filter { it.needsAttention }.map { it.packageName }.toSet()
        private var nextId = 0
        private val browsers = session.plan.web.mapNotNull { runCatching { packageManager.getPackageUid(it, 0) }.getOrNull() }.toSet()
        /** One recording for each watched app, by user id. It goes on where an earlier session stopped. */
        private val recordings = Watches.active().filter { it.pkg in session.watched }.associate { it.uid to Pcap.share(Watches.recording(it), PCAP_LIMIT) }
        private var lastPublish = System.currentTimeMillis()

        override fun toApp(packet: ByteArray) {
            file?.add(packet)
            try { out.write(packet) } catch (e: IOException) { if (session.active) throw e }
        }
        override fun protect(s: SocketChannel) { this@CaptureService.protect(s.socket()) }
        override fun protect(s: DatagramChannel) { this@CaptureService.protect(s.socket()) }

        override fun target(dst: InetAddress): InetAddress {
            if (dst != VIRTUAL_DNS) return dst
            // This app is outside the VPN, so its active network is the real one.
            val servers = cm.getLinkProperties(cm.activeNetwork)?.dnsServers.orEmpty()
            return servers.firstOrNull { it.address.size == 4 } ?: servers.firstOrNull() ?: throw IOException("No DNS server")
        }

        override fun dnsAnswer(name: String, ips: List<InetAddress>) { ips.forEach { names[it] = name } }

        private fun app(uid: Int) = apps.getOrPut(uid) {
            val pkgs = if (uid > 0) packageManager.getPackagesForUid(uid).orEmpty() else emptyArray()
            when {
                uid == Process.INVALID_UID -> "Unknown app" to null
                uid < Process.FIRST_APPLICATION_UID && pkgs.size != 1 -> "Android system" to null
                pkgs.isEmpty() -> "App $uid" to null
                else -> runCatching { packageManager.getApplicationInfo(pkgs[0], 0).loadLabel(packageManager).toString() }
                    .getOrDefault(pkgs[0]) to pkgs[0]
            }
        }

        override fun opened(proto: Int, src: InetAddress, sport: Int, dst: InetAddress, dport: Int): Observer {
            val uid = try {
                cm.getConnectionOwnerUid(proto, InetSocketAddress(src, sport),
                    InetSocketAddress(dst, dport))
            } catch (e: Exception) { Process.INVALID_UID }
            return Seen(uid, proto, dst, dport)
        }

        private inner class Seen(private val uid: Int, private val proto: Int, private val dst: InetAddress, private val port: Int) : Observer {
            private val ip = dst.hostAddress!!
            private val dns = port == 53
            /** Some lookups are made by Android on behalf of the browser. While only names pass, nobody else can be asking. */
            private val browsing = uid in browsers || session.plan.web.isNotEmpty() && !session.full && uid !in recordings
            private var entry: Entry? = null
            override var allowed = true; private set
            private val recording = recordings[uid]
            override fun packet(raw: ByteArray) { recording?.add(raw) }

            init {
                if (!dns) {
                    // Checked before anything is sent. The final name, if any, arrives with the first bytes.
                    val name = names[dst]
                    // For TCP a name guessed from DNS is only shown, not judged: many sites share one address.
                    val threat = ThreatDb.matchIp(ip) ?: name?.takeIf { proto == UDP }?.let(ThreatDb::matchHost)
                    record(name, false, threat)
                }
            }

            override fun host(name: String?, clearHttp: Boolean): Boolean {
                if (dns) {
                    // Ordinary lookups are left out of the list; the connection that follows is shown instead.
                    val threat = name?.let(ThreatDb::matchHost)
                    if (threat != null) record(name, false, threat) else if (browsing && name != null) Links.visited(name)
                    return threat == null || !block
                }
                val real = name ?: names[dst]
                val threat = ThreatDb.matchIp(ip) ?: real?.let(ThreatDb::matchHost)
                record(real, clearHttp, threat)
                if (browsing && threat == null && real != null) Links.visited(real)
                return allowed
            }

            private fun record(name: String?, clear: Boolean, threat: ThreatMatch?) = synchronized(seen) {
                val (label, pkg) = app(uid)
                val key = listOf(uid, name ?: ip, port, proto)
                val old = entry
                var e = seen[key]
                if (e == null) {
                    if (seen.size >= MAX_ROWS) seen.remove(seen.keys.first())
                    e = Entry(nextId++, uid, label, pkg, name, ip, port, proto); seen[key] = e
                }
                if (old !== e) {
                    e.count++
                    if (old != null) { // The name turned out different: move this connection to the right row.
                        if (--old.count == 0) seen.values.remove(old)
                        e.up += old.pendingUp(); e.down += old.pendingDown()
                    }
                    entry = e
                }
                e.last = System.currentTimeMillis()
                if (clear) e.flags += Flag.CLEAR_HTTP
                if (name == null && !local()) e.flags += Flag.NO_NAME else e.flags -= Flag.NO_NAME
                if (port !in USUAL_PORTS && !local()) e.flags += Flag.ODD_PORT
                if (pkg in flagged) e.flags += Flag.FLAGGED_APP
                if (threat != null) {
                    e.flags += Flag.THREAT; e.threat = threat
                    if (block) { e.blocked = true; allowed = false }
                    if (browsing) Links.blocked(threat.value, "${threat.label} (${threat.source}).")
                    if (alerted.add(if (browsing) threat.value else "$uid/${threat.value}")) {
                        if (browsing) Notifications.siteBlocked(this@CaptureService, threat, block) else Notifications.networkAlert(this@CaptureService, label, threat, block)
                    }
                }
            }

            private fun local() = dst.isSiteLocalAddress || dst.isLinkLocalAddress || dst.isLoopbackAddress || dst.isMulticastAddress ||
                dst.address.let { it.size == 16 && it[0].toInt() and 0xFE == 0xFC }
            override fun bytes(up: Int, down: Int) = synchronized(seen) { entry?.let { it.up += up; it.down += down; it.last = System.currentTimeMillis() }; Unit }
        }

        fun publish() {
            val now = System.currentTimeMillis()
            for ((uid, recording) in recordings) {
                val news = synchronized(seen) { seen.values.filter { it.uid == uid }.mapNotNull(Entry::news) }
                Watches.traffic(uid, news, (now - lastPublish).coerceIn(0, 60_000))
                runCatching { recording.flush() }
            }
            lastPublish = now
            val file = file ?: return // no full recording while only watching
            val rows = synchronized(seen) { seen.values.map(Entry::freeze) }.sortedWith(compareByDescending<Connection> { Flag.THREAT in it.flags }.thenByDescending { it.last })
            if (session.active) runCatching { file.flush() }
            Captures.flow.update { if (it.file != file.file.path) it else it.copy(running = session.active, connections = rows, fileSize = file.size, fileFull = file.full) }
        }

        fun close() { runCatching { file?.close() }; recordings.values.forEach { runCatching { Pcap.release(it) } }; Watches.save() }
    }

    private class Entry(val id: Int, val uid: Int, val app: String, val pkg: String?, val host: String?, val ip: String, val port: Int, val proto: Int) {
        var count = 0; var up = 0L; var down = 0L; var last = 0L
        val flags = LinkedHashSet<Flag>(); var threat: ThreatMatch? = null; var blocked = false
        private var toldUp = 0L; private var toldDown = 0L; private var toldThreat = false
        /** What the watch has not been told yet, or null if nothing changed. */
        fun news(): HostUse? {
            val u = up - toldUp; val d = down - toldDown
            if (u <= 0 && d <= 0 && (threat == null || toldThreat)) return null
            toldUp = up; toldDown = down; toldThreat = threat != null
            val notes = flags.filter { it != Flag.THREAT && it != Flag.FLAGGED_APP && (it != Flag.ODD_PORT || proto == TCP) }.map { it.label }.toSet()
            return HostUse(host ?: ip, port, u.coerceAtLeast(0), d.coerceAtLeast(0), last, last, notes, threat?.run { "$label ($source)" }, blocked)
        }
        fun pendingUp() = if (count == 0) up else 0
        fun pendingDown() = if (count == 0) down else 0
        fun freeze() = Connection(id, uid, app, pkg, host, ip, port, proto, count, up, down, last, flags.toSet(), threat, blocked)
    }

    companion object {
        private const val TAG = "Capture"
        private const val ACTION_STOP = "stop"
        private const val ACTION_WATCH = "watch"
        private const val TUN_ADDRESS = "10.111.222.1"
        private const val TUN_ADDRESS6 = "fd6f:de01::1"
        private const val TUN_DNS = "10.111.222.2"
        private val VIRTUAL_DNS = InetAddress.getByName(TUN_DNS)
        private const val PCAP_LIMIT = 50L * 1024 * 1024
        private const val KEEP = 5
        private const val MAX_ROWS = 2000
        // Web, mail, encrypted DNS, time, push messages (5228-5230), and calls (3478, 19302...).
        private val USUAL_PORTS = setOf(53, 80, 123, 443, 465, 587, 853, 993, 995, 3478, 5222, 5223, 5228, 5229, 5230, 8443, 19302)

        fun start(c: Context) { c.startService(Intent(c, CaptureService::class.java)) } // only from a button, so the app is open
        fun stopIntent(c: Context): Intent = Intent(c, CaptureService::class.java).setAction(ACTION_STOP)
        fun stop(c: Context) { c.startService(stopIntent(c)) }

        /** Brings the service in line with the apps that are being watched. */
        internal fun syncWatch(c: Context, wanted: Boolean) {
            if (!wanted && Captures.state.value.run { watching.isEmpty() && !web }) return
            if (wanted && !Watches.canCapture()) return
            val i = Intent(c, CaptureService::class.java).setAction(ACTION_WATCH)
            try { c.startService(i) } catch (e: IllegalStateException) { Log.w(TAG, "Cannot start from the background now", e) }
        }
    }
}
