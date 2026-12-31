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
    private var tun: ParcelFileDescriptor? = null
    private var engine: Forwarder? = null
    private var pcap: Pcap? = null
    @Volatile private var active = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopCapture(); stopSelf(); return START_NOT_STICKY }
        if (active) return START_NOT_STICKY
        try {
            check(Integrity.verified(this)) { "This copy of ShieldScan has been modified and will not run." }
            val n = Notifications.capture(this)
            if (Build.VERSION.SDK_INT >= 34) startForeground(Notifications.CAPTURE_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            else startForeground(Notifications.CAPTURE_ID, n)
            startCapture()
        } catch (e: Exception) {
            Log.e(TAG, "Capture could not start", e)
            stopCapture()
            Captures.flow.value = Captures.state.value.copy(running = false, error = e.message ?: e.javaClass.simpleName)
            stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun startCapture() {
        // IPv6 is carried when the phone has it. Otherwise it stays unrouted, so apps use IPv4 at once.
        val cm = getSystemService(ConnectivityManager::class.java)
        val v6 = cm.getLinkProperties(cm.activeNetwork)?.routes.orEmpty().any { it.isDefaultRoute && it.destination.address.address.size == 16 }
        val fd = Builder().setSession("ShieldScan capture").setMtu(Forwarder.MTU)
            .addAddress(TUN_ADDRESS, 30).addRoute("0.0.0.0", 0).addDnsServer(TUN_DNS)
            .apply { if (v6) addAddress(TUN_ADDRESS6, 126).addRoute("::", 0) }
            .addDisallowedApplication(packageName) // our own downloads and forwarding sockets go out directly
            .setBlocking(false).setMetered(false)
            .apply {
                // Apps the user left out keep their normal connection, so sensitive ones (calls, some
                // messengers) are not disturbed. They will not appear in the capture list.
                for (pkg in Settings.excluded(this@CaptureService)) runCatching { addDisallowedApplication(pkg) }
            }
            .establish() ?: throw IOException("Android did not allow the capture VPN")
        tun = fd
        active = true
        val dir = File(filesDir, "captures").apply { mkdirs() }
        dir.listFiles().orEmpty().sortedByDescending { it.name }.drop(KEEP - 1).forEach { it.delete() }
        val file = Pcap(File(dir, "capture-${SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())}.pcap"), PCAP_LIMIT)
        pcap = file
        val watcher = Watcher(file, FileOutputStream(fd.fileDescriptor))
        val forwarder = Forwarder(watcher, VIRTUAL_DNS)
        engine = forwarder
        Captures.flow.value = CaptureState(running = true, file = file.file.path)

        thread(name = "forwarder") {
            try { forwarder.run() } catch (e: Exception) { Log.e(TAG, "Forwarder failed", e); fail(e) }
        }
        thread(name = "tun-reader") {
            // Polling, not a blocking read: a read in progress would keep the VPN up after Stop.
            val poll = arrayOf(StructPollfd().apply { this.fd = fd.fileDescriptor; events = OsConstants.POLLIN.toShort() })
            val buf = ByteArray(32_768)
            try {
                while (active) {
                    if (Os.poll(poll, 300) == 0) continue
                    val n = try { Os.read(fd.fileDescriptor, buf, 0, buf.size) }
                        catch (e: ErrnoException) { if (e.errno == OsConstants.EAGAIN) continue else throw e }
                    if (n <= 0) continue
                    val p = buf.copyOf(n)
                    file.add(p)
                    forwarder.offer(p)
                }
            } catch (e: ErrnoException) { if (active) fail(e) }
            finally { runCatching { fd.close() } }
        }
        thread(name = "capture-ui") {
            while (active) { Thread.sleep(1000); watcher.publish(true) }
            watcher.publish(false)
        }
    }

    private fun fail(e: Exception) {
        stopCapture()
        Captures.flow.value = Captures.state.value.copy(running = false, error = "Capture stopped: ${e.message}")
        stopSelf()
    }

    @Synchronized private fun stopCapture() {
        if (!active && tun == null) return
        active = false
        engine?.stop(); engine = null
        tun = null // the reader thread closes it
        runCatching { pcap?.close() }
        Captures.flow.value = Captures.state.value.copy(running = false)
        stopForeground(Service.STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() { stopCapture(); stopSelf() } // another VPN took over
    override fun onDestroy() { stopCapture(); super.onDestroy() }

    /** Runs on the forwarder thread, apart from [publish]. */
    private inner class Watcher(private val file: Pcap, private val out: FileOutputStream) : Host {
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

        override fun toApp(packet: ByteArray) {
            file.add(packet)
            try { out.write(packet) } catch (e: IOException) { if (active) throw e }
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
            private var entry: Entry? = null
            override var allowed = true; private set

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
                    if (threat != null) record(name, false, threat)
                    return threat == null || !block
                }
                val real = name ?: names[dst]
                val threat = ThreatDb.matchIp(ip) ?: real?.let(ThreatDb::matchHost)
                record(real, clearHttp, threat)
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
                    if (alerted.add("$uid/${threat.value}")) Notifications.networkAlert(this@CaptureService, label, threat, block)
                }
            }

            private fun local() = dst.isSiteLocalAddress || dst.isLinkLocalAddress || dst.isLoopbackAddress || dst.isMulticastAddress ||
                dst.address.let { it.size == 16 && it[0].toInt() and 0xFE == 0xFC }
            override fun bytes(up: Int, down: Int) = synchronized(seen) { entry?.let { it.up += up; it.down += down; it.last = System.currentTimeMillis() }; Unit }
        }

        fun publish(running: Boolean) {
            val rows = synchronized(seen) { seen.values.map(Entry::freeze) }.sortedWith(compareByDescending<Connection> { Flag.THREAT in it.flags }.thenByDescending { it.last })
            runCatching { if (running) file.flush() }
            Captures.flow.value = Captures.state.value.copy(running = running && active, connections = rows, fileSize = file.size, fileFull = file.full)
        }
    }

    private class Entry(val id: Int, val uid: Int, val app: String, val pkg: String?, val host: String?, val ip: String, val port: Int, val proto: Int) {
        var count = 0; var up = 0L; var down = 0L; var last = 0L
        val flags = LinkedHashSet<Flag>(); var threat: ThreatMatch? = null; var blocked = false
        fun pendingUp() = if (count == 0) up else 0
        fun pendingDown() = if (count == 0) down else 0
        fun freeze() = Connection(id, uid, app, pkg, host, ip, port, proto, count, up, down, last, flags.toSet(), threat, blocked)
    }

    companion object {
        private const val TAG = "Capture"
        private const val ACTION_STOP = "stop"
        private const val TUN_ADDRESS = "10.111.222.1"
        private const val TUN_ADDRESS6 = "fd6f:de01::1"
        private const val TUN_DNS = "10.111.222.2"
        private val VIRTUAL_DNS = InetAddress.getByName(TUN_DNS)
        private const val PCAP_LIMIT = 50L * 1024 * 1024
        private const val KEEP = 5
        private const val MAX_ROWS = 2000
        // Web, mail, encrypted DNS, time, push messages (5228-5230), and calls (3478, 19302...).
        private val USUAL_PORTS = setOf(53, 80, 123, 443, 465, 587, 853, 993, 995, 3478, 5222, 5223, 5228, 5229, 5230, 8443, 19302)

        fun start(c: Context) = ContextCompat.startForegroundService(c, Intent(c, CaptureService::class.java))
        fun stopIntent(c: Context): Intent = Intent(c, CaptureService::class.java).setAction(ACTION_STOP)
        fun stop(c: Context) { c.startService(stopIntent(c)) }
    }
}
