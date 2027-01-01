package app.shieldscan.capture

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.ArrayDeque
import java.util.concurrent.ArrayBlockingQueue

/** What the forwarder needs from the outside. All calls are made on the forwarder's own thread. */
interface Host {
    fun toApp(packet: ByteArray)
    fun protect(s: SocketChannel) {}
    fun protect(s: DatagramChannel) {}
    /** Where to really connect for [dst]; the virtual DNS address becomes the network's own server. */
    fun target(dst: InetAddress): InetAddress
    /** A new connection; the returned object receives everything that is learned about it. */
    fun opened(proto: Int, src: InetAddress, sport: Int, dst: InetAddress, dport: Int): Observer
    fun dnsAnswer(name: String, ips: List<InetAddress>)
}

interface Observer {
    /** Return false to cut the connection. Called with null if the traffic names no host. */
    fun host(name: String?, clearHttp: Boolean): Boolean
    val allowed: Boolean
    fun bytes(up: Int, down: Int)
    /** Every raw packet of this connection, in both directions. */
    fun packet(raw: ByteArray) {}
}

/**
 * Carries traffic between the VPN tunnel and the internet. Android hands a VPN raw IP packets but only
 * lets apps open ordinary sockets, so this ends each TCP connection here and opens a matching socket.
 * One thread owns all state; the tunnel reader only fills [queue].
 */
class Forwarder(private val host: Host, private val virtualDns: InetAddress) : Runnable {
    private val queue = ArrayBlockingQueue<ByteArray>(2048)
    private val selector = Selector.open()
    private val tcp = HashMap<Key, TcpFlow>()
    private val udp = HashMap<Key, UdpFlow>()
    private val buf = ByteBuffer.allocateDirect(1 shl 16)
    @Volatile private var running = true

    private data class Key(val sport: Int, val dst: InetAddress, val dport: Int)

    /** Called by the tunnel reader. Blocks when the forwarder is behind, which slows the apps down as it should. */
    fun offer(packet: ByteArray) { queue.put(packet); selector.wakeup() }
    fun stop() { running = false; queue.poll(); selector.wakeup() }

    override fun run() {
        var lastTick = now()
        try {
            while (running) {
                selector.select(TICK)
                var n = 0
                while (n++ < 512) handle(queue.poll() ?: break)
                val it = selector.selectedKeys().iterator()
                while (it.hasNext()) {
                    val k = it.next(); it.remove()
                    if (k.isValid) (k.attachment() as Flow).ready(k)
                }
                if (queue.isNotEmpty()) selector.wakeup()
                if (now() - lastTick >= TICK) { lastTick = now(); tick(lastTick) }
            }
        } finally {
            tcp.values.toList().forEach { it.close() }
            udp.values.toList().forEach { it.close() }
            selector.close()
            queue.clear()
        }
    }

    private fun now() = System.nanoTime() / 1_000_000

    private fun handle(raw: ByteArray) {
        val p = Packet.parse(raw, raw.size) ?: return
        val key = Key(p.sport, p.dst, p.dport)
        if (p.proto == UDP) {
            val f = udp[key] ?: try { UdpFlow(key, p) } catch (e: IOException) { return }
            f.packet(raw)
            f.send(p)
            return
        }
        val f = tcp[key]
        when {
            f != null && !(p.flags and SYN != 0 && f.isStale(p)) -> { f.packet(raw); f.fromApp(p) }
            p.flags and RST != 0 -> f?.close()
            p.flags and SYN != 0 && p.flags and ACK == 0 -> {
                f?.close()
                // Nothing listens on the virtual DNS address except plain DNS. A quick refusal of
                // encrypted DNS makes Android fall back to lookups that can be checked.
                if (p.dst == virtualDns && p.dport != 53) refuse(p)
                else try { TcpFlow(key, p).run { packet(raw); open() } } catch (e: IOException) { refuse(p) } // out of sockets
            }
            else -> refuse(p)
        }
    }

    private fun refuse(p: Packet) {
        val next = p.seq + p.payloadLen + (if (p.flags and SYN != 0) 1 else 0) + (if (p.flags and FIN != 0) 1 else 0)
        host.toApp(Packet.tcp(p.dst, p.dport, p.src, p.sport, if (p.flags and ACK != 0) p.ack else 0, next, RST or ACK, 0))
    }

    private fun tick(t: Long) {
        tcp.values.toList().forEach { it.tick(t) }
        udp.values.toList().forEach { if (t - it.last > if (it.isDns) 15_000 else 90_000) it.close() }
    }

    private abstract inner class Flow {
        abstract val obs: Observer
        abstract fun ready(k: SelectionKey)
        abstract fun close()
        fun packet(raw: ByteArray) = obs.packet(raw)
        fun toApp(raw: ByteArray) { obs.packet(raw); host.toApp(raw) }
    }

    private inner class UdpFlow(val key: Key, first: Packet) : Flow() {
        val src = first.src
        val isDns = key.dport == 53
        var last = now()
        override val obs = host.opened(UDP, first.src, key.sport, key.dst, key.dport)
        private val ch: DatagramChannel = DatagramChannel.open()

        init {
            try {
                ch.configureBlocking(false)
                host.protect(ch)
                val addr = host.target(key.dst)
                ch.connect(InetSocketAddress(addr, key.dport))
                ch.register(selector, SelectionKey.OP_READ, this)
                udp[key] = this
            } catch (e: Exception) { ch.close(); throw if (e is IOException) e else IOException(e) }
        }

        fun send(p: Packet) {
            last = now()
            val data = p.payload()
            if (isDns) {
                val name = Sniff.dnsQuestion(data)
                if (name != null && !obs.host(name, false)) {
                    val no = runCatching { Sniff.dnsRefusal(data) }.getOrNull() ?: return
                    toApp(Packet.udp(key.dst, key.dport, src, key.sport, no))
                    return
                }
            } else if (!obs.allowed) return
            try { ch.write(ByteBuffer.wrap(data)); obs.bytes(data.size, 0) } catch (e: IOException) { close() }
        }

        override fun ready(k: SelectionKey) {
            try {
                while (true) {
                    buf.clear()
                    val n = ch.read(buf)
                    if (n <= 0) return
                    last = now()
                    val d = ByteArray(n); buf.flip(); buf.get(d)
                    if (isDns) Sniff.dnsQuestion(d)?.let { host.dnsAnswer(it, Sniff.dnsAnswers(d)) }
                    obs.bytes(0, n)
                    if (n <= 65_507) toApp(Packet.udp(key.dst, key.dport, src, key.sport, d))
                }
            } catch (e: IOException) { close() }
        }

        override fun close() { udp.remove(key, this); runCatching { ch.close() } }
    }

    /** A piece of data sent to the app and not yet confirmed. For SYN, [data] holds the TCP options. */
    private class Segment(val seq: Int, val data: ByteArray, val flags: Int) {
        val len get() = if (flags and SYN != 0) 1 else data.size + if (flags and FIN != 0) 1 else 0
    }

    private inner class TcpFlow(val key: Key, syn: Packet) : Flow() {
        private val src = syn.src
        override val obs = host.opened(TCP, syn.src, key.sport, key.dst, key.dport)
        private val ch: SocketChannel = SocketChannel.open()
        private var sel: SelectionKey? = null

        private val firstSeq = syn.seq
        private var rcvNxt = syn.seq + 1             // next byte expected from the app
        private var sndNxt = java.util.concurrent.ThreadLocalRandom.current().nextInt()
        private var sndUna = sndNxt                  // oldest byte the app has not confirmed
        private val mss = (syn.option(2) ?: 536).coerceIn(256, MTU - 60)
        private val appScale = syn.option(3)?.coerceAtMost(14)
        private val scale = if (appScale != null) 3 else 0
        private var appWindow = syn.window

        private val unacked = ArrayDeque<Segment>()
        private var sentAt = 0L
        private var retries = 0
        private var recoverTo: Int? = null           // after a loss, keep resending until this point

        private val toRemote = ArrayDeque<ByteBuffer>()
        private var queued = 0
        private var lastWindow = 0
        private var connected = false
        private var appDone = false                  // app sent FIN
        private var remoteDone = false               // server closed, FIN sent to the app
        private var last = now()
        private var closed = false
        private var hello: ByteArray? = Packet.EMPTY // first bytes, until the host name is found

        fun isStale(p: Packet) = p.seq != firstSeq

        fun open() {
            tcp[key] = this
            if (!obs.allowed) return reset()
            try {
                ch.configureBlocking(false)
                ch.socket().tcpNoDelay = true
                host.protect(ch)
                val addr = host.target(key.dst)
                val done = ch.connect(InetSocketAddress(addr, key.dport))
                sel = ch.register(selector, SelectionKey.OP_CONNECT, this)
                if (done) established()
            } catch (e: Exception) { reset() }
        }

        private fun established() {
            connected = true
            val opts = byteArrayOf(2, 4, ((MTU - 60) shr 8).toByte(), (MTU - 60).toByte()) +
                if (appScale != null) byteArrayOf(1, 3, 3, scale.toByte()) else Packet.EMPTY
            val s = Segment(sndNxt, opts, SYN)
            unacked += s; sndNxt++; sentAt = now()
            transmit(s)
            interest()
        }

        private fun transmit(s: Segment) {
            if (s.flags and SYN != 0) {
                lastWindow = minOf(BUFFER, 0xFFFF)
                toApp(Packet.tcp(key.dst, key.dport, src, key.sport, s.seq, rcvNxt, SYN or ACK, lastWindow, options = s.data))
            } else toApp(Packet.tcp(key.dst, key.dport, src, key.sport, s.seq, rcvNxt, s.flags or ACK, window(), s.data))
        }

        private fun window(): Int { lastWindow = (BUFFER - queued).coerceAtLeast(0); return (lastWindow shr scale).coerceAtMost(0xFFFF) }
        private fun ack() = toApp(Packet.tcp(key.dst, key.dport, src, key.sport, sndNxt, rcvNxt, ACK, window()))
        private fun inFlight() = sndNxt - sndUna

        private fun interest() {
            val k = sel?.takeIf { it.isValid } ?: return
            if (!connected) return
            var ops = 0
            if (!remoteDone && inFlight() < minOf(appWindow, BUFFER)) ops = ops or SelectionKey.OP_READ
            if (toRemote.isNotEmpty()) ops = ops or SelectionKey.OP_WRITE
            if (k.interestOps() != ops) k.interestOps(ops)
        }

        fun fromApp(p: Packet) {
            last = now()
            if (p.flags and RST != 0) return close()
            if (p.flags and SYN != 0) { unacked.peek()?.takeIf { it.flags and SYN != 0 }?.let(::transmit); return }
            if (!connected) return
            if (p.flags and ACK != 0) {
                val acked = p.ack - sndUna
                if (acked in 1..inFlight()) {
                    sndUna = p.ack; retries = 0; sentAt = last
                    while (unacked.isNotEmpty() && unacked.peek()!!.let { it.seq + it.len - sndUna } <= 0) unacked.poll()
                    recoverTo?.let { if (sndUna - it >= 0) recoverTo = null else unacked.peek()?.let(::transmit) }
                }
                if (acked >= 0) appWindow = p.window shl (appScale ?: 0)
            }
            val n = p.payloadLen
            val fin = p.flags and FIN != 0
            if (n > 0 || fin) {
                val skip = rcvNxt - p.seq // bytes we already have
                if (skip < 0 || appDone) { ack(); if (finished()) close(); return }
                if (skip < n) {
                    if (queued + n - skip > BUFFER + MTU) { ack(); return }
                    val data = p.payload(skip)
                    rcvNxt += data.size
                    if (!inspect(data)) return reset()
                    obs.bytes(data.size, 0)
                    toRemote += ByteBuffer.wrap(data); queued += data.size
                }
                if (fin && skip <= n) { rcvNxt++; appDone = true }
                flush()
                if (closed) return
                ack()
            }
            if (finished()) close() else interest()
        }

        private fun inspect(data: ByteArray): Boolean {
            val seen = (hello ?: return true) + data
            val r = Sniff.firstBytes(seen)
            if (r is Sniff.Hello.NeedMore && seen.size < 20_000) { hello = seen; return true }
            hello = null
            val done = r as? Sniff.Hello.Done
            return obs.host(done?.host, done?.clearHttp == true)
        }

        private fun flush() {
            try {
                while (toRemote.isNotEmpty()) {
                    val b = toRemote.peek()!!
                    queued -= ch.write(b)
                    if (b.hasRemaining()) break
                    toRemote.poll()
                }
                if (appDone && toRemote.isEmpty() && !ch.socket().isOutputShutdown) ch.shutdownOutput()
            } catch (e: IOException) { reset() }
        }

        override fun ready(k: SelectionKey) {
            try {
                if (k.isConnectable) { if (ch.finishConnect()) established(); return }
                if (k.isWritable) {
                    flush()
                    if (closed) return
                    if (lastWindow < BUFFER / 2 && queued < BUFFER / 2) ack() // tell a waiting app there is room again
                }
                if (k.isReadable) read()
                if (closed) return
                if (finished()) close() else interest()
            } catch (e: IOException) { reset() }
        }

        private fun read() {
            repeat(32) {
                val room = minOf(appWindow, BUFFER) - inFlight()
                if (room <= 0) return
                buf.clear(); buf.limit(minOf(mss, room))
                val n = ch.read(buf)
                if (n == 0) return
                val s = if (n < 0) { remoteDone = true; Segment(sndNxt, Packet.EMPTY, FIN) }
                else { val d = ByteArray(n); buf.flip(); buf.get(d); obs.bytes(0, n); Segment(sndNxt, d, PSH) }
                if (unacked.isEmpty()) sentAt = now()
                unacked += s; sndNxt += s.len; last = now()
                transmit(s)
                if (n < 0) return
            }
        }

        private fun finished() = appDone && remoteDone && unacked.isEmpty() && toRemote.isEmpty()

        fun tick(t: Long) {
            val idle = t - last
            if (!connected) { if (idle > 60_000) reset(); return }
            if (idle > if (remoteDone || appDone) 5 * 60_000 else 2 * 3_600_000) return reset()
            if (unacked.isNotEmpty() && t - sentAt > (1000L shl retries.coerceAtMost(5))) {
                if (++retries > 8) return reset()
                sentAt = t; recoverTo = sndNxt
                transmit(unacked.peek()!!)
            }
        }

        private fun reset() {
            if (closed) return
            toApp(Packet.tcp(key.dst, key.dport, src, key.sport, sndNxt, rcvNxt, RST or ACK, 0))
            close()
        }

        override fun close() { closed = true; tcp.remove(key, this); sel?.cancel(); runCatching { ch.close() } }
    }

    companion object {
        /** The usual size on real networks, so apps see nothing out of the ordinary. */
        const val MTU = 1500
        private const val BUFFER = 256 * 1024
        private const val TICK = 250L
    }
}
