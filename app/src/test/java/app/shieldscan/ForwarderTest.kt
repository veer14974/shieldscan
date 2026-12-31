package app.shieldscan

import app.shieldscan.capture.*
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import java.net.*
import java.nio.ByteBuffer
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Drives the forwarder with raw packets, the way Android does, against real local servers. */
class ForwarderTest {
    private val vdns = InetAddress.getByName("10.111.222.2")
    private var me = InetAddress.getByName("10.111.222.1"); private var local = InetAddress.getByName("127.0.0.1")
    private val out = LinkedBlockingQueue<ByteArray>()
    private var allow = true
    private val names = mutableListOf<String?>()
    private val fwd = Forwarder(object : Host {
        override fun toApp(packet: ByteArray) { assertEquals("checksum", 0, Packet.transportChecksum(packet, packet[if (packet[0].toInt() == 0x60) 6 else 9].toInt())); out.put(packet) }
        override fun target(dst: InetAddress): InetAddress = InetAddress.getByName("127.0.0.1") // also stands in for IPv6 servers
        override fun opened(proto: Int, src: InetAddress, sport: Int, dst: InetAddress, dport: Int) = object : Observer {
            override fun host(name: String?, clearHttp: Boolean): Boolean { synchronized(names) { names += name }; return allow }
            override val allowed = true
            override fun bytes(up: Int, down: Int) {}
        }
        override fun dnsAnswer(name: String, ips: List<InetAddress>) {}
    }, vdns)
    private val runner = thread { fwd.run() }

    @After fun stop() { fwd.stop(); runner.join(3000); assertFalse(runner.isAlive) }

    private fun next(ms: Long = 5000) = out.poll(ms, TimeUnit.MILLISECONDS)?.let { Packet.parse(it, it.size)!! } ?: fail("no packet") as Nothing

    private fun connect(port: Int, seq: Int): Packet {
        fwd.offer(Packet.tcp(me, 4000, local, port, seq, 0, SYN, 65535, options = byteArrayOf(2, 4, 5, 0xB4.toByte(), 1, 3, 3, 0)))
        return next().also { assertEquals(SYN or ACK, it.flags); assertEquals(seq + 1, it.ack) }
    }

    private fun useIpv6() { me = InetAddress.getByName("fd6f:de01::1"); local = InetAddress.getByName("2001:db8::7") }
    @Test fun echoesOverIpv6() { useIpv6(); echoesDataAcrossWrapAndLoss() }

    @Test fun udpOverIpv6() { useIpv6(); udpAndDns() }

    @Test fun echoesDataAcrossWrapAndLoss(): Unit = ServerSocket(0, 5, InetAddress.getLoopbackAddress()).use { srv ->
        thread { srv.accept().use { s -> val b = ByteArray(8192); while (true) { val n = s.getInputStream().read(b); if (n < 0) break; s.getOutputStream().write(b, 0, n) } } }
        val data = ByteArray(400_000) { (it * 31 shr 3).toByte() }
        var seq = -1000 // the sequence number wraps past zero during the transfer
        val sa = connect(srv.localPort, seq); seq++
        var rcv = sa.seq + 1
        fwd.offer(Packet.tcp(me, 4000, local, srv.localPort, seq, rcv, ACK, 65535))
        val got = java.io.ByteArrayOutputStream()
        val start = seq; var una = seq; var finSent = false; var closed = false; var dropped = false
        val deadline = System.currentTimeMillis() + 20_000
        while (!closed && System.currentTimeMillis() < deadline) {
            while (seq - una < 30_000 && seq - start < data.size) {
                val off = seq - start; val n = minOf(1400, data.size - off)
                fwd.offer(Packet.tcp(me, 4000, local, srv.localPort, seq, rcv, ACK or PSH, 65535, data, off, n)); seq += n
            }
            if (!finSent && una - start == data.size) { fwd.offer(Packet.tcp(me, 4000, local, srv.localPort, seq, rcv, ACK or FIN, 65535)); seq++; finSent = true }
            val p = next()
            assertEquals("reset", 0, p.flags and RST)
            if (p.ack - una > 0) una = p.ack
            if (p.payloadLen > 0 || p.flags and FIN != 0) {
                if (!dropped && got.size() > 100_000) { dropped = true; continue } // lose one packet: it must be sent again
                if (p.seq == rcv) { got.write(p.payload()); rcv += p.payloadLen; if (p.flags and FIN != 0) { rcv++; closed = true } }
                fwd.offer(Packet.tcp(me, 4000, local, srv.localPort, seq, rcv, ACK, 65535))
            }
        }
        assertTrue("connection closed cleanly", closed)
        assertArrayEquals(data, got.toByteArray())
    }

    @Test fun refusesWhenServerIsNotThere() {
        val port = ServerSocket(0).use { it.localPort }
        fwd.offer(Packet.tcp(me, 4000, local, port, 7, 0, SYN, 65535))
        assertTrue(next().flags and RST != 0)
    }

    @Test fun cutsBlockedHostBeforeAnythingIsSent() = ServerSocket(0, 5, InetAddress.getLoopbackAddress()).use { srv ->
        allow = false
        val sa = connect(srv.localPort, 1)
        fwd.offer(Packet.tcp(me, 4000, local, srv.localPort, 2, sa.seq + 1, ACK or PSH, 65535, "GET / HTTP/1.1\r\nHost: bad.example\r\n\r\n".toByteArray()))
        assertTrue(next().flags and RST != 0)
        assertEquals(listOf<String?>("bad.example"), names)
        assertEquals(-1, srv.accept().getInputStream().runCatching { read() }.getOrDefault(-1))
    }

    @Test fun udpAndDns(): Unit = DatagramSocket(0, InetAddress.getLoopbackAddress()).use { s ->
        thread { val p = DatagramPacket(ByteArray(2000), 2000); runCatching { s.receive(p); s.send(DatagramPacket(p.data, p.length, p.socketAddress)) } }
        fwd.offer(Packet.udp(me, 5000, local, s.localPort, "hello".toByteArray()))
        assertEquals("hello", String(next().payload()))
        allow = false
        me = InetAddress.getByName("10.111.222.1")
        fwd.offer(Packet.udp(me, 5001, vdns, 53, dnsQuery("bad.example")))
        val r = next().payload()
        assertEquals(3, r[3].toInt() and 0xF); assertEquals(0x80, r[2].toInt() and 0x80); assertEquals("bad.example", Sniff.dnsQuestion(r))
    }

    @Test fun encryptedDnsToVirtualServerIsRefused() {
        fwd.offer(Packet.tcp(me, 4000, vdns, 853, 7, 0, SYN, 65535))
        assertTrue(next().flags and RST != 0)
    }

    private fun dnsQuery(n: String) = ByteBuffer.allocate(300).apply {
        putShort(0x1234).putShort(0x0100).putShort(1).putShort(0).putShort(0).putShort(0)
        n.split('.').forEach { put(it.length.toByte()); put(it.toByteArray()) }; put(0); putShort(1); putShort(1)
    }.let { it.array().copyOf(it.position()) }
}

class SniffTest {
    /** A greeting made by Java's own TLS code. */
    private fun hello(host: String): ByteArray {
        val e = javax.net.ssl.SSLContext.getDefault().createSSLEngine(host, 443).apply { useClientMode = true }
        val b = ByteBuffer.allocate(20_000); e.wrap(ByteBuffer.allocate(0), b)
        return b.array().copyOf(b.position())
    }

    @Test fun tlsName() {
        val h = hello("www.example.com")
        assertEquals(Sniff.Hello.Done("www.example.com"), Sniff.firstBytes(h))
        // Split anywhere, it either waits or finds the right name; it never gives a wrong answer.
        for (i in 1 until h.size) assertTrue("$i", Sniff.firstBytes(h.copyOf(i)).let { it == Sniff.Hello.NeedMore || it == Sniff.Hello.Done("www.example.com") })
    }

    @Test fun tlsNameAcrossRecords() {
        val h = hello("www.example.com"); val body = h.copyOfRange(5, h.size)
        fun rec(b: ByteArray) = byteArrayOf(0x16, 3, 1, (b.size shr 8).toByte(), b.size.toByte()) + b
        assertEquals(Sniff.Hello.Done("www.example.com"), Sniff.firstBytes(rec(body.copyOf(60)) + rec(body.copyOfRange(60, body.size))))
    }

    @Test fun httpName() {
        assertEquals(Sniff.Hello.Done("a.example", true), Sniff.firstBytes("GET / HTTP/1.1\r\nHost: a.example:80\r\n\r\n".toByteArray()))
        assertEquals(Sniff.Hello.NeedMore, Sniff.firstBytes("GE".toByteArray()))
        assertEquals(Sniff.Hello.Done(null), Sniff.firstBytes("SSH-2.0-x\r\n".toByteArray()))
    }

    @Test fun dnsAnswer() {
        val q = byteArrayOf(0, 1, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a'.code.toByte(), 2, 'i'.code.toByte(), 'o'.code.toByte(), 0, 0, 1, 0, 1)
        val a = byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 4)
        assertEquals(listOf(InetAddress.getByName("1.2.3.4")), Sniff.dnsAnswers(q + a))
        val aaaa = byteArrayOf(0xC0.toByte(), 12, 0, 28, 0, 1, 0, 0, 0, 9, 0, 16) + InetAddress.getByName("2001:db8::7").address
        assertEquals(listOf(InetAddress.getByName("2001:db8::7")), Sniff.dnsAnswers(q + aaaa))
        assertEquals(emptyList<InetAddress>(), Sniff.dnsAnswers(byteArrayOf(1, 2, 3)))
    }

    @Test fun malformedPacketsAreRejected() {
        val r = java.util.Random(1)
        repeat(20_000) { val b = ByteArray(r.nextInt(80)).also(r::nextBytes); if (b.isNotEmpty()) b[0] = if (it % 2 == 0) 0x45 else 0x60; Packet.parse(b, b.size)?.run { payload(); option(2); option(3) } }
    }
}
