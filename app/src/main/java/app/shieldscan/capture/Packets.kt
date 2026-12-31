package app.shieldscan.capture

import java.net.InetAddress

const val TCP = 6
const val UDP = 17
const val FIN = 0x01; const val SYN = 0x02; const val RST = 0x04; const val PSH = 0x08; const val ACK = 0x10

/** One TCP or UDP packet read from the tunnel, IPv4 or IPv6. [at] is where the TCP/UDP header starts. */
class Packet private constructor(val b: ByteArray, val len: Int, private val at: Int, val proto: Int, private val v6: Boolean) {
    val src: InetAddress get() = address(if (v6) 8 else 12)
    val dst: InetAddress get() = address(if (v6) 24 else 16)
    private fun address(o: Int) = InetAddress.getByAddress(b.copyOfRange(o, o + if (v6) 16 else 4))
    val sport get() = b.u16(at); val dport get() = b.u16(at + 2)
    val seq get() = b.i32(at + 4); val ack get() = b.i32(at + 8)
    val flags get() = b[at + 13].toInt() and 0x3F
    val window get() = b.u16(at + 14)
    val payloadAt = at + if (proto == TCP) ((b[at + 12].toInt() shr 4) and 0xF) * 4 else 8
    val payloadLen get() = len - payloadAt
    fun payload(from: Int = 0): ByteArray = b.copyOfRange(payloadAt + from, len)

    /** Value of a TCP option (2 = maximum segment size, 3 = window scale), or null. */
    fun option(kind: Int): Int? {
        var i = at + 20
        while (i < payloadAt) {
            val k = b[i].toInt()
            if (k == 0) return null
            if (k == 1) { i++; continue }
            if (i + 1 >= payloadAt) return null
            val n = b[i + 1].toInt() and 0xFF
            if (n < 2 || i + n > payloadAt) return null
            if (k == kind) return if (n == 4) b.u16(i + 2) else if (n == 3) b[i + 2].toInt() and 0xFF else null
            i += n
        }
        return null
    }

    companion object {
        /** Returns null for anything that is not a complete, unfragmented TCP or UDP packet. */
        fun parse(b: ByteArray, size: Int): Packet? {
            if (size < 28) return null
            val v6 = (b[0].toInt() shr 4) and 0xF == 6
            var at: Int; val total: Int; var p: Int
            if (v6) {
                if (size < 48) return null
                total = 40 + b.u16(4); at = 40; p = b[6].toInt() and 0xFF
                while (p == 0 || p == 43 || p == 60) { // skip optional headers
                    if (at + 8 > minOf(size, total)) return null
                    p = b[at].toInt() and 0xFF; at += ((b[at + 1].toInt() and 0xFF) + 1) * 8
                }
            } else {
                if ((b[0].toInt() shr 4) and 0xF != 4 || b.u16(6) and 0x3FFF != 0) return null
                at = (b[0].toInt() and 0xF) * 4; total = b.u16(2); p = b[9].toInt() and 0xFF
                if (at < 20) return null
            }
            val min = if (p == TCP) 20 else if (p == UDP) 8 else return null
            if (total > size || total < at + min) return null
            return Packet(b, total, at, p, v6).takeIf { it.payloadAt <= total && it.payloadAt >= at + min }
        }

        fun tcp(src: InetAddress, sport: Int, dst: InetAddress, dport: Int, seq: Int, ack: Int, flags: Int, window: Int,
                data: ByteArray = EMPTY, off: Int = 0, n: Int = data.size, options: ByteArray = EMPTY): ByteArray {
            val h = 20 + options.size
            val b = ip(src, dst, TCP, h + n); val t = b.size - h - n
            b.put16(t, sport); b.put16(t + 2, dport); b.put32(t + 4, seq); b.put32(t + 8, ack)
            b[t + 12] = ((h / 4) shl 4).toByte(); b[t + 13] = flags.toByte(); b.put16(t + 14, window)
            options.copyInto(b, t + 20); System.arraycopy(data, off, b, t + h, n)
            b.put16(t + 16, transportChecksum(b, TCP))
            return b
        }

        fun udp(src: InetAddress, sport: Int, dst: InetAddress, dport: Int, data: ByteArray, n: Int = data.size): ByteArray {
            val b = ip(src, dst, UDP, 8 + n); val t = b.size - 8 - n
            b.put16(t, sport); b.put16(t + 2, dport); b.put16(t + 4, 8 + n)
            System.arraycopy(data, 0, b, t + 8, n)
            b.put16(t + 6, transportChecksum(b, UDP).let { if (it == 0) 0xFFFF else it })
            return b
        }

        private fun ip(src: InetAddress, dst: InetAddress, proto: Int, n: Int): ByteArray {
            val s = src.address; val d = dst.address
            if (s.size == 16) return ByteArray(40 + n).also { b ->
                b[0] = 0x60; b.put16(4, n); b[6] = proto.toByte(); b[7] = 64
                s.copyInto(b, 8); d.copyInto(b, 24)
            }
            val b = ByteArray(20 + n)
            b[0] = 0x45; b.put16(2, b.size); b[6] = 0x40; b[8] = 64; b[9] = proto.toByte()
            s.copyInto(b, 12); d.copyInto(b, 16)
            b.put16(10, fold(sum(b, 0, 20, 0)))
            return b
        }

        /** Checksum over the TCP/UDP part of a packet built here. 0 if the stored one is right. */
        fun transportChecksum(b: ByteArray, proto: Int): Int {
            val v6 = b[0].toInt() == 0x60; val h = if (v6) 40 else 20
            return fold(sum(b, if (v6) 8 else 12, if (v6) 32 else 8, 0) + proto + (b.size - h) + sum(b, h, b.size - h, 0))
        }

        private fun sum(b: ByteArray, off: Int, n: Int, start: Long): Long {
            var s = start; var i = off; val end = off + n
            while (i + 1 < end) { s += b.u16(i); i += 2 }
            if (i < end) s += (b[i].toInt() and 0xFF) shl 8
            return s
        }

        private fun fold(x: Long): Int {
            var s = x
            while (s > 0xFFFF) s = (s and 0xFFFF) + (s shr 16)
            return s.toInt().inv() and 0xFFFF
        }
        val EMPTY = ByteArray(0)
    }
}

internal fun ByteArray.u16(i: Int) = ((this[i].toInt() and 0xFF) shl 8) or (this[i + 1].toInt() and 0xFF)
internal fun ByteArray.i32(i: Int) = (u16(i) shl 16) or u16(i + 2)
internal fun ByteArray.put16(i: Int, v: Int) { this[i] = (v shr 8).toByte(); this[i + 1] = v.toByte() }
internal fun ByteArray.put32(i: Int, v: Int) { put16(i, v ushr 16); put16(i + 2, v) }

/** Reads the host names that travel unencrypted: DNS lookups, the TLS greeting, and plain HTTP headers. */
object Sniff {
    fun dnsQuestion(d: ByteArray): String? = runCatching {
        if (d.size < 17 || d.u16(4) < 1) null else name(d, 12).first.ifEmpty { null }
    }.getOrNull()

    /** The addresses in a DNS answer. */
    fun dnsAnswers(d: ByteArray, n: Int = d.size): List<InetAddress> = runCatching {
        if (n < 12) return emptyList()
        var p = 12
        repeat(d.u16(4)) { p = name(d, p).second + 4 }
        buildList {
            repeat(d.u16(6)) {
                p = name(d, p).second
                val type = d.u16(p); val len = d.u16(p + 8)
                if ((type == 1 && len == 4 || type == 28 && len == 16) && p + 10 + len <= n) add(InetAddress.getByAddress(d.copyOfRange(p + 10, p + 10 + len)))
                p += 10 + len
            }
        }
    }.getOrDefault(emptyList())

    private fun name(d: ByteArray, start: Int): Pair<String, Int> {
        val s = StringBuilder(); var p = start; var end = -1; var jumps = 0
        while (true) {
            val n = d[p].toInt() and 0xFF
            if (n == 0) { if (end < 0) end = p + 1; break }
            if (n and 0xC0 == 0xC0) {
                if (end < 0) end = p + 2
                require(++jumps < 20)
                p = d.u16(p) and 0x3FFF
            } else {
                if (s.isNotEmpty()) s.append('.')
                s.append(String(d, p + 1, n, Charsets.ISO_8859_1)); p += n + 1
                require(s.length < 256)
            }
        }
        return s.toString().lowercase() to end
    }

    /** A "no such name" reply to [query]. */
    fun dnsRefusal(query: ByteArray): ByteArray {
        val end = name(query, 12).second + 4
        return query.copyOf(end).also { it[2] = (0x80 or (query[2].toInt() and 0x79)).toByte(); it[3] = 0x83.toByte(); it.put16(4, 1); it.put16(6, 0); it.put16(8, 0); it.put16(10, 0) }
    }

    sealed interface Hello { data object NeedMore : Hello; data class Done(val host: String?, val clearHttp: Boolean = false) : Hello }

    /** Looks at the first bytes an app sends on a connection. */
    fun firstBytes(d: ByteArray): Hello = try {
        when {
            d.isEmpty() -> Hello.NeedMore
            d[0].toInt() == 0x16 -> tls(d)
            else -> http(d)
        }
    } catch (e: IndexOutOfBoundsException) { if (d.size > 16_384) Hello.Done(null) else Hello.NeedMore }

    private fun tls(d: ByteArray): Hello {
        if (d[5].toInt() != 1) return Hello.Done(null)
        // The greeting may be split over several TLS records; join them first.
        val need = ((d[6].toInt() and 0xFF) shl 16 or d.u16(7)) + 4
        var h = ByteArray(0); var r = 0
        while (h.size < need) {
            if (d[r].toInt() != 0x16) return Hello.Done(null)
            val n = d.u16(r + 3)
            if (r + 5 + n > d.size) { h += d.copyOfRange(minOf(r + 5, d.size), d.size); break }
            h += d.copyOfRange(r + 5, r + 5 + n); r += 5 + n
        }
        var p = 38
        p += 1 + (h[p].toInt() and 0xFF)
        p += 2 + h.u16(p)
        p += 1 + (h[p].toInt() and 0xFF)
        val end = p + 2 + h.u16(p); p += 2
        while (p + 4 <= end) {
            val type = h.u16(p); val n = h.u16(p + 2)
            if (type == 0) {
                val len = h.u16(p + 7)
                if (p + 9 + len > h.size) return Hello.NeedMore
                return Hello.Done(String(h, p + 9, len, Charsets.ISO_8859_1).lowercase())
            }
            p += 4 + n
        }
        return Hello.Done(null)
    }

    private val METHODS = listOf("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ")
    private fun http(d: ByteArray): Hello {
        val s = String(d, 0, minOf(d.size, 8192), Charsets.ISO_8859_1)
        if (METHODS.none { s.startsWith(it) }) return if (d.size < 8 && METHODS.any { it.startsWith(s) }) Hello.NeedMore else Hello.Done(null)
        val host = Regex("""\r\nHost:\s*([^\r\n:]+)(?::\d+)?\r\n""", RegexOption.IGNORE_CASE).find(s)?.groupValues?.get(1)
        return if (host == null && !s.contains("\r\n\r\n") && d.size < 8192) Hello.NeedMore else Hello.Done(host?.lowercase(), true)
    }
}
