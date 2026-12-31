package app.shieldscan.threat

import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.MessageDigest

enum class IocType { FILE_SHA256, CERT, PACKAGE, DOMAIN, IP }

/** Collects indicators while a feed is parsed. */
class IndicatorBuilder {
    private val labels = LinkedHashMap<String, Int>()
    private val entries = HashMap<Long, Int>()
    private val nets = ArrayList<Cidr>()
    val size get() = entries.size + nets.size

    fun add(type: IocType, value: String, label: String) {
        val v = Indicators.normalize(type, value) ?: return
        entries.putIfAbsent(Indicators.key(type, v), labels.getOrPut(label) { labels.size })
    }

    fun addCidr(cidr: String, label: String) {
        val (net, bits) = cidr.split('/').takeIf { it.size == 2 } ?: return
        val ip = Indicators.ipv4(net) ?: return
        val n = bits.toIntOrNull()?.takeIf { it in 8..32 } ?: return
        nets += Cidr(ip and mask(n), n, labels.getOrPut(label) { labels.size })
    }

    fun build(): IndicatorSet {
        val keys = entries.keys.toLongArray().apply { sort() }
        return IndicatorSet(labels.keys.toList(), keys, IntArray(keys.size) { entries.getValue(keys[it]) },
            nets.sortedBy { it.net })
    }
}

data class Cidr(val net: Long, val bits: Int, val label: Int)

internal fun mask(bits: Int) = (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL

/** A compact, immutable set: sorted 64-bit keys, so 150,000 domains take about 2 MB. */
class IndicatorSet(
    private val labels: List<String>, private val keys: LongArray,
    private val labelOf: IntArray, private val nets: List<Cidr>,
) {
    val size get() = keys.size + nets.size

    fun find(type: IocType, normalized: String): String? {
        val i = keys.binarySearch(Indicators.key(type, normalized))
        return if (i >= 0) labels[labelOf[i]] else null
    }

    fun findNet(ip: Long): String? = nets.firstOrNull { ip and mask(it.bits) == it.net }?.let { labels[it.label] }

    fun write(o: DataOutputStream) {
        o.writeInt(FORMAT)
        o.writeInt(labels.size); labels.forEach(o::writeUTF)
        o.writeInt(keys.size); for (i in keys.indices) { o.writeLong(keys[i]); o.writeInt(labelOf[i]) }
        o.writeInt(nets.size); nets.forEach { o.writeLong(it.net); o.writeInt(it.bits); o.writeInt(it.label) }
    }

    companion object {
        private const val FORMAT = 1
        fun read(i: DataInputStream): IndicatorSet {
            require(i.readInt() == FORMAT)
            val labels = List(i.readInt()) { i.readUTF() }
            val n = i.readInt(); val keys = LongArray(n); val lab = IntArray(n)
            for (k in 0 until n) { keys[k] = i.readLong(); lab[k] = i.readInt() }
            return IndicatorSet(labels, keys, lab, List(i.readInt()) { Cidr(i.readLong(), i.readInt(), i.readInt()) })
        }
    }
}

object Indicators {
    /**
     * Certificates whose private keys are public (the Android source tree's test keys). Some spyware is
     * signed with them, but so are many custom ROMs and harmless apps, so a match proves nothing.
     */
    private val PUBLIC_TEST_CERTS = setOf(
        "61ed377e85d386a8dfee6b864bd85b0bfaa5af81", "27196e386b875e76adf700e7ea84e4c6eee33dfa",
        "b79df4a82e90b57ea76525ab7037ab238a42f5d3", "5b368cff2da2686996bc95eac190eaa4f5630fe5")

    private val HEX = Regex("[0-9a-f]+")
    private val DOMAIN = Regex("""(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}""")

    fun normalize(type: IocType, raw: String): String? {
        val v = raw.trim().lowercase()
        return when (type) {
            IocType.FILE_SHA256 -> v.takeIf { it.length == 64 && HEX.matches(it) }
            IocType.CERT -> v.replace(":", "").takeIf { (it.length == 40 || it.length == 64) && HEX.matches(it) && it !in PUBLIC_TEST_CERTS }
            IocType.PACKAGE -> raw.trim().takeIf { it.contains('.') && !it.contains(' ') }
            IocType.DOMAIN -> v.trimEnd('.').takeIf { DOMAIN.matches(it) && ipv4(it) == null }
            IocType.IP -> v.takeIf { x -> ipv4(x)?.let(::isPublic) == true }
        }
    }

    fun key(type: IocType, normalized: String): Long {
        val h = SHA.get()!!.digest("${type.ordinal}:$normalized".toByteArray())
        var r = 0L
        for (i in 0 until 8) r = (r shl 8) or (h[i].toLong() and 0xFF)
        return r
    }

    private val SHA = object : ThreadLocal<MessageDigest>() {
        override fun initialValue(): MessageDigest = MessageDigest.getInstance("SHA-256")
    }

    fun ipv4(s: String): Long? {
        val p = s.split('.')
        if (p.size != 4) return null
        var r = 0L
        for (x in p) {
            val n = x.takeIf { it.length in 1..3 && it.all(Char::isDigit) }?.toInt() ?: return null
            if (n > 255) return null
            r = (r shl 8) or n.toLong()
        }
        return r
    }

    fun isPublic(ip: Long): Boolean {
        fun within(net: String, bits: Int) = ip and mask(bits) == ipv4(net)
        return !(within("0.0.0.0", 8) || within("10.0.0.0", 8) || within("127.0.0.0", 8) || within("100.64.0.0", 10) ||
            within("169.254.0.0", 16) || within("172.16.0.0", 12) || within("192.168.0.0", 16) || ip >= 0xE0000000L)
    }
}
