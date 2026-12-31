package app.shieldscan.capture

import java.io.Closeable
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Writes the standard .pcap format, which Wireshark opens. Stops adding packets at [limit] bytes.
 * With [append], an earlier recording is continued; a packet cut off by a crash is dropped first. */
class Pcap(val file: File, private val limit: Long, append: Boolean = false) : Closeable {
    private val kept = if (append) intact(file) else 0L
    private val out = java.io.FileOutputStream(file, kept > 0).buffered(1 shl 16)
    @Volatile var size = maxOf(24L, kept); private set
    val full get() = size >= limit

    init {
        if (kept == 0L) out.write(le(24).putInt(0xA1B2C3D4.toInt()).putShort(2).putShort(4).putInt(0).putInt(0).putInt(65535).putInt(101 /* raw IP */).array())
    }

    @Synchronized fun add(p: ByteArray) {
        if (full) return
        val t = System.currentTimeMillis()
        out.write(le(16).putInt((t / 1000).toInt()).putInt((t % 1000 * 1000).toInt()).putInt(p.size).putInt(p.size).array())
        out.write(p); size += 16 + p.size
    }

    @Synchronized fun flush() = out.flush()
    @Synchronized override fun close() = out.close()
    private fun le(n: Int) = ByteBuffer.allocate(n).order(ByteOrder.LITTLE_ENDIAN)

    companion object {
        private val open = HashMap<File, Pair<Pcap, Int>>()

        /** Continues the recording in [f]. Two captures that overlap for a moment share one writer. End with [release]. */
        fun share(f: File, limit: Long): Pcap = synchronized(open) {
            val (p, n) = open[f] ?: (Pcap(f, limit, append = true) to 0)
            open[f] = p to n + 1; p
        }
        fun release(p: Pcap) = synchronized(open) {
            val n = open[p.file]?.second ?: return
            if (n > 1) open[p.file] = p to n - 1 else { open.remove(p.file); p.close() }
        }

        /** Cuts [f] after its last whole packet and returns the length, or 0 if there is nothing to keep. */
        internal fun intact(f: File): Long {
            if (f.length() < 24) return 0
            java.io.RandomAccessFile(f, "rw").use { r ->
                val total = r.length(); var pos = 24L; val h = ByteArray(16)
                while (pos + 16 <= total) {
                    r.seek(pos); r.readFully(h)
                    val n = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN).getInt(8)
                    if (n !in 0..65535 || pos + 16 + n > total) break
                    pos += 16 + n
                }
                if (pos < total) r.setLength(pos)
                return pos
            }
        }
    }
}
