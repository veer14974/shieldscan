package app.shieldscan.capture

import java.io.Closeable
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Writes the standard .pcap format, which Wireshark opens. Stops adding packets at [limit] bytes. */
class Pcap(val file: File, private val limit: Long) : Closeable {
    private val out = file.outputStream().buffered(1 shl 16)
    @Volatile var size = 24L; private set
    val full get() = size >= limit

    init {
        out.write(le(24).putInt(0xA1B2C3D4.toInt()).putShort(2).putShort(4).putInt(0).putInt(0).putInt(65535).putInt(101 /* raw IP */).array())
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
}
