package app.shieldscan

import app.shieldscan.capture.Pcap
import app.shieldscan.scan.SensitiveAccess
import app.shieldscan.watch.HostUse
import app.shieldscan.watch.Watch
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class WatchTest {
    private val w = Watch("a.b", "App", 10123, 1000, 1000 + 86_400_000)
    private fun use(host: String, up: Long = 10, notes: Set<String> = emptySet(), threat: String? = null, blocked: Boolean = false, port: Int = 443) =
        HostUse(host, port, up, 20, 5000, 5000, notes, threat, blocked)

    @Test fun trafficAddsUp() {
        val r = w.traffic(use("x.com")).traffic(use("x.com")).traffic(use("y.com"))
        assertEquals(2, r.hosts.size); assertEquals(30, r.up); assertEquals(60, r.down); assertEquals(0, r.alerts)
    }

    @Test fun dangerousAddressIsReportedOnce() {
        val r = w.traffic(use("bad.com", threat = "Malware", blocked = true)).traffic(use("bad.com", threat = "Malware", blocked = true))
        assertEquals(1, r.alerts); assertTrue(r.events[0].text.startsWith("Tried to contact"))
    }

    @Test fun namelessServerOnOddPortIsReportedOnce() {
        val odd = setOf(Watch.NO_NAME, Watch.ODD_PORT)
        assertEquals(0, w.traffic(use("1.2.3.4", notes = setOf(Watch.NO_NAME))).alerts)
        assertEquals(1, w.traffic(use("1.2.3.4", notes = odd, port = 4444)).traffic(use("5.6.7.8", notes = odd, port = 4444)).alerts)
    }

    @Test fun bigUploadIsReportedOnce() {
        val r = w.traffic(use("x.com", 30_000_000)).traffic(use("y.com", 30_000_000)).traffic(use("y.com", 30_000_000))
        assertEquals(1, r.alerts)
    }

    @Test fun newAccessIsNoticed() {
        val r = w.access(setOf("camera"), setOf("Became a device administrator"), 9).access(setOf("camera"), setOf("Became a device administrator"), 10)
        assertEquals(2, r.events.size); assertEquals(1, r.alerts)
    }

    @Test fun surviveSaving() {
        val r = w.traffic(use("bad.com", threat = "Malware", blocked = true)).traffic(use("x.com", notes = setOf("Not encrypted"))).access(setOf("camera"), setOf("s"), 9).copy(capturedMs = 77, done = true)
        assertEquals(r, Watch.read(org.json.JSONObject(r.json().toString())))
    }

    @Test fun manyHostsKeepTheDangerousOne() {
        var r = w.traffic(use("bad.com", threat = "Malware")); repeat(1000) { r = r.traffic(use("h$it.com")) }
        assertEquals(400, r.hosts.size); assertTrue(r.hosts.any { it.host == "bad.com" })
    }

    @Test fun recordingContinuesAfterCrash() {
        val f = File.createTempFile("watch", ".pcap")
        Pcap(f, 10_000).use { it.add(ByteArray(100)) }
        f.appendBytes(ByteArray(9)) // a header cut short
        Pcap(f, 10_000, append = true).use { it.add(ByteArray(50)) }
        assertEquals(24L + 116 + 66, f.length()); assertEquals(f.length(), Pcap.intact(f))
        f.delete(); Pcap(f, 10_000, append = true).use { it.add(ByteArray(1)) }
        assertEquals(24L + 17, f.length()); f.delete()
    }

    @Test fun permissionsInPlainWords() {
        assertEquals(listOf("SMS", "MIC"), SensitiveAccess.keys(listOf("android.permission.RECORD_AUDIO", "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.INTERNET")))
        assertEquals("SMS messages and 1 more", SensitiveAccess.sentence(listOf("SMS", "MIC"), 1)); assertEquals("", SensitiveAccess.sentence(emptyList()))
    }

    @Test fun overlappingCapturesShareOneRecording() {
        val f = File.createTempFile("watch", ".pcap"); f.delete()
        val a = Pcap.share(f, 10_000); a.add(ByteArray(10))
        val b = Pcap.share(f, 10_000); b.add(ByteArray(20))
        a.add(ByteArray(30)); Pcap.release(a); b.add(ByteArray(40)); Pcap.release(b)
        assertEquals(24L + 4 * 16 + 100, f.length()); assertEquals(f.length(), Pcap.intact(f)); f.delete()
    }
}
