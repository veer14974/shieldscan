package app.shieldscan

import app.shieldscan.scan.*
import org.junit.Assert.*
import org.junit.Test
import java.util.zip.ZipInputStream

class ScanTest {
    private fun P(vararg n: String) = n.map { "android.permission.$it" }.toSet()
    private val base = AppFacts("com.example.app", "Example", false, true, "Google Play", P("INTERNET"), emptySet(), true)
    private val side = base.copy(installerTrusted = false, installerName = "a file")

    /** Runs the analyzer on the compiled test app; the build passes its path. */
    @Test fun readsRealBytecode() {
        val code = CodeFacts()
        java.io.File(System.getProperty("testapk")!!).inputStream().use { f -> ZipInputStream(f).use { z ->
            while (true) { val e = z.nextEntry ?: break; if (e.name.matches(Regex("classes\\d*\\.dex"))) DexAnalyzer.analyze(z.readBytes(), code) }
        } }
        assertTrue(code.problems.toString(), code.problems.isEmpty())
        assertTrue(code.methodsRead > 5)
        assertEquals("app.shieldscan.testthreat.NeverCalled.root() → Runtime.exec(\"su\")", code.capabilities[Capability.RUN_AS_ROOT]!!.single())
        assertEquals("app.shieldscan.testthreat.NeverCalled.sms() → SmsManager.sendTextMessage", code.capabilities[Capability.SEND_SMS]!!.single())
        assertTrue(Capability.READ_SMS in code.capabilities && Capability.CHECK_ROOT in code.capabilities)
        assertTrue(code.hosts.toString(), "amiprotected.it" in code.hosts && "example.com" in code.hosts)
    }

    @Test fun damagedCodeDoesNotCrash() {
        val dex = ByteArray(200) { 0x7F }.also { "dex\n035\u0000".toByteArray().copyInto(it) }
        val code = CodeFacts(); DexAnalyzer.analyze(dex, code); DexAnalyzer.analyze(ByteArray(3), code)
        assertEquals(2, code.problems.size)
    }

    @Test fun ordinaryAppIsClean() = assertEquals(Verdict.CLEAN, Heuristics.assess(base, CodeFacts()).verdict)

    @Test fun messengerFromPlayIsNotSuspicious() {
        val f = base.copy(requested = P("INTERNET", "RECORD_AUDIO", "CAMERA", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "RECEIVE_BOOT_COMPLETED", "RECEIVE_SMS"))
        assertTrue(Heuristics.assess(f, CodeFacts()).verdict < Verdict.SUSPICIOUS)
    }

    @Test fun bankingTrojanPattern() {
        val f = side.copy(requested = P("INTERNET", "READ_SMS", "SEND_SMS", "SYSTEM_ALERT_WINDOW"), declaresAccessibility = true)
        assertEquals(Verdict.SUSPICIOUS, Heuristics.assess(f, CodeFacts()).verdict)
    }

    @Test fun databaseMatchesDecideTheVerdict() {
        fun v(k: ThreatMatch.Kind, f: AppFacts = base) = Heuristics.assess(f.copy(matches = listOf(ThreatMatch(k, "v", "Spy", "db"))), CodeFacts()).verdict
        assertEquals(Verdict.MALICIOUS, v(ThreatMatch.Kind.FILE_HASH))
        assertEquals(Verdict.MALICIOUS, v(ThreatMatch.Kind.CERTIFICATE))
        assertEquals(Verdict.SUSPICIOUS, v(ThreatMatch.Kind.PACKAGE_NAME))
        assertEquals(Verdict.REVIEW, v(ThreatMatch.Kind.NETWORK))
    }

    @Test fun rootChecksAreNotRootUse() {
        val checks = CodeFacts().apply { add(Capability.CHECK_ROOT, "x") }
        val a = Heuristics.assess(base, checks)
        assertEquals(RootUse.CHECKS, a.root); assertEquals(Verdict.CLEAN, a.verdict)
        assertEquals(RootUse.CAN_USE, Heuristics.assess(base, CodeFacts().apply { add(Capability.RUN_AS_ROOT, "x") }).root)
    }

    @Test fun fakeBrand() {
        assertTrue(Heuristics.assess(side.copy(label = "WhatsApp"), CodeFacts()).findings.any { "posing" in it.title })
        assertFalse(Heuristics.assess(side.copy(label = "WhatsApp", packageName = "com.whatsapp"), CodeFacts()).findings.any { "posing" in it.title })
    }

    @Test fun reportsSurviveSaving() {
        val r = AppReport("p", "L", "1", false, "i", 5, "h", "c", Verdict.REVIEW, 30, RootUse.CHECKS, listOf(Finding("t", "d", 3)), emptyList(), listOf("CAMERA"), 2, 9, true, false)
        assertEquals(7L to listOf(r), ScanRepository.read(ScanRepository.write(7, listOf(r))))
    }

    @Test fun onlineVerdictSurvivesARescanOfTheSameFile() {
        val clean = AppReport("p", "L", "1", false, "i", 5, "h1", "c", Verdict.CLEAN, 0, RootUse.NONE, emptyList(), emptyList(), emptyList(), 0, 9, false, false)
        val bad = clean.copy(verdict = Verdict.MALICIOUS, score = 100, findings = listOf(Finding("Flagged by VirusTotal", "40 of 70", 100)))
        assertEquals(Verdict.MALICIOUS, ScanRepository.keepOnline(bad, clean).verdict)
        assertEquals("an updated app is a new file", Verdict.CLEAN, ScanRepository.keepOnline(bad, clean.copy(sha256 = "h2")).verdict)
    }

    @Test fun oldSecurityUpdatesAreNoticed() {
        val today = java.time.LocalDate.of(2026, 12, 31)
        assertTrue(DeviceCheck.patch("2026-11-05", today).ok); assertFalse(DeviceCheck.patch("2025-01-05", today).ok); assertFalse(DeviceCheck.patch("", today).ok)
    }

    @Test fun preinstalledAppsNeedStrongEvidence() {
        fun v(source: String) = Heuristics.assess(base.copy(isSystem = true, matches = listOf(ThreatMatch(ThreatMatch.Kind.NETWORK, "v", "x", source))), CodeFacts()).verdict
        assertEquals(Verdict.CLEAN, v("Phishing Army")); assertEquals(Verdict.REVIEW, v("Mercenary spyware"))
    }
}
