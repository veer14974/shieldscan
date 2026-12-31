package app.shieldscan

import app.shieldscan.threat.IndicatorBuilder
import app.shieldscan.threat.ThreatDb
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.DataOutputStream
import java.io.File

/** Downloads every feed that needs no key. Runs only with -Plive, so ordinary builds work offline. */
class LiveFeedsTest {
    @Test fun everyFreeFeedStillWorks() {
        assumeTrue(System.getProperty("live") == "true")
        val dir = File("build/livedb").apply { mkdirs() }
        val problems = ThreatDb.sources.filter { !it.needsKey }.toList().parallelStream().map { s ->
            try {
                val b = IndicatorBuilder().also { s.load("", it) }
                val set = b.build()
                DataOutputStream(File(dir, "${s.id}.bin").outputStream().buffered()).use(set::write)
                println("LIVE ${s.id}: ${set.size}")
                if (set.size == 0) "${s.id}: empty" else ""
            } catch (e: Exception) { "${s.id}: $e" }
        }.filter { it.isNotEmpty() }.toList()
        assertTrue(problems.toString(), problems.isEmpty())
    }
}
