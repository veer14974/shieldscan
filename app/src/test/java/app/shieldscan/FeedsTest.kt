package app.shieldscan

import app.shieldscan.threat.*
import org.junit.Assert.*
import org.junit.Test
import java.io.*

class FeedsTest {
    private fun res(n: String) = javaClass.classLoader!!.getResourceAsStream(n)!!.bufferedReader()
    private fun build(f: (IndicatorBuilder) -> Unit) = IndicatorBuilder().also(f).build()

    @Test fun stalkerwareFamilies() {
        val s = build { Feeds.stalkerwareYaml(res("stalkerware.yaml"), it) }
        assertEquals("TheTruthSpy stalkerware", s.find(IocType.PACKAGE, "com.systemservice"))
        assertEquals("TheTruthSpy stalkerware", s.find(IocType.CERT, "31a6ececd97cf39bc4126b8745cd94a7c30bf81c"))
        assertEquals("TheTruthSpy stalkerware", s.find(IocType.IP, "69.64.74.239"))
        assertEquals("TheTruthSpy stalkerware", s.find(IocType.DOMAIN, "icloudappe.com"))
        assertNull("vendor websites are not C2", s.find(IocType.DOMAIN, "mobidad.app"))
    }

    @Test fun publicTestKeysAreNeverIndicators() {
        val s = build { it.add(IocType.CERT, "61:ED:37:7E:85:D3:86:A8:DF:EE:6B:86:4B:D8:5B:0B:FA:A5:AF:81", "x") }
        assertEquals(0, s.size)
    }

    @Test fun samples() = assertEquals("1TopSpy stalkerware", build { Feeds.stalkerwareSamples(res("samples.csv"), it) }
        .find(IocType.FILE_SHA256, "2f3bc9ebe8c249f0416f5b0367f34b4b8f6aaa7d351dc5b4912fe2558491b6b7"))

    @Test fun hostLists() {
        assertNotNull(build { Feeds.hosts(res("urlhaus.txt"), "m", it) }.find(IocType.DOMAIN, "0.guoguo.one"))
        val p = build { Feeds.hosts(res("phishing.txt"), "p", it) }
        assertEquals(res("phishing.txt").readLines().count { !it.startsWith("#") && it.isNotBlank() }, p.size)
    }

    @Test fun ipLists() {
        assertNotNull(build { Feeds.ips(res("feodo.txt"), "c2", it) }.find(IocType.IP, "162.243.103.246"))
        val d = build { Feeds.spamhausDrop(res("drop.txt"), "drop", it) }
        assertEquals("drop", d.findNet(Indicators.ipv4("1.10.31.255")!!))
        assertNull(d.findNet(Indicators.ipv4("1.10.32.0")!!))
        assertNull(d.findNet(Indicators.ipv4("8.8.8.8")!!))
    }

    @Test fun mvtIndexAndStix() {
        val files = Feeds.mvtIndex(res("mvt.yaml").readText())
        assertEquals(19, files.size)
        assertEquals("NSO Group Pegasus", files[0].name)
        assertEquals("https://raw.githubusercontent.com/AmnestyTech/investigations/master/2021-07-18_nso/pegasus.stix2", files[0].url)
        val s = build { Feeds.stix("""{"pattern": "[domain-name:value='weather4free.com']"},{"pattern":"[app:id='com.bad.app']"}""", "Pegasus", it) }
        assertEquals("Pegasus", s.find(IocType.DOMAIN, "weather4free.com"))
        assertEquals("Pegasus", s.find(IocType.PACKAGE, "com.bad.app"))
    }

    @Test fun abuseChJson() {
        val s = build {
            Feeds.threatFox("""{"query_status":"ok","data":[{"ioc":"139.180.203.104:443","ioc_type":"ip:port","malware_printable":"Cerberus"},{"ioc":"bad.example","ioc_type":"domain","malware_printable":"Hook"}]}""", it)
            Feeds.malwareBazaar("""{"query_status":"ok","data":[{"sha256_hash":"${"ab".repeat(32)}","signature":null}]}""", it)
        }
        assertEquals("Cerberus", s.find(IocType.IP, "139.180.203.104"))
        assertEquals("Hook", s.find(IocType.DOMAIN, "bad.example"))
        assertEquals("Android malware", s.find(IocType.FILE_SHA256, "ab".repeat(32)))
        assertThrows(IllegalStateException::class.java) { build { Feeds.threatFox("""{"query_status":"no_result"}""", it) } }
    }

    @Test fun savedSetReadsBack() {
        val s = build { it.add(IocType.DOMAIN, "a.example", "A"); it.add(IocType.IP, "8.8.4.4", "B"); it.addCidr("1.2.0.0/16", "C") }
        val bytes = ByteArrayOutputStream().also { s.write(DataOutputStream(it)) }.toByteArray()
        val r = IndicatorSet.read(DataInputStream(ByteArrayInputStream(bytes)))
        assertEquals("A", r.find(IocType.DOMAIN, "a.example")); assertEquals("B", r.find(IocType.IP, "8.8.4.4"))
        assertEquals("C", r.findNet(Indicators.ipv4("1.2.3.4")!!)); assertEquals(3, r.size)
    }

    @Test fun privateAddressesAreIgnored() = assertEquals(0, build { it.add(IocType.IP, "192.168.1.1", "x"); it.add(IocType.IP, "127.0.0.1", "x") }.size)
}

class HttpTest {
    @org.junit.Test fun refusesNonHttps() {
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { app.shieldscan.threat.Http.text("http://example.com/x") }
    }
}
