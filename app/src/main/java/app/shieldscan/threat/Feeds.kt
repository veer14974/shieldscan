package app.shieldscan.threat

import org.json.JSONObject
import java.io.BufferedReader

/** Turns the text of each public feed into indicators. Pure functions, tested against real samples. */
object Feeds {
    fun hosts(r: BufferedReader, label: String, out: IndicatorBuilder) = r.forEachLine { line ->
        val l = line.substringBefore('#').trim()
        if (l.isNotEmpty() && l[0] != '!') out.add(IocType.DOMAIN, l.substringAfterLast(' ').substringAfterLast('\t'), label)
    }

    fun ips(r: BufferedReader, label: String, out: IndicatorBuilder) = r.forEachLine { line ->
        out.add(IocType.IP, line.substringBefore('#').trim(), label)
    }

    /** "1.10.16.0/20 ; SBL256894" */
    fun spamhausDrop(r: BufferedReader, label: String, out: IndicatorBuilder) = r.forEachLine { line ->
        val l = line.substringBefore(';').trim()
        if (l.isNotEmpty()) out.addCidr(l, label)
    }

    /** "SHA256,Package Name,Certificate,Version,App" */
    fun stalkerwareSamples(r: BufferedReader, out: IndicatorBuilder) = r.forEachLine { line ->
        val f = line.split(',')
        if (f.size >= 5) out.add(IocType.FILE_SHA256, f[0], "${f[4]} stalkerware")
    }

    /**
     * ioc.yaml: a flat list of families. "websites" and "distribution" are skipped because they are the
     * vendors' shop pages and general file hosts, not addresses the spyware reports to.
     */
    fun stalkerwareYaml(r: BufferedReader, out: IndicatorBuilder) {
        var name = "Unknown"; var section = ""; var sub = ""
        r.forEachLine { raw ->
            val l = raw.trimEnd()
            when {
                l.startsWith("- name:") -> { name = l.substringAfter(':').trim().trim('"', '\''); section = ""; sub = "" }
                l.startsWith("    - ") || l.startsWith("  - ") -> {
                    val v = l.trim().removePrefix("- ").trim().trim('"', '\'')
                    val label = "$name stalkerware"
                    when {
                        section == "packages" -> out.add(IocType.PACKAGE, v, label)
                        section == "certificates" -> out.add(IocType.CERT, v, label)
                        section == "c2" && sub == "ips" -> out.add(IocType.IP, v, label)
                        section == "c2" && sub == "domains" -> out.add(IocType.DOMAIN, v, label)
                    }
                }
                l.startsWith("    ") && l.endsWith(":") -> sub = l.trim().dropLast(1)
                l.startsWith("  ") -> { section = l.trim().substringBefore(':'); sub = "" }
            }
        }
    }

    private val STIX = Regex("""\[\s*(domain-name:value|ipv4-addr:value|url:value|app:id|app:cert\.\w+|file:hashes\.'?sha-?256'?)\s*=\s*'([^']+)'""", RegexOption.IGNORE_CASE)

    fun stix(text: String, label: String, out: IndicatorBuilder) = STIX.findAll(text).forEach { m ->
        val v = m.groupValues[2]
        val k = m.groupValues[1].lowercase()
        when {
            k.startsWith("domain") -> out.add(IocType.DOMAIN, v, label)
            k.startsWith("ipv4") -> out.add(IocType.IP, v, label)
            k == "app:id" -> out.add(IocType.PACKAGE, v, label)
            k.startsWith("app:cert") -> out.add(IocType.CERT, v, label)
            k.startsWith("file") -> out.add(IocType.FILE_SHA256, v, label)
        }
    }

    data class StixFile(val name: String, val url: String)

    /** The Mobile Verification Toolkit's index of spyware investigations. */
    fun mvtIndex(yaml: String): List<StixFile> = yaml.split(Regex("""(?m)^ {2}-\s*$""")).mapNotNull { block ->
        fun field(n: String) = Regex("""(?m)^\s+$n:\s*(.+?)\s*$""").find(block)?.groupValues?.get(1)
        val owner = field("owner"); val repo = field("repo"); val path = field("path")
        if (owner == null || repo == null || path == null || path.endsWith("stalkerware.stix2")) null // covered by its own feed
        else StixFile(field("name")!!.removeSuffix(" Indicators of Compromise"),
            "https://raw.githubusercontent.com/$owner/$repo/${field("branch") ?: "main"}/$path")
    }

    fun threatFox(json: String, out: IndicatorBuilder) {
        val o = JSONObject(json)
        val status = o.optString("query_status")
        check(status == "ok") { "ThreatFox answered \"$status\"" }
        val data = o.getJSONArray("data")
        for (i in 0 until data.length()) {
            val e = data.getJSONObject(i)
            val label = e.optString("malware_printable").ifEmpty { "Malware" }
            val v = e.optString("ioc")
            when (e.optString("ioc_type")) {
                "domain" -> out.add(IocType.DOMAIN, v, label)
                "ip:port" -> out.add(IocType.IP, v.substringBefore(':'), label)
                "sha256_hash" -> out.add(IocType.FILE_SHA256, v, label)
                // URLs are often on shared, otherwise harmless hosts, so they are not turned into domains.
            }
        }
    }

    fun malwareBazaar(json: String, out: IndicatorBuilder) {
        val o = JSONObject(json)
        val status = o.optString("query_status")
        check(status == "ok") { "MalwareBazaar answered \"$status\"" }
        val data = o.getJSONArray("data")
        for (i in 0 until data.length()) {
            val e = data.getJSONObject(i)
            out.add(IocType.FILE_SHA256, e.optString("sha256_hash"), if (e.isNull("signature")) "Android malware" else e.optString("signature", "Android malware"))
        }
    }
}
