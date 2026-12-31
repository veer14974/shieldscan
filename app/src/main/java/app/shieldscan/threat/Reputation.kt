package app.shieldscan.threat

import org.json.JSONObject

/** Asks online services about one file. Only its SHA-256 fingerprint is sent, never the app itself. */
object Reputation {
    data class Result(val service: String, val text: String, val malicious: Boolean, val suspicious: Boolean = false)

    fun virusTotal(sha256: String, key: String): Result = try {
        val s = JSONObject(Http.text("https://www.virustotal.com/api/v3/files/$sha256", mapOf("x-apikey" to key)))
            .getJSONObject("data").getJSONObject("attributes").getJSONObject("last_analysis_stats")
        val bad = s.optInt("malicious")
        val total = bad + s.optInt("undetected") + s.optInt("harmless") + s.optInt("suspicious")
        // One or two engines out of 70 are usually false alarms.
        Result("VirusTotal", "$bad of $total antivirus engines flag this file", bad >= 3, bad in 1..2)
    } catch (e: HttpStatus) {
        if (e.code != 404) throw e
        Result("VirusTotal", "This exact file has never been seen there. That is common for Play Store apps and does not mean it is safe.", false)
    }

    fun malwareBazaar(sha256: String, key: String): Result {
        val o = JSONObject(Http.postForm("https://mb-api.abuse.ch/api/v1/", mapOf("query" to "get_info", "hash" to sha256), mapOf("Auth-Key" to key)))
        return when (val status = o.optString("query_status")) {
            "ok" -> {
                val e = o.getJSONArray("data").getJSONObject(0)
                Result("MalwareBazaar", "Listed as malware: ${if (e.isNull("signature")) "unnamed" else e.optString("signature")}", true)
            }
            "hash_not_found" -> Result("MalwareBazaar", "Not listed as malware", false)
            else -> error("MalwareBazaar answered \"$status\"")
        }
    }
}
