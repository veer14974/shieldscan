package app.shieldscan.threat

import java.io.BufferedReader
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.net.UnknownHostException

class HttpStatus(val code: Int) : IOException("Server answered $code")

/** HTTPS only (the manifest forbids cleartext), with a size limit so a bad feed can't fill memory. */
object Http {
    private const val MAX = 40L * 1024 * 1024

    private fun open(url: String, headers: Map<String, String>, body: ByteArray? = null, type: String? = null): HttpURLConnection {
        require(url.startsWith("https://")) { "Only HTTPS is allowed" }
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 15_000; c.readTimeout = 30_000
        // A request that carries a key must not follow a redirect: it could send the key to another host.
        if (headers.keys.any { it.equals("Auth-Key", true) || it.equals("x-apikey", true) }) c.instanceFollowRedirects = false
        c.setRequestProperty("User-Agent", "ShieldScan/1.0")
        headers.forEach(c::setRequestProperty)
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("Content-Type", type)
            c.outputStream.use { it.write(body) }
        }
        if (c.responseCode != 200) { val code = c.responseCode; c.disconnect(); throw HttpStatus(code) }
        return c
    }

    private class Limited(s: InputStream) : FilterInputStream(s) {
        private var n = 0L
        override fun read(b: ByteArray, o: Int, l: Int) = super.read(b, o, l).also { if (it > 0) count(it) }
        override fun read() = super.read().also { if (it >= 0) count(1) }
        private fun count(k: Int) { n += k; if (n > MAX) throw IOException("The file is too large") }
    }

    private fun HttpURLConnection.body() = Limited(inputStream).bufferedReader()

    fun lines(url: String, use: (BufferedReader) -> Unit) = open(url, emptyMap()).run { try { body().use(use) } finally { disconnect() } }
    fun text(url: String, headers: Map<String, String> = emptyMap()) = open(url, headers).run { try { body().use { it.readText() } } finally { disconnect() } }
    fun postForm(url: String, form: Map<String, String>, headers: Map<String, String>) = open(url, headers,
        form.entries.joinToString("&") { "${it.key}=${URLEncoder.encode(it.value, "UTF-8")}" }.toByteArray(),
        "application/x-www-form-urlencoded").run { try { body().use { it.readText() } } finally { disconnect() } }
    fun postJson(url: String, json: String, headers: Map<String, String>) =
        open(url, headers, json.toByteArray(), "application/json").run { try { body().use { it.readText() } } finally { disconnect() } }

    fun explain(e: Exception): String = when {
        e is HttpStatus && (e.code == 401 || e.code == 403) -> "The key was not accepted"
        e is HttpStatus && e.code == 429 -> "Request limit reached, try again later"
        e is UnknownHostException -> "No internet connection"
        e is SocketTimeoutException -> "The server took too long to answer"
        else -> e.message ?: e.javaClass.simpleName
    }
}
