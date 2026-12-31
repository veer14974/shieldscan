package app.shieldscan.watch

import org.json.JSONArray
import org.json.JSONObject

/** Traffic with one address. [notes] are the plain-language remarks, such as "Not encrypted". */
data class HostUse(val host: String, val port: Int, val up: Long, val down: Long, val first: Long, val last: Long,
                   val notes: Set<String>, val threat: String?, val blocked: Boolean)

/** Something that happened during the watch. [alert] marks what was reported as suspicious. */
data class Event(val at: Long, val text: String, val alert: Boolean)

/** One newly installed app and everything seen of it. Immutable and free of Android types, so it can be unit tested. */
data class Watch(
    val pkg: String, val label: String, val uid: Int, val start: Long, val end: Long, val done: Boolean = false,
    val granted: Set<String> = emptySet(), val special: Set<String> = emptySet(),
    val hosts: List<HostUse> = emptyList(), val events: List<Event> = emptyList(), val capturedMs: Long = 0,
) {
    val up get() = hosts.sumOf { it.up }
    val down get() = hosts.sumOf { it.down }
    val alerts get() = events.count { it.alert }
    /** Tells a reinstalled app from its earlier installation. */
    val id get() = "$pkg/$start"

    fun traffic(u: HostUse): Watch {
        val old = hosts.firstOrNull { it.host == u.host && it.port == u.port }
        val new = if (old == null) u else old.copy(up = old.up + u.up, down = old.down + u.down, last = u.last,
            notes = old.notes + u.notes, threat = old.threat ?: u.threat, blocked = old.blocked || u.blocked)
        var w = copy(hosts = if (old != null) hosts.map { if (it === old) new else it }
            else (if (hosts.size >= MAX_HOSTS) hosts.minus(hosts.filter { it.threat == null }.minByOrNull { it.last } ?: hosts.first()) else hosts) + new)
        if (new.threat != null && old?.threat == null)
            w = w.event(u.last, "${if (new.blocked) "Tried to contact" else "Contacted"} a dangerous address: ${u.host}. ${new.threat}", true)
        val odd = ODD_NOTES.all { it in new.notes }
        if (odd && ODD_NOTES.any { old == null || it !in old.notes }) w = w.once(u.last, "Connected to a server with no name on an unusual port: ${u.host}, port ${u.port}. Spyware often does this, and so do some games.", "Connected to a server with no name")
        if (up < BIG_UPLOAD && w.up >= BIG_UPLOAD) w = w.event(u.last, "Has sent more than ${BIG_UPLOAD / 1_000_000} MB from this phone. That is normal for a backup app, but not for a simple tool.", true)
        return w
    }

    /** Compares what the app may do now with what it could do before. */
    fun access(granted: Set<String>, special: Set<String>, now: Long): Watch {
        var w = copy(granted = granted, special = special)
        (special - this.special).forEach { w = w.event(now, it, true) }
        (granted - this.granted).forEach { w = w.event(now, "Was given access to $it", false) }
        return w
    }

    fun event(at: Long, text: String, alert: Boolean) = copy(events = (events + Event(at, text, alert)).takeLast(MAX_EVENTS))
    private fun once(at: Long, text: String, start: String) = if (events.any { it.text.startsWith(start) }) this else event(at, text, true)

    fun json(): JSONObject = JSONObject().put("p", pkg).put("l", label).put("u", uid).put("s", start).put("e", end).put("d", done)
        .put("g", JSONArray(granted.toList())).put("x", JSONArray(special.toList())).put("c", capturedMs)
        .put("h", JSONArray(hosts.map { JSONObject().put("h", it.host).put("p", it.port).put("u", it.up).put("d", it.down).put("f", it.first)
            .put("l", it.last).put("n", JSONArray(it.notes.toList())).put("t", it.threat ?: "").put("b", it.blocked) }))
        .put("v", JSONArray(events.map { JSONObject().put("t", it.at).put("x", it.text).put("a", it.alert) }))

    companion object {
        const val BIG_UPLOAD = 50_000_000L
        const val NO_NAME = "Contacted by bare IP address"
        const val ODD_PORT = "Unusual port"
        private val ODD_NOTES = setOf(NO_NAME, ODD_PORT)
        private const val MAX_HOSTS = 400
        private const val MAX_EVENTS = 200

        fun read(o: JSONObject): Watch {
            fun set(k: String) = o.getJSONArray(k).run { List(length(), ::getString).toSet() }
            return Watch(o.getString("p"), o.getString("l"), o.getInt("u"), o.getLong("s"), o.getLong("e"), o.getBoolean("d"), set("g"), set("x"),
                o.getJSONArray("h").run { List(length()) { getJSONObject(it).run { HostUse(getString("h"), getInt("p"), getLong("u"), getLong("d"), getLong("f"), getLong("l"),
                    getJSONArray("n").run { List(length(), ::getString).toSet() }, getString("t").ifEmpty { null }, getBoolean("b")) } } },
                o.getJSONArray("v").run { List(length()) { getJSONObject(it).run { Event(getLong("t"), getString("x"), getBoolean("a")) } } }, o.getLong("c"))
        }
    }
}
