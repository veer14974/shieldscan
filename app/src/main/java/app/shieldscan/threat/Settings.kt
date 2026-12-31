package app.shieldscan.threat

import android.content.Context
import androidx.core.content.edit

/** Kept in private app storage and excluded from backups. */
object Settings {
    private fun prefs(c: Context) = c.getSharedPreferences("settings", Context.MODE_PRIVATE)
    fun abuseKey(c: Context) = prefs(c).getString("abuse", "")!!
    fun vtKey(c: Context) = prefs(c).getString("vt", "")!!
    fun setKeys(c: Context, abuse: String, vt: String) = prefs(c).edit { putString("abuse", abuse.trim()); putString("vt", vt.trim()) }
    fun block(c: Context) = prefs(c).getBoolean("block", true)
    fun setBlock(c: Context, on: Boolean) = prefs(c).edit { putBoolean("block", on) }
    /** Read the code of preinstalled apps too. */
    fun deep(c: Context) = prefs(c).getBoolean("deep", false)
    fun setDeep(c: Context, on: Boolean) = prefs(c).edit { putBoolean("deep", on) }
    fun guard(c: Context) = prefs(c).getBoolean("guard", false)
    fun setGuard(c: Context, on: Boolean) = prefs(c).edit { putBoolean("guard", on) }
    /** Watch newly installed apps for 24 hours. Apps installed before it was switched on are left alone. */
    fun watch(c: Context) = guard(c) && prefs(c).getBoolean("watch", false)
    /** True once the user has decided about the watch, either way. */
    fun watchChosen(c: Context) = prefs(c).contains("watch")
    fun watchSince(c: Context) = prefs(c).getLong("watchSince", Long.MAX_VALUE)
    fun setWatch(c: Context, on: Boolean, now: Long) = prefs(c).edit { putBoolean("watch", on); if (on) putLong("watchSince", now) }
    /** Check the sites that browsers open. */
    fun web(c: Context) = guard(c) && prefs(c).getBoolean("web", false)
    fun setWeb(c: Context, on: Boolean) = prefs(c).edit { putBoolean("web", on) }
    /** Apps that bypass the capture VPN entirely, so they keep working normally. */
    fun excluded(c: Context): Set<String> = prefs(c).getStringSet("excluded", emptySet())!!
    fun setExcluded(c: Context, pkg: String, out: Boolean) = prefs(c).edit {
        putStringSet("excluded", excluded(c).let { if (out) it + pkg else it - pkg })
    }

    fun trusted(c: Context): Set<String> = prefs(c).getStringSet("trusted", emptySet())!!
    fun setTrusted(c: Context, pkgAndCert: String, on: Boolean) = prefs(c).edit {
        putStringSet("trusted", trusted(c).let { if (on) it + pkgAndCert else it - pkgAndCert })
    }
}
