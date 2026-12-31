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
    fun trusted(c: Context): Set<String> = prefs(c).getStringSet("trusted", emptySet())!!
    fun setTrusted(c: Context, pkgAndCert: String, on: Boolean) = prefs(c).edit {
        putStringSet("trusted", trusted(c).let { if (on) it + pkgAndCert else it - pkgAndCert })
    }
}
