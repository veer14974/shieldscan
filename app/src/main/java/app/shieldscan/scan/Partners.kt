package app.shieldscan.scan

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings
import app.shieldscan.capture.Captures

/** Another protection on this phone. [on] is null if Android does not reveal whether it is active. */
data class Partner(val name: String, val detail: String, val on: Boolean?, val open: Intent?)

/**
 * The protection the phone already has. ShieldScan adds to it and never replaces it: it leaves these apps
 * alone, sends the user there when something is off, and gives way when another VPN is in use.
 */
object Partners {
    private val BUILT_IN = listOf(
        "com.samsung.android.sm.devicesecurity" to "Samsung Device protection", "com.samsung.android.rampart" to "Samsung Auto Blocker",
        "com.miui.securitycenter" to "Xiaomi Security", "com.coloros.phonemanager" to "Phone Manager", "com.oplus.phonemanager" to "Phone Manager",
        "com.iqoo.secure" to "vivo iManager", "com.huawei.systemmanager" to "Huawei Phone Manager", "com.hihonor.systemmanager" to "Honor System Manager",
        "com.oneplus.security" to "OnePlus Security", "com.asus.mobilemanager" to "ASUS Mobile Manager", "com.motorola.securityhub" to "Moto Secure", "com.transsion.phonemaster" to "Phone Master")
    private val OTHER = mapOf(
        "com.avast.android.mobilesecurity" to "Avast", "com.antivirus" to "AVG", "com.bitdefender.security" to "Bitdefender", "com.kms.free" to "Kaspersky",
        "com.wsandroid.suite" to "McAfee", "com.symantec.mobilesecurity" to "Norton", "com.eset.ems2.gp" to "ESET", "org.malwarebytes.antimalware" to "Malwarebytes",
        "com.sophos.smsec" to "Sophos", "com.trendmicro.tmmspersonal" to "Trend Micro", "com.avira.android" to "Avira", "com.lookout" to "Lookout", "com.fsecure.ms.safe" to "F-Secure")

    fun find(c: Context): List<Partner> = buildList {
        val pm = c.packageManager
        fun app(p: String) = runCatching { pm.getApplicationInfo(p, 0) }.getOrNull()?.takeIf { it.enabled }
        val security = Intent(Settings.ACTION_SECURITY_SETTINGS)
        if (app("com.google.android.gms") != null && app("com.android.vending") != null) playProtect(c).let { on ->
            add(Partner("Google Play Protect", when (on) { true -> "On. It checks your apps too, and works well next to ShieldScan."; false -> "Off. Turn it on: two checks find more than one."; null -> "On this phone. Tap to check that it is on." },
                on, Intent("com.google.android.gms.settings.VERIFY_APPS_SETTINGS").setPackage("com.google.android.gms")))
        }
        // A downloaded app could borrow one of these names, so only preinstalled ones count.
        BUILT_IN.filter { (p, _) -> app(p)?.let { it.flags and ApplicationInfo.FLAG_SYSTEM != 0 } == true }.forEach { (p, name) ->
            add(Partner(name, "Built into this phone. Tap to check that it is on.", null, pm.getLaunchIntentForPackage(p) ?: security)) }
        OTHER.filter { app(it.key) != null }.forEach { (p, name) -> add(Partner(name, "Also installed. The two can run side by side.", true, pm.getLaunchIntentForPackage(p))) }
        if (otherVpn(c)) add(Partner("Another VPN", "In use. ShieldScan leaves it alone, so blocking phishing sites and recording apps are paused until it is off. Checks of the address bar still work.", true, Intent(Settings.ACTION_VPN_SETTINGS)))
    }

    private fun playProtect(c: Context): Boolean? = runCatching {
        when (Settings.Global.getInt(c.contentResolver, "package_verifier_user_consent", 0)) { 1 -> true; -1 -> false; else -> null }
    }.getOrNull()

    /** True if a VPN that is not ours is running. */
    fun otherVpn(c: Context): Boolean {
        if (Captures.active()) return false
        val cm = c.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION") return cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
    }
}
