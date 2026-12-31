package app.shieldscan.scan

enum class Verdict(val label: String) {
    CLEAN("No threats found"), REVIEW("Worth a look"), SUSPICIOUS("Suspicious"), MALICIOUS("Known threat")
}

/** @param points how much this finding adds to the risk score; 0 is information only. */
data class Finding(val title: String, val detail: String, val points: Int)

enum class RootUse(val label: String) {
    NONE("No root code found"),
    CHECKS("Only checks for root"),
    CAN_USE("Contains code that asks for root"),
    GRANTED("Has been granted root"),
}

/** A match against one of the threat databases. */
data class ThreatMatch(val kind: Kind, val value: String, val label: String, val source: String) {
    enum class Kind { FILE_HASH, CERTIFICATE, PACKAGE_NAME, NETWORK }
}

/** Everything the scorer needs to know about an app. No Android types, so it can be unit tested. */
data class AppFacts(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val installerTrusted: Boolean,
    val installerName: String,
    val requested: Set<String>,
    val granted: Set<String>,
    val hasLauncherIcon: Boolean,
    val declaresAccessibility: Boolean = false,
    val accessibilityOn: Boolean = false,
    val declaresAdmin: Boolean = false,
    val adminOn: Boolean = false,
    val notificationAccessOn: Boolean = false,
    val isDefaultSms: Boolean = false,
    val targetSdk: Int = 35,
    val debuggable: Boolean = false,
    val debugSigned: Boolean = false,
    val packer: String? = null,
    val embeddedCode: List<String> = emptyList(),
    val rootGranted: Boolean = false,
    val matches: List<ThreatMatch> = emptyList(),
)

data class Assessment(val verdict: Verdict, val score: Int, val root: RootUse, val findings: List<Finding>)

object Heuristics {
    const val SUSPICIOUS_AT = 60
    const val REVIEW_AT = 25

    private val SPY_PERMISSIONS = mapOf(
        "RECORD_AUDIO" to "microphone", "ACCESS_FINE_LOCATION" to "location", "READ_SMS" to "SMS",
        "READ_CALL_LOG" to "call log", "READ_CONTACTS" to "contacts", "CAMERA" to "camera")

    /** Brands that fake apps commonly pose as, and the package prefixes of the real ones. */
    private val BRANDS = mapOf(
        "whatsapp" to listOf("com.whatsapp"), "facebook" to listOf("com.facebook."),
        "instagram" to listOf("com.instagram."), "telegram" to listOf("org.telegram."),
        "chrome" to listOf("com.android.chrome", "com.chrome."), "google chrome" to listOf("com.android.chrome", "com.chrome."),
        "google play services" to listOf("com.google."), "google play store" to listOf("com.android.vending"),
        "youtube" to listOf("com.google.android."), "gmail" to listOf("com.google.android."),
        "tiktok" to listOf("com.zhiliaoapp.", "com.ss.android."), "netflix" to listOf("com.netflix."),
        "paypal" to listOf("com.paypal."), "phonepe" to listOf("com.phonepe."),
        "google pay" to listOf("com.google.android."), "paytm" to listOf("net.one97.paytm"),
        "system update" to emptyList(), "android system" to listOf("android"))

    fun assess(f: AppFacts, code: CodeFacts): Assessment {
        val out = mutableListOf<Finding>()
        val root = rootUse(f, code)
        fun perm(p: String) = "android.permission.$p" in f.requested

        // 1. Known threats. These count wherever the app came from.
        var confirmed = false
        for (m in f.matches) {
            val where = "${m.label} (${m.source})"
            when (m.kind) {
                ThreatMatch.Kind.FILE_HASH -> {
                    confirmed = true; out += Finding("This exact file is known malware", where, 100)
                }
                ThreatMatch.Kind.CERTIFICATE -> {
                    confirmed = true; out += Finding("Signed by a known malware or spyware author", where, 100)
                }
                // Package names can be reused by anyone, so a name alone is not proof.
                ThreatMatch.Kind.PACKAGE_NAME -> out += Finding("Same package name as known spyware", where, if (f.isSystem) 25 else 60)
                ThreatMatch.Kind.NETWORK -> out += Finding("Contains a known malicious address", "${m.value}: $where",
                    // Phishing lists sometimes hold ordinary sites, which is weak evidence against a preinstalled app.
                    if (!f.isSystem) 30 else if (m.source == "Phishing Army") 0 else 25)
            }
        }

        // 2. Behaviour. Preinstalled apps legitimately hold every permission, so they are not scored.
        val behaviour = mutableListOf<Finding>()
        if (!f.isSystem) {
            val internet = perm("INTERNET")
            val sms = perm("RECEIVE_SMS") || perm("READ_SMS")
            val overlay = perm("SYSTEM_ALERT_WINDOW")
            if (sms && internet && !f.isDefaultSms) behaviour += Finding(
                "Can read your SMS and send them out", "It could intercept bank and login codes.",
                if (perm("SEND_SMS") || Capability.SEND_SMS in code.capabilities) 25 else 15)
            if (f.declaresAccessibility) behaviour += Finding(
                if (f.accessibilityOn) "Accessibility control is switched ON" else "Can ask for accessibility control",
                "This lets an app read the screen and tap for you.", if (f.accessibilityOn) 25 else 12)
            if (f.declaresAccessibility && overlay && (sms || perm("REQUEST_INSTALL_PACKAGES"))) behaviour += Finding(
                "Matches the banking-trojan pattern", "Accessibility control, drawing over other apps, and SMS or app-install access together.", 30)
            if (f.declaresAdmin) behaviour += Finding(
                if (f.adminOn) "Is an active device administrator" else "Can ask to be a device administrator",
                "Administrators can lock or wipe the phone and block their own removal.", if (f.adminOn) 20 else 10)
            val spy = SPY_PERMISSIONS.filterKeys(::perm)
            if (!f.hasLauncherIcon && internet && (spy.size >= 3 || f.declaresAdmin || f.declaresAccessibility)) behaviour += Finding(
                "Hidden app with sensitive access", "It has no icon in your app list.", 30)
            if (spy.size >= 4 && internet && perm("RECEIVE_BOOT_COMPLETED")) behaviour += Finding(
                "Broad monitoring access", "Starts with the phone and can use: ${spy.values.joinToString()}.", 18)
            if (f.notificationAccessOn) behaviour += Finding("Can read all your notifications", "Notification access is switched on.", 8)
            impersonates(f)?.let { behaviour += Finding("May be posing as \"$it\"", "The real app does not use the package name ${f.packageName}.", 40) }
            if (f.packer != null) behaviour += Finding("Code is hidden by a packer", "${f.packer}. The real code can't be read until it runs.", 12)
            if (f.embeddedCode.isNotEmpty()) behaviour += Finding(
                "Carries extra code inside its files", f.embeddedCode.take(4).joinToString(),
                if (Capability.LOAD_CODE in code.capabilities || perm("REQUEST_INSTALL_PACKAGES")) 20 else 8)
            if (code.problems.isNotEmpty()) behaviour += Finding("Some code could not be read", code.problems.distinct().joinToString(), 10)
            if (f.targetSdk < 23) behaviour += Finding("Built for a very old Android version", "Targets API ${f.targetSdk}, which avoids asking for permissions one by one.", 15)
            if (f.debugSigned) behaviour += Finding("Signed with a test key", "Published apps are never signed this way.", 12)
            if (f.debuggable) behaviour += Finding("Left open for debugging", "Other tools can read its private data.", 6)

            fun cap(c: Capability, points: Int) = code.capabilities[c]?.let { behaviour += Finding(c.label, it.joinToString("\n"), points) }
            cap(Capability.CRYPTO_MINER, 40)
            cap(Capability.TELEGRAM_BOT, 18)
            cap(Capability.DISCORD_WEBHOOK, 15)
            cap(Capability.RUN_AS_ROOT, 25)
            if (Capability.RUN_AS_ROOT !in code.capabilities) cap(Capability.ROOT_LIBRARY, 18)
            if (f.rootGranted) behaviour += Finding("Has been granted root access", "It can read and change everything on this phone.", 25)
        }

        var score = behaviour.sumOf { it.points }
        if (behaviour.isNotEmpty() && !f.isSystem) {
            if (f.installerTrusted) {
                score /= 2
                out += Finding("Installed from ${f.installerName}", "Behaviour scores are halved for apps from a checked store.", 0)
            } else {
                out += Finding("Installed from outside an app store", "Source: ${f.installerName}.", 10)
                score += 10
            }
        }
        score += out.filter { it.points > 10 }.sumOf { it.points }
        out += behaviour
        score = score.coerceAtMost(100)
        val verdict = when {
            confirmed -> Verdict.MALICIOUS
            score >= SUSPICIOUS_AT -> Verdict.SUSPICIOUS
            score >= REVIEW_AT -> Verdict.REVIEW
            else -> Verdict.CLEAN
        }
        return Assessment(verdict, score, root, out.sortedByDescending { it.points })
    }

    private fun rootUse(f: AppFacts, code: CodeFacts) = when {
        f.rootGranted -> RootUse.GRANTED
        Capability.RUN_AS_ROOT in code.capabilities || Capability.ROOT_LIBRARY in code.capabilities ||
            "android.permission.ACCESS_SUPERUSER" in f.requested -> RootUse.CAN_USE
        Capability.CHECK_ROOT in code.capabilities -> RootUse.CHECKS
        else -> RootUse.NONE
    }

    private fun impersonates(f: AppFacts): String? {
        val label = f.label.trim().lowercase()
        val real = BRANDS[label] ?: return null
        return if (real.any { f.packageName == it || f.packageName.startsWith(it) }) null else f.label.trim()
    }
}
