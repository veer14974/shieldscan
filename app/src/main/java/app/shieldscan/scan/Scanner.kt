package app.shieldscan.scan

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings.Secure
import android.provider.Telephony
import android.view.accessibility.AccessibilityManager
import app.shieldscan.threat.Settings
import app.shieldscan.threat.ThreatDb
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

data class AppReport(
    val packageName: String, val label: String, val version: String, val isSystem: Boolean,
    val installer: String, val updated: Long, val sha256: String, val cert: String,
    val verdict: Verdict, val score: Int, val root: RootUse, val findings: List<Finding>,
    val abilities: List<Finding>, val permissions: List<String>, val hostCount: Int,
    val methodsRead: Int, val trusted: Boolean, val adminOn: Boolean,
    /** True for an app file that was checked without being installed. */
    val isFile: Boolean = false,
    /** Keys into [SensitiveAccess]: everything sensitive the app may ask for, granted or not. */
    val sensitive: List<String> = emptyList(),
) {
    val trustKey get() = "$packageName/$cert"
    val needsAttention get() = verdict == Verdict.MALICIOUS || (!trusted && verdict >= Verdict.SUSPICIOUS)
}

/** Inspects one installed app at a time. Create one per scan: the device-wide lists are read once. */
class Scanner(private val context: Context, private val rootGranted: Set<String> = emptySet()) {
    private val pm = context.packageManager
    private val admins = context.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().map { it.packageName }.toSet()
    private val accessibility = context.getSystemService(AccessibilityManager::class.java)
        .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
    private val listeners = Secure.getString(context.contentResolver, "enabled_notification_listeners").orEmpty()
        .split(':').map { it.substringBefore('/') }.toSet()
    private val defaultSms = Telephony.Sms.getDefaultSmsPackage(context)
    private val trusted = Settings.trusted(context)
    private val deep = Settings.deep(context)

    fun scan(packageName: String): AppReport? {
        val info = try {
            pm.getPackageInfo(packageName, FLAGS)
        } catch (e: PackageManager.NameNotFoundException) { return null }
        return inspect(info, installer(packageName), false)
    }

    /** Checks an app file before it is installed. Returns null if it is not an Android app. */
    fun scanFile(apk: File, sourceName: String): AppReport? {
        // Some Android versions leave out the signature or fail outright when everything is asked for at once.
        @Suppress("DEPRECATION")
        val info = pm.getPackageArchiveInfo(apk.path, FLAGS) ?: pm.getPackageArchiveInfo(apk.path, PackageManager.GET_PERMISSIONS) ?: return null
        info.applicationInfo?.run { sourceDir = apk.path; publicSourceDir = apk.path; splitSourceDirs = null } ?: return null
        return inspect(info, null, true)?.copy(installer = sourceName)
    }

    private fun inspect(info: PackageInfo, source: String?, isFile: Boolean): AppReport? {
        val packageName = info.packageName
        val app = info.applicationInfo ?: return null
        val system = !isFile && app.flags and ApplicationInfo.FLAG_SYSTEM != 0
        val label = app.loadLabel(pm).toString()

        val signers = info.signingInfo?.run { if (hasMultipleSigners()) apkContentsSigners else signingCertificateHistory }
            .orEmpty().map { it.toByteArray() }
        val certs = signers.map { hex(MessageDigest.getInstance("SHA-256").digest(it)) }
        val certs1 = signers.map { hex(MessageDigest.getInstance("SHA-1").digest(it)) }

        val code = CodeFacts()
        val embedded = ArrayList<String>()
        var packer: String? = null
        val apks = (listOf(app.sourceDir) + app.splitSourceDirs.orEmpty()).map(::File)
        // Reading preinstalled apps takes much longer, so it is left to the deep scan.
        val readCode = !system || deep || app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0
        val hashes = apks.map { it.inputStream().use(::sha256) }
        if (readCode) for (apk in apks) {
            try {
                ZipFile(apk).use { zip ->
                    for (e in zip.entries()) {
                        val n = e.name
                        if (DEX.matches(n)) {
                            if (e.size in 1..MAX_DEX) zip.getInputStream(e).use { DexAnalyzer.analyze(it.readBytes(), code) }
                            else code.problems.add("$n has an impossible size")
                        } else {
                            if (n.startsWith("lib/")) PACKERS[n.substringAfterLast('/')]?.let { packer = it }
                            if ((n.startsWith("assets/") || n.startsWith("res/raw/")) && EMBEDDED.any(n.lowercase()::endsWith)) embedded += n
                        }
                    }
                }
            } catch (e: java.io.IOException) {
                code.problems.add("${apk.name} is not a normal app file")
            }
        }

        val matches = buildList {
            hashes.firstNotNullOfOrNull(ThreatDb::matchFile)?.let(::add)
            (certs1 + certs).firstNotNullOfOrNull(ThreatDb::matchCert)?.let(::add)
            ThreatDb.matchPackage(packageName)?.let(::add)
            code.hosts.asSequence().mapNotNull(ThreatDb::matchHost).distinctBy { it.value }.take(3).forEach(::add)
        }

        val requested = info.requestedPermissions.orEmpty()
        val granted = requested.filterIndexed { i, _ -> (info.requestedPermissionsFlags?.getOrNull(i) ?: 0) and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }
        val facts = AppFacts(
            packageName, label, system, source in STORES, if (isFile) "an app file" else storeName(source), requested.toSet(), granted.toSet(),
            hasLauncherIcon = isFile || pm.getLaunchIntentForPackage(packageName) != null,
            declaresAccessibility = info.services.orEmpty().any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" },
            accessibilityOn = !isFile && packageName in accessibility,
            declaresAdmin = info.receivers.orEmpty().any { it.permission == "android.permission.BIND_DEVICE_ADMIN" },
            adminOn = !isFile && packageName in admins,
            notificationAccessOn = !isFile && packageName in listeners,
            isDefaultSms = packageName == defaultSms,
            targetSdk = app.targetSdkVersion,
            debuggable = app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            debugSigned = signers.any { String(it, Charsets.ISO_8859_1).contains("Android Debug") },
            packer = packer, embeddedCode = embedded,
            rootGranted = packageName in rootGranted, matches = matches)
        val a = Heuristics.assess(facts, code)
        val cert = certs.firstOrNull().orEmpty()
        return AppReport(
            packageName, label, info.versionName ?: "?", system, facts.installerName, info.lastUpdateTime,
            hashes.first(), cert, a.verdict, a.score, a.root, a.findings,
            code.capabilities.map { Finding(it.key.label, it.value.joinToString("\n"), 0) },
            (if (isFile) requested.toList() else granted).filter { isDangerous(it) }.map { it.substringAfterLast('.') }.sorted(),
            code.hosts.size, code.methodsRead, "$packageName/$cert" in trusted, facts.adminOn, isFile,
            SensitiveAccess.keys(requested.toList() + info.services.orEmpty().mapNotNull { it.permission }.mapNotNull {
                when (it) { "android.permission.BIND_ACCESSIBILITY_SERVICE" -> "ACCESSIBILITY"; "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" -> "NOTIFICATIONS"
                    "android.permission.BIND_VPN_SERVICE" -> "BIND_VPN_SERVICE"; else -> null }
            } + if (facts.declaresAdmin) listOf("ADMIN") else emptyList()))
    }

    private fun isDangerous(p: String) = try {
        @Suppress("DEPRECATION")
        pm.getPermissionInfo(p, 0).protectionLevel and 0xF == android.content.pm.PermissionInfo.PROTECTION_DANGEROUS
    } catch (e: PackageManager.NameNotFoundException) { false }

    private fun installer(p: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(p).installingPackageName
        else @Suppress("DEPRECATION") pm.getInstallerPackageName(p)
    } catch (e: Exception) { null }

    private fun storeName(p: String?) = when (p) {
        null -> "unknown (file, computer or preinstalled)"
        in STORES -> STORES.getValue(p)
        else -> runCatching { pm.getApplicationInfo(p, 0).loadLabel(pm).toString() }.getOrDefault(p)
    }

    companion object {
        @Suppress("DEPRECATION")
        private const val FLAGS = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
            PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.MATCH_DISABLED_COMPONENTS
        private const val MAX_DEX = 64L * 1024 * 1024
        private val DEX = Regex("""classes\d*\.dex""")
        private val EMBEDDED = listOf(".dex", ".apk", ".jar")
        private val STORES = mapOf(
            "com.android.vending" to "Google Play", "com.sec.android.app.samsungapps" to "Galaxy Store",
            "com.amazon.venezia" to "Amazon Appstore", "com.huawei.appmarket" to "AppGallery",
            "com.xiaomi.mipicks" to "GetApps", "com.heytap.market" to "App Market", "com.vivo.appstore" to "V-Appstore",
            "org.fdroid.fdroid" to "F-Droid")
        private val PACKERS = mapOf(
            "libjiagu.so" to "Qihoo Jiagu", "libjiagu_a64.so" to "Qihoo Jiagu", "libDexHelper.so" to "SecNeo",
            "libsecexe.so" to "Bangcle", "libsecmain.so" to "Bangcle", "libshella-2.so" to "Tencent Legu",
            "libshell-super.2019.so" to "Tencent Legu", "libexec.so" to "iJiami", "libexecmain.so" to "iJiami",
            "libbaiduprotect.so" to "Baidu", "libchaosvmp.so" to "NAGA", "libddog.so" to "NAGA")

        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        fun sha256(s: InputStream): String {
            val md = MessageDigest.getInstance("SHA-256"); val buf = ByteArray(1 shl 16)
            while (true) { val n = s.read(buf); if (n < 0) break; md.update(buf, 0, n) }
            return hex(md.digest())
        }
    }
}
