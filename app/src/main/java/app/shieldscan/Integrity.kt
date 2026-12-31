package app.shieldscan

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/**
 * Anti-tampering. The release app is signed with one certificate; this reads the certificate the app is
 * actually running under and compares it. If the app was repackaged and re-signed by someone else — the
 * usual way to inject code into an app — the certificate differs and [verified] is false, so the parts
 * that act on the result (uninstall, capture, online keys) can refuse.
 *
 * This is a deterrent, not a guarantee: an attacker with the source can remove the check. The real
 * assurance of who built an APK is its signature, which the installer and Play Protect verify.
 */
object Integrity {
    /** SHA-256 of the signing certificate of the official build. Filled in by the build from the keystore. */
    private val EXPECTED = BuildConfig.SIGNING_SHA256.lowercase()

    @Volatile private var cached: Boolean? = null

    fun verified(context: Context): Boolean = cached ?: run {
        val ok = EXPECTED.isEmpty() || current(context).any { it == EXPECTED } // empty = a debug build, never enforced
        cached = ok
        ok
    }

    private fun current(context: Context): List<String> = try {
        val pm = context.packageManager
        val sigs = if (Build.VERSION.SDK_INT >= 28) {
            val info = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
            if (info == null) emptyArray() else if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
        } else {
            @Suppress("DEPRECATION", "PackageManagerGetSignatures")
            pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures ?: emptyArray()
        }
        val md = MessageDigest.getInstance("SHA-256")
        sigs.map { md.digest(it.toByteArray()).joinToString("") { b -> "%02x".format(b) } }
    } catch (e: Exception) { emptyList() }
}
