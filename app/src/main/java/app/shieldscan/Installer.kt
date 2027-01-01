package app.shieldscan

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import android.util.Log
import androidx.core.content.IntentCompat
import java.io.File

/** Hands a checked app file to Android's own installer, which asks the user to confirm. */
object Installer {
    /** Installs exactly the bytes that were checked: [apk] is ShieldScan's private copy. */
    fun install(c: Context, apk: File) {
        val pi = c.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setSize(apk.length())
            // Declaring this keeps Android's extra limits on apps that come from files, such as on accessibility control.
            if (Build.VERSION.SDK_INT >= 33) setPackageSource(PackageInstaller.PACKAGE_SOURCE_DOWNLOADED_FILE)
        }
        val id = pi.createSession(params)
        try {
            pi.openSession(id).use { s ->
                s.openWrite("app.apk", 0, apk.length()).use { out -> apk.inputStream().use { it.copyTo(out) }; s.fsync(out) }
                // Mutable because Android adds the result to it. It can only reach our own private receiver.
                val done = PendingIntent.getBroadcast(c, id, Intent(c, InstallReceiver::class.java),
                    PendingIntent.FLAG_UPDATE_CURRENT or if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                s.commit(done.intentSender)
            }
        } catch (e: Exception) { runCatching { pi.abandonSession(id) }; throw e }
    }
}

class InstallReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        when (val status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> IntentCompat.getParcelableExtra(i, Intent.EXTRA_INTENT, Intent::class.java)?.let {
                try { c.startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                catch (e: Exception) { Log.e("Install", "Could not ask", e); ScanRepository.installFailed("Android did not show its install screen. Please try again.") }
            }
            PackageInstaller.STATUS_SUCCESS -> { ScanRepository.installed(); ScanRepository.catchUp() }
            PackageInstaller.STATUS_FAILURE_ABORTED -> ScanRepository.installFailed("The installation was cancelled.")
            PackageInstaller.STATUS_FAILURE_BLOCKED -> ScanRepository.installFailed("Your phone blocked the installation. On Samsung phones, Auto Blocker does this.")
            PackageInstaller.STATUS_FAILURE_CONFLICT -> ScanRepository.installFailed("Another version is installed that was signed by someone else. Be careful: this can mean the file is a fake.")
            PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> ScanRepository.installFailed("This app does not fit this phone.")
            PackageInstaller.STATUS_FAILURE_STORAGE -> ScanRepository.installFailed("There is not enough free space.")
            else -> ScanRepository.installFailed(i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "Android refused the file (code $status).")
        }
    }
}
