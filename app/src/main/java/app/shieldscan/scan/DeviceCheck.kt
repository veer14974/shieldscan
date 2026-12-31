package app.shieldscan.scan

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.provider.Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
import android.provider.Settings.ACTION_DEVICE_INFO_SETTINGS
import android.provider.Settings.ACTION_SECURITY_SETTINGS
import android.provider.Settings.ACTION_WIFI_SETTINGS
import android.provider.Settings.Global
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** One phone setting that matters for security, and the settings screen that changes it. */
data class PhoneCheck(val title: String, val detail: String, val ok: Boolean, val action: String)

object DeviceCheck {
    fun run(c: Context): List<PhoneCheck> = listOf(
        c.getSystemService(KeyguardManager::class.java).isDeviceSecure.let {
            PhoneCheck("Screen lock", if (it) "On" else "Off. Anyone holding the phone can open it.", it, ACTION_SECURITY_SETTINGS) },
        patch(Build.VERSION.SECURITY_PATCH, LocalDate.now()),
        (Global.getInt(c.contentResolver, Global.ADB_ENABLED, 0) == 0).let {
            PhoneCheck("USB debugging", if (it) "Off" else "On. A connected computer could control this phone.", it, ACTION_APPLICATION_DEVELOPMENT_SETTINGS) },
        Global.getString(c.contentResolver, Global.HTTP_PROXY).orEmpty().let { p -> (p.isEmpty() || p == ":0").let {
            PhoneCheck("Network proxy", if (it) "None" else "Traffic is sent through $p. Make sure you set this.", it, ACTION_WIFI_SETTINGS) } },
    )

    internal fun patch(level: String, today: LocalDate): PhoneCheck {
        val months = runCatching { ChronoUnit.MONTHS.between(LocalDate.parse(level), today) }.getOrNull()
        return PhoneCheck("Security update", when {
            months == null -> "Unknown"
            months <= 6 -> "Up to date as of $level"
            else -> "$months months old. Look for a system update."
        }, months != null && months <= 6, ACTION_DEVICE_INFO_SETTINGS)
    }
}
