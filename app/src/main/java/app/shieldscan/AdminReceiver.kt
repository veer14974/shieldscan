package app.shieldscan

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent

/**
 * Optional: while ShieldScan is a device administrator, Android refuses to uninstall it until the user has
 * switched this off, so a malicious app cannot remove it easily. It asks for no powers over the phone.
 */
class AdminReceiver : DeviceAdminReceiver() {
    override fun onDisableRequested(c: Context, i: Intent): CharSequence = c.getString(R.string.admin_off)

    companion object {
        private fun me(c: Context) = ComponentName(c, AdminReceiver::class.java)
        private fun dpm(c: Context) = c.getSystemService(DevicePolicyManager::class.java)
        fun on(c: Context) = dpm(c).isAdminActive(me(c))
        fun ask(c: Context): Intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, me(c))
            .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, c.getString(R.string.admin_why))
        fun off(c: Context) = dpm(c).removeActiveAdmin(me(c))
    }
}
