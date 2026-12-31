package app.shieldscan.scan

import android.content.Context
import android.os.Build
import java.io.File
import java.util.concurrent.TimeUnit

data class DeviceRoot(val signs: List<String>) { val rooted get() = signs.isNotEmpty() }

object RootInspector {
    private val SU_DIRS = listOf("/system/bin", "/system/xbin", "/sbin", "/su/bin", "/vendor/bin", "/system_ext/bin",
        "/debug_ramdisk", "/data/local/bin", "/data/local/xbin", "/data/local", "/system/sd/xbin", "/data/adb")
    private val MANAGERS = mapOf("com.topjohnwu.magisk" to "Magisk", "io.github.huskydg.magisk" to "Magisk (Kitsune)",
        "me.weishu.kernelsu" to "KernelSU", "me.bmax.apatch" to "APatch", "eu.chainfire.supersu" to "SuperSU",
        "com.koushikdutta.superuser" to "Superuser", "com.kingroot.kinguser" to "KingRoot")

    fun device(context: Context): DeviceRoot = DeviceRoot(buildList {
        (SU_DIRS + System.getenv("PATH").orEmpty().split(':')).distinct().filter { it.isNotEmpty() && File(it, "su").exists() }
            .forEach { add("Root program found: $it/su") }
        MANAGERS.forEach { (p, n) -> if (runCatching { context.packageManager.getPackageInfo(p, 0) }.isSuccess) add("Root manager installed: $n") }
        if (Build.TAGS?.contains("test-keys") == true) add("System is signed with test keys (unofficial build)")
        if (Build.TYPE != "user") add("System is a \"${Build.TYPE}\" developer build")
    })

    /**
     * Lists apps that hold a root grant in Magisk. Reading that list itself needs root, so Magisk asks
     * the owner first. Returns null if access was refused or another root manager is in use.
     */
    fun grantedApps(context: Context): Set<String>? = try {
        val p = ProcessBuilder("su", "-c", "magisk --sqlite 'SELECT uid FROM policies WHERE policy=2'").redirectErrorStream(true).start()
        p.outputStream.close()
        if (!p.waitFor(30, TimeUnit.SECONDS)) { p.destroy(); null }
        else {
            val text = p.inputStream.bufferedReader().readText()
            if (p.exitValue() != 0) null
            else Regex("""uid=(\d+)""").findAll(text).flatMap { context.packageManager.getPackagesForUid(it.groupValues[1].toInt()).orEmpty().asSequence() }.toSet()
        }
    } catch (e: java.io.IOException) { null }
}
