package app.shieldscan.scan

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Something the code of an app is able to do, with a few of the places that do it. */
enum class Capability(val label: String) {
    SEND_SMS("Sends SMS messages"),
    READ_SMS("Reads stored SMS messages"),
    READ_CALL_LOG("Reads the call log"),
    READ_CONTACTS("Reads contacts"),
    RECORD_AUDIO("Records audio"),
    USE_CAMERA("Opens the camera"),
    TRACK_LOCATION("Tracks location"),
    CAPTURE_SCREEN("Captures the screen"),
    DEVICE_IDS("Reads hardware identifiers"),
    READ_CLIPBOARD("Reads the clipboard"),
    CONTROL_UI("Taps and reads the screen through accessibility"),
    ADMIN_ACTIONS("Locks or wipes the device, or resets its password"),
    INSTALL_APPS("Installs other apps"),
    LOAD_CODE("Loads extra code at run time"),
    SHELL("Runs shell commands"),
    RUN_AS_ROOT("Runs commands as root (su)"),
    ROOT_LIBRARY("Contains a root-access library"),
    CHECK_ROOT("Checks whether the phone is rooted"),
    CRYPTO_MINER("Contains a crypto-mining protocol address"),
    TELEGRAM_BOT("Sends data to a Telegram bot"),
    DISCORD_WEBHOOK("Sends data to a Discord webhook"),
}

class CodeFacts {
    val capabilities = sortedMapOf<Capability, LinkedHashSet<String>>()
    /** Host names and IP addresses written in the code. */
    val hosts = LinkedHashSet<String>()
    var dexCount = 0
    var methodsRead = 0
    val problems = mutableListOf<String>()

    fun add(c: Capability, where: String) {
        val places = capabilities.getOrPut(c) { LinkedHashSet() }
        if (places.size < MAX_PLACES) places.add(where)
    }

    private companion object { const val MAX_PLACES = 4 }
}

/**
 * Reads Dalvik bytecode directly: the string table, the method table, and every instruction of every
 * method body. Calls are therefore reported with the class and method that makes them.
 */
object DexAnalyzer {
    private val API = mapOf(
        "Landroid/telephony/SmsManager;" to mapOf(
            "sendTextMessage" to Capability.SEND_SMS, "sendMultipartTextMessage" to Capability.SEND_SMS,
            "sendDataMessage" to Capability.SEND_SMS),
        "Landroid/media/AudioRecord;" to mapOf("startRecording" to Capability.RECORD_AUDIO),
        "Landroid/media/MediaRecorder;" to mapOf("setAudioSource" to Capability.RECORD_AUDIO),
        "Landroid/hardware/camera2/CameraManager;" to mapOf("openCamera" to Capability.USE_CAMERA),
        "Landroid/hardware/Camera;" to mapOf("open" to Capability.USE_CAMERA),
        "Landroid/location/LocationManager;" to mapOf(
            "requestLocationUpdates" to Capability.TRACK_LOCATION, "getLastKnownLocation" to Capability.TRACK_LOCATION),
        "Landroid/media/projection/MediaProjectionManager;" to mapOf("getMediaProjection" to Capability.CAPTURE_SCREEN),
        "Landroid/telephony/TelephonyManager;" to mapOf(
            "getDeviceId" to Capability.DEVICE_IDS, "getImei" to Capability.DEVICE_IDS,
            "getSubscriberId" to Capability.DEVICE_IDS, "getSimSerialNumber" to Capability.DEVICE_IDS,
            "getLine1Number" to Capability.DEVICE_IDS),
        "Landroid/content/ClipboardManager;" to mapOf("getPrimaryClip" to Capability.READ_CLIPBOARD),
        "Landroid/accessibilityservice/AccessibilityService;" to mapOf(
            "performGlobalAction" to Capability.CONTROL_UI, "dispatchGesture" to Capability.CONTROL_UI),
        "Landroid/app/admin/DevicePolicyManager;" to mapOf(
            "lockNow" to Capability.ADMIN_ACTIONS, "wipeData" to Capability.ADMIN_ACTIONS,
            "resetPassword" to Capability.ADMIN_ACTIONS),
        "Landroid/content/pm/PackageInstaller;" to mapOf("createSession" to Capability.INSTALL_APPS),
        "Ldalvik/system/DexClassLoader;" to mapOf("<init>" to Capability.LOAD_CODE),
        "Ldalvik/system/InMemoryDexClassLoader;" to mapOf("<init>" to Capability.LOAD_CODE),
        "Ldalvik/system/DexFile;" to mapOf("loadDex" to Capability.LOAD_CODE),
        "Ljava/lang/Runtime;" to mapOf("exec" to Capability.SHELL),
        "Ljava/lang/ProcessBuilder;" to mapOf("start" to Capability.SHELL, "<init>" to Capability.SHELL),
    )

    private val ROOT_CLASS_PREFIXES = listOf(
        "Lcom/topjohnwu/superuser/", "Leu/chainfire/libsuperuser/", "Lcom/stericson/RootTools/",
        "Lcom/stericson/RootShell/", "Lcom/stericson/roottools/", "Lcom/stericson/rootshell/")
    private val ROOT_CHECK_CLASS_PREFIXES = listOf("Lcom/scottyab/rootbeer/")

    private val SU = setOf("su", "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su")
    private val SU_PATHS = SU - "su"

    /** "which su" asks where su is, without running it. Crash reporters and banking apps do this. */
    private const val WHICH = "which"

    /** Android's support libraries mention these APIs in nearly every app, which says nothing about the app. */
    private val NOISY = setOf(Capability.TRACK_LOCATION, Capability.READ_CLIPBOARD, Capability.DEVICE_IDS)

    private val URL_HOST = Regex("""(?:https?|wss?|ftp)://(?:[^/@\s]*@)?([A-Za-z0-9.-]+)""")
    private val HOST = Regex("""(?=.{4,120}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,14}""")
    private val IPV4 = Regex("""(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)""")
    private const val MAX_HOSTS = 6000

    fun analyze(dex: ByteArray, out: CodeFacts) {
        if (dex.size < 0x70 || dex[0] != 'd'.code.toByte() || dex[1] != 'e'.code.toByte() || dex[2] != 'x'.code.toByte()) {
            out.problems.add("A code file is damaged or encrypted")
            return
        }
        out.dexCount++
        try {
            Reader(dex, out).run()
        } catch (e: RuntimeException) { // Corrupt offsets: malware does this to break analysis tools.
            out.problems.add("A code file could not be read completely (${e.javaClass.simpleName})")
        }
    }

    private class Reader(private val d: ByteArray, private val out: CodeFacts) {
        private val b: ByteBuffer = ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN)
        private val stringCount = b.getInt(0x38); private val stringOff = b.getInt(0x3C)
        private val typeCount = b.getInt(0x40); private val typeOff = b.getInt(0x44)
        private val methodCount = b.getInt(0x58); private val methodOff = b.getInt(0x5C)
        private val classCount = b.getInt(0x60); private val classOff = b.getInt(0x64)
        private var pos = 0

        private val apiByMethod = HashMap<Int, Capability>()
        private val apiNameByMethod = HashMap<Int, String>()
        private val interestingStrings = HashMap<Int, String>()

        fun run() {
            require(stringCount in 0..d.size / 4 && typeCount in 0..65536 && methodCount in 0..65536)
            readStrings()
            readMethodTable()
            readClasses()
        }

        private fun u2(o: Int) = b.getShort(o).toInt() and 0xFFFF
        private fun uleb(): Int {
            var r = 0; var shift = 0
            while (true) {
                val v = d[pos++].toInt()
                r = r or ((v and 0x7F) shl shift)
                if (v >= 0 || shift >= 28) return r
                shift += 7
            }
        }

        private fun string(i: Int, max: Int = 4096): String {
            pos = b.getInt(stringOff + 4 * i)
            uleb()
            val s = pos
            while (d[pos].toInt() != 0 && pos - s < max) pos++
            return String(d, s, pos - s, Charsets.ISO_8859_1)
        }

        private fun type(i: Int) = string(b.getInt(typeOff + 4 * i))
        private fun methodName(m: Int) = string(b.getInt(methodOff + 8 * m + 4))
        private fun methodClass(m: Int) = type(u2(methodOff + 8 * m))

        private fun readStrings() {
            for (i in 0 until stringCount) {
                val s = string(i)
                if (s.length < 2) continue
                when {
                    s in SU || s.startsWith("su -c") -> interestingStrings[i] = s
                    s == "which" || s.endsWith("/which") -> interestingStrings[i] = WHICH
                    s.startsWith("content://sms") || s.startsWith("content://call_log") ||
                        s.startsWith("content://com.android.contacts") -> interestingStrings[i] = s
                    s.contains("stratum+tcp://") || s.contains("stratum+ssl://") -> interestingStrings[i] = s
                    s.contains("api.telegram.org/bot") -> interestingStrings[i] = s
                    s.contains("discord.com/api/webhooks/") || s.contains("discordapp.com/api/webhooks/") -> interestingStrings[i] = s
                }
                if (out.hosts.size < MAX_HOSTS && s.length >= 4) {
                    if (s.contains("://")) URL_HOST.findAll(s).forEach { addHost(it.groupValues[1]) }
                    else if (s.length <= 120 && s.indexOf('.') > 0 && s[0] != '.') {
                        if (s[0].isDigit() && IPV4.matches(s) || HOST.matches(s)) addHost(s)
                    }
                }
            }
        }

        private fun addHost(raw: String) {
            val h = raw.trim('.').lowercase()
            if (h.indexOf('.') > 0) out.hosts.add(h)
        }

        private fun readMethodTable() {
            val typeApi = HashMap<Int, Map<String, Capability>>()
            for (t in 0 until typeCount) {
                val name = type(t)
                API[name]?.let { typeApi[t] = it }
            }
            for (m in 0 until methodCount) {
                val api = typeApi[u2(methodOff + 8 * m)] ?: continue
                val name = methodName(m)
                val c = api[name] ?: continue
                apiByMethod[m] = c
                apiNameByMethod[m] = methodClass(m).pretty().substringAfterLast('.') + "." + name
            }
        }

        private fun readClasses() {
            for (c in 0 until classCount) {
                val def = classOff + 32 * c
                val name = type(b.getInt(def))
                if (ROOT_CLASS_PREFIXES.any(name::startsWith)) out.add(Capability.ROOT_LIBRARY, name.pretty())
                if (ROOT_CHECK_CLASS_PREFIXES.any(name::startsWith)) out.add(Capability.CHECK_ROOT, name.pretty())
                val data = b.getInt(def + 24)
                if (data == 0) continue
                pos = data
                val sf = uleb(); val inf = uleb(); val dm = uleb(); val vm = uleb()
                repeat(sf + inf) { uleb(); uleb() }
                for (count in intArrayOf(dm, vm)) {
                    var idx = 0
                    repeat(count) {
                        idx += uleb(); uleb()
                        val code = uleb()
                        val resume = pos
                        if (code != 0) readCode(code, idx, name)
                        pos = resume
                    }
                }
            }
        }

        private fun readCode(off: Int, method: Int, cls: String) {
            out.methodsRead++
            val units = b.getInt(off + 12)
            val start = off + 16
            var strings: MutableSet<String>? = null
            var shell: String? = null
            fun where(suffix: String) = "${cls.pretty()}.${methodName(method)}() → $suffix"
            var pc = 0
            while (pc < units) {
                val at = start + 2 * pc
                val unit = u2(at)
                val op = unit and 0xFF
                if (op == 0 && unit != 0) { // Data embedded between instructions.
                    pc += when (unit) {
                        0x0100 -> u2(at + 2) * 2 + 4
                        0x0200 -> u2(at + 2) * 4 + 2
                        0x0300 -> ((b.getInt(at + 4).toLong() * u2(at + 2) + 1) / 2 + 4).toInt()
                        else -> 1
                    }
                    if (pc < 0) return
                    continue
                }
                when (op) {
                    0x1A, 0x1B -> interestingStrings[if (op == 0x1A) u2(at + 2) else b.getInt(at + 2)]?.let {
                        (strings ?: HashSet<String>().also { n -> strings = n }).add(it)
                    }
                    in 0x6E..0x72, in 0x74..0x78 -> {
                        val m = u2(at + 2)
                        apiByMethod[m]?.let { c ->
                            if (c == Capability.SHELL) shell = apiNameByMethod[m]
                            if (c !in NOISY || !cls.startsWith("Landroidx/")) out.add(c, where(apiNameByMethod[m]!!))
                        }
                    }
                }
                pc += WIDTH[op]
            }
            strings?.forEach { s ->
                when {
                    s.startsWith("content://sms") -> out.add(Capability.READ_SMS, where(s))
                    s.startsWith("content://call_log") -> out.add(Capability.READ_CALL_LOG, where(s))
                    s.startsWith("content://com.android.contacts") -> out.add(Capability.READ_CONTACTS, where(s))
                    s.startsWith("stratum") || s.contains("stratum+") -> out.add(Capability.CRYPTO_MINER, where(s))
                    s.contains("api.telegram.org/bot") -> out.add(Capability.TELEGRAM_BOT, where(s))
                    s.contains("/api/webhooks/") -> out.add(Capability.DISCORD_WEBHOOK, where(s))
                    // Running su is not the same as looking for it: banking apps do the latter.
                    (s in SU || s.startsWith("su -c")) && shell != null && WHICH !in strings!! ->
                        out.add(Capability.RUN_AS_ROOT, where("$shell(\"$s\")"))
                    s in SU_PATHS || s == "su" && WHICH in strings!! -> out.add(Capability.CHECK_ROOT, where("looks for \"$s\""))
                }
            }
        }
    }

    private fun String.pretty() = removePrefix("L").removeSuffix(";").replace('/', '.')

    /** Instruction width in 16-bit units for each opcode, from the Dalvik bytecode specification. */
    private val WIDTH = IntArray(256) { op ->
        when (op) {
            0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29 -> 2
            0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C -> 3
            0x18 -> 5
            in 0x2D..0x3D, in 0x44..0x6D, in 0x90..0xAF, in 0xD0..0xE2, 0xFE, 0xFF -> 2
            in 0x6E..0x72, in 0x74..0x78, 0xFC, 0xFD -> 3
            0xFA, 0xFB -> 4
            else -> 1
        }
    }
}
