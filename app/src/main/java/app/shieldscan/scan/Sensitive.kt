package app.shieldscan.scan

/** What a sensitive permission means for the person using the phone. */
data class Sensitive(val key: String, val short: String, val meaning: String)

object SensitiveAccess {
    /** Most serious first. Several permissions can lead to the same entry. */
    private val TABLE = listOf(
        listOf("ACCESSIBILITY") to Sensitive("ACCESSIBILITY", "control of the screen", "Can ask to read the screen and tap for you. Banking trojans depend on this."),
        listOf("ADMIN") to Sensitive("ADMIN", "device administrator", "Can ask to lock or wipe the phone and block its own removal."),
        listOf("NOTIFICATIONS") to Sensitive("NOTIFICATIONS", "all notifications", "Can ask to read every notification, including messages and codes."),
        listOf("READ_SMS", "RECEIVE_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH") to Sensitive("SMS", "SMS messages", "Can read your messages, including bank and login codes."),
        listOf("SEND_SMS") to Sensitive("SEND_SMS", "sending SMS", "Can send messages, which may cost money."),
        listOf("READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS") to Sensitive("CALL_LOG", "call history", "Can see who you call and who calls you."),
        listOf("RECORD_AUDIO") to Sensitive("MIC", "microphone", "Can record sound."),
        listOf("CAMERA") to Sensitive("CAMERA", "camera", "Can take photos and video."),
        listOf("ACCESS_BACKGROUND_LOCATION") to Sensitive("BACKGROUND_LOCATION", "location at all times", "Can follow where you are even when it is closed."),
        listOf("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION") to Sensitive("LOCATION", "location", "Can see where you are."),
        listOf("READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS") to Sensitive("CONTACTS", "contacts", "Can read your contacts."),
        listOf("SYSTEM_ALERT_WINDOW") to Sensitive("OVERLAY", "drawing over other apps", "Can cover other apps, which is used for fake login screens."),
        listOf("REQUEST_INSTALL_PACKAGES") to Sensitive("INSTALL", "installing apps", "Can ask to install more apps."),
        listOf("MANAGE_EXTERNAL_STORAGE") to Sensitive("ALL_FILES", "all files", "Can ask to read and change every file on the phone."),
        listOf("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO") to
            Sensitive("FILES", "photos and files", "Can read your photos, videos or files."),
        listOf("CALL_PHONE", "ANSWER_PHONE_CALLS") to Sensitive("CALLS", "making calls", "Can make or answer calls."),
        listOf("READ_PHONE_STATE", "READ_PHONE_NUMBERS") to Sensitive("PHONE", "phone number and state", "Can see your number and when you are on a call."),
        listOf("READ_CALENDAR", "WRITE_CALENDAR") to Sensitive("CALENDAR", "calendar", "Can read your calendar."),
        listOf("BODY_SENSORS", "ACTIVITY_RECOGNITION") to Sensitive("BODY", "health and movement", "Can read body sensors or see how you move."),
        listOf("BIND_VPN_SERVICE") to Sensitive("VPN", "VPN", "Can ask to route all your internet traffic through itself."),
    )
    private val byKey = TABLE.associate { it.second.key to it.second }

    /** [names] may be full permission names or the last part of them. */
    fun keys(names: Collection<String>): List<String> {
        val short = names.map { it.substringAfterLast('.') }.toSet()
        return TABLE.filter { (perms, _) -> perms.any { it in short } }.map { it.second.key }
    }
    fun of(keys: Collection<String>): List<Sensitive> = keys.mapNotNull(byKey::get)
    fun sentence(keys: Collection<String>, max: Int = 5): String = of(keys).map { it.short }.let {
        it.take(max).joinToString() + if (it.size > max) " and ${it.size - max} more" else "" }
}
