package app.shieldscan.capture

import app.shieldscan.scan.ThreatMatch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class Flag(val label: String) {
    THREAT("Known malicious address"), CLEAR_HTTP("Not encrypted"), NO_NAME(app.shieldscan.watch.Watch.NO_NAME),
    ODD_PORT(app.shieldscan.watch.Watch.ODD_PORT), FLAGGED_APP("App was flagged by the scan"),
}

data class Connection(
    val id: Int, val uid: Int, val app: String, val packageName: String?, val host: String?, val ip: String,
    val port: Int, val proto: Int, val count: Int, val up: Long, val down: Long, val last: Long,
    val flags: Set<Flag>, val threat: ThreatMatch?, val blocked: Boolean,
)

data class CaptureState(
    val running: Boolean = false, val connections: List<Connection> = emptyList(),
    val file: String? = null, val fileSize: Long = 0, val fileFull: Boolean = false, val error: String? = null,
    /** New apps being watched while no full capture runs. */
    val watching: Set<String> = emptySet(),
    /** Browsers whose visits are being checked. */
    val web: Boolean = false,
)

/** The live connection list shown on the Network tab. It outlives the service so results stay readable. */
object Captures {
    /** The capture that runs now, if any. */
    @Volatile internal var owner: Any? = null
    fun active() = owner != null
    internal val flow = MutableStateFlow(CaptureState())
    val state = flow.asStateFlow()
}
