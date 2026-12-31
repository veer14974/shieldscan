package app.shieldscan.capture

import app.shieldscan.scan.ThreatMatch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class Flag(val label: String) {
    THREAT("Known malicious address"), CLEAR_HTTP("Not encrypted"), NO_NAME("Contacted by bare IP address"),
    ODD_PORT("Unusual port"), FLAGGED_APP("App was flagged by the scan"),
}

data class Connection(
    val id: Int, val uid: Int, val app: String, val packageName: String?, val host: String?, val ip: String,
    val port: Int, val proto: Int, val count: Int, val up: Long, val down: Long, val last: Long,
    val flags: Set<Flag>, val threat: ThreatMatch?, val blocked: Boolean,
)

data class CaptureState(
    val running: Boolean = false, val connections: List<Connection> = emptyList(),
    val file: String? = null, val fileSize: Long = 0, val fileFull: Boolean = false, val error: String? = null,
)

/** The live connection list shown on the Network tab. It outlives the service so results stay readable. */
object Captures {
    internal val flow = MutableStateFlow(CaptureState())
    val state = flow.asStateFlow()
}
