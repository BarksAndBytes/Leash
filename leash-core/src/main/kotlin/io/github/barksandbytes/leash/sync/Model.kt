package io.github.barksandbytes.leash.sync

import io.github.barksandbytes.leash.crypto.Ed25519
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import kotlinx.serialization.Serializable
import java.io.ByteArrayOutputStream
import java.util.Base64

/**
 * Hybrid logical clock: wall time plus a counter, then the device ID as a tie-break.
 * Orders changes correctly even when device clocks drift a little.
 */
@Serializable
data class Hlc(val wallMillis: Long, val counter: Long, val node: String) : Comparable<Hlc> {
    override fun compareTo(other: Hlc): Int =
        compareValuesBy(this, other, { it.wallMillis }, { it.counter }, { it.node })

    override fun toString(): String = "$wallMillis.$counter@${node.take(6)}"
}

class HlcClock(private val node: String, private val now: () -> Long = System::currentTimeMillis) {
    private var last = Hlc(0, 0, node)

    @Synchronized
    fun tick(): Hlc {
        val wall = now()
        last = when {
            wall > last.wallMillis -> Hlc(wall, 0, node)
            last.counter < Long.MAX_VALUE -> Hlc(last.wallMillis, last.counter + 1, node)
            else -> Hlc(last.wallMillis + 1, 0, node)
        }
        return last
    }

    /** Moves the clock past a timestamp seen from another device, so later local changes sort after it. */
    @Synchronized
    fun observe(remote: Hlc) {
        // Ignore timestamps implausibly far in the future (a device with a wrong clock).
        if (remote.wallMillis > now() + MAX_DRIFT_MS) return
        if (remote.wallMillis > last.wallMillis || (remote.wallMillis == last.wallMillis && remote.counter > last.counter)) {
            last = Hlc(remote.wallMillis, remote.counter, node)
        }
    }

    companion object {
        const val MAX_DRIFT_MS = 24L * 3_600_000L
    }
}

/**
 * One change to one record, signed by the device that made it. [body] is the app's JSON for the whole
 * record, or null when the record was deleted (a tombstone).
 */
@Serializable
data class Change(
    val type: String,
    val id: String,
    val body: String?,
    val hlc: Hlc,
    /** Device ID of the device that made the change. */
    val origin: String,
    val signature: String,
) {
    val isDelete: Boolean get() = body == null

    /** Signed bytes cover the app ID and an explicit present/deleted marker. */
    internal fun signedBytes(appId: String): ByteArray = canonical(
        "leash/change/v2", appId, type, id, if (body == null) "0" else "1", body ?: "",
        hlc.wallMillis.toString(), hlc.counter.toString(), hlc.node, origin,
    )

    companion object {
        internal fun create(appId: String, type: String, id: String, body: String?, hlc: Hlc, by: DeviceIdentity): Change {
            val origin = by.info.id
            val unsigned = Change(type, id, body, hlc, origin, "")
            val sig = Ed25519.sign(by.signing.privateKey, unsigned.signedBytes(appId))
            return unsigned.copy(signature = Base64.getUrlEncoder().withoutPadding().encodeToString(sig))
        }
    }
}

/** A one-off signed instruction to another device, never stored as a record. */
@Serializable
data class Command(
    val commandId: String,
    val from: String,
    val to: String,
    val name: String,
    val body: String,
    val timeMillis: Long,
    val signature: String,
) {
    internal fun signedBytes(appId: String): ByteArray = canonical("leash/command/v2", appId, commandId, from, to, name, body, timeMillis.toString())
}

/** Who may change records of a type. */
sealed interface Owner {
    /** Any member device. */
    data object Anyone : Owner

    /** Only the device with this device ID (for example the trading host for orders). */
    data class Device(val deviceId: String) : Owner
}

/**
 * A kind of record an app syncs. By default the change with the later clock wins for the whole record.
 * [merge] can combine two versions made on different devices instead: it returns the merged JSON body
 * (or null for deleted), which Leash records as a new change from this device.
 *
 * [fieldMerge] (see [perField]) merges field by field instead: bodies are [FieldRecord]s written with
 * [SyncEngine.recordFields], the later edit wins per field, and deletes always win.
 */
class RecordType(
    val name: String,
    val owner: Owner = Owner.Anyone,
    val merge: ((current: Change, incoming: Change) -> String?)? = null,
    val fieldMerge: Boolean = false,
) {
    init {
        require(name.matches(Regex("^[a-zA-Z0-9_.-]{1,64}$"))) { "Record type names are 1-64 of a-z, 0-9, _ . -" }
        require(!(fieldMerge && merge != null)) { "A record type merges per field or with a merge function, not both" }
    }

    companion object {
        /** A type whose records merge field by field (later edit wins per field; deletes win). */
        fun perField(name: String, owner: Owner = Owner.Anyone) = RecordType(name, owner, fieldMerge = true)
    }
}

/** What the app implements to plug its data into Leash. */
interface SyncAdapter {
    val recordTypes: List<RecordType>

    /** Write accepted incoming changes to the app's own database (in order). */
    fun apply(changes: List<Change>)

    /** Handle a command addressed to this device. Return a short result text. */
    fun onCommand(command: Command): String
}

internal fun canonical(vararg fields: String): ByteArray {
    val out = ByteArrayOutputStream()
    for (f in fields) {
        val b = f.toByteArray()
        out.write(b.size ushr 24); out.write(b.size ushr 16); out.write(b.size ushr 8); out.write(b.size)
        out.write(b)
    }
    return out.toByteArray()
}
