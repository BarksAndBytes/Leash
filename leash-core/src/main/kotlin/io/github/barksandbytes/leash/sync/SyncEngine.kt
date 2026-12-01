package io.github.barksandbytes.leash.sync

import io.github.barksandbytes.leash.channel.SecureChannel
import io.github.barksandbytes.leash.crypto.Ed25519
import io.github.barksandbytes.leash.crypto.Rng
import io.github.barksandbytes.leash.crypto.toHex
import io.github.barksandbytes.leash.membership.MemberEntry
import io.github.barksandbytes.leash.membership.MembershipException
import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.DeviceInfo
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.Base64

/** Where Leash keeps its change log. [MemoryChangeStore] for tests; apps persist it (SQLite) in later phases. */
interface ChangeStore {
    fun has(origin: String, hlc: Hlc): Boolean
    fun current(type: String, id: String): Change?
    /** Adds [change] to the log; if [isCurrent], it becomes the record's current version. */
    fun accept(change: Change, isCurrent: Boolean)
    /** Newest clock seen from each origin device. */
    fun versionVector(): Map<String, Hlc>
    /** Changes newer than [vector] for their origin, oldest first. */
    fun since(vector: Map<String, Hlc>): List<Change>
    /** Drops deleted records whose tombstone is older than [beforeMillis] (spec: 90 days). */
    fun pruneTombstones(beforeMillis: Long)
}

class MemoryChangeStore : ChangeStore {
    private val log = ArrayList<Change>()
    private val seen = HashSet<Pair<String, Hlc>>()
    private val currents = HashMap<Pair<String, String>, Change>()

    @Synchronized override fun has(origin: String, hlc: Hlc) = (origin to hlc) in seen
    @Synchronized override fun current(type: String, id: String) = currents[type to id]

    @Synchronized override fun accept(change: Change, isCurrent: Boolean) {
        if (!seen.add(change.origin to change.hlc)) return
        log += change
        if (isCurrent) currents[change.type to change.id] = change
    }

    @Synchronized override fun versionVector(): Map<String, Hlc> =
        log.groupBy { it.origin }.mapValues { (_, cs) -> cs.maxOf { it.hlc } }

    @Synchronized override fun since(vector: Map<String, Hlc>): List<Change> =
        log.filter { c -> vector[c.origin]?.let { c.hlc > it } ?: true }.sortedBy { it.hlc }

    @Synchronized override fun pruneTombstones(beforeMillis: Long) {
        val dead = currents.values.filter { it.isDelete && it.hlc.wallMillis < beforeMillis }.map { it.type to it.id }.toSet()
        log.removeAll { (it.type to it.id) in dead }
        dead.forEach { currents.remove(it) }
    }
}

data class SyncStats(val sent: Int, val received: Int, val applied: Int, val rejected: Int, val commandsDelivered: Int)

class SyncException(message: String) : Exception(message)

@Serializable
internal sealed interface SyncWire {
    @Serializable @SerialName("members")
    data class Members(val entries: List<MemberEntry>) : SyncWire

    @Serializable @SerialName("summary")
    data class Summary(val vector: Map<String, Hlc>) : SyncWire

    @Serializable @SerialName("batch")
    data class Batch(val changes: List<Change>, val last: Boolean) : SyncWire

    @Serializable @SerialName("commands")
    data class Commands(val commands: List<Command>, val results: Map<String, String>) : SyncWire
}

/**
 * Keeps one app's records in sync across the group. The app calls [record] for every local change
 * (after writing it to its own database) and [syncOver] whenever it has a session with another member.
 */
class SyncEngine(
    private val identity: DeviceIdentity,
    membership: MembershipLog,
    private val store: ChangeStore,
    private val adapter: SyncAdapter,
    private val clock: HlcClock = HlcClock(identity.info.id),
    private val now: () -> Long = System::currentTimeMillis,
    /** Called when a sync learns of membership changes, so the app can save the new list. */
    private val onMembershipChanged: (MembershipLog) -> Unit = {},
) {
    @Volatile
    var membership: MembershipLog = membership
        private set

    private val types = adapter.recordTypes.associateBy { it.name }
    private val myId = identity.info.id
    private val pendingCommands = ArrayList<Command>()
    private val commandResults = HashMap<String, String>()
    private val seenCommands = LinkedHashMap<String, Long>()
    private val json = Json { ignoreUnknownKeys = false }
    private val b64 = Base64.getUrlEncoder().withoutPadding()

    /** Logs a change this device made. Returns the signed change. */
    fun record(type: String, id: String, body: String?): Change {
        val t = types[type] ?: throw IllegalArgumentException("Unknown record type $type")
        if (!mayWrite(t, myId)) throw IllegalStateException("This device may not change $type records")
        require(id.length in 1..256) { "Record IDs are 1-256 characters" }
        val c = Change.create(type, id, body, clock.tick(), identity)
        store.accept(c, isCurrent = true)
        return c
    }

    /** Queues a command for [to]; it goes out on the next sync with that device. */
    fun queueCommand(to: DeviceInfo, name: String, body: String): Command {
        val unsigned = Command(Rng.bytes(16).toHex(), myId, to.id, name, body, now(), "")
        val signed = unsigned.copy(signature = b64.encodeToString(Ed25519.sign(identity.signing.privateKey, unsigned.signedBytes())))
        synchronized(pendingCommands) { pendingCommands += signed }
        return signed
    }

    /** Result text for a delivered command, once the other device has answered. */
    fun commandResult(commandId: String): String? = synchronized(pendingCommands) { commandResults[commandId] }

    private fun mayWrite(t: RecordType, deviceId: String) = when (val o = t.owner) {
        Owner.Anyone -> true
        is Owner.Device -> o.deviceId == deviceId
    }

    private fun SecureChannel.put(m: SyncWire) = send(json.encodeToString(SyncWire.serializer(), m).toByteArray())

    private fun SecureChannel.take(): SyncWire = try {
        json.decodeFromString(SyncWire.serializer(), receive().decodeToString())
    } catch (e: java.io.IOException) {
        throw e
    } catch (e: Exception) {
        throw SyncException("Unreadable sync message")
    }

    private inline fun <reified T : SyncWire> SecureChannel.expect(): T =
        take() as? T ?: throw SyncException("Unexpected sync message")

    /**
     * Runs one full exchange with [peer] over an open session. Steps run in a fixed order (the
     * initiator speaks first in each step) so large batches can't deadlock the connection.
     */
    fun syncOver(channel: SecureChannel, peer: DeviceInfo, initiator: Boolean): SyncStats {
        // 1. Membership: merge both lists, then make sure the peer is still in the group.
        val mine = SyncWire.Members(membership.entries.toList())
        val theirs = if (initiator) {
            channel.put(mine); channel.expect<SyncWire.Members>()
        } else {
            channel.expect<SyncWire.Members>().also { channel.put(mine) }
        }
        val merged = try {
            membership.merge(theirs.entries)
        } catch (e: MembershipException) {
            throw SyncException("The other device sent an invalid member list")
        }
        if (merged.entries.size != membership.entries.size) {
            membership = merged
            onMembershipChanged(merged)
        }
        if (!membership.isMember(peer.noisePublic)) throw SyncException("${peer.name} is no longer in the group")

        // 2. Summaries.
        val mySummary = SyncWire.Summary(store.versionVector())
        val peerSummary = if (initiator) {
            channel.put(mySummary); channel.expect<SyncWire.Summary>()
        } else {
            channel.expect<SyncWire.Summary>().also { channel.put(mySummary) }
        }

        // 3. Changes: initiator sends first, then the responder.
        val outgoing = store.since(peerSummary.vector)
        var received = 0
        var applied = 0
        var rejected = 0
        fun sendAll() {
            if (outgoing.isEmpty()) {
                channel.put(SyncWire.Batch(emptyList(), last = true))
            } else {
                val chunks = outgoing.chunked(BATCH_SIZE)
                chunks.forEachIndexed { i, chunk -> channel.put(SyncWire.Batch(chunk, last = i == chunks.lastIndex)) }
            }
        }
        fun receiveAll() {
            var batches = 0
            while (true) {
                val batch = channel.expect<SyncWire.Batch>()
                if (++batches > MAX_BATCHES) throw SyncException("Too many batches")
                received += batch.changes.size
                val (a, r) = ingest(batch.changes)
                applied += a
                rejected += r
                if (batch.last) return
            }
        }
        if (initiator) { sendAll(); receiveAll() } else { receiveAll(); sendAll() }

        // 4. Commands and their results.
        val forPeer = synchronized(pendingCommands) { pendingCommands.filter { it.to == peer.id } }
        var delivered = 0
        if (initiator) {
            channel.put(SyncWire.Commands(forPeer, emptyMap()))
            val reply = channel.expect<SyncWire.Commands>()
            delivered += settle(forPeer, reply.results)
            channel.put(SyncWire.Commands(emptyList(), runCommands(reply.commands, peer)))
        } else {
            val first = channel.expect<SyncWire.Commands>()
            channel.put(SyncWire.Commands(forPeer, runCommands(first.commands, peer)))
            val last = channel.expect<SyncWire.Commands>()
            delivered += settle(forPeer, last.results)
        }
        return SyncStats(outgoing.size, received, applied, rejected, delivered)
    }

    private fun settle(sent: List<Command>, results: Map<String, String>): Int = synchronized(pendingCommands) {
        var n = 0
        for (c in sent) {
            val r = results[c.commandId] ?: continue
            pendingCommands.remove(c)
            commandResults[c.commandId] = r
            n++
        }
        n
    }

    private fun runCommands(commands: List<Command>, peer: DeviceInfo): Map<String, String> {
        val results = LinkedHashMap<String, String>()
        val t = now()
        synchronized(seenCommands) { seenCommands.entries.removeIf { it.value < t - 2 * COMMAND_MAX_AGE_MS } }
        for (c in commands) {
            val ok = c.from == peer.id && c.to == myId &&
                c.timeMillis in (t - COMMAND_MAX_AGE_MS)..(t + COMMAND_MAX_AGE_MS) &&
                runCatching { Ed25519.verify(peer.signingPublic, c.signedBytes(), io.github.barksandbytes.leash.pairing.decodeB64Strict(c.signature)) }.getOrDefault(false)
            val fresh = synchronized(seenCommands) { seenCommands.putIfAbsent(c.commandId, t) == null }
            results[c.commandId] = when {
                !ok -> "rejected"
                !fresh -> "duplicate"
                else -> runCatching { adapter.onCommand(c) }.getOrElse { "failed: ${it.message}" }
            }
        }
        return results
    }

    /** Verifies and applies incoming changes. Returns (applied, rejected). */
    private fun ingest(changes: List<Change>): Pair<Int, Int> {
        val toApply = ArrayList<Change>()
        var rejected = 0
        val membersById = membership.members.associateBy { it.id }
        for (c in changes) {
            val t = types[c.type]
            val author = membersById[c.origin]
            // Changes stamped far in the future would win every conflict for as long as the clock is wrong.
            val valid = t != null && author != null && mayWrite(t, c.origin) && c.hlc.node == c.origin &&
                c.hlc.wallMillis <= now() + HlcClock.MAX_DRIFT_MS &&
                c.id.length in 1..256 &&
                runCatching { Ed25519.verify(author.signingPublic, c.signedBytes(), io.github.barksandbytes.leash.pairing.decodeB64Strict(c.signature)) }.getOrDefault(false)
            if (!valid) {
                rejected++
                continue
            }
            if (store.has(c.origin, c.hlc)) continue
            clock.observe(c.hlc)
            val cur = store.current(c.type, c.id)
            val merge = t!!.merge
            // A newer change wins outright (if the other device merged, it already holds both versions).
            // An older change from another device would be lost, so a type with a merge function combines it
            // into a new local change. Merging only older arrivals means two devices never merge back and forth.
            when {
                cur == null || c.hlc > cur.hlc -> {
                    store.accept(c, isCurrent = true)
                    toApply += c
                }
                merge != null && cur.origin != c.origin && mayWrite(t, myId) -> {
                    store.accept(c, isCurrent = false)
                    val merged = Change.create(c.type, c.id, merge(cur, c), clock.tick(), identity)
                    store.accept(merged, isCurrent = true)
                    toApply += merged
                }
                else -> store.accept(c, isCurrent = false) // older than what we have; keep for forwarding
            }
        }
        if (toApply.isNotEmpty()) adapter.apply(toApply)
        return toApply.size to rejected
    }

    companion object {
        const val BATCH_SIZE = 500
        const val MAX_BATCHES = 100_000
        const val COMMAND_MAX_AGE_MS = 5 * 60_000L
    }
}
