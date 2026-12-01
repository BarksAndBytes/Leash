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
import io.github.barksandbytes.leash.pairing.decodeB64Strict
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import java.util.Base64

/** Where Leash keeps its change log: [MemoryChangeStore] for tests, [FileChangeStore] to keep it on disk. */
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
    /** Makes everything accepted so far durable. The engine calls it after each local change and each batch. */
    fun commit() {}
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

    /** Every logged change in order, with whether it is its record's current version. */
    @Synchronized internal fun snapshot(): List<Pair<Change, Boolean>> =
        log.map { it to (currents[it.type to it.id] === it) }

    @Synchronized internal fun size(): Int = log.size
}

/**
 * Remembers commands this device has run and their results until they are too old to be replayed.
 * The default keeps them in memory; the trading host should persist them so a restart can't run an
 * order twice.
 */
interface CommandLedger {
    fun result(from: String, commandId: String): String?
    fun record(from: String, commandId: String, result: String, expiresAtMillis: Long)
    fun prune(nowMillis: Long)
}

class MemoryCommandLedger(private val maxEntries: Int = 10_000) : CommandLedger {
    private val map = LinkedHashMap<String, Pair<String, Long>>()

    @Synchronized override fun result(from: String, commandId: String) = map["$from/$commandId"]?.first

    @Synchronized override fun record(from: String, commandId: String, result: String, expiresAtMillis: Long) {
        map["$from/$commandId"] = result to expiresAtMillis
        while (map.size > maxEntries) map.remove(map.keys.first())
    }

    @Synchronized override fun prune(nowMillis: Long) {
        map.entries.removeIf { it.value.second < nowMillis }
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
 * Safe to call from several threads; record and apply steps run one at a time.
 */
class SyncEngine(
    private val appId: String,
    private val identity: DeviceIdentity,
    membership: MembershipLog,
    private val store: ChangeStore,
    private val adapter: SyncAdapter,
    private val clock: HlcClock = HlcClock(identity.info.id),
    private val now: () -> Long = System::currentTimeMillis,
    private val ledger: CommandLedger = MemoryCommandLedger(),
    /** Called when a sync learns of membership changes, so the app can save the new list. */
    private val onMembershipChanged: (MembershipLog) -> Unit = {},
) {
    private val lock = Any()

    @Volatile
    var membership: MembershipLog = membership
        private set

    private val types = adapter.recordTypes.associateBy { it.name }
    private val myId = identity.info.id
    private val pendingCommands = ArrayList<Command>()
    private val commandResults = LinkedHashMap<String, String>()
    private val json = Json { ignoreUnknownKeys = false }
    private val b64 = Base64.getUrlEncoder().withoutPadding()

    init {
        // After a restart with a saved log, new changes must sort after this device's earlier ones;
        // otherwise a reused clock value would make a new change look like one already seen.
        store.versionVector()[myId]?.let(clock::observe)
    }

    /** Tells the engine about a member-list change made in the app (a removal, a new device). */
    fun updateMembership(log: MembershipLog) {
        mergeMembership(log.entries)
    }

    private fun mergeMembership(entries: Collection<MemberEntry>) {
        val changed = synchronized(lock) {
            val merged = membership.merge(entries)
            if (merged === membership) null else merged.also { membership = it }
        }
        changed?.let(onMembershipChanged)
    }

    /** Logs a change this device made. Returns the signed change. */
    fun record(type: String, id: String, body: String?): Change {
        val t = types[type] ?: throw IllegalArgumentException("Unknown record type $type")
        if (!mayWrite(t, myId)) throw IllegalStateException("This device may not change $type records")
        require(id.length in 1..MAX_ID) { "Record IDs are 1-$MAX_ID characters" }
        require(body == null || body.length <= MAX_BODY) { "Record body too large" }
        require(!t.fieldMerge || body == null) { "Use recordFields for per-field type $type (record(type, id, null) deletes)" }
        return synchronized(lock) {
            // Make sure the new version sorts after whatever this device currently holds.
            store.current(type, id)?.let { clock.observe(it.hlc) }
            val c = Change.create(appId, type, id, body, clock.tick(), identity)
            store.accept(c, isCurrent = true)
            store.commit()
            c
        }
    }

    /**
     * Logs a change to some fields of a per-field record (creating it if new). Returns the signed
     * change; its body is the whole record ([FieldRecord.values] reads it). A deleted record stays
     * deleted, so editing one throws.
     */
    fun recordFields(type: String, id: String, fields: Map<String, JsonElement>): Change {
        val t = types[type] ?: throw IllegalArgumentException("Unknown record type $type")
        require(t.fieldMerge) { "$type is not a per-field type" }
        if (!mayWrite(t, myId)) throw IllegalStateException("This device may not change $type records")
        require(id.length in 1..MAX_ID) { "Record IDs are 1-$MAX_ID characters" }
        require(fields.isNotEmpty()) { "No fields to change" }
        return synchronized(lock) {
            val cur = store.current(type, id)
            if (cur != null && cur.isDelete) throw IllegalStateException("$type $id was deleted")
            cur?.let { clock.observe(it.hlc) }
            val hlc = clock.tick()
            val body = FieldRecord.update(cur?.body, fields, hlc)
            require(body.length <= MAX_BODY) { "Record body too large" }
            val c = Change.create(appId, type, id, body, hlc, identity)
            store.accept(c, isCurrent = true)
            store.commit()
            c
        }
    }

    /** Queues a command for [to]; it goes out on the next sync with that device. */
    fun queueCommand(to: DeviceInfo, name: String, body: String): Command {
        require(body.length <= MAX_BODY) { "Command body too large" }
        val unsigned = Command(Rng.bytes(16).toHex(), myId, to.id, name, body, now(), "")
        val signed = unsigned.copy(signature = b64.encodeToString(Ed25519.sign(identity.signing.privateKey, unsigned.signedBytes(appId))))
        synchronized(pendingCommands) {
            if (pendingCommands.size >= MAX_PENDING) throw IllegalStateException("Too many commands waiting")
            pendingCommands += signed
        }
        return signed
    }

    /** Result text for a delivered command, once the other device has answered. */
    fun commandResult(commandId: String): String? = synchronized(pendingCommands) { commandResults[commandId] }

    private fun mayWrite(t: RecordType, deviceId: String) = when (val o = t.owner) {
        Owner.Anyone -> true
        is Owner.Device -> o.deviceId == deviceId
    }

    private fun SecureChannel.put(m: SyncWire) = send(json.encodeToString(SyncWire.serializer(), m).toByteArray())

    private fun SecureChannel.take(): SyncWire = decodeSyncWire(receive().decodeToString())

    private inline fun <reified T : SyncWire> SecureChannel.expect(): T =
        take() as? T ?: throw SyncException("Unexpected sync message")

    /**
     * Runs one full exchange with [peer] over an open session. Steps run in a fixed order (the
     * initiator speaks first in each step) so large batches can't deadlock the connection.
     */
    fun syncOver(channel: SecureChannel, peer: DeviceInfo, initiator: Boolean): SyncStats {
        // 0. Don't share anything with a device this one already knows was removed.
        if (!membership.isMember(peer.noisePublic)) throw SyncException("${peer.name} is not in the group")

        // 1. Membership: merge both lists, then make sure the peer is still in the group.
        val mine = SyncWire.Members(membership.entries.toList())
        val theirs = if (initiator) {
            channel.put(mine); channel.expect<SyncWire.Members>()
        } else {
            channel.expect<SyncWire.Members>().also { channel.put(mine) }
        }
        try {
            mergeMembership(theirs.entries)
        } catch (e: MembershipException) {
            throw SyncException("The other device sent an invalid member list")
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
                if (++batches > MAX_BATCHES || batch.changes.size > BATCH_SIZE) throw SyncException("Too much data from the other device")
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
        while (commandResults.size > MAX_RESULTS) commandResults.remove(commandResults.keys.first())
        n
    }

    private fun runCommands(commands: List<Command>, peer: DeviceInfo): Map<String, String> {
        if (commands.size > MAX_PENDING) throw SyncException("Too many commands from the other device")
        val results = LinkedHashMap<String, String>()
        val t = now()
        synchronized(lock) {
            ledger.prune(t)
            for (c in commands) {
                val ok = c.from == peer.id && c.to == myId && c.body.length <= MAX_BODY &&
                    c.timeMillis in (t - COMMAND_MAX_AGE_MS)..(t + COMMAND_MAX_AGE_MS) &&
                    runCatching { Ed25519.verify(peer.signingPublic, c.signedBytes(appId), decodeB64Strict(c.signature)) }.getOrDefault(false)
                if (!ok) {
                    results[c.commandId] = "rejected"
                    continue
                }
                // A repeat (lost reply, reconnect) gets the original result instead of running again.
                val earlier = ledger.result(c.from, c.commandId)
                val result = earlier ?: runCatching { adapter.onCommand(c) }.getOrElse { "failed: ${it.message}" }
                if (earlier == null) ledger.record(c.from, c.commandId, result, c.timeMillis + 2 * COMMAND_MAX_AGE_MS)
                results[c.commandId] = result
            }
        }
        return results
    }

    /** Verifies and applies incoming changes. Returns (applied, rejected). */
    private fun ingest(changes: List<Change>): Pair<Int, Int> = synchronized(lock) {
        val toApply = ArrayList<Change>()
        var rejected = 0
        val membersById = membership.members.associateBy { it.id }
        val t0 = now()
        for (c in changes) {
            val t = types[c.type]
            val author = membersById[c.origin]
            // Changes stamped far in the future would win every conflict for as long as the clock is wrong.
            val valid = author != null && c.hlc.node == c.origin &&
                c.hlc.wallMillis <= t0 + HlcClock.MAX_DRIFT_MS &&
                c.id.length in 1..MAX_ID && (c.body?.length ?: 0) <= MAX_BODY &&
                (t == null || mayWrite(t, c.origin)) &&
                (t == null || !t.fieldMerge || c.body == null || FieldRecord.isValid(c.body, c.hlc)) &&
                runCatching { Ed25519.verify(author!!.signingPublic, c.signedBytes(appId), decodeB64Strict(c.signature)) }.getOrDefault(false)
            if (!valid) {
                rejected++
                continue
            }
            if (store.has(c.origin, c.hlc)) continue
            clock.observe(c.hlc)
            if (t == null) {
                // A record type this version of the app doesn't know: keep and forward it, don't apply it,
                // so it isn't lost when the app is updated.
                val cur = store.current(c.type, c.id)
                store.accept(c, isCurrent = cur == null || c.hlc > cur.hlc)
                continue
            }
            val cur = store.current(c.type, c.id)
            if (t.fieldMerge) {
                mergeFields(t, c, cur)?.let { toApply += it }
                continue
            }
            val merge = t.merge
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
                    clock.observe(cur.hlc)
                    val merged = Change.create(appId, c.type, c.id, merge(cur, c), clock.tick(), identity)
                    store.accept(merged, isCurrent = true)
                    toApply += merged
                }
                else -> store.accept(c, isCurrent = false) // older than what we have; keep for forwarding
            }
        }
        store.commit()
        if (toApply.isNotEmpty()) adapter.apply(toApply)
        toApply.size to rejected
    }

    /**
     * Per-field types: every arrival, newer or older, is joined with the current version (the join is
     * order-independent, so this never ping-pongs). Returns the change to apply, if the record changed.
     */
    private fun mergeFields(t: RecordType, c: Change, cur: Change?): Change? {
        if (cur == null) {
            store.accept(c, isCurrent = true)
            return c
        }
        val joined = FieldRecord.join(cur.body, c.body)
        return when {
            joined == c.body && joined == cur.body -> { store.accept(c, isCurrent = c.hlc > cur.hlc); null }
            joined == c.body -> { store.accept(c, isCurrent = true); c }
            joined == cur.body -> { store.accept(c, isCurrent = false); null }
            mayWrite(t, myId) -> {
                store.accept(c, isCurrent = false)
                clock.observe(cur.hlc)
                val merged = Change.create(appId, c.type, c.id, joined, clock.tick(), identity)
                store.accept(merged, isCurrent = true)
                merged
            }
            // Can't write a merged version (owned type): fall back to the later change.
            c.hlc > cur.hlc -> { store.accept(c, isCurrent = true); c }
            else -> { store.accept(c, isCurrent = false); null }
        }
    }

    companion object {
        private val wireJson = Json { ignoreUnknownKeys = false }

        /** Any parser failure (including the JSON library's own bugs) becomes a SyncException. */
        internal fun decodeSyncWire(text: String): SyncWire = try {
            wireJson.decodeFromString(SyncWire.serializer(), text)
        } catch (e: Exception) {
            throw SyncException("Unreadable sync message")
        }

        const val BATCH_SIZE = 500
        const val MAX_BATCHES = 2_000
        const val MAX_ID = 256
        const val MAX_BODY = 1_000_000
        const val MAX_PENDING = 1_000
        const val MAX_RESULTS = 1_000
        const val COMMAND_MAX_AGE_MS = 5 * 60_000L
    }
}
