package io.github.barksandbytes.leash.membership

import io.github.barksandbytes.leash.crypto.Blake2s
import io.github.barksandbytes.leash.crypto.Ed25519
import io.github.barksandbytes.leash.crypto.toHex
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.DeviceInfo
import io.github.barksandbytes.leash.pairing.decodeB64Strict
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.util.BitSet
import java.util.Base64
import java.util.PriorityQueue

enum class EntryType { GENESIS, ADD, REMOVE, RENAME }

class MembershipException(message: String) : Exception(message)

/**
 * One signed change to a sync group's member list. Keys and signatures are canonical URL-safe base64.
 * [parents] are the hashes of the newest entries the signer had seen, which makes the log a causal graph.
 */
@Serializable
data class MemberEntry(
    val type: EntryType,
    /** Empty for GENESIS; otherwise the group this entry belongs to, so it can't be replayed elsewhere. */
    val groupId: String,
    val subjectNoise: String,
    val subjectSigning: String,
    val subjectName: String,
    /** For ADD: the subject's own signature binding its two keys to this group. Empty otherwise. */
    val subjectProof: String = "",
    val parents: List<String> = emptyList(),
    val timeMillis: Long,
    val signer: String,
    val signature: String,
) {
    val subject: DeviceInfo get() = DeviceInfo(dec(subjectNoise), dec(subjectSigning), subjectName)

    /** Content hash; other entries refer to this one by it. */
    val hash: String by lazy { Blake2s.hash(HASH_PREFIX, signedBytes(), signature.toByteArray()).toHex() }

    internal fun signedBytes(): ByteArray =
        signedBytes(type, groupId, subjectNoise, subjectSigning, subjectName, subjectProof, parents, timeMillis, signer)

    internal fun signatureValid(): Boolean = runCatching {
        Ed25519.verify(dec(signer), signedBytes(), dec(signature))
    }.getOrDefault(false)

    internal fun proofValid(): Boolean = runCatching {
        Ed25519.verify(dec(subjectSigning), bindingBytes(groupId, subjectNoise, subjectSigning), dec(subjectProof))
    }.getOrDefault(false)

    companion object {
        private const val PREFIX = "leash/member/v2"
        private val HASH_PREFIX = "leash/entry-hash/v2".toByteArray()

        internal fun signedBytes(
            type: EntryType, groupId: String, noise: String, signing: String, name: String, proof: String,
            parents: List<String>, time: Long, signer: String,
        ): ByteArray = canonical(PREFIX, type.name, groupId, noise, signing, name, proof, parents.joinToString(","), time.toString(), signer)

        /** What a device signs to prove it holds both keys and agrees to join [groupId]. */
        fun bindingBytes(groupId: String, noise: String, signing: String): ByteArray =
            canonical("leash/member-binding/v2", groupId, noise, signing)

        internal fun create(
            type: EntryType, groupId: String, subject: DeviceInfo, proof: String, parents: List<String>,
            by: DeviceIdentity, timeMillis: Long,
        ): MemberEntry {
            val noise = enc(subject.noisePublic)
            val signing = enc(subject.signingPublic)
            val signer = enc(by.signing.publicKey)
            val sorted = parents.sorted()
            val sig = Ed25519.sign(by.signing.privateKey, signedBytes(type, groupId, noise, signing, subject.name, proof, sorted, timeMillis, signer))
            return MemberEntry(type, groupId, noise, signing, subject.name, proof, sorted, timeMillis, signer, enc(sig))
        }
    }
}

private fun canonical(vararg fields: String): ByteArray {
    val out = ByteArrayOutputStream()
    for (f in fields) {
        val b = f.toByteArray()
        out.write(b.size ushr 24); out.write(b.size ushr 16); out.write(b.size ushr 8); out.write(b.size)
        out.write(b)
    }
    return out.toByteArray()
}

private fun enc(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
private fun dec(s: String): ByteArray = decodeB64Strict(s)
private val HASH = Regex("^[0-9a-f]{64}$")

/**
 * A sync group's member list: a set of signed entries that form a causal graph and that any member can
 * merge in any order. Every device computes the same result from the same entries.
 *
 * Rules:
 * 1. GENESIS founds the group. An ADD counts if its signer was a member at that point in the graph and the
 *    added device signed a binding proof. A signing key or Noise key can belong to only one device.
 * 2. A REMOVE counts if its signer was a member. The removed device's entries that the remover had not
 *    seen are cancelled, so a lost or stolen device can't act after it was removed, even if it signs
 *    things before hearing about the removal.
 * 3. If two devices remove each other at the same time, the one added earlier (closer to the founder) wins.
 *    Make a device that stays at home (the PC or the Pi) the founder.
 * 4. Removal is permanent for a key pair. Devices added by a removed device stay members, because the
 *    remover had seen those additions.
 */
class MembershipLog private constructor(input: Set<MemberEntry>) {
    val entries: Set<MemberEntry>
    val genesis: MemberEntry
    val groupId: String
    val members: Set<DeviceInfo>
    private val removedSigning: Set<String>

    /** Entries no other entry builds on; the next entry lists them as parents. */
    val heads: List<String>

    init {
        if (input.size > MAX_ENTRIES) throw MembershipException("Too many membership entries")
        val geneses = input.filter { it.type == EntryType.GENESIS }
        if (geneses.size != 1) throw MembershipException("A group needs exactly one founding entry")
        genesis = geneses.single()
        if (genesis.signer != genesis.subjectSigning || genesis.groupId.isNotEmpty() || genesis.parents.isNotEmpty() || genesis.subjectProof.isNotEmpty()) {
            throw MembershipException("Bad founding entry")
        }
        groupId = groupIdOf(genesis)
        for (e in input) {
            if (!e.signatureValid()) throw MembershipException("Membership entry with a bad signature")
            if (e.type != EntryType.GENESIS && e.groupId != groupId) throw MembershipException("Entry from another group")
            if (e.parents.size > MAX_PARENTS || e.parents.any { !HASH.matches(it) } || e.parents != e.parents.sorted().distinct()) {
                throw MembershipException("Malformed membership entry")
            }
            if (e.type == EntryType.GENESIS) continue
            if (e.parents.isEmpty()) throw MembershipException("Malformed membership entry")
            if (e.type == EntryType.ADD && !e.proofValid()) throw MembershipException("Added device didn't prove its keys")
            runCatching { e.subject }.getOrElse { throw MembershipException("Malformed membership entry") }
        }

        // Keep only entries whose parents are all present (repeat until stable), and drop entries signed by
        // keys that were never added at all, so junk can't pile up.
        val everAdded = input.filter { it.type == EntryType.ADD || it.type == EntryType.GENESIS }.map { it.subjectSigning }.toSet()
        var kept = input.filter { it.signer in everAdded }.associateBy { it.hash }
        while (true) {
            val next = kept.filterValues { e -> e.parents.all { it in kept } }
            if (next.size == kept.size) break
            kept = next
        }
        if (genesis.hash !in kept) throw MembershipException("Bad founding entry")

        // Deterministic topological order: parents first, ties broken by hash.
        val list = kept.values.toList()
        val index = HashMap<String, Int>()
        list.forEachIndexed { i, e -> index[e.hash] = i }
        val children = Array(list.size) { ArrayList<Int>() }
        val waiting = IntArray(list.size)
        list.forEachIndexed { i, e ->
            waiting[i] = e.parents.size
            e.parents.forEach { p -> children[index.getValue(p)] += i }
        }
        val queue = PriorityQueue<Int>(compareBy { list[it].hash })
        list.indices.filter { waiting[it] == 0 }.forEach { queue.add(it) }
        val order = ArrayList<Int>(list.size)
        while (queue.isNotEmpty()) {
            val i = queue.poll()
            order += i
            for (c in children[i]) {
                waiting[c]--
                if (waiting[c] == 0) queue.add(c)
            }
        }
        // Each entry's causal history.
        val anc = Array(list.size) { BitSet(list.size) }
        for (i in order) {
            for (p in list[i].parents) {
                val pi = index.getValue(p)
                anc[i].or(anc[pi])
                anc[i].set(pi)
            }
        }

        var cancelled = BitSet(list.size)
        var current = LinkedHashMap<String, Triple<String, String, Int>>() // signing -> (noise, name, rank)
        var removed = HashMap<String, Int>()
        for (round in 0 until 16) {
            // Pass in causal order, skipping cancelled entries.
            val pass = LinkedHashMap<String, Triple<String, String, Int>>()
            val noiseInUse = HashSet<String>()
            val removals = ArrayList<Int>()
            for ((pos, i) in order.withIndex()) {
                if (cancelled[i]) continue
                val e = list[i]
                when (e.type) {
                    EntryType.GENESIS -> {
                        pass[e.subjectSigning] = Triple(e.subjectNoise, e.subjectName, 0)
                        noiseInUse += e.subjectNoise
                    }
                    EntryType.ADD -> if (e.signer in pass && e.subjectSigning !in pass && e.subjectNoise !in noiseInUse) {
                        pass[e.subjectSigning] = Triple(e.subjectNoise, e.subjectName, pos)
                        noiseInUse += e.subjectNoise
                    }
                    EntryType.REMOVE -> if (e.signer in pass) removals += i
                    EntryType.RENAME -> {
                        val m = pass[e.subjectSigning]
                        if (m != null && m.first == e.subjectNoise && e.signer in pass) pass[e.subjectSigning] = Triple(m.first, e.subjectName, m.third)
                    }
                }
            }
            // Resolve removals, most senior signer first.
            val sorted = removals.sortedWith(compareBy<Int>({ pass[list[it].signer]?.third ?: Int.MAX_VALUE }, { list[it].hash }))
            val gone = HashMap<String, Int>()
            for (r in sorted) {
                val signerRemovedBy = gone[list[r].signer]
                if (signerRemovedBy != null && !anc[signerRemovedBy].get(r)) continue
                gone.putIfAbsent(list[r].subjectSigning, r)
            }
            val next = BitSet(list.size)
            list.forEachIndexed { i, e ->
                val by = gone[e.signer]
                if (by != null && i != by && !anc[by].get(i)) next.set(i)
            }
            current = pass
            removed = gone
            if (next == cancelled) break
            cancelled = next
        }

        // Store only entries whose signer is or was a member. Unreferenced entries from other keys have no
        // effect and are dropped, so nobody can pile junk into the log.
        val referencedAll = list.flatMap { it.parents }.toSet()
        val known = current.keys + removed.keys
        entries = list.filter { it.signer in known || it.hash in referencedAll }.toSet()
        removedSigning = removed.keys.toSet()
        members = current.filterKeys { it !in removed }
            .map { (signing, m) -> DeviceInfo(dec(m.first), dec(signing), m.second) }
            .toSet()
        heads = entries.map { it.hash }.filter { it !in referencedAll }.sorted()
    }

    fun isMember(noisePublic: ByteArray): Boolean = members.any { it.noisePublic.contentEquals(noisePublic) }

    fun memberByNoiseKey(noisePublic: ByteArray): DeviceInfo? = members.firstOrNull { it.noisePublic.contentEquals(noisePublic) }

    fun wasRemoved(device: DeviceInfo): Boolean = enc(device.signingPublic) in removedSigning

    private fun requireMember(by: DeviceIdentity) {
        if (!isMember(by.noise.publicKey)) throw MembershipException("This device is not a member of the group")
    }

    /** Adds [device]. [proof] is the device's signature from [bindingProof], received during pairing. */
    fun add(by: DeviceIdentity, device: DeviceInfo, proof: ByteArray, nowMillis: Long = System.currentTimeMillis()): MembershipLog {
        requireMember(by)
        if (wasRemoved(device)) throw MembershipException("That device was removed and needs new keys to rejoin")
        val noise = enc(device.noisePublic)
        val signing = enc(device.signingPublic)
        if (!Ed25519.verify(device.signingPublic, MemberEntry.bindingBytes(groupId, noise, signing), proof)) {
            throw MembershipException("The new device's key proof is invalid")
        }
        return MembershipLog(entries + MemberEntry.create(EntryType.ADD, groupId, device, enc(proof), heads, by, nowMillis))
    }

    fun remove(by: DeviceIdentity, device: DeviceInfo, nowMillis: Long = System.currentTimeMillis()): MembershipLog {
        requireMember(by)
        return MembershipLog(entries + MemberEntry.create(EntryType.REMOVE, groupId, device, "", heads, by, nowMillis))
    }

    fun rename(by: DeviceIdentity, device: DeviceInfo, newName: String, nowMillis: Long = System.currentTimeMillis()): MembershipLog {
        requireMember(by)
        val renamed = DeviceInfo(device.noisePublic, device.signingPublic, newName)
        return MembershipLog(entries + MemberEntry.create(EntryType.RENAME, groupId, renamed, "", heads, by, nowMillis))
    }

    /** Merges entries learned from another member. Throws if any of them is invalid or from another group. */
    fun merge(other: Collection<MemberEntry>): MembershipLog {
        if (other.all { it in entries }) return this
        return MembershipLog(entries + other)
    }

    fun toJson(): String = json.encodeToString(ListSerializer(MemberEntry.serializer()), entries.sortedBy { it.hash })

    companion object {
        private val json = Json { ignoreUnknownKeys = false }
        private val GROUP_PREFIX = "leash/group-id/v2".toByteArray()
        const val MAX_ENTRIES = 5_000
        const val MAX_PARENTS = 64

        fun groupIdOf(genesis: MemberEntry): String = Blake2s.hash(GROUP_PREFIX, genesis.signedBytes(), genesis.signature.toByteArray()).copyOf(16).toHex()

        /** The signature a device gives so a member can add it to [groupId]. */
        fun bindingProof(identity: DeviceIdentity, groupId: String): ByteArray =
            Ed25519.sign(identity.signing.privateKey, MemberEntry.bindingBytes(groupId, enc(identity.noise.publicKey), enc(identity.signing.publicKey)))

        /** Starts a new group with [founder] as its only member. */
        fun found(founder: DeviceIdentity, nowMillis: Long = System.currentTimeMillis()): MembershipLog =
            MembershipLog(setOf(MemberEntry.create(EntryType.GENESIS, "", founder.info, "", emptyList(), founder, nowMillis)))

        fun of(entries: Collection<MemberEntry>): MembershipLog = MembershipLog(entries.toSet())

        fun fromJson(text: String): MembershipLog = try {
            of(json.decodeFromString(ListSerializer(MemberEntry.serializer()), text))
        } catch (e: MembershipException) {
            throw e
        } catch (e: Exception) {
            throw MembershipException("Unreadable membership list")
        }
    }
}
