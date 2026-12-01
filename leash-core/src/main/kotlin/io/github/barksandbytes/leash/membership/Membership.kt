package io.github.barksandbytes.leash.membership

import io.github.barksandbytes.leash.crypto.Blake2s
import io.github.barksandbytes.leash.crypto.Ed25519
import io.github.barksandbytes.leash.crypto.toHex
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.DeviceInfo
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.util.Base64

enum class EntryType { GENESIS, ADD, REMOVE, RENAME }

class MembershipException(message: String) : Exception(message)

/** One signed change to a sync group's member list. Keys and signature are URL-safe base64. */
@Serializable
data class MemberEntry(
    val type: EntryType,
    /** Empty for GENESIS; otherwise the group this entry belongs to, so it can't be replayed elsewhere. */
    val groupId: String,
    val subjectNoise: String,
    val subjectSigning: String,
    val subjectName: String,
    val timeMillis: Long,
    val signer: String,
    val signature: String,
) {
    val subject: DeviceInfo get() = DeviceInfo(dec(subjectNoise), dec(subjectSigning), subjectName)

    internal fun signedBytes(): ByteArray = signedBytes(type, groupId, subjectNoise, subjectSigning, subjectName, timeMillis, signer)

    internal fun signatureValid(): Boolean = runCatching {
        Ed25519.verify(dec(signer), signedBytes(), dec(signature))
    }.getOrDefault(false)

    companion object {
        private val PREFIX = "leash/member/v1".toByteArray()

        internal fun signedBytes(type: EntryType, groupId: String, noise: String, signing: String, name: String, time: Long, signer: String): ByteArray {
            val out = ByteArrayOutputStream()
            fun field(b: ByteArray) {
                out.write(b.size ushr 24); out.write(b.size ushr 16); out.write(b.size ushr 8); out.write(b.size)
                out.write(b)
            }
            field(PREFIX)
            listOf(type.name, groupId, noise, signing, name, time.toString(), signer).forEach { field(it.toByteArray()) }
            return out.toByteArray()
        }

        internal fun create(type: EntryType, groupId: String, subject: DeviceInfo, by: DeviceIdentity, timeMillis: Long): MemberEntry {
            val noise = enc(subject.noisePublic)
            val signing = enc(subject.signingPublic)
            val signer = enc(by.signing.publicKey)
            val sig = Ed25519.sign(by.signing.privateKey, signedBytes(type, groupId, noise, signing, subject.name, timeMillis, signer))
            return MemberEntry(type, groupId, noise, signing, subject.name, timeMillis, signer, enc(sig))
        }
    }
}

private fun enc(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
private fun dec(s: String): ByteArray = io.github.barksandbytes.leash.pairing.decodeB64Strict(s)

/**
 * A sync group's member list, kept as a set of signed entries that any member can merge in any order.
 *
 * Rules: the GENESIS entry, signed by its own subject, founds the group. An ADD counts if it is signed by a
 * current member. A REMOVE signed by a current member removes its subject for good, and the removed
 * device's own signatures stop counting (so devices only it added drop out until re-added by another member).
 * A device's name is its latest RENAME signed by itself or a member, else the name in its ADD.
 */
class MembershipLog private constructor(val entries: Set<MemberEntry>) {
    val genesis: MemberEntry
    val groupId: String
    val members: Set<DeviceInfo>
    private val removedSigning: Set<String>

    init {
        val geneses = entries.filter { it.type == EntryType.GENESIS }
        if (geneses.size != 1) throw MembershipException("A group needs exactly one founding entry")
        genesis = geneses.single()
        if (genesis.signer != genesis.subjectSigning || genesis.groupId.isNotEmpty()) throw MembershipException("Bad founding entry")
        groupId = groupIdOf(genesis)
        for (e in entries) {
            if (!e.signatureValid()) throw MembershipException("Membership entry with a bad signature")
            if (e.type != EntryType.GENESIS && e.groupId != groupId) throw MembershipException("Entry from another group")
            runCatching { e.subject }.getOrElse { throw MembershipException("Malformed membership entry") }
        }
        val (m, r) = compute()
        members = m
        removedSigning = r
    }

    private fun compute(): Pair<Set<DeviceInfo>, Set<String>> {
        val removed = HashSet<String>()
        while (true) {
            // Members: closure from the founder over ADDs by members, skipping removed devices.
            val memberSigning = LinkedHashMap<String, MemberEntry>()
            if (genesis.subjectSigning !in removed) memberSigning[genesis.subjectSigning] = genesis
            var grew = true
            while (grew) {
                grew = false
                for (e in entries) {
                    if (e.type == EntryType.ADD && e.signer in memberSigning && e.subjectSigning !in removed && e.subjectSigning !in memberSigning) {
                        memberSigning[e.subjectSigning] = e
                        grew = true
                    }
                }
            }
            val newlyRemoved = entries.filter { it.type == EntryType.REMOVE && it.signer in memberSigning && it.subjectSigning !in removed }
            if (newlyRemoved.isEmpty()) {
                val result = memberSigning.values.map { added ->
                    val rename = entries
                        .filter { it.type == EntryType.RENAME && it.subjectSigning == added.subjectSigning && it.subjectNoise == added.subjectNoise && (it.signer == it.subjectSigning || it.signer in memberSigning) }
                        .maxWithOrNull(compareBy<MemberEntry> { it.timeMillis }.thenBy { it.signature })
                    DeviceInfo(dec(added.subjectNoise), dec(added.subjectSigning), rename?.subjectName ?: added.subjectName)
                }.toSet()
                return result to removed
            }
            newlyRemoved.forEach { removed += it.subjectSigning }
        }
    }

    fun isMember(noisePublic: ByteArray): Boolean = members.any { it.noisePublic.contentEquals(noisePublic) }

    fun memberByNoiseKey(noisePublic: ByteArray): DeviceInfo? = members.firstOrNull { it.noisePublic.contentEquals(noisePublic) }

    private fun requireMember(by: DeviceIdentity) {
        if (!isMember(by.noise.publicKey)) throw MembershipException("This device is not a member of the group")
    }

    fun add(by: DeviceIdentity, device: DeviceInfo, nowMillis: Long = System.currentTimeMillis()): MembershipLog {
        requireMember(by)
        if (enc(device.signingPublic) in removedSigning) throw MembershipException("That device was removed and needs new keys to rejoin")
        return MembershipLog(entries + MemberEntry.create(EntryType.ADD, groupId, device, by, nowMillis))
    }

    fun remove(by: DeviceIdentity, device: DeviceInfo, nowMillis: Long = System.currentTimeMillis()): MembershipLog {
        requireMember(by)
        return MembershipLog(entries + MemberEntry.create(EntryType.REMOVE, groupId, device, by, nowMillis))
    }

    fun rename(by: DeviceIdentity, device: DeviceInfo, newName: String, nowMillis: Long = System.currentTimeMillis()): MembershipLog {
        requireMember(by)
        val renamed = DeviceInfo(device.noisePublic, device.signingPublic, newName)
        return MembershipLog(entries + MemberEntry.create(EntryType.RENAME, groupId, renamed, by, nowMillis))
    }

    /** Merges entries learned from another member. Throws if any of them is invalid or from another group. */
    fun merge(other: Collection<MemberEntry>): MembershipLog = MembershipLog(entries + other)

    fun toJson(): String = json.encodeToString(ListSerializer(MemberEntry.serializer()), entries.sortedBy { it.timeMillis })

    companion object {
        private val json = Json { ignoreUnknownKeys = false }
        private val GROUP_PREFIX = "leash/group-id/v1".toByteArray()
        const val MAX_ENTRIES = 10_000

        fun groupIdOf(genesis: MemberEntry): String = Blake2s.hash(GROUP_PREFIX, genesis.signedBytes(), genesis.signature.toByteArray()).copyOf(16).toHex()

        /** Starts a new group with [founder] as its only member. */
        fun found(founder: DeviceIdentity, nowMillis: Long = System.currentTimeMillis()): MembershipLog =
            MembershipLog(setOf(MemberEntry.create(EntryType.GENESIS, "", founder.info, founder, nowMillis)))

        fun of(entries: Collection<MemberEntry>): MembershipLog {
            if (entries.size > MAX_ENTRIES) throw MembershipException("Too many membership entries")
            return MembershipLog(entries.toSet())
        }

        fun fromJson(text: String): MembershipLog = try {
            of(json.decodeFromString(ListSerializer(MemberEntry.serializer()), text))
        } catch (e: MembershipException) {
            throw e
        } catch (e: Exception) {
            throw MembershipException("Unreadable membership list")
        }
    }
}
