package io.github.barksandbytes.leash.pairing

import io.github.barksandbytes.leash.channel.Link
import io.github.barksandbytes.leash.channel.SecureChannel
import io.github.barksandbytes.leash.channel.handshake
import io.github.barksandbytes.leash.crypto.Ed25519
import io.github.barksandbytes.leash.crypto.Rng
import io.github.barksandbytes.leash.crypto.constantTimeEquals
import io.github.barksandbytes.leash.crypto.toHex
import io.github.barksandbytes.leash.membership.MemberEntry
import io.github.barksandbytes.leash.membership.MembershipException
import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.noise.HandshakePattern
import io.github.barksandbytes.leash.noise.HandshakeState
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.concurrent.ConcurrentHashMap

/** Per-app pairing settings, chosen when the app is built. */
data class PairingConfig(
    val appId: String,
    val checkStyle: CheckStyle = CheckStyle.Words,
    /** How long a QR code stays valid, in whole minutes. */
    val codeValidMinutes: Int = 2,
) {
    init {
        require(codeValidMinutes in 1..60) { "QR codes can be valid for 1-60 minutes" }
    }
}

class PairingException(message: String) : Exception(message)

/**
 * Asks this device's user whether [checkText] matches the other screen. Return true to accept.
 * Both devices ask: the new device before it sends its key proof, the member before it adds the device.
 */
fun interface ConfirmCheck {
    fun confirm(checkText: String, peer: DeviceInfo): Boolean
}

/** Optional notice to show [checkText] early, while the other device's user is comparing. */
fun interface ShowCheck {
    fun show(checkText: String, peer: DeviceInfo)
}

class PairingResult(
    /** The group's member list after pairing; store it. */
    val membership: MembershipLog,
    val peer: DeviceInfo,
    /** Open session with the peer, ready for a first sync. Close it when done. */
    val channel: SecureChannel,
)

@Serializable
internal sealed interface Wire {
    @Serializable
    @SerialName("hello")
    data class Hello(val name: String, val signing: String, val groupId: String? = null, val binding: String) : Wire

    /** The new device's signed agreement to join the member's group (see MembershipLog.bindingProof). */
    @Serializable
    @SerialName("proof")
    data class Proof(val proof: String) : Wire

    @Serializable
    @SerialName("welcome")
    data class Welcome(val entries: List<MemberEntry>) : Wire

    @Serializable
    @SerialName("members")
    data class Members(val entries: List<MemberEntry>) : Wire

    @Serializable
    @SerialName("reject")
    data class Reject(val reason: String) : Wire
}

internal val wireJson = Json { ignoreUnknownKeys = false }

internal fun SecureChannel.sendWire(m: Wire) = send(wireJson.encodeToString(Wire.serializer(), m).toByteArray())

/** Decodes a pairing message. Any parser failure (including the JSON library's own bugs) becomes a PairingException. */
internal fun decodeWire(text: String): Wire = try {
    wireJson.decodeFromString(Wire.serializer(), text)
} catch (e: Exception) {
    throw PairingException("Unreadable message from the other device")
}

internal fun SecureChannel.receiveWire(): Wire {
    val bytes = receive()
    return try {
        decodeWire(bytes.decodeToString())
    } catch (e: PairingException) {
        close()
        throw e
    }
}

object Pairing {
    private val BIND_PREFIX = "leash/bind/v1".toByteArray()

    /** Tokens already used by [host], kept until they expire, so each QR code pairs at most once. */
    private val spentTokens = ConcurrentHashMap<String, Long>()

    /** Makes a fresh QR code for this device. Show [QrPayload.encode] as a QR image. */
    fun newCode(
        config: PairingConfig,
        identity: DeviceIdentity,
        mode: PairMode,
        addresses: List<String>,
        port: Int,
        onion: String? = null,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): QrPayload = QrPayload(
        appId = config.appId,
        mode = mode,
        addresses = addresses.take(QrPayload.MAX_ADDRESSES),
        port = port,
        noisePublic = identity.noise.publicKey,
        signingPublic = identity.signing.publicKey,
        token = Rng.bytes(QrPayload.TOKEN_BYTES),
        expiresAtSeconds = nowSeconds + config.codeValidMinutes * 60L,
        onion = onion,
    )

    private fun prologue(code: QrPayload) = "leash/1/pair/${code.appId}/${code.mode.code}".toByteArray()

    /**
     * Runs on the device that showed [code], once a scanner has connected over [link]. Each code pairs
     * once: a second connection that completes the handshake with the same code is refused.
     * [membership] is this device's group, or null if it has none yet.
     */
    fun host(
        link: Link,
        code: QrPayload,
        config: PairingConfig,
        identity: DeviceIdentity,
        membership: MembershipLog?,
        confirm: ConfirmCheck,
        show: ShowCheck = ShowCheck { _, _ -> },
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): PairingResult {
        if (code.isExpired(nowSeconds) || spentTokens.containsKey(code.token.toHex())) {
            link.close()
            throw PairingException("This pairing code has expired or was already used. Show a new one.")
        }
        require(code.noisePublic.contentEquals(identity.noise.publicKey)) { "Code was not made by this device" }
        val state = HandshakeState(HandshakePattern.XX_PSK3, initiator = false, prologue = prologue(code), localStatic = identity.noise, psk = code.psk)
        return finish(link, state, code, config, identity, membership, confirm, show, isHost = true, nowSeconds)
    }

    /** Runs on the device that scanned [code], after connecting [link] to one of its addresses. */
    fun scan(
        link: Link,
        code: QrPayload,
        config: PairingConfig,
        identity: DeviceIdentity,
        membership: MembershipLog?,
        confirm: ConfirmCheck,
        show: ShowCheck = ShowCheck { _, _ -> },
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): PairingResult {
        if (code.appId != config.appId) throw PairingException("That code is for a different app")
        if (code.isExpired(nowSeconds)) throw PairingException("This pairing code has expired. Ask for a new one.")
        val state = HandshakeState(HandshakePattern.XX_PSK3, initiator = true, prologue = prologue(code), localStatic = identity.noise, psk = code.psk)
        return finish(link, state, code, config, identity, membership, confirm, show, isHost = false, nowSeconds)
    }

    private fun finish(
        link: Link,
        state: HandshakeState,
        code: QrPayload,
        config: PairingConfig,
        identity: DeviceIdentity,
        membership: MembershipLog?,
        confirm: ConfirmCheck,
        show: ShowCheck,
        isHost: Boolean,
        nowSeconds: Long,
    ): PairingResult {
        val payloads = try {
            handshake(link, state)
        } catch (e: Exception) {
            link.close()
            throw PairingException("Couldn't connect securely. The code may be wrong or expired.")
        }
        if (payloads.values.any { it.isNotEmpty() }) {
            link.close()
            throw PairingException("Unexpected data in the handshake")
        }
        if (isHost) {
            // Spend the token now that someone has proved they know it.
            spentTokens.entries.removeIf { it.value < nowSeconds }
            if (spentTokens.putIfAbsent(code.token.toHex(), code.expiresAtSeconds) != null) {
                link.close()
                throw PairingException("This pairing code was already used. Show a new one.")
            }
        }
        val hh = state.handshakeHash!!
        val remoteStatic = state.remoteStatic!!
        // The check comes from the hash after message 2: the scanner committed to its key in message 1
        // and can't grind the result afterwards.
        val checkHash = state.transcriptHash(1)!!
        val channel = SecureChannel(link, state.transport!!, hh, remoteStatic)
        try {
            if (!isHost && !constantTimeEquals(remoteStatic, code.noisePublic)) throw PairingException("Connected to the wrong device")

            channel.sendWire(
                Wire.Hello(
                    name = identity.name,
                    signing = b64.encodeToString(identity.signing.publicKey),
                    groupId = membership?.groupId,
                    binding = b64.encodeToString(Ed25519.sign(identity.signing.privateKey, BIND_PREFIX + hh)),
                ),
            )
            val hello = channel.receiveWire() as? Wire.Hello ?: throw PairingException("Unexpected message")
            val peerSigning = runCatching { decodeB64Strict(hello.signing) }.getOrNull() ?: throw PairingException("Bad key from the other device")
            val peerBinding = runCatching { decodeB64Strict(hello.binding) }.getOrNull() ?: throw PairingException("Bad proof from the other device")
            if (!Ed25519.verify(peerSigning, BIND_PREFIX + hh, peerBinding)) throw PairingException("The other device's keys don't match")
            if (!isHost && !constantTimeEquals(peerSigning, code.signingPublic)) throw PairingException("Connected to the wrong device")
            val peer = runCatching { DeviceInfo(remoteStatic, peerSigning, hello.name) }.getOrNull() ?: throw PairingException("Bad device name")

            val result = when (code.mode) {
                PairMode.SYNC -> syncMembers(channel, membership, hello, peer)
                PairMode.INVITE, PairMode.JOIN -> {
                    // INVITE: the host is the member. JOIN: the scanner is the member.
                    val iAmMember = (code.mode == PairMode.INVITE) == isHost
                    val checkText = CheckPhrase.from(checkHash, config.checkStyle)
                    if (checkText != null) show.show(checkText, peer)
                    if (iAmMember) {
                        addPeer(channel, membership, identity, peer, checkText, confirm)
                    } else {
                        joinGroup(channel, membership, identity, peer, hello, checkText, confirm)
                    }
                }
            }
            return PairingResult(result, peer, channel)
        } catch (e: Exception) {
            channel.close()
            throw when (e) {
                is PairingException -> e
                is MembershipException -> PairingException(e.message ?: "Membership error")
                else -> PairingException("Pairing failed: ${e.message}")
            }
        }
    }

    private fun addPeer(
        channel: SecureChannel,
        membership: MembershipLog?,
        identity: DeviceIdentity,
        peer: DeviceInfo,
        checkText: String?,
        confirm: ConfirmCheck,
    ): MembershipLog {
        if (membership == null) {
            channel.sendWire(Wire.Reject("The other device isn't in a group yet"))
            throw PairingException("This device isn't in a group yet")
        }
        // The new device confirms first and then sends its key proof.
        val proof = when (val m = channel.receiveWire()) {
            is Wire.Proof -> runCatching { decodeB64Strict(m.proof) }.getOrNull() ?: throw PairingException("Bad proof from the other device")
            is Wire.Reject -> throw PairingException("The other device declined: ${m.reason}")
            else -> throw PairingException("Unexpected message")
        }
        if (membership.isMember(peer.noisePublic)) {
            channel.sendWire(Wire.Welcome(membership.entries.toList()))
            return membership
        }
        if (checkText != null && !confirm.confirm(checkText, peer)) {
            channel.sendWire(Wire.Reject("The check didn't match"))
            throw PairingException("Pairing cancelled: the check didn't match")
        }
        val updated = membership.add(identity, peer, proof)
        channel.sendWire(Wire.Welcome(updated.entries.toList()))
        return updated
    }

    private fun joinGroup(
        channel: SecureChannel,
        membership: MembershipLog?,
        identity: DeviceIdentity,
        peer: DeviceInfo,
        hello: Wire.Hello,
        checkText: String?,
        confirm: ConfirmCheck,
    ): MembershipLog {
        val groupId = hello.groupId ?: run {
            channel.sendWire(Wire.Reject("Not in a group"))
            throw PairingException("The other device isn't in a group yet")
        }
        if (membership != null && membership.groupId != groupId) {
            channel.sendWire(Wire.Reject("Already in a different group"))
            throw PairingException("This device already belongs to a different group")
        }
        // The new device's user must confirm too, so a stranger who photographed the code can't pull
        // this device into their own group.
        if (checkText != null && !confirm.confirm(checkText, peer)) {
            channel.sendWire(Wire.Reject("The check didn't match"))
            throw PairingException("Pairing cancelled: the check didn't match")
        }
        channel.sendWire(Wire.Proof(b64.encodeToString(MembershipLog.bindingProof(identity, groupId))))
        return when (val reply = channel.receiveWire()) {
            is Wire.Welcome -> {
                val log = MembershipLog.of(reply.entries)
                if (log.groupId != groupId) throw PairingException("The other device sent a different group")
                val merged = membership?.merge(log.entries) ?: log
                if (!merged.isMember(identity.noise.publicKey)) throw PairingException("The other device didn't add this one")
                if (!merged.isMember(peer.noisePublic)) throw PairingException("The other device isn't a member of the group")
                merged
            }
            is Wire.Reject -> throw PairingException("The other device declined: ${reply.reason}")
            else -> throw PairingException("Unexpected message")
        }
    }

    private fun syncMembers(channel: SecureChannel, membership: MembershipLog?, hello: Wire.Hello, peer: DeviceInfo): MembershipLog {
        if (membership == null) {
            channel.sendWire(Wire.Reject("Not in a group"))
            throw PairingException("This device isn't in a group yet. Use Join instead.")
        }
        if (hello.groupId != membership.groupId || !membership.isMember(peer.noisePublic)) {
            channel.sendWire(Wire.Reject("Different group"))
            throw PairingException("The other device isn't in this group")
        }
        channel.sendWire(Wire.Members(membership.entries.toList()))
        return when (val reply = channel.receiveWire()) {
            is Wire.Members -> membership.merge(reply.entries)
            is Wire.Reject -> throw PairingException("The other device declined: ${reply.reason}")
            else -> throw PairingException("Unexpected message")
        }
    }
}

/**
 * Opens an encrypted session between two existing members, with no QR code.
 * Uses plain Noise XX and drops the connection unless the peer's key is a current member.
 */
object MemberSession {
    private fun prologue(appId: String, groupId: String) = "leash/1/sync/$appId/$groupId".toByteArray()

    fun open(link: Link, appId: String, identity: DeviceIdentity, membership: MembershipLog, initiator: Boolean): Pair<SecureChannel, DeviceInfo> {
        val state = HandshakeState(HandshakePattern.XX, initiator, prologue(appId, membership.groupId), identity.noise)
        val payloads = try {
            handshake(link, state)
        } catch (e: Exception) {
            link.close()
            throw PairingException("Couldn't connect securely")
        }
        val remote = state.remoteStatic!!
        val peer = membership.memberByNoiseKey(remote)
        if (peer == null || constantTimeEquals(remote, identity.noise.publicKey) || payloads.values.any { it.isNotEmpty() }) {
            link.close()
            throw PairingException("Connection from a device that isn't in the group")
        }
        return SecureChannel(link, state.transport!!, state.handshakeHash!!, remote) to peer
    }
}
