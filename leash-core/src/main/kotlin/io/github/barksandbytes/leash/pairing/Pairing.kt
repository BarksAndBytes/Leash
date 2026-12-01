package io.github.barksandbytes.leash.pairing

import io.github.barksandbytes.leash.channel.ChannelException
import io.github.barksandbytes.leash.channel.Link
import io.github.barksandbytes.leash.channel.SecureChannel
import io.github.barksandbytes.leash.channel.handshake
import io.github.barksandbytes.leash.crypto.Ed25519
import io.github.barksandbytes.leash.crypto.Rng
import io.github.barksandbytes.leash.crypto.constantTimeEquals
import io.github.barksandbytes.leash.membership.MemberEntry
import io.github.barksandbytes.leash.membership.MembershipException
import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.noise.HandshakePattern
import io.github.barksandbytes.leash.noise.HandshakeState
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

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

/** The member user decides whether [checkText] matches the other screen. Return true to accept. */
fun interface ConfirmCheck {
    fun confirm(checkText: String, peer: DeviceInfo): Boolean
}

/** The new device shows [checkText] so the member can compare it. */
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

internal fun SecureChannel.receiveWire(): Wire = try {
    wireJson.decodeFromString(Wire.serializer(), receive().decodeToString())
} catch (e: ChannelException) {
    throw e
} catch (e: java.io.IOException) {
    throw e
} catch (e: Exception) {
    close()
    throw PairingException("Unreadable message from the other device")
}

object Pairing {
    private val BIND_PREFIX = "leash/bind/v1".toByteArray()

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
     * Runs on the device that showed [code], once a scanner has connected over [link].
     * [membership] is this device's group, or null if it has none yet.
     */
    fun host(
        link: Link,
        code: QrPayload,
        config: PairingConfig,
        identity: DeviceIdentity,
        membership: MembershipLog?,
        confirm: ConfirmCheck,
        show: ShowCheck,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): PairingResult {
        if (code.isExpired(nowSeconds)) {
            link.close()
            throw PairingException("This pairing code has expired. Show a new one.")
        }
        require(code.noisePublic.contentEquals(identity.noise.publicKey)) { "Code was not made by this device" }
        val state = HandshakeState(HandshakePattern.XX_PSK3, initiator = false, prologue = prologue(code), localStatic = identity.noise, psk = code.psk)
        return finish(link, state, code, config, identity, membership, confirm, show, isHost = true)
    }

    /** Runs on the device that scanned [code], after connecting [link] to one of its addresses. */
    fun scan(
        link: Link,
        code: QrPayload,
        config: PairingConfig,
        identity: DeviceIdentity,
        membership: MembershipLog?,
        confirm: ConfirmCheck,
        show: ShowCheck,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): PairingResult {
        if (code.appId != config.appId) throw PairingException("That code is for a different app")
        if (code.isExpired(nowSeconds)) throw PairingException("This pairing code has expired. Ask for a new one.")
        val state = HandshakeState(HandshakePattern.XX_PSK3, initiator = true, prologue = prologue(code), localStatic = identity.noise, psk = code.psk)
        return finish(link, state, code, config, identity, membership, confirm, show, isHost = false)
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
    ): PairingResult {
        try {
            handshake(link, state)
        } catch (e: Exception) {
            link.close()
            throw PairingException("Couldn't connect securely. The code may be wrong or expired.")
        }
        val hh = state.handshakeHash!!
        val remoteStatic = state.remoteStatic!!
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
                    val checkText = CheckPhrase.from(hh, config.checkStyle)
                    if (iAmMember) {
                        addPeer(channel, membership, identity, peer, checkText, confirm)
                    } else {
                        joinGroup(channel, membership, identity, peer, checkText, show)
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
        if (membership.isMember(peer.noisePublic)) {
            channel.sendWire(Wire.Welcome(membership.entries.toList()))
            return membership
        }
        if (checkText != null && !confirm.confirm(checkText, peer)) {
            channel.sendWire(Wire.Reject("The check didn't match"))
            throw PairingException("Pairing cancelled: the check didn't match")
        }
        val updated = membership.add(identity, peer)
        channel.sendWire(Wire.Welcome(updated.entries.toList()))
        return updated
    }

    private fun joinGroup(
        channel: SecureChannel,
        membership: MembershipLog?,
        identity: DeviceIdentity,
        peer: DeviceInfo,
        checkText: String?,
        show: ShowCheck,
    ): MembershipLog {
        if (checkText != null) show.show(checkText, peer)
        return when (val reply = channel.receiveWire()) {
            is Wire.Welcome -> {
                val log = MembershipLog.of(reply.entries)
                if (membership != null && membership.groupId != log.groupId) throw PairingException("This device already belongs to a different group")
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
        try {
            handshake(link, state)
        } catch (e: Exception) {
            link.close()
            throw PairingException("Couldn't connect securely")
        }
        val remote = state.remoteStatic!!
        val peer = membership.memberByNoiseKey(remote)
        if (peer == null || constantTimeEquals(remote, identity.noise.publicKey)) {
            link.close()
            throw PairingException("Connection from a device that isn't in the group")
        }
        return SecureChannel(link, state.transport!!, state.handshakeHash!!, remote) to peer
    }
}
