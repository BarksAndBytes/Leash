package io.github.barksandbytes.leash.pairing

import io.github.barksandbytes.leash.crypto.Blake2s
import io.github.barksandbytes.leash.crypto.Ed25519
import io.github.barksandbytes.leash.crypto.KeyPair
import io.github.barksandbytes.leash.crypto.X25519
import io.github.barksandbytes.leash.crypto.toHex
import java.util.Base64

/** This device's long-term keys for one app. Store the private halves with the platform's key protection. */
class DeviceIdentity(
    /** X25519 static key for the Noise handshake. */
    val noise: KeyPair,
    /** Ed25519 key for signing membership entries and binding sessions. */
    val signing: KeyPair,
    val name: String,
) {
    val info: DeviceInfo get() = DeviceInfo(noise.publicKey, signing.publicKey, name)

    companion object {
        fun generate(name: String): DeviceIdentity = DeviceIdentity(X25519.generate(), Ed25519.generate(), name)
    }
}

/** The public half of a device, as other devices see it. */
class DeviceInfo(val noisePublic: ByteArray, val signingPublic: ByteArray, val name: String) {
    init {
        require(noisePublic.size == 32 && signingPublic.size == 32) { "Public keys must be 32 bytes" }
        require(name.length in 1..MAX_NAME) { "Device name must be 1-$MAX_NAME characters" }
        // Names come from other devices and are shown when confirming a pairing: no control or
        // direction-changing characters that could disguise what the user reads.
        require(name.none { Character.isISOControl(it) || Character.getType(it) == Character.FORMAT.toInt() }) {
            "Device name has characters that can't be shown safely"
        }
    }

    /** Stable short ID derived from both public keys. */
    val id: String get() = Blake2s.hash(ID_PREFIX, noisePublic, signingPublic).copyOf(16).toHex()

    override fun equals(other: Any?): Boolean =
        other is DeviceInfo && noisePublic.contentEquals(other.noisePublic) && signingPublic.contentEquals(other.signingPublic)

    override fun hashCode(): Int = id.hashCode()

    override fun toString(): String = "DeviceInfo($name, $id)"

    companion object {
        const val MAX_NAME = 64
        private val ID_PREFIX = "leash/device-id/v1".toByteArray()
    }
}

internal val b64: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
internal val b64d: Base64.Decoder = Base64.getUrlDecoder()

/**
 * Decodes URL-safe base64 and insists on the canonical encoding (no padding, no stray low bits),
 * so the same bytes can't be written two ways. Throws [IllegalArgumentException] otherwise.
 */
fun decodeB64Strict(s: String): ByteArray {
    val bytes = b64d.decode(s)
    require(b64.encodeToString(bytes) == s) { "Non-canonical base64" }
    return bytes
}
