package io.github.barksandbytes.leash.pairing

import io.github.barksandbytes.leash.crypto.Blake2s

enum class PairMode(val code: String) {
    /** The device showing the code is a member; the scanner joins. */
    INVITE("invite"),

    /** The device showing the code is new; the scanner (a member) adds it. */
    JOIN("join"),

    /** Both are members: sync now. */
    SYNC("sync"),
}

/**
 * What a pairing QR code carries. Text form:
 * `leash:1:<app>:<mode>:<ip,ip>:<port>:<noise key>:<signing key>:<token>:<expires>[:<onion>]`
 * Keys and token are URL-safe base64; expires is Unix seconds.
 * The token is a secret for its lifetime: show the code only while it is being scanned.
 */
class QrPayload(
    val appId: String,
    val mode: PairMode,
    val addresses: List<String>,
    val port: Int,
    val noisePublic: ByteArray,
    val signingPublic: ByteArray,
    val token: ByteArray,
    val expiresAtSeconds: Long,
    val onion: String? = null,
) {
    init {
        require(APP_ID.matches(appId)) { "App ID must be 1-64 of a-z, 0-9, '.', '-'" }
        require(addresses.size <= MAX_ADDRESSES && addresses.all { IPV4.matches(it) }) { "Up to $MAX_ADDRESSES IPv4 addresses" }
        require(port in 0..65535) { "Bad port" }
        require(noisePublic.size == 32 && signingPublic.size == 32) { "Keys must be 32 bytes" }
        require(token.size == TOKEN_BYTES) { "Token must be $TOKEN_BYTES bytes" }
        require(onion == null || ONION.matches(onion)) { "Bad onion address" }
        require(addresses.isNotEmpty() || onion != null) { "Need an address or an onion address" }
    }

    /** Noise pre-shared key derived from the token. */
    val psk: ByteArray get() = Blake2s.hash(PSK_PREFIX, token)

    fun isExpired(nowSeconds: Long): Boolean = nowSeconds >= expiresAtSeconds

    fun encode(): String = buildString {
        append("leash:1:").append(appId).append(':').append(mode.code).append(':')
        append(addresses.joinToString(",")).append(':').append(port).append(':')
        append(b64.encodeToString(noisePublic)).append(':').append(b64.encodeToString(signingPublic)).append(':')
        append(b64.encodeToString(token)).append(':').append(expiresAtSeconds)
        onion?.let { append(':').append(it) }
    }

    companion object {
        const val TOKEN_BYTES = 16
        const val MAX_ADDRESSES = 6
        private val APP_ID = Regex("^[a-z0-9.-]{1,64}$")
        private val IPV4 = Regex("^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$")
        private val ONION = Regex("^[a-z2-7]{56}$")
        private val B64 = Regex("^[A-Za-z0-9_-]+$")
        private val PSK_PREFIX = "leash/psk/v1".toByteArray()

        /** Parses scanned text. Throws [IllegalArgumentException] for anything malformed. */
        fun parse(text: String): QrPayload {
            require(text.length <= 512) { "QR text too long" }
            val p = text.trim().split(':')
            require(p.size in 10..11 && p[0] == "leash" && p[1] == "1") { "Not a Leash pairing code" }
            val mode = PairMode.entries.firstOrNull { it.code == p[3] } ?: throw IllegalArgumentException("Unknown mode")
            fun key(s: String, bytes: Int): ByteArray {
                require(B64.matches(s)) { "Bad key encoding" }
                return decodeB64Strict(s).also { require(it.size == bytes) { "Bad key length" } }
            }
            return QrPayload(
                appId = p[2],
                mode = mode,
                addresses = if (p[4].isEmpty()) emptyList() else p[4].split(','),
                port = p[5].toIntOrNull() ?: throw IllegalArgumentException("Bad port"),
                noisePublic = key(p[6], 32),
                signingPublic = key(p[7], 32),
                token = key(p[8], TOKEN_BYTES),
                expiresAtSeconds = p[9].toLongOrNull() ?: throw IllegalArgumentException("Bad expiry"),
                onion = p.getOrNull(10),
            )
        }
    }
}
