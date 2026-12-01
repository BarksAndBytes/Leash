package io.github.barksandbytes.leash.noise

import io.github.barksandbytes.leash.crypto.AuthenticationException
import io.github.barksandbytes.leash.crypto.Blake2s
import io.github.barksandbytes.leash.crypto.ChaChaPoly
import io.github.barksandbytes.leash.crypto.KeyPair
import io.github.barksandbytes.leash.crypto.X25519
import io.github.barksandbytes.leash.crypto.wipe

/**
 * Noise Protocol Framework (revision 34), only what Leash needs:
 * patterns XX and XXpsk3 with 25519, ChaChaPoly and BLAKE2s.
 * Checked against the cacophony test vectors (see NoiseVectorsTest).
 */
enum class HandshakePattern(val protocolName: String, internal val usesPsk: Boolean, internal val messages: List<List<Token>>) {
    XX(
        "Noise_XX_25519_ChaChaPoly_BLAKE2s",
        usesPsk = false,
        messages = listOf(listOf(Token.E), listOf(Token.E, Token.EE, Token.S, Token.ES), listOf(Token.S, Token.SE)),
    ),
    XX_PSK3(
        "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s",
        usesPsk = true,
        messages = listOf(listOf(Token.E), listOf(Token.E, Token.EE, Token.S, Token.ES), listOf(Token.S, Token.SE, Token.PSK)),
    ),
}

internal enum class Token { E, S, EE, ES, SE, PSK }

class NoiseException(message: String) : Exception(message)

const val MAX_NOISE_MESSAGE = 65_535
private const val DH_LEN = 32
private const val HASH_LEN = Blake2s.HASH_BYTES

class CipherState internal constructor(private var key: ByteArray? = null, private val requireKey: Boolean = false) {
    private var nonce: Long = 0

    val hasKey: Boolean get() = key != null

    internal fun initializeKey(k: ByteArray?) {
        key?.wipe()
        key = k
        nonce = 0
    }

    fun encryptWithAd(ad: ByteArray, plaintext: ByteArray): ByteArray {
        val k = key ?: if (requireKey) throw NoiseException("Session closed") else return plaintext
        if (nonce == -1L) throw NoiseException("Nonce exhausted")
        val out = ChaChaPoly.encrypt(k, nonce, ad, plaintext)
        nonce++
        return out
    }

    fun decryptWithAd(ad: ByteArray, ciphertext: ByteArray): ByteArray {
        val k = key ?: if (requireKey) throw NoiseException("Session closed") else return ciphertext
        if (nonce == -1L) throw NoiseException("Nonce exhausted")
        val out = ChaChaPoly.decrypt(k, nonce, ad, ciphertext)
        nonce++
        return out
    }

    /** Noise REKEY: new key = first 32 bytes of ENCRYPT(k, 2^64-1, empty, zeros). */
    fun rekey() {
        val k = key ?: return
        val next = ChaChaPoly.encrypt(k, -1L, ByteArray(0), ByteArray(32)).copyOf(32)
        k.wipe()
        key = next
    }

    fun destroy() {
        key?.wipe()
        key = null
    }
}

internal class SymmetricState(protocolName: String) {
    private var ck: ByteArray
    var h: ByteArray
        private set
    val cipher = CipherState()

    init {
        val name = protocolName.toByteArray(Charsets.US_ASCII)
        h = if (name.size <= HASH_LEN) name.copyOf(HASH_LEN) else Blake2s.hash(name)
        ck = h.copyOf()
    }

    fun mixKey(ikm: ByteArray) {
        val (newCk, tempK) = Blake2s.hkdf(ck, ikm, 2)
        ck.wipe()
        ck = newCk
        cipher.initializeKey(tempK)
    }

    fun mixHash(data: ByteArray) {
        h = Blake2s.hash(h, data)
    }

    fun mixKeyAndHash(ikm: ByteArray) {
        val (newCk, tempH, tempK) = Blake2s.hkdf(ck, ikm, 3)
        ck.wipe()
        ck = newCk
        mixHash(tempH)
        cipher.initializeKey(tempK)
    }

    fun encryptAndHash(plaintext: ByteArray): ByteArray {
        val c = cipher.encryptWithAd(h, plaintext)
        mixHash(c)
        return c
    }

    fun decryptAndHash(ciphertext: ByteArray): ByteArray {
        val p = cipher.decryptWithAd(h, ciphertext)
        mixHash(ciphertext)
        return p
    }

    fun split(): Pair<CipherState, CipherState> {
        val (k1, k2) = Blake2s.hkdf(ck, ByteArray(0), 2)
        ck.wipe()
        cipher.destroy()
        return CipherState(k1, requireKey = true) to CipherState(k2, requireKey = true)
    }
}

/** The two directions of an established session. */
class NoiseTransport internal constructor(val send: CipherState, val receive: CipherState)

/**
 * One side of a handshake. Call [writeMessage] and [readMessage] in turn (the initiator writes first)
 * until [isComplete]; then take [transport], [handshakeHash] and [remoteStatic].
 */
class HandshakeState(
    val pattern: HandshakePattern,
    val initiator: Boolean,
    prologue: ByteArray,
    private val localStatic: KeyPair,
    psk: ByteArray? = null,
    /** Only for test vectors: a fixed ephemeral key instead of a fresh random one. */
    internal val fixedEphemeral: KeyPair? = null,
) {
    private val ss = SymmetricState(pattern.protocolName)
    private val psk: ByteArray? = psk?.copyOf()
    private var localEphemeral: KeyPair? = null
    private var remoteEphemeral: ByteArray? = null
    private var messageIndex = 0
    private var failed = false

    var remoteStatic: ByteArray? = null
        private set

    var transport: NoiseTransport? = null
        private set

    var handshakeHash: ByteArray? = null
        private set

    private val transcript = HashMap<Int, ByteArray>()

    /**
     * The handshake hash right after message [index] (0-based). Pairing derives its check phrase from the
     * hash after message 1, which the initiator can no longer influence once it has sent message 0.
     */
    fun transcriptHash(index: Int): ByteArray? = transcript[index]?.copyOf()

    val isComplete: Boolean get() = transport != null

    init {
        if (pattern.usesPsk) {
            require(psk != null && psk.size == 32) { "${pattern.name} needs a 32-byte pre-shared key" }
        } else {
            require(psk == null) { "${pattern.name} takes no pre-shared key" }
        }
        ss.mixHash(prologue)
    }

    private val myTurnToWrite: Boolean get() = (messageIndex % 2 == 0) == initiator

    fun writeMessage(payload: ByteArray = ByteArray(0)): ByteArray {
        check(!failed) { "Handshake already failed" }
        check(!isComplete) { "Handshake already complete" }
        check(myTurnToWrite) { "Not this side's turn to write" }
        try {
            return writeInner(payload)
        } catch (e: Exception) {
            fail()
            throw if (e is NoiseException) e else NoiseException("Handshake failed: ${e.message}")
        }
    }

    private fun fail() {
        failed = true
        localEphemeral?.privateKey?.wipe()
        psk?.wipe()
    }

    private fun writeInner(payload: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for (token in pattern.messages[messageIndex]) {
            when (token) {
                Token.E -> {
                    val e = fixedEphemeral ?: X25519.generate()
                    localEphemeral = e
                    out.write(e.publicKey)
                    ss.mixHash(e.publicKey)
                    if (pattern.usesPsk) ss.mixKey(e.publicKey)
                }
                Token.S -> out.write(ss.encryptAndHash(localStatic.publicKey))
                else -> dhToken(token)
            }
        }
        out.write(ss.encryptAndHash(payload))
        val msg = out.toByteArray()
        if (msg.size > MAX_NOISE_MESSAGE) throw NoiseException("Handshake message too large")
        advance()
        return msg
    }

    fun readMessage(message: ByteArray): ByteArray {
        check(!failed) { "Handshake already failed" }
        check(!isComplete) { "Handshake already complete" }
        check(!myTurnToWrite) { "Not this side's turn to read" }
        try {
            if (message.size > MAX_NOISE_MESSAGE) throw NoiseException("Handshake message too large")
            var pos = 0
            fun take(n: Int): ByteArray {
                if (pos + n > message.size) throw NoiseException("Handshake message too short")
                return message.copyOfRange(pos, pos + n).also { pos += n }
            }
            for (token in pattern.messages[messageIndex]) {
                when (token) {
                    Token.E -> {
                        if (remoteEphemeral != null) throw NoiseException("Duplicate ephemeral key")
                        val re = take(DH_LEN)
                        remoteEphemeral = re
                        ss.mixHash(re)
                        if (pattern.usesPsk) ss.mixKey(re)
                    }
                    Token.S -> {
                        if (remoteStatic != null) throw NoiseException("Duplicate static key")
                        val len = if (ss.cipher.hasKey) DH_LEN + ChaChaPoly.TAG_BYTES else DH_LEN
                        remoteStatic = ss.decryptAndHash(take(len))
                    }
                    else -> dhToken(token)
                }
            }
            val payload = ss.decryptAndHash(message.copyOfRange(pos, message.size))
            advance()
            return payload
        } catch (e: AuthenticationException) {
            fail()
            throw NoiseException("Handshake authentication failed")
        } catch (e: NoiseException) {
            fail()
            throw e
        }
    }

    private fun dhToken(token: Token) {
        when (token) {
            Token.EE -> ss.mixKey(X25519.dh(requireNotNull(localEphemeral).privateKey, requireNotNull(remoteEphemeral)))
            Token.ES -> ss.mixKey(
                if (initiator) X25519.dh(requireNotNull(localEphemeral).privateKey, requireNotNull(remoteStatic))
                else X25519.dh(localStatic.privateKey, requireNotNull(remoteEphemeral)),
            )
            Token.SE -> ss.mixKey(
                if (initiator) X25519.dh(localStatic.privateKey, requireNotNull(remoteEphemeral))
                else X25519.dh(requireNotNull(localEphemeral).privateKey, requireNotNull(remoteStatic)),
            )
            Token.PSK -> ss.mixKeyAndHash(requireNotNull(psk))
            else -> error("Not a DH token: $token")
        }
    }

    private fun advance() {
        transcript[messageIndex] = ss.h.copyOf()
        messageIndex++
        if (messageIndex == pattern.messages.size) {
            handshakeHash = ss.h.copyOf()
            val (c1, c2) = ss.split()
            transport = if (initiator) NoiseTransport(c1, c2) else NoiseTransport(c2, c1)
            localEphemeral?.privateKey?.wipe()
            psk?.wipe()
        }
    }
}
