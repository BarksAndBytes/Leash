package io.github.barksandbytes.leash.crypto

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.digests.Blake2sDigest
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The only file in Leash that touches Bouncy Castle. Everything else goes through these functions,
 * so reviewers have one small surface to audit and the library stays swappable.
 * Uses the Bouncy Castle lightweight API directly, not the JCA provider, to avoid clashing with the
 * older copy built into Android.
 */
class KeyPair(val privateKey: ByteArray, val publicKey: ByteArray) {
    init {
        require(privateKey.size == 32 && publicKey.size == 32) { "Keys must be 32 bytes" }
    }

    override fun toString(): String = "KeyPair(public=${publicKey.toHex().take(16)}…)"
}

/** Thrown when an AEAD tag or a signature does not verify. Callers must treat the data as hostile. */
class AuthenticationException(message: String) : Exception(message)

object Rng {
    private val rng = SecureRandom()

    fun bytes(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }
}

object X25519 {
    const val KEY_BYTES = 32

    fun generate(): KeyPair = fromPrivate(Rng.bytes(KEY_BYTES))

    fun fromPrivate(privateKey: ByteArray): KeyPair {
        require(privateKey.size == KEY_BYTES) { "X25519 private key must be 32 bytes" }
        val priv = X25519PrivateKeyParameters(privateKey, 0)
        return KeyPair(privateKey.copyOf(), priv.generatePublicKey().encoded)
    }

    /** Diffie-Hellman. Rejects an all-zero result, which means the peer sent a low-order point. */
    fun dh(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
        require(privateKey.size == KEY_BYTES && publicKey.size == KEY_BYTES) { "X25519 keys must be 32 bytes" }
        val out = ByteArray(KEY_BYTES)
        try {
            X25519PrivateKeyParameters(privateKey, 0).generateSecret(X25519PublicKeyParameters(publicKey, 0), out, 0)
        } catch (e: IllegalStateException) {
            // Bouncy Castle refuses an all-zero shared secret itself.
            throw AuthenticationException("Invalid public key")
        }
        if (out.all { it == 0.toByte() }) throw AuthenticationException("Invalid public key")
        return out
    }
}

object Ed25519 {
    const val SIGNATURE_BYTES = 64

    fun generate(): KeyPair = fromPrivate(Rng.bytes(32))

    fun fromPrivate(privateKey: ByteArray): KeyPair {
        require(privateKey.size == 32) { "Ed25519 private key must be 32 bytes" }
        val priv = Ed25519PrivateKeyParameters(privateKey, 0)
        return KeyPair(privateKey.copyOf(), priv.generatePublicKey().encoded)
    }

    fun sign(privateKey: ByteArray, message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(privateKey, 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != SIGNATURE_BYTES) return false
        return try {
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        } catch (e: IllegalArgumentException) {
            false
        }
    }
}

/** ChaCha20-Poly1305 (RFC 8439) with Noise's nonce layout: 4 zero bytes then a 64-bit little-endian counter. */
object ChaChaPoly {
    const val TAG_BYTES = 16

    fun encrypt(key: ByteArray, nonce: Long, ad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key), TAG_BYTES * 8, noiseNonce(nonce), ad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val n = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, n)
        return out
    }

    fun decrypt(key: ByteArray, nonce: Long, ad: ByteArray, ciphertext: ByteArray): ByteArray {
        if (ciphertext.size < TAG_BYTES) throw AuthenticationException("Ciphertext too short")
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(key), TAG_BYTES * 8, noiseNonce(nonce), ad))
        val out = ByteArray(cipher.getOutputSize(ciphertext.size))
        return try {
            val n = cipher.processBytes(ciphertext, 0, ciphertext.size, out, 0)
            cipher.doFinal(out, n)
            out
        } catch (e: InvalidCipherTextException) {
            throw AuthenticationException("Decryption failed")
        }
    }

    /** RFC 8439 nonce taken as raw 12 bytes, for the known-answer test. */
    fun encryptRaw(key: ByteArray, nonce12: ByteArray, ad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key), TAG_BYTES * 8, nonce12, ad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val n = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, n)
        return out
    }

    private fun noiseNonce(n: Long): ByteArray {
        val out = ByteArray(12)
        for (i in 0 until 8) out[4 + i] = (n ushr (8 * i)).toByte()
        return out
    }
}

/** BLAKE2s-256, plus HMAC and the Noise HKDF built on it. */
object Blake2s {
    const val HASH_BYTES = 32
    private const val BLOCK_BYTES = 64

    fun hash(vararg parts: ByteArray): ByteArray {
        val d = Blake2sDigest(HASH_BYTES * 8)
        for (p in parts) d.update(p, 0, p.size)
        return ByteArray(HASH_BYTES).also { d.doFinal(it, 0) }
    }

    fun hmac(key: ByteArray, vararg data: ByteArray): ByteArray {
        val k = if (key.size > BLOCK_BYTES) hash(key) else key
        val padded = k.copyOf(BLOCK_BYTES)
        val ipad = ByteArray(BLOCK_BYTES) { (padded[it].toInt() xor 0x36).toByte() }
        val opad = ByteArray(BLOCK_BYTES) { (padded[it].toInt() xor 0x5c).toByte() }
        val inner = hash(ipad, *data)
        return hash(opad, inner)
    }

    /** Noise HKDF: returns [outputs] keys of 32 bytes (2 or 3). */
    fun hkdf(chainingKey: ByteArray, inputKeyMaterial: ByteArray, outputs: Int): List<ByteArray> {
        require(outputs in 2..3)
        val temp = hmac(chainingKey, inputKeyMaterial)
        try {
            val o1 = hmac(temp, byteArrayOf(1))
            val o2 = hmac(temp, o1, byteArrayOf(2))
            if (outputs == 2) return listOf(o1, o2)
            val o3 = hmac(temp, o2, byteArrayOf(3))
            return listOf(o1, o2, o3)
        } finally {
            temp.fill(0)
        }
    }
}

fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "Hex string must have an even length" }
    return ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

/** Overwrite secret material once it is no longer needed. Best effort on the JVM. */
fun ByteArray.wipe() = fill(0)
