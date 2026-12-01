package io.github.barksandbytes.leash.crypto

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Known-answer tests from the RFCs. Values double-checked against Python's `cryptography` package. */
class CryptoTest {
    @Test
    fun x25519Rfc7748() {
        val alice = X25519.fromPrivate("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexToBytes())
        val bob = X25519.fromPrivate("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb".hexToBytes())
        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", alice.publicKey.toHex())
        assertEquals("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bob.publicKey.toHex())
        val shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        assertEquals(shared, X25519.dh(alice.privateKey, bob.publicKey).toHex())
        assertEquals(shared, X25519.dh(bob.privateKey, alice.publicKey).toHex())
    }

    @Test
    fun x25519RejectsLowOrderPoint() {
        val me = X25519.generate()
        assertFailsWith<AuthenticationException> { X25519.dh(me.privateKey, ByteArray(32)) }
    }

    @Test
    fun ed25519Rfc8032Test1() {
        val key = Ed25519.fromPrivate("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".hexToBytes())
        assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", key.publicKey.toHex())
        val sig = Ed25519.sign(key.privateKey, ByteArray(0))
        assertEquals(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            sig.toHex(),
        )
        assertTrue(Ed25519.verify(key.publicKey, ByteArray(0), sig))
        assertFalse(Ed25519.verify(key.publicKey, byteArrayOf(1), sig))
        sig[0] = (sig[0].toInt() xor 1).toByte()
        assertFalse(Ed25519.verify(key.publicKey, ByteArray(0), sig))
    }

    @Test
    fun chachaPolyRfc8439Section282() {
        val key = ByteArray(32) { (0x80 + it).toByte() }
        val nonce = "070000004041424344454647".hexToBytes()
        val ad = "50515253c0c1c2c3c4c5c6c7".hexToBytes()
        val plaintext = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
            .toByteArray(Charsets.US_ASCII)
        val expected = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116" +
            "1ae10b594f09e26a7e902ecbd0600691"
        assertEquals(expected, ChaChaPoly.encryptRaw(key, nonce, ad, plaintext).toHex())
    }

    @Test
    fun chachaPolyRoundTripAndTamper() {
        val key = Rng.bytes(32)
        val ct = ChaChaPoly.encrypt(key, 7, byteArrayOf(1, 2), "hello".toByteArray())
        assertContentEquals("hello".toByteArray(), ChaChaPoly.decrypt(key, 7, byteArrayOf(1, 2), ct))
        assertFailsWith<AuthenticationException> { ChaChaPoly.decrypt(key, 8, byteArrayOf(1, 2), ct) }
        assertFailsWith<AuthenticationException> { ChaChaPoly.decrypt(key, 7, byteArrayOf(1, 3), ct) }
        ct[0] = (ct[0].toInt() xor 1).toByte()
        assertFailsWith<AuthenticationException> { ChaChaPoly.decrypt(key, 7, byteArrayOf(1, 2), ct) }
    }

    @Test
    fun blake2sRfc7693Abc() {
        assertEquals("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", Blake2s.hash("abc".toByteArray()).toHex())
    }

    @Test
    fun hmacBlake2s() {
        assertEquals(
            "f93215bb90d4af4c3061cd932fb169fb8bb8a91d0b4022baea1271e1323cd9a0",
            Blake2s.hmac("key".toByteArray(), "The quick brown fox jumps over the lazy dog".toByteArray()).toHex(),
        )
    }
}
