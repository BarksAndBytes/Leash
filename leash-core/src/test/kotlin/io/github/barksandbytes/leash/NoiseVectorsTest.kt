package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.crypto.X25519
import io.github.barksandbytes.leash.crypto.hexToBytes
import io.github.barksandbytes.leash.crypto.toHex
import io.github.barksandbytes.leash.noise.HandshakePattern
import io.github.barksandbytes.leash.noise.HandshakeState
import io.github.barksandbytes.leash.noise.NoiseException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Official cacophony vectors (copied from the snow repository, Apache-2.0/MIT). */
class NoiseVectorsTest {
    @Serializable
    private data class Message(val payload: String, val ciphertext: String)

    @Serializable
    private data class Vector(
        @SerialName("protocol_name") val protocolName: String,
        @SerialName("init_prologue") val initPrologue: String,
        @SerialName("init_psks") val initPsks: List<String> = emptyList(),
        @SerialName("init_static") val initStatic: String,
        @SerialName("init_ephemeral") val initEphemeral: String,
        @SerialName("resp_prologue") val respPrologue: String,
        @SerialName("resp_psks") val respPsks: List<String> = emptyList(),
        @SerialName("resp_static") val respStatic: String,
        @SerialName("resp_ephemeral") val respEphemeral: String,
        @SerialName("handshake_hash") val handshakeHash: String? = null,
        val messages: List<Message>,
    )

    @Serializable
    private data class VectorFile(val vectors: List<Vector>)

    private val vectors: List<Vector> by lazy {
        val text = javaClass.getResourceAsStream("/noise-vectors.json")!!.readBytes().decodeToString()
        Json { ignoreUnknownKeys = true }.decodeFromString(VectorFile.serializer(), text).vectors
    }

    private fun patternFor(name: String) = HandshakePattern.entries.single { it.protocolName == name }

    @Test
    fun allVectorsPass() {
        assertEquals(setOf(HandshakePattern.XX, HandshakePattern.XX_PSK3), vectors.map { patternFor(it.protocolName) }.toSet())
        vectors.forEach(::run)
    }

    private fun run(v: Vector) {
        val pattern = patternFor(v.protocolName)
        val init = HandshakeState(
            pattern, initiator = true, prologue = v.initPrologue.hexToBytes(),
            localStatic = X25519.fromPrivate(v.initStatic.hexToBytes()),
            psk = v.initPsks.firstOrNull()?.hexToBytes(),
            fixedEphemeral = X25519.fromPrivate(v.initEphemeral.hexToBytes()),
        )
        val resp = HandshakeState(
            pattern, initiator = false, prologue = v.respPrologue.hexToBytes(),
            localStatic = X25519.fromPrivate(v.respStatic.hexToBytes()),
            psk = v.respPsks.firstOrNull()?.hexToBytes(),
            fixedEphemeral = X25519.fromPrivate(v.respEphemeral.hexToBytes()),
        )
        v.messages.forEachIndexed { i, m ->
            val payload = m.payload.hexToBytes()
            val fromInitiator = i % 2 == 0
            if (!init.isComplete) {
                val (sender, receiver) = if (fromInitiator) init to resp else resp to init
                val ct = sender.writeMessage(payload)
                assertEquals(m.ciphertext, ct.toHex(), "${v.protocolName} handshake message $i")
                assertContentEquals(payload, receiver.readMessage(ct))
            } else {
                val sender = if (fromInitiator) init.transport!!.send else resp.transport!!.send
                val receiver = if (fromInitiator) resp.transport!!.receive else init.transport!!.receive
                val ct = sender.encryptWithAd(ByteArray(0), payload)
                assertEquals(m.ciphertext, ct.toHex(), "${v.protocolName} transport message $i")
                assertContentEquals(payload, receiver.decryptWithAd(ByteArray(0), ct))
            }
        }
        assertTrue(init.isComplete && resp.isComplete)
        v.handshakeHash?.let { assertEquals(it, init.handshakeHash!!.toHex(), "${v.protocolName} handshake hash") }
        assertContentEquals(init.handshakeHash, resp.handshakeHash)
    }

    @Test
    fun wrongPskFailsHandshake() {
        val a = HandshakeState(HandshakePattern.XX_PSK3, true, byteArrayOf(), X25519.generate(), psk = ByteArray(32) { 1 })
        val b = HandshakeState(HandshakePattern.XX_PSK3, false, byteArrayOf(), X25519.generate(), psk = ByteArray(32) { 2 })
        // psk3 mixes the key in at the third message, so that is where the mismatch is caught.
        b.readMessage(a.writeMessage())
        a.readMessage(b.writeMessage())
        assertFailsWith<NoiseException> { b.readMessage(a.writeMessage()) }
    }

    @Test
    fun differentProloguesFail() {
        val a = HandshakeState(HandshakePattern.XX, true, "app-a".toByteArray(), X25519.generate())
        val b = HandshakeState(HandshakePattern.XX, false, "app-b".toByteArray(), X25519.generate())
        b.readMessage(a.writeMessage())
        assertFailsWith<NoiseException> { a.readMessage(b.writeMessage()) }
    }

    @Test
    fun tamperedMessageFails() {
        val a = HandshakeState(HandshakePattern.XX, true, byteArrayOf(), X25519.generate())
        val b = HandshakeState(HandshakePattern.XX, false, byteArrayOf(), X25519.generate())
        b.readMessage(a.writeMessage())
        val m2 = b.writeMessage()
        m2[40] = (m2[40].toInt() xor 1).toByte()
        assertFailsWith<NoiseException> { a.readMessage(m2) }
    }
}
