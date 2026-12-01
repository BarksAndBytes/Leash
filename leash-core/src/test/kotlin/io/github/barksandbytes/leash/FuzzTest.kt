package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.channel.Frames
import io.github.barksandbytes.leash.channel.Link
import io.github.barksandbytes.leash.channel.SecureChannel
import io.github.barksandbytes.leash.crypto.X25519
import io.github.barksandbytes.leash.membership.MembershipException
import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.noise.HandshakePattern
import io.github.barksandbytes.leash.noise.HandshakeState
import io.github.barksandbytes.leash.noise.NoiseException
import io.github.barksandbytes.leash.noise.NoiseTransport
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.PairMode
import io.github.barksandbytes.leash.pairing.Pairing
import io.github.barksandbytes.leash.pairing.PairingConfig
import io.github.barksandbytes.leash.pairing.QrPayload
import io.github.barksandbytes.leash.pairing.Wire
import io.github.barksandbytes.leash.pairing.wireJson
import io.github.barksandbytes.leash.pairing.decodeWire
import io.github.barksandbytes.leash.pairing.PairingException
import io.github.barksandbytes.leash.sync.SyncEngine
import io.github.barksandbytes.leash.sync.SyncException
import io.github.barksandbytes.leash.sync.Change
import io.github.barksandbytes.leash.sync.Hlc
import io.github.barksandbytes.leash.sync.SyncWire
import kotlinx.serialization.json.Json
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.fail

/** Phase 5: every parser that reads bytes from another device, fed mutated input. */
class FuzzTest {
    private val a = DeviceIdentity.generate("A")
    private val b = DeviceIdentity.generate("B")

    private class BytesLink(bytes: ByteArray) : Link {
        override val input: InputStream = ByteArrayInputStream(bytes)
        val written = ByteArrayOutputStream()
        override val output: OutputStream = written
        override val peerLabel = "bytes"
        override fun close() {}
    }

    @Test
    fun qrPayload() {
        val seeds = PairMode.entries.map { mode ->
            Pairing.newCode(PairingConfig("fuzz.app"), a, mode, listOf("192.168.1.2", "10.0.0.3"), 4545, onion = if (mode == PairMode.SYNC) "b".repeat(56) else null)
                .encode().toByteArray()
        }
        Fuzz.run("qr", seeds, 20_000, setOf(IllegalArgumentException::class)) { input ->
            val parsed = QrPayload.parse(input.decodeToString())
            // Anything accepted must survive a round trip unchanged.
            assertEquals(parsed.encode(), QrPayload.parse(parsed.encode()).encode())
        }
    }

    @Test
    fun membershipJson() {
        val log = MembershipLog.found(a).addDevice(a, b, 5).rename(b, b.info, "Bee", 6)
        val other = MembershipLog.found(b)
        val seeds = listOf(log.toJson().toByteArray(), other.toJson().toByteArray())
        val known = log.entries + other.entries
        Fuzz.run("membership", seeds, 5_000, setOf(MembershipException::class)) { input ->
            val parsed = MembershipLog.fromJson(input.decodeToString())
            // A mutation that still parses must not have changed any signed field.
            parsed.entries.forEach { e -> if (e !in known) fail("Accepted a modified entry: $e") }
        }
    }

    @Test
    fun pairingWireMessages() {
        val seeds = listOf<Wire>(
            Wire.Hello("PC", "AAAA", "abcd", "BBBB"),
            Wire.Welcome(MembershipLog.found(a).entries.toList()),
            Wire.Reject("no"),
        ).map { wireJson.encodeToString(Wire.serializer(), it).toByteArray() }
        Fuzz.run("wire", seeds, 20_000, setOf(PairingException::class)) { input ->
            decodeWire(input.decodeToString())
        }
    }

    @Test
    fun syncWireMessages() {
        val json = Json { ignoreUnknownKeys = false }
        val change = Change("note", "1", "{\"t\":\"x\"}", Hlc(1, 2, "n"), "n", "sig")
        val seeds = listOf<SyncWire>(
            SyncWire.Summary(mapOf("n" to Hlc(1, 2, "n"))),
            SyncWire.Batch(listOf(change, change.copy(body = null)), last = true),
            SyncWire.Members(MembershipLog.found(a).entries.toList()),
        ).map { json.encodeToString(SyncWire.serializer(), it).toByteArray() }
        Fuzz.run("syncwire", seeds, 20_000, setOf(SyncException::class)) { input ->
            SyncEngine.decodeSyncWire(input.decodeToString())
        }
    }

    private val keys = List(4) { ByteArray(32) { i -> (it * 37 + i).toByte() } }

    private fun states(): Pair<HandshakeState, HandshakeState> {
        val p = "fuzz".toByteArray()
        val i = HandshakeState(HandshakePattern.XX, true, p, X25519.fromPrivate(keys[0]), fixedEphemeral = X25519.fromPrivate(keys[1]))
        val r = HandshakeState(HandshakePattern.XX, false, p, X25519.fromPrivate(keys[2]), fixedEphemeral = X25519.fromPrivate(keys[3]))
        return i to r
    }

    private fun session(): Pair<NoiseTransport, NoiseTransport> {
        val (i, r) = states()
        r.readMessage(i.writeMessage())
        i.readMessage(r.writeMessage())
        r.readMessage(i.writeMessage())
        return i.transport!! to r.transport!!
    }

    @Test
    fun handshakeMessagesCannotBeAltered() {
        val (i0, r0) = states()
        r0.readMessage(i0.writeMessage())
        val msg2 = r0.writeMessage("payload".toByteArray())
        Fuzz.run("handshake", listOf(msg2), 3_000, setOf(NoiseException::class)) { input ->
            val (i, _) = states()
            i.writeMessage()
            val payload = i.readMessage(input)
            // Only the untouched message may pass authentication.
            assertContentEquals(msg2, input)
            assertContentEquals("payload".toByteArray(), payload)
        }
    }

    @Test
    fun encryptedFramesCannotBeAltered() {
        val (send, _) = session()
        val out = BytesLink(ByteArray(0))
        val sender = SecureChannel(out, send, ByteArray(32), ByteArray(32))
        val small = "hello".toByteArray()
        val big = ByteArray(70_000) { (it % 7).toByte() }
        sender.send(small)
        sender.send(big)
        val stream = out.written.toByteArray()
        Fuzz.run("frames", listOf(stream), 2_000, setOf(IOException::class)) { input ->
            val (_, recv) = session()
            val receiver = SecureChannel(BytesLink(input), recv, ByteArray(32), ByteArray(32))
            assertContentEquals(small, receiver.receive())
            assertContentEquals(big, receiver.receive())
        }
    }

    @Test
    fun rawFrameReader() {
        val seeds = listOf(byteArrayOf(0, 3, 1, 2, 3), byteArrayOf(0, 0), byteArrayOf(-1, -1))
        Fuzz.run("rawframes", seeds, 20_000, setOf(IOException::class)) { input ->
            val s = ByteArrayInputStream(input)
            repeat(4) { Frames.read(s) }
        }
    }
}
