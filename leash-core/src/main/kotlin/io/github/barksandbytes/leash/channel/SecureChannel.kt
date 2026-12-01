package io.github.barksandbytes.leash.channel

import io.github.barksandbytes.leash.crypto.AuthenticationException
import io.github.barksandbytes.leash.crypto.ChaChaPoly
import io.github.barksandbytes.leash.noise.HandshakeState
import io.github.barksandbytes.leash.noise.MAX_NOISE_MESSAGE
import io.github.barksandbytes.leash.noise.NoiseException
import io.github.barksandbytes.leash.noise.NoiseTransport
import java.io.Closeable
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/** A byte stream between two devices (a TCP socket, a Tor stream, or a pipe in tests). */
interface Link : Closeable {
    val input: InputStream
    val output: OutputStream
    /** Human-readable peer address for logs, never trusted for security. */
    val peerLabel: String
}

/** Frames are a 2-byte big-endian length followed by that many bytes, as most Noise transports use. */
internal object Frames {
    fun write(out: OutputStream, frame: ByteArray) {
        require(frame.size <= MAX_NOISE_MESSAGE) { "Frame too large" }
        out.write(frame.size ushr 8)
        out.write(frame.size and 0xff)
        out.write(frame)
        out.flush()
    }

    fun read(input: InputStream): ByteArray {
        val data = DataInputStream(input)
        val len = try {
            data.readUnsignedShort()
        } catch (e: EOFException) {
            throw ChannelClosedException()
        }
        val buf = ByteArray(len)
        data.readFully(buf)
        return buf
    }
}

class ChannelClosedException : IOException("Connection closed")

class ChannelException(message: String) : IOException(message)

/**
 * Runs a Noise handshake over [link]. [localPayload] gives this side's payload for each message index
 * it writes (0 and 2 for the initiator, 1 for the responder). Returns the peer's payloads by index.
 */
fun handshake(link: Link, state: HandshakeState, localPayload: (Int) -> ByteArray = { ByteArray(0) }): Map<Int, ByteArray> {
    val received = HashMap<Int, ByteArray>()
    var index = 0
    try {
        while (!state.isComplete) {
            val writes = (index % 2 == 0) == state.initiator
            if (writes) {
                Frames.write(link.output, state.writeMessage(localPayload(index)))
            } else {
                received[index] = state.readMessage(Frames.read(link.input))
            }
            index++
        }
    } catch (e: NoiseException) {
        throw ChannelException(e.message ?: "Handshake failed")
    }
    return received
}

/**
 * An established, encrypted session. Messages of any size up to [maxMessageBytes] are split into
 * frames; each frame carries one flag byte (1 = last frame of the message) inside the encryption.
 * Each direction rekeys every [REKEY_INTERVAL] frames; both sides count, so no signalling is needed.
 */
class SecureChannel(
    private val link: Link,
    transport: NoiseTransport,
    val handshakeHash: ByteArray,
    val remoteStatic: ByteArray,
    private val maxMessageBytes: Int = 16 * 1024 * 1024,
) : Closeable {
    private val send = transport.send
    private val receive = transport.receive
    private var sentFrames = 0L
    private var receivedFrames = 0L
    private val sendLock = Any()
    private val receiveLock = Any()

    @Volatile
    private var closed = false

    val peerLabel: String get() = link.peerLabel

    fun send(message: ByteArray) = synchronized(sendLock) {
        if (closed) throw ChannelClosedException()
        val chunk = MAX_NOISE_MESSAGE - ChaChaPoly.TAG_BYTES - 1
        var offset = 0
        do {
            val end = minOf(message.size, offset + chunk)
            val last = end == message.size
            val plain = ByteArray(1 + end - offset)
            plain[0] = if (last) 1 else 0
            System.arraycopy(message, offset, plain, 1, end - offset)
            val frame = try {
                send.encryptWithAd(ByteArray(0), plain)
            } catch (e: NoiseException) {
                throw ChannelClosedException()
            }
            Frames.write(link.output, frame)
            if (++sentFrames % REKEY_INTERVAL == 0L) send.rekey()
            offset = end
        } while (!last)
    }

    fun receive(): ByteArray = synchronized(receiveLock) {
        if (closed) throw ChannelClosedException()
        val out = java.io.ByteArrayOutputStream()
        while (true) {
            val plain = try {
                receive.decryptWithAd(ByteArray(0), Frames.read(link.input))
            } catch (e: AuthenticationException) {
                close()
                throw ChannelException("Frame failed authentication")
            } catch (e: NoiseException) {
                throw ChannelClosedException()
            }
            if (++receivedFrames % REKEY_INTERVAL == 0L) receive.rekey()
            if (plain.isEmpty() || plain[0] > 1) {
                close()
                throw ChannelException("Malformed frame")
            }
            if (out.size() + plain.size - 1 > maxMessageBytes) {
                close()
                throw ChannelException("Message too large")
            }
            out.write(plain, 1, plain.size - 1)
            if (plain[0] == 1.toByte()) return out.toByteArray()
        }
        @Suppress("UNREACHABLE_CODE")
        error("unreachable")
    }

    /**
     * Closes the connection first, then wipes each key while holding that direction's lock, so a send or
     * receive running on another thread can never use a half-wiped key.
     */
    override fun close() {
        closed = true
        runCatching { link.close() }
        synchronized(sendLock) { send.destroy() }
        synchronized(receiveLock) { receive.destroy() }
    }

    companion object {
        const val REKEY_INTERVAL = 10_000L
    }
}
