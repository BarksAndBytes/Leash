package io.github.barksandbytes.leash.tor

import io.github.barksandbytes.leash.channel.Link
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * Runs a Tor binary as a child process and controls it. The binary comes from the app:
 * - Android: `libtor.so` from Guardian Project's `info.guardianproject:tor-android` (BSD-3), found in
 *   `applicationInfo.nativeLibraryDir` (needs `useLegacyPackaging = true` so it is extracted).
 * - Raspberry Pi / Linux: the distribution's `tor` package (`/usr/bin/tor`).
 * - Windows: `tor.exe` from the Tor Expert Bundle or a vetted binary artifact.
 * Leash never downloads Tor itself.
 */
class TorProcess private constructor(
    private val process: Process,
    val controller: TorController,
    val socksPort: Int,
) : Closeable {

    val isAlive: Boolean get() = process.isAlive

    /** Waits until Tor has built enough circuits to use the network. */
    fun awaitBootstrap(timeoutMs: Long = 120_000) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            if (!process.isAlive) throw TorException("Tor stopped while starting")
            val phase = controller.getInfo("status/bootstrap-phase")
            if (Regex("PROGRESS=100\\b").containsMatchIn(phase)) return
            if (System.currentTimeMillis() > deadline) throw TorException("Tor couldn't connect to the network in time ($phase)")
            Thread.sleep(500)
        }
    }

    override fun close() {
        controller.shutdown()
        runCatching { controller.close() }
        if (!process.waitFor(5, java.util.concurrent.TimeUnit.SECONDS)) process.destroyForcibly()
    }

    companion object {
        /**
         * Starts [binary] with its own [dataDir] (kept between runs so Tor starts faster). Ports are chosen
         * by Tor and bound to 127.0.0.1 only; the control port uses cookie authentication.
         */
        fun start(binary: File, dataDir: File, startTimeoutMs: Long = 30_000): TorProcess {
            require(binary.isFile) { "Tor binary not found: $binary" }
            OwnerOnly.directory(dataDir)
            val portFile = File(dataDir, "control-port.txt").apply { delete() }
            val cookieFile = File(dataDir, "control-auth-cookie")
            val torrc = File(dataDir, "torrc").apply { writeText("") }
            val cmd = listOf(
                binary.absolutePath,
                "-f", torrc.absolutePath,
                "--ignore-missing-torrc",
                "--DataDirectory", dataDir.absolutePath,
                "--ControlPort", "127.0.0.1:auto",
                "--ControlPortWriteToFile", portFile.absolutePath,
                "--CookieAuthentication", "1",
                "--CookieAuthFile", cookieFile.absolutePath,
                "--SocksPort", "127.0.0.1:auto",
                "--ClientOnly", "1",
                "--AvoidDiskWrites", "1",
                "--Log", "notice stdout",
            )
            val process = ProcessBuilder(cmd).redirectErrorStream(true).start()
            // Drain Tor's log so it never blocks on a full pipe; keep the tail for error messages.
            val tail = ArrayDeque<String>()
            Thread({ drainLog(process.inputStream, tail) }, "leash-tor-log").apply { isDaemon = true }.start()

            try {
                val deadline = System.currentTimeMillis() + startTimeoutMs
                var port: Int? = null
                while (port == null) {
                    if (!process.isAlive) throw TorException("Tor exited: " + synchronized(tail) { tail.joinToString(" | ") })
                    if (System.currentTimeMillis() > deadline) throw TorException("Tor didn't start in time")
                    port = portFile.takeIf { it.isFile }?.readText()?.let { parseControlPortFile(it) }
                    if (port == null) Thread.sleep(100)
                }
                val controller = TorController.connect(port)
                controller.authenticate(cookieFile.readBytes())
                controller.takeOwnership()
                val socks = parseListener(controller.getInfo("net/listeners/socks"))
                return TorProcess(process, controller, socks)
            } catch (e: Exception) {
                process.destroyForcibly()
                throw if (e is TorException) e else TorException("Couldn't start Tor: ${e.message}")
            }
        }

        /**
         * Reads Tor's log until it ends, keeping the last [keep] lines in [tail].
         * Stopping Tor closes the stream mid-read; on Android that throws
         * (InterruptedIOException) instead of ending quietly, and an uncaught
         * exception on this thread would close the whole app. It just ends the log.
         */
        internal fun drainLog(input: InputStream, tail: ArrayDeque<String>, keep: Int = 20) {
            try {
                input.bufferedReader().forEachLine { line ->
                    synchronized(tail) {
                        tail.addLast(line)
                        if (tail.size > keep) tail.removeFirst()
                    }
                }
            } catch (e: IOException) {
                // Tor stopped; nothing more to read.
            }
        }

        /** `PORT=127.0.0.1:9051` → 9051. Only loopback is accepted. */
        fun parseControlPortFile(text: String): Int? {
            val m = Regex("^PORT=127\\.0\\.0\\.1:(\\d{1,5})\\s*$", RegexOption.MULTILINE).find(text) ?: return null
            return m.groupValues[1].toInt().takeIf { it in 1..65535 }
        }

        /** `"127.0.0.1:9050"` → 9050. */
        fun parseListener(value: String): Int {
            val m = Regex("^\"?127\\.0\\.0\\.1:(\\d{1,5})\"?").find(value.trim()) ?: throw TorException("Tor has no local SOCKS port")
            return m.groupValues[1].toInt()
        }
    }
}

/** A published onion service. Save [privateKey] with the device's other secrets to keep the same address. */
class OnionService(val address: String, val privateKey: String, val localPort: Int)

/**
 * Leash's Tor transport: one onion service per app that forwards to a loopback listener,
 * and outgoing connections to other devices' onion addresses through Tor's SOCKS port.
 */
class TorTransport(private val tor: TorProcess) {
    /**
     * Publishes this device's onion service. Pass the [savedKey] from an earlier run to keep the same
     * address; with null, Tor makes a new key. Returns the listener and the service details to save.
     */
    fun listen(savedKey: String? = null): Pair<TorListener, OnionService> {
        val server = ServerSocket()
        server.bind(InetSocketAddress(TOR_LOOPBACK, 0))
        try {
            val key = savedKey ?: "NEW:ED25519-V3"
            require(savedKey == null || KEY.matches(savedKey)) { "Saved onion key has the wrong format" }
            val reply = tor.controller.command("ADD_ONION $key Port=$ONION_PORT,127.0.0.1:${server.localPort}")
            if (!reply.ok) throw TorException("Tor couldn't publish the onion service: ${reply.lines.joinToString(" ")}")
            val v = reply.values()
            val id = v["ServiceID"] ?: throw TorException("Tor didn't return the onion address")
            if (!ONION.matches(id)) throw TorException("Unexpected onion address from Tor")
            val privateKey = savedKey ?: v["PrivateKey"] ?: throw TorException("Tor didn't return the onion key")
            return TorListener(server) to OnionService(id, privateKey, server.localPort)
        } catch (e: Exception) {
            server.close()
            throw e
        }
    }

    fun unpublish(service: OnionService) {
        runCatching { tor.controller.command("DEL_ONION ${service.address}") }
    }

    /** Connects to another device's onion service. The first connection can take 10-60 seconds. */
    fun connect(onion: String, timeoutMs: Int = 120_000): Link {
        require(ONION.matches(onion)) { "Bad onion address" }
        val socket = Socks5.connect(tor.socksPort, "$onion.onion", ONION_PORT, timeoutMs)
        return TorLink(socket, "$onion.onion")
    }

    companion object {
        /** Virtual port every Leash onion service listens on. */
        const val ONION_PORT = 4545
        private val ONION = Regex("^[a-z2-7]{56}$")
        private val KEY = Regex("^ED25519-V3:[A-Za-z0-9+/]{86}==$")
    }
}

/** Accepts connections Tor forwards from the onion service. They arrive on loopback; Noise authenticates them. */
class TorListener internal constructor(private val server: ServerSocket) : Closeable {
    fun accept(timeoutMs: Int = 0): Link? {
        server.soTimeout = timeoutMs
        while (true) {
            val s = try {
                server.accept()
            } catch (e: SocketTimeoutException) {
                return null
            }
            if (s.inetAddress.isLoopbackAddress) return TorLink(s, "onion client")
            s.close()
        }
    }

    override fun close() = server.close()
}

internal class TorLink(private val socket: Socket, override val peerLabel: String) : Link {
    init {
        socket.tcpNoDelay = true
        socket.soTimeout = 180_000
    }

    override val input: InputStream = socket.getInputStream().buffered()
    override val output: OutputStream = socket.getOutputStream().buffered()
    override fun close() = socket.close()
}
