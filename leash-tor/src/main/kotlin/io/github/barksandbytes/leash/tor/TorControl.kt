package io.github.barksandbytes.leash.tor

import java.io.BufferedReader
import java.io.Closeable
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

class TorException(message: String) : IOException(message)

/** One reply from Tor's control port: status code plus each line's text after the code and separator. */
class ControlReply(val status: Int, val lines: List<String>) {
    val ok: Boolean get() = status == 250

    /** Values of `key=value` lines (and `key=` data blocks). */
    fun values(): Map<String, String> = lines.mapNotNull { line ->
        val i = line.indexOf('=')
        if (i <= 0) null else line.substring(0, i) to line.substring(i + 1).removeSurrounding("\"")
    }.toMap()
}

/**
 * Minimal client for Tor's control protocol (control-spec.txt): authenticate with the cookie,
 * take ownership, query info and manage onion services. Only talks to 127.0.0.1.
 */
class TorController private constructor(private val socket: Socket) : Closeable {
    private val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.US_ASCII))
    private val writer: OutputStream = socket.getOutputStream()

    @Synchronized
    fun command(line: String): ControlReply {
        require(!line.contains('\r') && !line.contains('\n')) { "Control commands are single lines" }
        writer.write("$line\r\n".toByteArray(Charsets.US_ASCII))
        writer.flush()
        return readReply(reader)
    }

    fun authenticate(cookie: ByteArray) {
        val reply = command("AUTHENTICATE " + cookie.joinToString("") { "%02X".format(it) })
        if (!reply.ok) throw TorException("Tor refused authentication: ${reply.lines.firstOrNull()}")
    }

    /** Tor exits when this control connection closes, so a crashed app never leaves Tor running. */
    fun takeOwnership() = expectOk(command("TAKEOWNERSHIP"))

    fun getInfo(key: String): String {
        val reply = command("GETINFO $key")
        expectOk(reply)
        return reply.values()[key] ?: throw TorException("Tor didn't return $key")
    }

    fun shutdown() = runCatching { command("SIGNAL SHUTDOWN") }

    private fun expectOk(reply: ControlReply) {
        if (!reply.ok) throw TorException("Tor error ${reply.status}: ${reply.lines.joinToString(" ")}")
    }

    override fun close() = socket.close()

    companion object {
        const val MAX_REPLY_LINES = 10_000
        const val MAX_LINE = 64 * 1024

        fun connect(port: Int, timeoutMs: Int = 5_000): TorController {
            val s = Socket()
            s.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), timeoutMs)
            s.soTimeout = 60_000
            return TorController(s)
        }

        /** Parses one reply; also used by the fuzz tests. Async events (6xx) are skipped. */
        fun readReply(reader: BufferedReader): ControlReply {
            while (true) {
                val lines = ArrayList<String>()
                var status = -1
                while (true) {
                    val line = readLine(reader)
                    if (line.length < 4) throw TorException("Malformed control reply")
                    val code = line.substring(0, 3).toIntOrNull() ?: throw TorException("Malformed control reply")
                    if (status == -1) status = code else if (code != status) throw TorException("Mixed control reply")
                    val sep = line[3]
                    val text = line.substring(4)
                    when (sep) {
                        ' ' -> {
                            lines += text
                            break
                        }
                        '-' -> lines += text
                        '+' -> {
                            // Data block until a line holding only "."
                            val data = StringBuilder()
                            while (true) {
                                val d = readLine(reader)
                                if (d == ".") break
                                if (data.isNotEmpty()) data.append('\n')
                                data.append(if (d.startsWith("..")) d.substring(1) else d)
                                if (data.length > MAX_LINE) throw TorException("Control data too long")
                            }
                            lines += text + data
                        }
                        else -> throw TorException("Malformed control reply")
                    }
                    if (lines.size > MAX_REPLY_LINES) throw TorException("Control reply too long")
                }
                if (status in 600..699) continue
                return ControlReply(status, lines)
            }
        }

        private fun readLine(reader: BufferedReader): String {
            val sb = StringBuilder()
            while (true) {
                val c = reader.read()
                if (c == -1) throw TorException("Tor closed the control connection")
                if (c == '\n'.code) break
                if (c != '\r'.code) sb.append(c.toChar())
                if (sb.length > MAX_LINE) throw TorException("Control line too long")
            }
            return sb.toString()
        }
    }
}
