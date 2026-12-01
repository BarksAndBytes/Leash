package io.github.barksandbytes.leash.tor

import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/** SOCKS5 client (RFC 1928), CONNECT by host name only, so Tor resolves onion addresses itself. */
object Socks5 {
    fun connect(proxyPort: Int, host: String, port: Int, timeoutMs: Int = 120_000): Socket {
        val name = host.toByteArray(Charsets.US_ASCII)
        require(name.size in 1..255) { "Host name too long" }
        require(port in 1..65535) { "Bad port" }
        val s = Socket()
        try {
            s.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), proxyPort), 5_000)
            s.soTimeout = timeoutMs
            val out = s.getOutputStream()
            val input = DataInputStream(s.getInputStream())
            out.write(byteArrayOf(5, 1, 0)) // version 5, one method: no authentication
            out.flush()
            if (input.readUnsignedByte() != 5 || input.readUnsignedByte() != 0) throw TorException("SOCKS proxy refused")
            val req = byteArrayOf(5, 1, 0, 3, name.size.toByte()) + name + byteArrayOf((port ushr 8).toByte(), port.toByte())
            out.write(req)
            out.flush()
            if (input.readUnsignedByte() != 5) throw TorException("Bad SOCKS reply")
            val rep = input.readUnsignedByte()
            input.readUnsignedByte() // reserved
            when (input.readUnsignedByte()) { // bound address, ignored
                1 -> input.skipNBytesCompat(4)
                3 -> input.skipNBytesCompat(input.readUnsignedByte())
                4 -> input.skipNBytesCompat(16)
                else -> throw TorException("Bad SOCKS reply")
            }
            input.skipNBytesCompat(2)
            if (rep != 0) throw TorException(socksError(rep))
            return s
        } catch (e: IOException) {
            s.close()
            throw if (e is TorException) e else TorException("Couldn't reach the other device over Tor: ${e.message}")
        }
    }

    private fun DataInputStream.skipNBytesCompat(n: Int) {
        readFully(ByteArray(n))
    }

    fun socksError(code: Int): String = when (code) {
        1 -> "Tor failure"
        2 -> "Connection not allowed"
        3 -> "Network unreachable"
        4 -> "The other device's onion service isn't reachable (is it running?)"
        5 -> "Connection refused"
        6 -> "Timed out reaching the other device"
        7 -> "Command not supported"
        8 -> "Address type not supported"
        else -> "SOCKS error $code"
    }
}
