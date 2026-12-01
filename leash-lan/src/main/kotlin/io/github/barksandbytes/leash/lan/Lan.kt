package io.github.barksandbytes.leash.lan

import io.github.barksandbytes.leash.channel.Link
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException

/** A TCP connection as a Leash [Link]. */
class SocketLink(private val socket: Socket) : Link {
    init {
        socket.tcpNoDelay = true
        socket.soTimeout = IDLE_TIMEOUT_MS
    }

    override val input: InputStream = socket.getInputStream().buffered()
    override val output: OutputStream = socket.getOutputStream().buffered()
    override val peerLabel: String = socket.remoteSocketAddress.toString()

    override fun close() = socket.close()

    companion object {
        /** Connections with no traffic for this long are closed (spec: 2 minutes). */
        const val IDLE_TIMEOUT_MS = 120_000
    }
}

object LanNetwork {
    /**
     * Private ranges Leash will talk to: 10/8, 172.16/12, 192.168/16. With [allowCgnat], also 100.64/10, which
     * Tailscale uses; it is off by default because some mobile carriers put other subscribers in that range.
     */
    fun isPrivate(address: InetAddress, allowCgnat: Boolean = false): Boolean {
        if (address !is Inet4Address) return false
        val b = address.address.map { it.toInt() and 0xff }
        return b[0] == 10 ||
            (b[0] == 172 && b[1] in 16..31) ||
            (b[0] == 192 && b[1] == 168) ||
            (allowCgnat && b[0] == 100 && b[1] in 64..127)
    }

    /** This device's private IPv4 addresses, for the QR code. */
    fun localAddresses(allowCgnat: Boolean = false): List<String> = try {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { runCatching { it.isUp && !it.isLoopback && !it.isVirtual }.getOrDefault(false) }
            .flatMap { it.inetAddresses.toList() }
            .filter { isPrivate(it, allowCgnat) }
            .mapNotNull { it.hostAddress }
            .distinct()
            .sortedBy { if (it.startsWith("192.168.")) 0 else if (it.startsWith("10.")) 1 else 2 }
    } catch (e: Exception) {
        emptyList()
    }
}

/**
 * Listens for Leash connections on the local network. Connections from public addresses are closed
 * immediately. [allowLoopback] is for tests and same-machine tools only.
 */
class LanListener(port: Int = 0, private val allowLoopback: Boolean = false, private val allowCgnat: Boolean = false) : Closeable {
    private val server = ServerSocket().apply {
        reuseAddress = true
        bind(InetSocketAddress(port))
    }

    val port: Int get() = server.localPort

    /** Waits up to [timeoutMs] (0 = forever) for the next acceptable connection. Returns null on timeout. */
    fun accept(timeoutMs: Int = 0): Link? {
        server.soTimeout = timeoutMs
        while (true) {
            val socket = try {
                server.accept()
            } catch (e: SocketTimeoutException) {
                return null
            }
            val remote = socket.inetAddress
            if (isPrivate(remote) || (allowLoopback && remote.isLoopbackAddress)) return SocketLink(socket)
            socket.close()
        }
    }

    private fun isPrivate(a: InetAddress) = LanNetwork.isPrivate(a, allowCgnat)

    override fun close() = server.close()
}

object LanConnector {
    /**
     * Connects to the first reachable address, trying them in order. Refuses public addresses, so a
     * tampered QR code can't make this device connect to the internet.
     */
    fun connect(addresses: List<String>, port: Int, timeoutMs: Int = 3_000, allowLoopback: Boolean = false, allowCgnat: Boolean = false): Link {
        var last: IOException? = null
        for (host in addresses) {
            val addr = runCatching { InetAddress.getByName(host) }.getOrNull() ?: continue
            if (!LanNetwork.isPrivate(addr, allowCgnat) && !(allowLoopback && addr.isLoopbackAddress)) continue
            val socket = Socket()
            try {
                socket.connect(InetSocketAddress(addr, port), timeoutMs)
                return SocketLink(socket)
            } catch (e: IOException) {
                socket.close()
                last = e
            }
        }
        throw last ?: IOException("No private address to connect to")
    }
}
