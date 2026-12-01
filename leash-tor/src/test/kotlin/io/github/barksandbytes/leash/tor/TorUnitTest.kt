package io.github.barksandbytes.leash.tor

import java.io.BufferedReader
import java.io.DataInputStream
import java.io.StringReader
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TorUnitTest {
    private fun reply(text: String) = TorController.readReply(BufferedReader(StringReader(text)))

    @Test
    fun parsesMultiLineAndDataReplies() {
        val r = reply("650 STATUS_CLIENT NOTICE X\r\n250-ServiceID=abc\r\n250-PrivateKey=ED25519-V3:AAAA==\r\n250 OK\r\n")
        assertTrue(r.ok)
        assertEquals("abc", r.values()["ServiceID"])
        assertEquals("ED25519-V3:AAAA==", r.values()["PrivateKey"])

        val d = reply("250+config-text=\r\nSocksPort 0\r\n..dot\r\n.\r\n250 OK\r\n")
        assertEquals("SocksPort 0\n.dot", d.values()["config-text"])

        val q = reply("250-net/listeners/socks=\"127.0.0.1:9050\"\r\n250 OK\r\n")
        assertEquals(9050, TorProcess.parseListener(q.values()["net/listeners/socks"]!!))

        assertEquals(552, reply("552 Unrecognized key\r\n").status)
    }

    @Test
    fun rejectsMalformedReplies() {
        listOf("", "25\r\n", "abc OK\r\n", "250-x\r\n251 y\r\n", "250*bad\r\n", "250-unterminated\r\n").forEach {
            assertFailsWith<TorException>(it) { reply(it) }
        }
    }

    @Test
    fun controlPortFileOnlyAcceptsLoopback() {
        assertEquals(9151, TorProcess.parseControlPortFile("PORT=127.0.0.1:9151\n"))
        assertNull(TorProcess.parseControlPortFile("PORT=10.0.0.5:9151\n"))
        assertNull(TorProcess.parseControlPortFile("PORT=127.0.0.1:99999\n"))
        assertNull(TorProcess.parseControlPortFile(""))
    }

    /** A tiny fake SOCKS5 server that answers with [code]. */
    private fun fakeSocks(code: Int, seen: StringBuilder): Int {
        val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        thread(isDaemon = true) {
            server.use {
                val s = it.accept()
                val input = DataInputStream(s.getInputStream())
                val out = s.getOutputStream()
                input.readFully(ByteArray(3))
                out.write(byteArrayOf(5, 0))
                val head = ByteArray(5).also { h -> input.readFully(h) }
                val name = ByteArray(head[4].toInt()).also { n -> input.readFully(n) }
                val port = input.readUnsignedShort()
                seen.append(String(name)).append(':').append(port)
                out.write(byteArrayOf(5, code.toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
                out.write("pong".toByteArray())
                out.flush()
                Thread.sleep(200)
                s.close()
            }
        }
        return server.localPort
    }

    @Test
    fun socksConnectSendsHostName() {
        val seen = StringBuilder()
        val port = fakeSocks(0, seen)
        val onion = "a".repeat(56) + ".onion"
        Socks5.connect(port, onion, 4545).use { s ->
            assertEquals("pong", String(DataInputStream(s.getInputStream()).let { d -> ByteArray(4).also { d.readFully(it) } }))
        }
        assertEquals("$onion:4545", seen.toString())
    }

    @Test
    fun socksErrorsBecomeReadableMessages() {
        val port = fakeSocks(4, StringBuilder())
        val e = assertFailsWith<TorException> { Socks5.connect(port, "b".repeat(56) + ".onion", 4545) }
        assertTrue(e.message!!.contains("isn't reachable"))
    }

    @Test
    fun fuzzControlReplies() {
        val seeds = listOf(
            "650 EVENT x\r\n250-ServiceID=abc\r\n250-PrivateKey=ED25519-V3:AAAA==\r\n250 OK\r\n",
            "250+config-text=\r\nSocksPort 0\r\n.\r\n250 OK\r\n",
            "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n250 OK\r\n",
        ).map { it.toByteArray() }
        val rnd = kotlin.random.Random(7)
        repeat(20_000 * (System.getenv("LEASH_FUZZ_SCALE")?.toIntOrNull() ?: 1)) {
            var b = seeds[rnd.nextInt(seeds.size)].copyOf()
            repeat(1 + rnd.nextInt(3)) {
                b = when (rnd.nextInt(4)) {
                    0 -> b.also { x -> x[rnd.nextInt(x.size)] = rnd.nextInt(256).toByte() }
                    1 -> b.copyOf(rnd.nextInt(b.size + 1))
                    2 -> { val i = rnd.nextInt(b.size + 1); b.copyOfRange(0, i) + rnd.nextBytes(rnd.nextInt(1, 9)) + b.copyOfRange(i, b.size) }
                    else -> { val i = rnd.nextInt(b.size + 1); b.copyOfRange(0, i) + "\r\n.\r\n250".toByteArray() + b.copyOfRange(i, b.size) }
                }
                if (b.isEmpty()) b = byteArrayOf(0)
            }
            try {
                val r = reply(String(b, Charsets.ISO_8859_1))
                r.values()
                r.values()["net/listeners/socks"]?.let { v -> runCatching { TorProcess.parseListener(v) } }
            } catch (e: TorException) {
                // expected for malformed input
            }
        }
    }

    @Test
    fun bundledTorPathsMatchBriarArtifacts() {
        assertEquals("x86_64/tor.exe", BundledTor.resourcePath("Windows 11", "amd64"))
        assertEquals("aarch64/tor", BundledTor.resourcePath("Linux", "aarch64"))
        assertEquals("armhf/tor", BundledTor.resourcePath("Linux", "arm"))
        assertEquals("x86_64/tor", BundledTor.resourcePath("Linux", "amd64"))
        assertNull(BundledTor.resourcePath("Mac OS X", "aarch64"))
    }
}
