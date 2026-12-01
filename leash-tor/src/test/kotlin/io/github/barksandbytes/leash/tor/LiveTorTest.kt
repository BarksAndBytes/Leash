package io.github.barksandbytes.leash.tor

import io.github.barksandbytes.leash.channel.Link
import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.ConfirmCheck
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.PairMode
import io.github.barksandbytes.leash.pairing.Pairing
import io.github.barksandbytes.leash.pairing.PairingConfig
import io.github.barksandbytes.leash.pairing.QrPayload
import io.github.barksandbytes.leash.pairing.ShowCheck
import java.io.File
import java.nio.file.Files
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Runs against the real Tor network. Only runs when LEASH_TOR_BINARY points at a tor executable
 * (CI's "tor-live" job installs Debian's tor package).
 */
class LiveTorTest {
    private fun binary(work: File): File {
        val setting = System.getProperty("leash.tor.binary")
        return if (setting == "bundled") BundledTor.extract(File(work, "bin")) ?: error("No bundled Tor for this platform") else File(setting)
    }

    private fun connectWithRetry(transport: TorTransport, onion: String): Link {
        val deadline = System.currentTimeMillis() + 480_000
        while (true) {
            try {
                return transport.connect(onion)
            } catch (e: TorException) {
                // A new onion service takes a while to publish its descriptor.
                if (System.currentTimeMillis() > deadline) throw e
                Thread.sleep(5_000)
            }
        }
    }

    @Test
    fun pairOverOnionAndKeepAddress() {
        val dir = Files.createTempDirectory("leash-tor").toFile()
        TorProcess.start(binary(dir), File(dir, "tor")).use { tor ->
            tor.awaitBootstrap(180_000)
            val transport = TorTransport(tor)
            val (listener, service) = transport.listen()

            // A new onion service can take a few minutes to become reachable, so the code stays valid longer.
            val config = PairingConfig("tor.test", codeValidMinutes = 10)
            val pc = DeviceIdentity.generate("PC")
            val phone = DeviceIdentity.generate("Phone")
            val qr = Pairing.newCode(config, pc, PairMode.INVITE, emptyList(), 0, onion = service.address)
            val parsed = QrPayload.parse(qr.encode())
            assertEquals(service.address, parsed.onion)

            val pool = Executors.newSingleThreadExecutor()
            val host = pool.submit<MembershipLog> {
                val link = listener.accept(300_000) ?: error("no connection over Tor")
                val r = Pairing.host(link, qr, config, pc, MembershipLog.found(pc), ConfirmCheck { _, _ -> true }, ShowCheck { _, _ -> })
                r.channel.close()
                r.membership
            }
            val link = connectWithRetry(transport, parsed.onion!!)
            val result = Pairing.scan(link, parsed, config, phone, null, ConfirmCheck { _, _ -> true }, ShowCheck { _, _ -> })
            result.channel.close()
            assertTrue(result.membership.isMember(phone.noise.publicKey))
            assertTrue(host.get(60, TimeUnit.SECONDS).isMember(phone.noise.publicKey))
            pool.shutdownNow()

            // Publishing again with the saved key gives the same address.
            listener.close()
            transport.unpublish(service)
            val (again, service2) = transport.listen(service.privateKey)
            assertEquals(service.address, service2.address)
            again.close()
        }
        dir.deleteRecursively()
    }
}
