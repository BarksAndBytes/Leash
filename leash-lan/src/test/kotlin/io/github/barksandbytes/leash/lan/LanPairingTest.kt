package io.github.barksandbytes.leash.lan

import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.ConfirmCheck
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.PairMode
import io.github.barksandbytes.leash.pairing.Pairing
import io.github.barksandbytes.leash.pairing.PairingConfig
import io.github.barksandbytes.leash.pairing.QrPayload
import io.github.barksandbytes.leash.pairing.ShowCheck
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LanPairingTest {
    @Test
    fun privateRanges() {
        fun ip(s: String) = InetAddress.getByName(s)
        listOf("10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.0.10").forEach { assertTrue(LanNetwork.isPrivate(ip(it)), it) }
        listOf("8.8.8.8", "172.32.0.1", "192.169.0.1", "100.100.1.1", "127.0.0.1").forEach { assertFalse(LanNetwork.isPrivate(ip(it)), it) }
        assertTrue(LanNetwork.isPrivate(ip("100.100.1.1"), allowCgnat = true))
        assertFalse(LanNetwork.isPrivate(ip("100.128.0.1"), allowCgnat = true))
    }

    @Test
    fun connectorRefusesPublicAddresses() {
        assertFailsWith<java.io.IOException> { LanConnector.connect(listOf("8.8.8.8"), 53, timeoutMs = 500) }
    }

    @Test
    fun inviteOverTcp() {
        val config = PairingConfig("lan.test")
        val pc = DeviceIdentity.generate("PC")
        val phone = DeviceIdentity.generate("Phone")
        val group = MembershipLog.found(pc)
        LanListener(allowLoopback = true).use { listener ->
            val qr = Pairing.newCode(config, pc, PairMode.INVITE, listOf("192.168.1.1"), listener.port)
            val pool = Executors.newSingleThreadExecutor()
            val host = pool.submit<MembershipLog> {
                val link = listener.accept(10_000) ?: error("no connection")
                Pairing.host(link, qr, config, pc, group, ConfirmCheck { _, _ -> true }, ShowCheck { _, _ -> }).also { it.channel.close() }.membership
            }
            // The QR's address is a placeholder; in the test the scanner dials loopback.
            val scanned = QrPayload.parse(qr.encode())
            val link = LanConnector.connect(listOf("127.0.0.1"), scanned.port, allowLoopback = true)
            val result = Pairing.scan(link, scanned, config, phone, null, ConfirmCheck { _, _ -> true }, ShowCheck { _, _ -> })
            result.channel.close()
            assertTrue(result.membership.isMember(phone.noise.publicKey))
            assertTrue(host.get(20, TimeUnit.SECONDS).isMember(phone.noise.publicKey))
            pool.shutdownNow()
        }
    }
}
