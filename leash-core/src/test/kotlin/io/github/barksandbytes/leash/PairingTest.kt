package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.channel.SecureChannel
import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.CheckPhrase
import io.github.barksandbytes.leash.pairing.CheckStyle
import io.github.barksandbytes.leash.pairing.ConfirmCheck
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.MemberSession
import io.github.barksandbytes.leash.pairing.PairMode
import io.github.barksandbytes.leash.pairing.Pairing
import io.github.barksandbytes.leash.pairing.PairingConfig
import io.github.barksandbytes.leash.pairing.PairingException
import io.github.barksandbytes.leash.pairing.QrPayload
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PairingTest {
    private val config = PairingConfig("test.app")
    private val pc = DeviceIdentity.generate("PC")
    private val phone = DeviceIdentity.generate("Phone")
    private val pcGroup = MembershipLog.found(pc)
    private val yes = ConfirmCheck { _, _ -> true }

    private fun code(host: DeviceIdentity, mode: PairMode, cfg: PairingConfig = config) =
        Pairing.newCode(cfg, host, mode, listOf("192.168.1.20"), 4545)

    @Test
    fun inviteAddsScannerAfterBothConfirmTheSameCheck() {
        val qr = code(pc, PairMode.INVITE)
        val parsed = QrPayload.parse(qr.encode())
        var hostSaw = ""
        var scannerSaw = ""
        val (hostLink, scanLink) = linkPair()
        val (h, s) = both(
            { Pairing.host(hostLink, qr, config, pc, pcGroup, ConfirmCheck { text, _ -> hostSaw = text; true }) },
            { Pairing.scan(scanLink, parsed, config, phone, null, ConfirmCheck { text, _ -> scannerSaw = text; true }) },
        )
        val host = h.getOrThrow()
        val scanner = s.getOrThrow()
        assertEquals(hostSaw, scannerSaw)
        assertEquals(4, hostSaw.split(" - ").size)
        assertEquals(host.membership.groupId, scanner.membership.groupId)
        assertTrue(scanner.membership.isMember(phone.noise.publicKey))
        assertEquals("Phone", host.peer.name)
        assertEquals("PC", scanner.peer.name)

        both({ host.channel.send("hi".toByteArray()) }, { assertContentEquals("hi".toByteArray(), scanner.channel.receive()) })
            .let { (a, b) -> a.getOrThrow(); b.getOrThrow() }
        host.channel.close()
        scanner.channel.close()
    }

    @Test
    fun joinLetsScanningMemberAddTheHost() {
        val cfg = PairingConfig("test.app", CheckStyle.Number(6))
        val qr = code(phone, PairMode.JOIN, cfg)
        val (hostLink, scanLink) = linkPair()
        var confirmed = ""
        val (h, s) = both(
            { Pairing.host(hostLink, qr, cfg, phone, null, yes) },
            { Pairing.scan(scanLink, qr, cfg, pc, pcGroup, ConfirmCheck { text, _ -> confirmed = text; true }) },
        )
        assertTrue(h.getOrThrow().membership.isMember(phone.noise.publicKey))
        assertTrue(s.getOrThrow().membership.isMember(phone.noise.publicKey))
        assertTrue(confirmed.matches(Regex("\\d{6}")))
    }

    @Test
    fun newDeviceCanRefuseAStrangersGroup() {
        // Review finding 3: in JOIN mode the new device must confirm too.
        val qr = code(phone, PairMode.JOIN)
        val stranger = DeviceIdentity.generate("Stranger")
        val (hostLink, scanLink) = linkPair()
        val (h, s) = both(
            { Pairing.host(hostLink, qr, config, phone, null, ConfirmCheck { _, _ -> false }) },
            { Pairing.scan(scanLink, qr, config, stranger, MembershipLog.found(stranger), yes) },
        )
        assertIs<PairingException>(h.exceptionOrNull())
        assertIs<PairingException>(s.exceptionOrNull())
    }

    @Test
    fun rejectedCheckAddsNobody() {
        val qr = code(pc, PairMode.INVITE)
        val (hostLink, scanLink) = linkPair()
        val (h, s) = both(
            { Pairing.host(hostLink, qr, config, pc, pcGroup, ConfirmCheck { _, _ -> false }) },
            { Pairing.scan(scanLink, qr, config, phone, null, yes) },
        )
        assertIs<PairingException>(h.exceptionOrNull())
        assertIs<PairingException>(s.exceptionOrNull())
    }

    @Test
    fun aCodeOnlyPairsOnce() {
        // Review finding 4.
        val qr = code(pc, PairMode.INVITE)
        val (h1, s1) = linkPair()
        val (a, b) = both({ Pairing.host(h1, qr, config, pc, pcGroup, yes) }, { Pairing.scan(s1, qr, config, phone, null, yes) })
        a.getOrThrow().channel.close(); b.getOrThrow().channel.close()

        val laptop = DeviceIdentity.generate("Laptop")
        val (h2, s2) = linkPair()
        val (c, d) = both({ Pairing.host(h2, qr, config, pc, pcGroup, yes) }, { Pairing.scan(s2, qr, config, laptop, null, yes) })
        assertIs<PairingException>(c.exceptionOrNull())
        assertIs<PairingException>(d.exceptionOrNull())
    }

    @Test
    fun wrongTokenFailsHandshake() {
        val qr = code(pc, PairMode.INVITE)
        val forged = QrPayload.parse(qr.encode().replace(Regex(":[A-Za-z0-9_-]{22}:"), ":AAAAAAAAAAAAAAAAAAAAAA:"))
        val (hostLink, scanLink) = linkPair()
        val (h, s) = both(
            { Pairing.host(hostLink, qr, config, pc, pcGroup, yes) },
            { Pairing.scan(scanLink, forged, config, phone, null, yes) },
        )
        assertIs<PairingException>(h.exceptionOrNull())
        assertIs<PairingException>(s.exceptionOrNull())
    }

    @Test
    fun expiredCodeIsRefused() {
        val qr = Pairing.newCode(config, pc, PairMode.INVITE, listOf("192.168.1.20"), 4545, nowSeconds = 1_000)
        val (hostLink, scanLink) = linkPair()
        assertFailsWith<PairingException> { Pairing.scan(scanLink, qr, config, phone, null, yes, nowSeconds = 2_000) }
        assertFailsWith<PairingException> { Pairing.host(hostLink, qr, config, pc, pcGroup, yes, nowSeconds = 2_000) }
    }

    @Test
    fun noCheckStylePairsWithoutAsking() {
        val cfg = PairingConfig("test.app", CheckStyle.None)
        val qr = code(pc, PairMode.INVITE, cfg)
        val (hostLink, scanLink) = linkPair()
        val never = ConfirmCheck { _, _ -> error("not asked") }
        val (h, s) = both(
            { Pairing.host(hostLink, qr, cfg, pc, pcGroup, never) },
            { Pairing.scan(scanLink, qr, cfg, phone, null, never) },
        )
        assertTrue(h.getOrThrow().membership.isMember(phone.noise.publicKey))
        s.getOrThrow()
    }

    @Test
    fun membersConnectWithoutQrAndStrangersAreDropped() {
        val group = pcGroup.addDevice(pc, phone)
        val (a, b) = linkPair()
        val (r1, r2) = both(
            { MemberSession.open(a, "test.app", pc, group, initiator = true) },
            { MemberSession.open(b, "test.app", phone, group, initiator = false) },
        )
        val (c1, peer1) = r1.getOrThrow()
        val (c2, peer2) = r2.getOrThrow()
        assertEquals("Phone", peer1.name)
        assertEquals("PC", peer2.name)
        c1.close(); c2.close()

        val stranger = DeviceIdentity.generate("Stranger")
        val (x, y) = linkPair()
        val (s1, s2) = both(
            { MemberSession.open(x, "test.app", stranger, MembershipLog.found(stranger), initiator = true) },
            { MemberSession.open(y, "test.app", pc, group, initiator = false) },
        )
        assertTrue(s1.isFailure)
        assertIs<PairingException>(s2.exceptionOrNull())
    }

    @Test
    fun largeMessagesSpanFramesAndRekeyKeepsWorking() {
        val group = pcGroup.addDevice(pc, phone)
        val (a, b) = linkPair()
        val (r1, r2) = both(
            { MemberSession.open(a, "test.app", pc, group, initiator = true) },
            { MemberSession.open(b, "test.app", phone, group, initiator = false) },
        )
        val sender: SecureChannel = r1.getOrThrow().first
        val receiver: SecureChannel = r2.getOrThrow().first
        val big = ByteArray(300_000) { (it % 251).toByte() }
        val n = (SecureChannel.REKEY_INTERVAL + 5).toInt()
        val (x, y) = both(
            {
                sender.send(big)
                repeat(n) { sender.send(byteArrayOf(it.toByte())) }
            },
            {
                assertContentEquals(big, receiver.receive())
                repeat(n) { assertContentEquals(byteArrayOf(it.toByte()), receiver.receive()) }
            },
        )
        x.getOrThrow(); y.getOrThrow()
        sender.close(); receiver.close()
        // A closed channel refuses to send rather than sending in the clear (review finding 6).
        assertFailsWith<java.io.IOException> { sender.send(byteArrayOf(1)) }
    }

    @Test
    fun checkPhraseMatchesProjectPlanner() {
        val hash = ByteArray(32) { it.toByte() }
        assertEquals("amber - anchor - anvil - apple", CheckPhrase.from(hash, CheckStyle.Words))
        assertEquals("066051", CheckPhrase.from(hash, CheckStyle.Number(6)))
    }
}
