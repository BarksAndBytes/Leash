package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.membership.MembershipException
import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.PairMode
import io.github.barksandbytes.leash.pairing.Pairing
import io.github.barksandbytes.leash.pairing.PairingConfig
import io.github.barksandbytes.leash.pairing.QrPayload
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MembershipAndQrTest {
    private val a = DeviceIdentity.generate("A")
    private val b = DeviceIdentity.generate("B")
    private val c = DeviceIdentity.generate("C")

    @Test
    fun foundAddRenameRemove() {
        var log = MembershipLog.found(a)
        log = log.add(a, b.info, 1)
        log = log.add(b, c.info, 2)
        assertEquals(setOf("A", "B", "C"), log.members.map { it.name }.toSet())
        log = log.rename(c, c.info, "Kitchen tablet", 3)
        assertEquals("Kitchen tablet", log.memberByNoiseKey(c.noise.publicKey)?.name)
        log = log.remove(a, c.info, 4)
        assertFalse(log.isMember(c.noise.publicKey))
        assertFailsWith<MembershipException> { log.add(a, c.info, 5) }
    }

    @Test
    fun removingADeviceDropsDevicesOnlyItAdded() {
        val log = MembershipLog.found(a).add(a, b.info, 1).add(b, c.info, 2).remove(a, b.info, 3)
        assertFalse(log.isMember(b.noise.publicKey))
        assertFalse(log.isMember(c.noise.publicKey))
        assertTrue(log.isMember(a.noise.publicKey))
    }

    @Test
    fun mutualRemovalSettles() {
        val log = MembershipLog.found(a).add(a, b.info, 1).add(a, c.info, 1)
        val split1 = log.remove(b, c.info, 2)
        val split2 = log.remove(c, b.info, 2)
        val merged = split1.merge(split2.entries)
        assertTrue(merged.isMember(a.noise.publicKey))
        assertFalse(merged.isMember(b.noise.publicKey))
        assertFalse(merged.isMember(c.noise.publicKey))
    }

    @Test
    fun mergeIsOrderIndependentAndSurvivesJson() {
        val base = MembershipLog.found(a)
        val x = base.add(a, b.info, 1)
        val y = base.add(a, c.info, 2)
        val xy = x.merge(y.entries)
        val yx = y.merge(x.entries)
        assertEquals(xy.members, yx.members)
        val round = MembershipLog.fromJson(xy.toJson())
        assertEquals(xy.groupId, round.groupId)
        assertEquals(xy.members, round.members)
    }

    @Test
    fun nonMembersCannotAddAndForgedEntriesAreRejected() {
        val log = MembershipLog.found(a)
        assertFailsWith<MembershipException> { log.add(b, c.info) }
        val forged = log.toJson().replace("\"subjectName\":\"A\"", "\"subjectName\":\"Evil\"")
        assertFailsWith<MembershipException> { MembershipLog.fromJson(forged) }
        val other = MembershipLog.found(b).add(b, c.info)
        assertFailsWith<MembershipException> { log.merge(other.entries) }
    }

    @Test
    fun outsiderSignedAddDoesNotCount() {
        val log = MembershipLog.found(a)
        // c founds its own group and "adds" itself into a's group by copying a's group ID.
        val sneaky = MembershipLog.found(c).add(c, b.info).entries.filter { it.type.name == "ADD" }
            .map { it.copy(groupId = log.groupId) }
        assertFailsWith<MembershipException> { log.merge(sneaky) } // signature covers the group ID
    }

    @Test
    fun qrRoundTripAndValidation() {
        val qr = Pairing.newCode(PairingConfig("trading.app"), a, PairMode.INVITE, listOf("192.168.1.5", "10.0.0.7"), 4545, nowSeconds = 100)
        val parsed = QrPayload.parse(qr.encode())
        assertEquals("trading.app", parsed.appId)
        assertEquals(PairMode.INVITE, parsed.mode)
        assertEquals(listOf("192.168.1.5", "10.0.0.7"), parsed.addresses)
        assertContentEquals(qr.token, parsed.token)
        assertContentEquals(a.noise.publicKey, parsed.noisePublic)
        assertEquals(220, parsed.expiresAtSeconds)
        assertNull(parsed.onion)
        assertTrue(parsed.isExpired(220))
        assertFalse(parsed.isExpired(219))

        val onion = "a".repeat(56)
        val withOnion = QrPayload.parse(Pairing.newCode(PairingConfig("x"), a, PairMode.SYNC, emptyList(), 0, onion).encode())
        assertEquals(onion, withOnion.onion)

        listOf(
            "wdsync:1:sync::1:x",
            qr.encode().replace("192.168.1.5", "999.1.1.1"),
            qr.encode().replace(":invite:", ":steal:"),
            qr.encode() + ":notanonion",
            "leash:1:" + "x".repeat(600),
        ).forEach { bad -> assertFailsWith<IllegalArgumentException>(bad) { QrPayload.parse(bad) } }
    }
}
