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
        log = log.addDevice(a, b, 1)
        log = log.addDevice(b, c, 2)
        assertEquals(setOf("A", "B", "C"), log.members.map { it.name }.toSet())
        log = log.rename(c, c.info, "Kitchen tablet", 3)
        assertEquals("Kitchen tablet", log.memberByNoiseKey(c.noise.publicKey)?.name)
        log = log.remove(a, c.info, 4)
        assertFalse(log.isMember(c.noise.publicKey))
        assertFailsWith<MembershipException> { log.addDevice(a, c, 5) }
    }

    @Test
    fun devicesAddedBeforeARemovalStay() {
        val log = MembershipLog.found(a).addDevice(a, b, 1).addDevice(b, c, 2).remove(a, b.info, 3)
        assertFalse(log.isMember(b.noise.publicKey))
        assertTrue(log.isMember(c.noise.publicKey))
        assertTrue(log.isMember(a.noise.publicKey))
    }

    @Test
    fun removingTheFounderKeepsTheGroup() {
        val log = MembershipLog.found(a).addDevice(a, b, 1).addDevice(a, c, 2).remove(b, a.info, 3)
        assertFalse(log.isMember(a.noise.publicKey))
        assertEquals(setOf("B", "C"), log.members.map { it.name }.toSet())
        // The group still works: remaining members can add and remove.
        val d = DeviceIdentity.generate("D")
        assertTrue(log.addDevice(c, d, 4).isMember(d.noise.publicKey))
    }

    @Test
    fun stolenDeviceCantActAfterItsRemoval() {
        val d = DeviceIdentity.generate("Stolen phone")
        val base = MembershipLog.found(a).addDevice(a, b, 1).addDevice(a, d, 2)
        // The laptop removes the phone; meanwhile the thief, unaware, removes everyone else and adds a stranger.
        val honest = base.remove(b, d.info, 3)
        val evil = base.remove(d, a.info, 3).remove(d, b.info, 4).addDevice(d, c, 5)
        val merged = honest.merge(evil.entries)
        assertEquals(setOf("A", "B"), merged.members.map { it.name }.toSet())
        assertEquals(merged.members, evil.merge(honest.entries).members)
    }

    @Test
    fun mutualRemovalSeniorWins() {
        val log = MembershipLog.found(a).addDevice(a, b, 1).addDevice(a, c, 2)
        val split1 = log.remove(b, c.info, 3)
        val split2 = log.remove(c, b.info, 3)
        val merged = split1.merge(split2.entries)
        assertTrue(merged.isMember(a.noise.publicKey))
        assertTrue(merged.isMember(b.noise.publicKey)) // added first, so senior
        assertFalse(merged.isMember(c.noise.publicKey))
        assertEquals(merged.members, split2.merge(split1.entries).members)
    }

    @Test
    fun junkFromUnknownKeysIsDropped() {
        val log = MembershipLog.found(a)
        // A stranger signs a well-formed ADD for this group with its own key, which was never added.
        val proof = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(MembershipLog.bindingProof(b, log.groupId))
        val junk = io.github.barksandbytes.leash.membership.MemberEntry.create(
            io.github.barksandbytes.leash.membership.EntryType.ADD, log.groupId, b.info, proof, log.heads, c, 5,
        )
        val merged = log.merge(listOf(junk))
        assertEquals(1, merged.entries.size)
        assertEquals(setOf("A"), merged.members.map { it.name }.toSet())
    }

    @Test
    fun mergeIsOrderIndependentAndSurvivesJson() {
        val base = MembershipLog.found(a)
        val x = base.addDevice(a, b, 1)
        val y = base.addDevice(a, c, 2)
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
        assertFailsWith<MembershipException> { log.addDevice(b, c) }
        val forged = log.toJson().replace("\"subjectName\":\"A\"", "\"subjectName\":\"Evil\"")
        assertFailsWith<MembershipException> { MembershipLog.fromJson(forged) }
        val other = MembershipLog.found(b).addDevice(b, c)
        assertFailsWith<MembershipException> { log.merge(other.entries) }
    }

    @Test
    fun outsiderSignedAddDoesNotCount() {
        val log = MembershipLog.found(a)
        // c founds its own group and "adds" itself into a's group by copying a's group ID.
        val sneaky = MembershipLog.found(c).addDevice(c, b).entries.filter { it.type.name == "ADD" }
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
