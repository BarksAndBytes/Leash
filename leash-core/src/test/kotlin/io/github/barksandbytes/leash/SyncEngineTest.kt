package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.MemberSession
import io.github.barksandbytes.leash.sync.Change
import io.github.barksandbytes.leash.sync.Command
import io.github.barksandbytes.leash.sync.HlcClock
import io.github.barksandbytes.leash.sync.MemoryChangeStore
import io.github.barksandbytes.leash.sync.Owner
import io.github.barksandbytes.leash.sync.RecordType
import io.github.barksandbytes.leash.sync.SyncAdapter
import io.github.barksandbytes.leash.sync.SyncEngine
import io.github.barksandbytes.leash.sync.SyncStats
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SyncEngineTest {
    private val host = DeviceIdentity.generate("Host")
    private val phone = DeviceIdentity.generate("Phone")
    private val laptop = DeviceIdentity.generate("Laptop")
    private val group = MembershipLog.found(host).addDevice(host, phone, 1).addDevice(host, laptop, 2)

    private class App(types: List<RecordType>) : SyncAdapter {
        override val recordTypes = types
        val data = HashMap<Pair<String, String>, String?>()
        val commands = ArrayList<Command>()
        override fun apply(changes: List<Change>) = changes.forEach { data[it.type to it.id] = it.body }
        override fun onCommand(command: Command): String {
            commands += command
            return "ok"
        }
    }

    private val types = listOf(
        RecordType("note"),
        RecordType("trade", owner = Owner.Device(host.info.id)),
        RecordType("list", merge = { a, b -> ((a.body ?: "").split(',') + (b.body ?: "").split(',')).filter { it.isNotEmpty() }.toSortedSet().joinToString(",") }),
    )

    private inner class Device(val id: DeviceIdentity, var time: Long = 1_000_000, membership: MembershipLog = group) {
        val app = App(types)
        var membershipSaves = 0
        val engine = SyncEngine("sync.test", id, membership, MemoryChangeStore(), app, HlcClock(id.info.id) { time }, now = { time }, onMembershipChanged = { membershipSaves++ })

        fun write(type: String, key: String, body: String?) {
            engine.record(type, key, body)
            app.data[type to key] = body
        }
    }

    private fun sync(a: Device, b: Device): Pair<SyncStats, SyncStats> {
        val (la, lb) = linkPair()
        val (sa, sb) = both(
            { MemberSession.open(la, "sync.test", a.id, a.engine.membership, initiator = true) },
            { MemberSession.open(lb, "sync.test", b.id, b.engine.membership, initiator = false) },
        )
        val (ca, peerB) = sa.getOrThrow()
        val (cb, peerA) = sb.getOrThrow()
        try {
            val (ra, rb) = both({ a.engine.syncOver(ca, peerB, initiator = true) }, { b.engine.syncOver(cb, peerA, initiator = false) })
            return ra.getOrThrow() to rb.getOrThrow()
        } finally {
            ca.close(); cb.close()
        }
    }

    @Test
    fun twoDevicesExchangeChanges() {
        val a = Device(host)
        val b = Device(phone)
        a.write("note", "1", "from host")
        b.write("note", "2", "from phone")
        sync(a, b)
        assertEquals("from phone", a.app.data["note" to "2"])
        assertEquals("from host", b.app.data["note" to "1"])
        // A second sync has nothing to send.
        val (s1, s2) = sync(a, b)
        assertEquals(0, s1.sent)
        assertEquals(0, s2.sent)
    }

    @Test
    fun laterEditWinsAndDeletesPropagate() {
        val a = Device(host, time = 1_000)
        val b = Device(phone, time = 2_000)
        a.write("note", "n", "old")
        b.write("note", "n", "new")
        sync(a, b)
        assertEquals("new", a.app.data["note" to "n"])
        assertEquals("new", b.app.data["note" to "n"])
        a.time = 3_000
        a.write("note", "n", null)
        sync(a, b)
        assertNull(b.app.data["note" to "n"])
        assertTrue(b.app.data.containsKey("note" to "n"))
    }

    @Test
    fun changesAreForwardedThroughAThirdDevice() {
        val a = Device(host)
        val b = Device(phone)
        val c = Device(laptop)
        a.write("trade", "t1", "buy SPY")
        sync(a, b)
        sync(b, c)
        assertEquals("buy SPY", c.app.data["trade" to "t1"])
    }

    @Test
    fun onlyTheOwnerMayWriteOwnedTypes() {
        val b = Device(phone)
        assertFailsWith<IllegalStateException> { b.engine.record("trade", "t1", "sell everything") }
    }

    @Test
    fun mergeFunctionKeepsBothSides() {
        val a = Device(host, time = 1_000)
        val b = Device(phone, time = 2_000)
        a.write("list", "groceries", "milk")
        b.write("list", "groceries", "eggs")
        sync(a, b)
        sync(a, b)
        assertEquals("eggs,milk", a.app.data["list" to "groceries"])
        assertEquals("eggs,milk", b.app.data["list" to "groceries"])
        // Settled: further syncs send nothing new.
        val (s1, s2) = sync(a, b)
        assertEquals(0, s1.sent + s2.sent)
    }

    @Test
    fun commandsAreDeliveredOnceWithResults() {
        val a = Device(host)
        val b = Device(phone)
        val cmd = b.engine.queueCommand(host.info, "pause", "{}")
        sync(a, b)
        assertEquals(listOf("pause"), a.app.commands.map { it.name })
        assertEquals("ok", b.engine.commandResult(cmd.commandId))
        sync(a, b)
        assertEquals(1, a.app.commands.size)
    }

    @Test
    fun staleCommandsAreRejected() {
        val a = Device(host, time = 10_000_000)
        val b = Device(phone, time = 1_000)
        val cmd = b.engine.queueCommand(host.info, "pause", "{}")
        sync(a, b)
        assertTrue(a.app.commands.isEmpty())
        assertEquals("rejected", b.engine.commandResult(cmd.commandId))
    }

    @Test
    fun removalSpreadsAndLocksTheDeviceOut() {
        val removed = group.remove(host, laptop.info, 10)
        val a = Device(host, membership = removed)
        val b = Device(phone)
        sync(a, b)
        // The phone learned of the removal during sync.
        assertTrue(b.engine.membership.members.none { it.name == "Laptop" })
        assertEquals(1, b.membershipSaves)

        // The laptop still thinks it is a member, but the host refuses its session.
        val c = Device(laptop)
        val (la, lc) = linkPair()
        val (sa, _) = both(
            { MemberSession.open(la, "sync.test", host, a.engine.membership, initiator = true) },
            { MemberSession.open(lc, "sync.test", laptop, c.engine.membership, initiator = false) },
        )
        assertTrue(sa.isFailure)
    }

    @Test
    fun tamperedChangesAreRejected() {
        val a = Device(host)
        val b = Device(phone)
        a.write("note", "1", "real")
        // Corrupt the host's stored change before it is sent.
        val store = MemoryChangeStore()
        val good = a.engine.record("note", "2", "also real")
        store.accept(good.copy(body = "forged"), isCurrent = true)
        val forger = SyncEngine("sync.test", host, group, store, App(types))
        val (la, lb) = linkPair()
        val (sa, sb) = both(
            { MemberSession.open(la, "sync.test", host, group, true) },
            { MemberSession.open(lb, "sync.test", phone, group, false) },
        )
        val (ca, peerB) = sa.getOrThrow()
        val (cb, peerA) = sb.getOrThrow()
        val (_, rb) = both({ forger.syncOver(ca, peerB, true) }, { b.engine.syncOver(cb, peerA, false) })
        assertEquals(1, rb.getOrThrow().rejected)
        assertNull(b.app.data["note" to "2"])
        ca.close(); cb.close()
    }

    @Test
    fun clockIgnoresFarFutureTimestamps() {
        val clock = HlcClock("x") { 1_000 }
        clock.observe(io.github.barksandbytes.leash.sync.Hlc(1_000 + HlcClock.MAX_DRIFT_MS + 1, 0, "y"))
        assertEquals(1_000, clock.tick().wallMillis)
    }
}
