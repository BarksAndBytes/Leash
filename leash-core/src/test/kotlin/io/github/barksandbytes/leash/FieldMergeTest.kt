package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.pairing.MemberSession
import io.github.barksandbytes.leash.sync.Change
import io.github.barksandbytes.leash.sync.Command
import io.github.barksandbytes.leash.sync.FieldRecord
import io.github.barksandbytes.leash.sync.Hlc
import io.github.barksandbytes.leash.sync.HlcClock
import io.github.barksandbytes.leash.sync.MemoryChangeStore
import io.github.barksandbytes.leash.sync.RecordType
import io.github.barksandbytes.leash.sync.SyncAdapter
import io.github.barksandbytes.leash.sync.SyncEngine
import io.github.barksandbytes.leash.sync.SyncStats
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FieldMergeTest {
    private val host = DeviceIdentity.generate("Host")
    private val phone = DeviceIdentity.generate("Phone")
    private val laptop = DeviceIdentity.generate("Laptop")
    private val group = MembershipLog.found(host).addDevice(host, phone, 1).addDevice(host, laptop, 2)

    private class App : SyncAdapter {
        override val recordTypes = listOf(RecordType.perField("project"), RecordType("note"))
        val data = HashMap<String, String?>()
        override fun apply(changes: List<Change>) = changes.forEach { data[it.id] = it.body }
        override fun onCommand(command: Command) = "ok"
    }

    private inner class Device(val id: DeviceIdentity, var time: Long = 1_000_000) {
        val app = App()
        val engine = SyncEngine("fields.test", id, group, MemoryChangeStore(), app, HlcClock(id.info.id) { time }, now = { time })

        fun set(rec: String, vararg kv: Pair<String, String>) {
            val c = engine.recordFields("project", rec, kv.associate { it.first to JsonPrimitive(it.second) })
            app.data[rec] = c.body
        }

        fun delete(rec: String) {
            engine.record("project", rec, null)
            app.data[rec] = null
        }

        fun field(rec: String, name: String): String? =
            app.data[rec]?.let { FieldRecord.values(it)[name]?.jsonPrimitive?.content }
    }

    private fun sync(a: Device, b: Device): Pair<SyncStats, SyncStats> {
        val (la, lb) = linkPair()
        val (sa, sb) = both(
            { MemberSession.open(la, "fields.test", a.id, a.engine.membership, initiator = true) },
            { MemberSession.open(lb, "fields.test", b.id, b.engine.membership, initiator = false) },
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
    fun editsToDifferentFieldsOnTwoDevicesBothSurvive() {
        val a = Device(host, time = 1_000)
        val b = Device(phone, time = 1_000)
        a.set("p1", "name" to "Vane fixture", "status" to "Active")
        sync(a, b)
        a.time = 2_000; b.time = 3_000
        a.set("p1", "status" to "On hold")
        b.set("p1", "name" to "Vane fixture v2")
        sync(a, b)
        sync(a, b)
        for (d in listOf(a, b)) {
            assertEquals("Vane fixture v2", d.field("p1", "name"))
            assertEquals("On hold", d.field("p1", "status"))
        }
        assertEquals(a.app.data["p1"], b.app.data["p1"])
        val (s1, s2) = sync(a, b)
        assertEquals(0, s1.sent + s2.sent, "settled")
    }

    @Test
    fun sameFieldLaterEditWins() {
        val a = Device(host, time = 1_000)
        val b = Device(phone, time = 5_000)
        a.set("p1", "name" to "first")
        b.set("p1", "name" to "second")
        sync(a, b)
        assertEquals("second", a.field("p1", "name"))
        assertEquals("second", b.field("p1", "name"))
    }

    @Test
    fun aNewerWholeRecordDoesNotWipeAnUnseenFieldEdit() {
        // The case plain last-writer-wins loses: B's newer change doesn't contain A's edit.
        val a = Device(host, time = 1_000)
        val b = Device(phone, time = 1_000)
        val c = Device(laptop, time = 1_000)
        a.set("p1", "name" to "n", "notes" to "x")
        sync(a, b); sync(b, c)
        a.time = 2_000; b.time = 9_000
        a.set("p1", "notes" to "from A")
        b.set("p1", "name" to "from B")
        sync(a, b)
        // A got B's newer change but must still hold its own notes edit, and pass both on.
        assertEquals("from A", a.field("p1", "notes"))
        assertEquals("from B", a.field("p1", "name"))
        sync(a, c)
        sync(b, c)
        for (d in listOf(a, b, c)) {
            assertEquals("from A", d.field("p1", "notes"), d.id.info.name)
            assertEquals("from B", d.field("p1", "name"), d.id.info.name)
        }
    }

    @Test
    fun deletesWinOverConcurrentEdits() {
        val a = Device(host, time = 1_000)
        val b = Device(phone, time = 1_000)
        a.set("p1", "name" to "n")
        sync(a, b)
        a.time = 2_000; b.time = 9_000
        a.delete("p1")
        b.set("p1", "name" to "edited later")
        sync(a, b)
        sync(a, b)
        assertNull(a.app.data["p1"])
        assertNull(b.app.data["p1"])
        assertFailsWith<IllegalStateException> { b.set("p1", "name" to "again") }
    }

    @Test
    fun manyRandomEditsConvergeAcrossThreeDevices() {
        val rnd = Random(42)
        val ds = listOf(Device(host, 1_000), Device(phone, 1_000), Device(laptop, 1_000))
        ds[0].set("p", "a" to "0", "b" to "0", "c" to "0")
        sync(ds[0], ds[1]); sync(ds[1], ds[2])
        repeat(30) { round ->
            val d = ds[rnd.nextInt(3)]
            d.time += rnd.nextLong(1, 50)
            d.set("p", listOf("a", "b", "c")[rnd.nextInt(3)] to "r$round")
            if (rnd.nextInt(3) == 0) {
                val x = rnd.nextInt(3); val y = (x + 1 + rnd.nextInt(2)) % 3
                sync(ds[x], ds[y])
            }
        }
        repeat(2) { sync(ds[0], ds[1]); sync(ds[1], ds[2]); sync(ds[2], ds[0]) }
        assertEquals(ds[0].app.data["p"], ds[1].app.data["p"])
        assertEquals(ds[1].app.data["p"], ds[2].app.data["p"])
    }

    @Test
    fun plainTypesAreUnchangedAndCantUseRecordFields() {
        val a = Device(host)
        assertFailsWith<IllegalArgumentException> { a.engine.recordFields("note", "n", mapOf("x" to JsonPrimitive(1))) }
        assertFailsWith<IllegalArgumentException> { a.engine.record("project", "p", "{}") }
    }

    @Test
    fun joinIsOrderIndependentAndIdempotent() {
        val h = { w: Long, n: String -> Hlc(w, 0, n) }
        val x = FieldRecord.update(null, mapOf("a" to JsonPrimitive(1), "b" to JsonPrimitive(1)), h(1, "x"))
        val y = FieldRecord.update(x, mapOf("b" to JsonPrimitive(2)), h(5, "y"))
        val z = FieldRecord.update(x, mapOf("a" to JsonPrimitive(3), "c" to JsonPrimitive(3)), h(4, "z"))
        val yz = FieldRecord.join(y, z)
        assertEquals(yz, FieldRecord.join(z, y))
        assertEquals(yz, FieldRecord.join(yz, y))
        assertEquals(FieldRecord.join(FieldRecord.join(x, y), z), FieldRecord.join(x, FieldRecord.join(y, z)))
        val v = FieldRecord.values(yz!!)
        assertEquals("3", v["a"].toString()); assertEquals("2", v["b"].toString()); assertEquals("3", v["c"].toString())
        assertNull(FieldRecord.join(y, null))
    }

    @Test
    fun malformedOrFutureStampedBodiesAreRejected() {
        val now = Hlc(10, 0, "d")
        assertFalse(FieldRecord.isValid("{}", now))
        assertFalse(FieldRecord.isValid("""{"leash.fields":1,"f":{"a":1},"s":{}}""", now))
        assertFalse(FieldRecord.isValid(FieldRecord.update(null, mapOf("a" to JsonPrimitive(1)), Hlc(11, 0, "d")), now))
        assertTrue(FieldRecord.isValid(FieldRecord.update(null, mapOf("a" to JsonPrimitive(1)), Hlc(10, 0, "d")), now))
    }
}
