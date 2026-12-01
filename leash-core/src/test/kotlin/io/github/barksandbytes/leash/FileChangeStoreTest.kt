package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import io.github.barksandbytes.leash.sync.Change
import io.github.barksandbytes.leash.sync.Command
import io.github.barksandbytes.leash.sync.FileChangeStore
import io.github.barksandbytes.leash.sync.HlcClock
import io.github.barksandbytes.leash.sync.RecordType
import io.github.barksandbytes.leash.sync.StoreCodec
import io.github.barksandbytes.leash.sync.StoreCorruptException
import io.github.barksandbytes.leash.sync.SyncAdapter
import io.github.barksandbytes.leash.sync.SyncEngine
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FileChangeStoreTest {
    private val me = DeviceIdentity.generate("Phone")
    private val group = MembershipLog.found(me)

    private object NoApp : SyncAdapter {
        override val recordTypes = listOf(RecordType("note"))
        override fun apply(changes: List<Change>) {}
        override fun onCommand(command: Command) = "ok"
    }

    /** XOR "encryption" that is enough to show the codec is used and tampering is caught. */
    private object Xor : StoreCodec {
        override fun seal(plain: ByteArray) = byteArrayOf(0x5A) + plain.map { (it.toInt() xor 0x5A).toByte() }
        override fun open(sealed: ByteArray): ByteArray {
            require(sealed.isNotEmpty() && sealed[0] == 0x5A.toByte()) { "bad" }
            return sealed.drop(1).map { (it.toInt() xor 0x5A).toByte() }.toByteArray()
        }
    }

    private fun dir(): File = Files.createTempDirectory("leash-store").toFile()

    private fun engine(store: FileChangeStore, time: () -> Long = { 1_000_000 }) =
        SyncEngine("store.test", me, group, store, NoApp, HlcClock(me.info.id, time), now = time)

    @Test
    fun survivesReopen() {
        val f = File(dir(), "changes.log")
        FileChangeStore(f, Xor).use { s ->
            val e = engine(s)
            e.record("note", "1", "first")
            e.record("note", "1", "second")
            e.record("note", "2", "other")
        }
        FileChangeStore(f, Xor).use { s ->
            assertEquals("second", s.current("note", "1")?.body)
            assertEquals("other", s.current("note", "2")?.body)
            assertEquals(3, s.since(emptyMap()).size)
            assertEquals(1, s.versionVector().size)
            // New local changes still sort after the reloaded ones.
            val c = engine(s).record("note", "1", "third")
            assertTrue(c.hlc > s.since(emptyMap()).first().hlc)
        }
        assertFalse(f.readText(Charsets.ISO_8859_1).contains("second"), "the codec sealed every frame")
    }

    @Test
    fun aFrameCutShortByACrashIsDropped() {
        val f = File(dir(), "changes.log")
        FileChangeStore(f).use { engine(it).record("note", "1", "kept") }
        val good = f.length()
        f.appendBytes(byteArrayOf(0, 0, 0, 50, 1, 2, 3))
        FileChangeStore(f).use { s ->
            assertEquals("kept", s.current("note", "1")?.body)
            engine(s).record("note", "2", "after crash")
        }
        assertTrue(f.length() > good)
        FileChangeStore(f).use { assertEquals("after crash", it.current("note", "2")?.body) }
    }

    @Test
    fun damageInTheMiddleIsReportedNotIgnored() {
        val f = File(dir(), "changes.log")
        FileChangeStore(f, Xor).use { s -> engine(s).apply { record("note", "1", "a"); record("note", "2", "b") } }
        RandomAccessFile(f, "rw").use { it.seek(4); it.write(0x00) }
        assertFailsWith<StoreCorruptException> { FileChangeStore(f, Xor) }
    }

    @Test
    fun pruningAndCompactionKeepTheLiveLog() {
        val f = File(dir(), "changes.log")
        var t = 1_000_000L
        FileChangeStore(f).use { s ->
            val e = engine(s) { t }
            repeat(1_500) { i -> t++; e.record("note", "keep", "v$i") }
            e.record("note", "gone", "x")
            e.record("note", "gone", null)
            t += 10_000
            s.pruneTombstones(t)
            assertNull(s.current("note", "gone"))
            s.compact()
        }
        FileChangeStore(f).use { s ->
            assertEquals("v1499", s.current("note", "keep")?.body)
            assertNull(s.current("note", "gone"))
            assertEquals(1_500, s.since(emptyMap()).size)
        }
    }
}
