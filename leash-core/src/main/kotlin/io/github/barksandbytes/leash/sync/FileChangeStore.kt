package io.github.barksandbytes.leash.sync

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.Closeable
import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Seals and opens each saved frame, so the app can encrypt Leash's change log with its own key
 * (Android Keystore, Windows DPAPI...). [open] must throw if a frame was altered.
 */
interface StoreCodec {
    fun seal(plain: ByteArray): ByteArray
    fun open(sealed: ByteArray): ByteArray

    companion object {
        /** No encryption: only for data that is not private, or for tests. */
        val Plain: StoreCodec = object : StoreCodec {
            override fun seal(plain: ByteArray) = plain
            override fun open(sealed: ByteArray) = sealed
        }
    }
}

class StoreCorruptException(message: String) : IOException(message)

/**
 * A [ChangeStore] kept in one file: an append-only journal of length-prefixed frames, each sealed by
 * [codec]. Everything is also held in memory. On open the journal is replayed; a frame cut short by a
 * crash at the end is dropped, but a damaged frame anywhere else throws [StoreCorruptException]
 * rather than silently losing changes. The journal is rewritten (atomically, via a temporary file)
 * when it has grown well past the live log. Writes become durable on [commit].
 */
class FileChangeStore(private val file: File, private val codec: StoreCodec = StoreCodec.Plain) : ChangeStore, Closeable {
    @Serializable
    private data class Entry(val change: Change? = null, val current: Boolean = false, val pruneBefore: Long? = null)

    private val json = Json { ignoreUnknownKeys = true }
    private val mem = MemoryChangeStore()
    private var frames = 0
    private var out: FileOutputStream? = null
    private var dirty = false

    init {
        file.absoluteFile.parentFile?.mkdirs()
        val goodLength = load()
        if (file.exists() && file.length() != goodLength) {
            // Cut off a frame left half-written by a crash.
            FileOutputStream(file, true).use { it.channel.truncate(goodLength) }
        }
        if (frames > 2 * mem.size() + COMPACT_SLACK) compact() else out = FileOutputStream(file, true)
    }

    /** Replays the journal; returns the length of its intact part. */
    private fun load(): Long {
        if (!file.exists()) return 0
        var good = 0L
        DataInputStream(file.inputStream().buffered()).use { input ->
            while (true) {
                val len = try { input.readInt() } catch (e: EOFException) { break }
                if (len < 0 || len > MAX_FRAME) throw StoreCorruptException("Change log damaged at byte $good")
                val sealed = ByteArray(len)
                try { input.readFully(sealed) } catch (e: EOFException) { break }
                val entry = try {
                    json.decodeFromString(Entry.serializer(), codec.open(sealed).decodeToString())
                } catch (e: Exception) {
                    throw StoreCorruptException("Change log damaged at byte $good")
                }
                when {
                    entry.change != null -> mem.accept(entry.change, entry.current)
                    entry.pruneBefore != null -> mem.pruneTombstones(entry.pruneBefore)
                }
                frames++
                good += 4 + len
            }
        }
        return good
    }

    private fun frame(entry: Entry): ByteArray {
        val sealed = codec.seal(json.encodeToString(Entry.serializer(), entry).toByteArray())
        require(sealed.size <= MAX_FRAME) { "Change too large to save" }
        val b = ByteArray(4 + sealed.size)
        b[0] = (sealed.size ushr 24).toByte(); b[1] = (sealed.size ushr 16).toByte(); b[2] = (sealed.size ushr 8).toByte(); b[3] = sealed.size.toByte()
        sealed.copyInto(b, 4)
        return b
    }

    private fun append(entry: Entry) {
        val o = out ?: throw IOException("Change store is closed")
        o.write(frame(entry))
        frames++
        dirty = true
    }

    /** Rewrites the journal with just the live log. */
    @Synchronized fun compact() {
        out?.close()
        out = null
        val tmp = File(file.path + ".tmp")
        val entries = mem.snapshot()
        FileOutputStream(tmp).use { o ->
            val buf = o.buffered()
            for ((c, cur) in entries) buf.write(frame(Entry(change = c, current = cur)))
            buf.flush()
            o.fd.sync()
        }
        try {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: AtomicMoveNotSupportedException) {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        frames = entries.size
        dirty = false
        out = FileOutputStream(file, true)
    }

    @Synchronized override fun has(origin: String, hlc: Hlc) = mem.has(origin, hlc)
    @Synchronized override fun current(type: String, id: String) = mem.current(type, id)
    @Synchronized override fun versionVector() = mem.versionVector()
    @Synchronized override fun since(vector: Map<String, Hlc>) = mem.since(vector)

    @Synchronized override fun accept(change: Change, isCurrent: Boolean) {
        if (mem.has(change.origin, change.hlc)) return
        append(Entry(change = change, current = isCurrent))
        mem.accept(change, isCurrent)
    }

    @Synchronized override fun pruneTombstones(beforeMillis: Long) {
        append(Entry(pruneBefore = beforeMillis))
        mem.pruneTombstones(beforeMillis)
        commit()
        if (frames > 2 * mem.size() + COMPACT_SLACK) compact()
    }

    @Synchronized override fun commit() {
        val o = out ?: return
        if (!dirty) return
        o.flush()
        o.fd.sync()
        dirty = false
    }

    @Synchronized override fun close() {
        commit()
        out?.close()
        out = null
    }

    companion object {
        const val MAX_FRAME = 4 * 1024 * 1024
        private const val COMPACT_SLACK = 1_000
    }
}
