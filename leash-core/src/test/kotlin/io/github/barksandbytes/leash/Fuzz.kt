package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.crypto.toHex
import kotlin.random.Random
import kotlin.reflect.KClass
import kotlin.test.fail

/**
 * Small mutation fuzzer: takes valid seed inputs, applies random byte-level mutations, and checks the
 * target only ever fails with the expected exception types. Deterministic by default (fixed seed);
 * CI's fuzz job raises the iteration count with LEASH_FUZZ_SCALE and picks a fresh seed each run.
 */
object Fuzz {
    private val scale: Int = System.getenv("LEASH_FUZZ_SCALE")?.toIntOrNull() ?: 1
    private val baseSeed: Long = System.getenv("LEASH_FUZZ_SEED")?.toLongOrNull() ?: 20261130L

    fun run(
        name: String,
        seeds: List<ByteArray>,
        iterations: Int,
        allowed: Set<KClass<out Throwable>>,
        target: (ByteArray) -> Unit,
    ) {
        require(seeds.isNotEmpty())
        val rnd = Random(baseSeed xor name.hashCode().toLong())
        repeat(iterations * scale) { i ->
            val input = mutate(seeds[rnd.nextInt(seeds.size)], seeds, rnd)
            try {
                target(input)
            } catch (t: Throwable) {
                if (allowed.none { it.isInstance(t) }) {
                    fail("$name: unexpected ${t::class.simpleName} (${t.message}) on iteration $i, seed $baseSeed, input ${input.toHex().take(2000)}", t)
                }
            }
        }
    }

    private val interesting = byteArrayOf(0, 1, 0x7f, 0x80.toByte(), 0xff.toByte(), ':'.code.toByte(), '"'.code.toByte(), '{'.code.toByte(), '}'.code.toByte(), ','.code.toByte())

    fun mutate(seed: ByteArray, all: List<ByteArray>, rnd: Random): ByteArray {
        var b = seed.copyOf()
        repeat(1 + rnd.nextInt(4)) {
            b = when (rnd.nextInt(8)) {
                0 -> if (b.isEmpty()) b else b.also { val i = rnd.nextInt(it.size); it[i] = (it[i].toInt() xor (1 shl rnd.nextInt(8))).toByte() }
                1 -> if (b.isEmpty()) b else b.also { it[rnd.nextInt(it.size)] = rnd.nextInt(256).toByte() }
                2 -> if (b.isEmpty()) b else b.also { it[rnd.nextInt(it.size)] = interesting[rnd.nextInt(interesting.size)] }
                3 -> if (b.isEmpty()) b else { val i = rnd.nextInt(b.size); val n = rnd.nextInt(1, minOf(16, b.size - i) + 1); b.copyOfRange(0, i) + b.copyOfRange(i + n, b.size) }
                4 -> { val i = rnd.nextInt(b.size + 1); b.copyOfRange(0, i) + rnd.nextBytes(rnd.nextInt(1, 17)) + b.copyOfRange(i, b.size) }
                5 -> if (b.isEmpty()) b else b.copyOf(rnd.nextInt(b.size))
                6 -> if (b.isEmpty()) b else { val i = rnd.nextInt(b.size); val n = rnd.nextInt(1, minOf(32, b.size - i) + 1); b.copyOfRange(0, i + n) + b.copyOfRange(i, b.size) }
                else -> { val o = all[rnd.nextInt(all.size)]; val i = rnd.nextInt(b.size + 1); val j = rnd.nextInt(o.size + 1); b.copyOfRange(0, i) + o.copyOfRange(j, o.size) }
            }
        }
        return b
    }
}
