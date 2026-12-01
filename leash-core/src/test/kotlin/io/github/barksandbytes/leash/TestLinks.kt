package io.github.barksandbytes.leash

import io.github.barksandbytes.leash.channel.Link
import io.github.barksandbytes.leash.membership.MembershipLog
import io.github.barksandbytes.leash.pairing.DeviceIdentity
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit

class TestSocketLink(private val socket: Socket) : Link {
    init {
        socket.soTimeout = 10_000
    }

    override val input: InputStream = socket.getInputStream().buffered()
    override val output: OutputStream = socket.getOutputStream().buffered()
    override val peerLabel: String = "test"
    override fun close() = socket.close()
}

/** A connected pair of links over loopback TCP. */
fun linkPair(): Pair<Link, Link> {
    ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
        val client = Socket(InetAddress.getLoopbackAddress(), server.localPort)
        val accepted = server.accept()
        return TestSocketLink(client) to TestSocketLink(accepted)
    }
}

/** Runs [a] and [b] at the same time and returns both results (or rethrows the first failure). */
fun <A, B> both(a: () -> A, b: () -> B): Pair<Result<A>, Result<B>> {
    val pool = Executors.newFixedThreadPool(2)
    try {
        val fa: Future<A> = pool.submit(Callable { a() })
        val fb: Future<B> = pool.submit(Callable { b() })
        fun <T> Future<T>.res(): Result<T> = runCatching { get(20, TimeUnit.SECONDS) }
            .recoverCatching { e -> throw (e as? java.util.concurrent.ExecutionException)?.cause ?: e }
        return fa.res() to fb.res()
    } finally {
        pool.shutdownNow()
    }
}

/** Adds [who] to the group with its own binding proof, as pairing would. */
fun MembershipLog.addDevice(by: DeviceIdentity, who: DeviceIdentity, nowMillis: Long = System.currentTimeMillis()): MembershipLog =
    add(by, who.info, MembershipLog.bindingProof(who, groupId), nowMillis)
