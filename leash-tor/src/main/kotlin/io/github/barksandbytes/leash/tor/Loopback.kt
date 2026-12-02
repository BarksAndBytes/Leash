package io.github.barksandbytes.leash.tor

import java.net.InetAddress

/**
 * Where Tor's control, SOCKS and onion-forwarding ports live: always IPv4
 * 127.0.0.1, because that's where Leash tells Tor to listen. Not
 * [InetAddress.getLoopbackAddress], which is ::1 on Android (where Tor isn't
 * listening, so every connection to it was refused).
 */
internal val TOR_LOOPBACK: InetAddress = InetAddress.getByAddress("localhost", byteArrayOf(127, 0, 0, 1))
