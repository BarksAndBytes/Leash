package io.github.barksandbytes.leash.tor

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/**
 * Finds a Tor executable packaged on the classpath by Briar's binary artifacts (BSD-3-clause, checked in CI):
 * add `runtimeOnly("org.briarproject:tor-windows:0.4.9.15")` on Windows or `tor-linux` on Linux / Raspberry Pi.
 * Android apps use Guardian Project's `tor-android` instead (see [TorProcess]).
 */
object BundledTor {
    /** Resource path inside the Briar jar for this machine, or null if none fits. */
    fun resourcePath(osName: String = System.getProperty("os.name"), arch: String = System.getProperty("os.arch")): String? {
        val os = osName.lowercase()
        val a = arch.lowercase()
        return when {
            os.startsWith("windows") && (a == "amd64" || a == "x86_64") -> "x86_64/tor.exe"
            os.startsWith("linux") && (a == "amd64" || a == "x86_64") -> "x86_64/tor"
            os.startsWith("linux") && (a == "aarch64" || a == "arm64") -> "aarch64/tor"
            os.startsWith("linux") && a.startsWith("arm") -> "armhf/tor"
            else -> null
        }
    }

    /**
     * Copies the packaged binary into [dir] and returns it, or null when the artifact for this platform is
     * not on the classpath. The copy is checked against the packaged bytes on every call, so a binary
     * swapped on disk is replaced before Tor starts. [dir] is made private to this user.
     */
    fun extract(dir: File): File? {
        val path = resourcePath() ?: return null
        val loader = BundledTor::class.java.classLoader
        val expected = loader.getResourceAsStream(path)?.use { sha256(it.readBytes()) } ?: return null
        OwnerOnly.directory(dir)
        val target = File(dir, path.substringAfter('/'))
        val current = if (target.isFile && !Files.isSymbolicLink(target.toPath())) sha256(target.readBytes()) else null
        if (current == null || !MessageDigest.isEqual(current, expected)) {
            val tmp = Files.createTempFile(dir.toPath(), "tor", ".tmp")
            try {
                loader.getResourceAsStream(path)!!.use { input -> Files.newOutputStream(tmp).use { input.copyTo(it) } }
                if (!MessageDigest.isEqual(sha256(Files.readAllBytes(tmp)), expected)) throw TorException("Tor binary changed while copying")
                Files.move(tmp, target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } finally {
                Files.deleteIfExists(tmp)
            }
        }
        target.setExecutable(true, true)
        return target
    }

    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
}
