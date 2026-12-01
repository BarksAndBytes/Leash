package io.github.barksandbytes.leash.tor

import java.io.File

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
     * Copies the packaged binary into [dir] (once per version) and returns it, or null when the
     * artifact for this platform is not on the classpath.
     */
    fun extract(dir: File): File? {
        val path = resourcePath() ?: return null
        val url = BundledTor::class.java.classLoader.getResource(path) ?: return null
        dir.mkdirs()
        val target = File(dir, path.substringAfter('/'))
        val stamp = File(dir, "tor.source")
        val source = url.toString()
        if (!target.isFile || !stamp.isFile || stamp.readText() != source) {
            val tmp = File(dir, target.name + ".tmp")
            url.openStream().use { input -> tmp.outputStream().use { input.copyTo(it) } }
            tmp.setExecutable(true, true)
            target.delete()
            if (!tmp.renameTo(target)) throw TorException("Couldn't install the Tor binary")
            stamp.writeText(source)
        }
        target.setExecutable(true, true)
        return target
    }
}
