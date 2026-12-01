package io.github.barksandbytes.leash.tor

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions

/** Creates folders readable only by this user, and refuses folders others can write to. */
internal object OwnerOnly {
    private val posix = runCatching { java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix") }.getOrDefault(false)

    fun directory(dir: File) {
        val path = dir.toPath()
        if (!Files.exists(path)) {
            if (posix) {
                Files.createDirectories(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            } else {
                Files.createDirectories(path)
            }
        }
        if (Files.isSymbolicLink(path)) throw TorException("Refusing to use a symbolic link as a Tor folder: $dir")
        if (posix) {
            val perms = Files.getPosixFilePermissions(path)
            if (PosixFilePermission.GROUP_WRITE in perms || PosixFilePermission.OTHERS_WRITE in perms) {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))
            }
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))
        }
        // On Windows, folders under the user's profile (%APPDATA%, %LOCALAPPDATA%) are private to the user;
        // apps should put Tor's folders there.
    }
}
