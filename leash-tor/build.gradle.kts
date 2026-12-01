dependencies {
    "api"(project(":leash-core"))
    "testImplementation"(kotlin("test"))
    "testImplementation"(project(":leash-lan"))
    // Briar's packaged Tor for Linux (BSD-3-clause), used by the live test's "bundled" run.
    "testRuntimeOnly"("org.briarproject:tor-linux:0.4.9.15")
}

// The live test needs network access and a Tor binary; CI runs it in its own job.
// LEASH_TOR_BINARY is a path to tor, or "bundled" to use the tor-linux artifact above.
tasks.named<Test>("test") {
    if (System.getenv("LEASH_TOR_BINARY") == null) {
        filter { excludeTestsMatching("*LiveTorTest*") }
    }
    systemProperty("leash.tor.binary", System.getenv("LEASH_TOR_BINARY") ?: "")
}
