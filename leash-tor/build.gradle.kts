dependencies {
    "api"(project(":leash-core"))
    "testImplementation"(kotlin("test"))
    "testImplementation"(project(":leash-lan"))
}

// The live test needs a real Tor binary and network access; CI runs it in its own job.
tasks.named<Test>("test") {
    if (System.getenv("LEASH_TOR_BINARY") == null) {
        filter { excludeTestsMatching("*LiveTorTest*") }
    }
    systemProperty("leash.tor.binary", System.getenv("LEASH_TOR_BINARY") ?: "")
}
