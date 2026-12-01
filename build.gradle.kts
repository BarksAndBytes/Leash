import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension
import org.gradle.plugins.signing.SigningExtension

plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
}

allprojects {
    group = "io.github.barksandbytes"
    // Release builds set LEASH_VERSION from the git tag (v0.1.0 -> 0.1.0).
    version = System.getenv("LEASH_VERSION") ?: (rootProject.file("VERSION").readText().trim() + "-SNAPSHOT")
}

subprojects {
    apply(plugin = "org.jetbrains.kotlin.jvm")
    apply(plugin = "java-library")
    apply(plugin = "maven-publish")
    apply(plugin = "signing")

    // Java 17 bytecode so the library runs on Android as well as desktop JVMs.
    extensions.configure<KotlinJvmProjectExtension> {
        jvmToolchain(17)
        compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
    }

    extensions.configure<JavaPluginExtension> {
        withSourcesJar()
        withJavadocJar() // Maven Central requires one
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        testLogging { events("passed", "skipped", "failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
    }

    extensions.configure<PublishingExtension> {
        publications {
            create<MavenPublication>("maven") {
                from(components["java"])
                pom {
                    name.set(project.name)
                    description.set("Leash: pair your own devices by QR code and sync app data between them.")
                    url.set("https://github.com/BarksAndBytes/Leash")
                    licenses {
                        license {
                            name.set("Apache-2.0")
                            url.set("https://www.apache.org/licenses/LICENSE-2.0")
                        }
                    }
                    developers {
                        developer {
                            id.set("barksandbytes")
                            name.set("Barks and Bytes")
                            url.set("https://github.com/BarksAndBytes")
                        }
                    }
                    scm {
                        url.set("https://github.com/BarksAndBytes/Leash")
                        connection.set("scm:git:https://github.com/BarksAndBytes/Leash.git")
                    }
                }
            }
        }
        // Release builds publish here first; the release workflow zips this folder for Maven Central.
        repositories {
            maven {
                name = "staging"
                url = uri(rootProject.layout.buildDirectory.dir("staging"))
            }
        }
    }

    // Signs every published file with the Leash release key (secrets SIGNING_KEY / SIGNING_PASSWORD).
    // Without the key (local and PR builds) nothing is signed.
    extensions.configure<SigningExtension> {
        val key = System.getenv("SIGNING_KEY")
        if (!key.isNullOrBlank()) {
            useInMemoryPgpKeys(key, System.getenv("SIGNING_PASSWORD"))
            sign(extensions.getByType<PublishingExtension>().publications)
        }
    }
}
