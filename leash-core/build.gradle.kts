plugins {
    alias(libs.plugins.kotlin.serialization)
}

dependencies {
    "api"(project(":leash-crypto"))
    "api"(libs.kotlinx.coroutines.core)
    "implementation"(libs.kotlinx.serialization.json)
    "testImplementation"(kotlin("test"))
    "testImplementation"(libs.kotlinx.coroutines.test)
}
