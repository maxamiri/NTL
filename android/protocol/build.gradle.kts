// Pure-JVM module: the NTL protocol core (A4). No Android dependency, so
// `./gradlew --no-daemon :protocol:test` runs without the Android SDK.
plugins {
    kotlin("jvm")
    alias(libs.plugins.ktlint)
}

ktlint {
    debug.set(false)
    outputToConsole.set(true)
    ignoreFailures.set(false)
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
}

dependencies {
    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.serialization.json)
}
