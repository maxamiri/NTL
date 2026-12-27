plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
    id("org.jlleitschuh.gradle.ktlint") version "13.1.0"
}

ktlint {
    debug.set(false)
    android.set(false)
    outputToConsole.set(true)
    ignoreFailures.set(false)
}

android {
    namespace = "io.github.maxamiri.link.common"
    compileSdk = 34

    defaultConfig {
        minSdk = 26

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    kotlinOptions {
        jvmTarget = "11"
    }
}

dependencies {
    // the shared app-side code of the two roles (provisioning, the store, the session
    // keys, the UUID mapping, the log text) lives here and needs the protocol core only. The v1
    // code (DeviceInfo, DeviceList, KeyUtil, Misc) is removed with step 5 (step 9).
    implementation(project(":protocol"))
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
}
