plugins {
    id("com.android.library") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.1.0"
}

android {
    namespace = "app.stentor.sdk"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    sourceSets {
        getByName("main") {
            // Place cross-compiled libstentor_client_ffi.so under src/main/jniLibs/<abi>/
            jniLibs.srcDirs("src/main/jniLibs")
        }
    }
}

dependencies {
    // JNA is required by UniFFI-generated Kotlin bindings for native symbol loading.
    implementation("net.java.dev.jna:jna:5.15.0@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    // Optional: uncomment when enabling the FCM content-free wake adapter.
    // implementation("com.google.firebase:firebase-messaging:24.1.0")
}
