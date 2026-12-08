plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val envGithubRepo = (System.getenv("GITHUB_REPOSITORY") ?: "").trim()
    .replace("\\", "\\\\")
    .replace("\"", "\\\"")

val signingStorePath = (System.getenv("SIGNING_KEYSTORE_PATH") ?: "").trim()
val signingStorePass = System.getenv("SIGNING_STORE_PASSWORD").takeIf { !it.isNullOrBlank() } ?: "smartdns2026"
val signingKeyAlias = System.getenv("SIGNING_KEY_ALIAS").takeIf { !it.isNullOrBlank() } ?: "smartdns"
val signingKeyPass = System.getenv("SIGNING_KEY_PASSWORD").takeIf { !it.isNullOrBlank() } ?: "smartdns2026"

val abis = setOf("armeabi-v7a", "arm64-v8a", "x86", "x86_64")

android {
    namespace = "ru.muratoptimizer.smartdns"
    compileSdk = 35

    defaultConfig {
        applicationId = "ru.muratoptimizer.smartdns"
        minSdk = 24
        targetSdk = 35
        versionCode = 20
        versionName = "2.0.0"

        buildConfigField("String", "DEFAULT_GITHUB_REPO", "\"$envGithubRepo\"")

        ndk {
            abiFilters.addAll(abis)
        }
    }

    buildFeatures {
        buildConfig = true
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    signingConfigs {
        create("stable") {
            storeFile = if (signingStorePath.isNotEmpty()) {
                file(signingStorePath)
            } else {
                file("smartdns_signing.keystore")
            }
            storePassword = signingStorePass
            keyAlias = signingKeyAlias
            keyPassword = signingKeyPass
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("stable")
        }
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = signingConfigs.getByName("stable")
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
}

tasks.register<Exec>("runNdkBuild") {
    group = "build"
    description = "Builds libhev-socks5-tunnel.so for all ABIs via ndk-build"

    val ndkDir = android.ndkDirectory
    executable = if (System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) {
        "$ndkDir\\ndk-build.cmd"
    } else {
        "$ndkDir/ndk-build"
    }
    setArgs(
        listOf(
            "NDK_PROJECT_PATH=build/intermediates/ndkBuild",
            "NDK_LIBS_OUT=src/main/jniLibs",
            "APP_BUILD_SCRIPT=src/main/jni/Android.mk",
            "NDK_APPLICATION_MK=src/main/jni/Application.mk"
        )
    )
}

tasks.preBuild {
    dependsOn("runNdkBuild")
}
