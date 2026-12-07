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

android {
    namespace = "ru.muratoptimizer.smartdns"
    compileSdk = 35

    defaultConfig {
        applicationId = "ru.muratoptimizer.smartdns"
        minSdk = 24
        targetSdk = 35
        versionCode = 7
        versionName = "1.1.4"

        buildConfigField("String", "DEFAULT_GITHUB_REPO", "\"$envGithubRepo\"")
    }

    buildFeatures {
        buildConfig = true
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
            // Единый постоянный ключ подписи: обновления между debug/release и CI-сборками не конфликтуют
            signingConfig = signingConfigs.getByName("stable")
        }
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Постоянный ключ подписи проекта — каждый новый билд GitHub Actions ставится поверх старого без удаления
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
