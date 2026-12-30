plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val envGithubRepo = (System.getenv("GITHUB_REPOSITORY")?.takeIf { it.isNotBlank() } ?: "ivanporud-cpu/por.iv.dns").trim()
    .replace("\\", "\\\\")
    .replace("\"", "\\\"")

val envNdkVersion = (System.getenv("ANDROID_NDK_VERSION") ?: "").trim()

val signingStorePath = (System.getenv("SIGNING_KEYSTORE_PATH") ?: "").trim()
val signingStorePass = System.getenv("SIGNING_STORE_PASSWORD").takeIf { !it.isNullOrBlank() } ?: "smartdns2026"
val signingKeyAlias = System.getenv("SIGNING_KEY_ALIAS").takeIf { !it.isNullOrBlank() } ?: "smartdns"
val signingKeyPass = System.getenv("SIGNING_KEY_PASSWORD").takeIf { !it.isNullOrBlank() } ?: "smartdns2026"

// --- Автоматический инкремент версии при каждой автосборке (CI и локально) ---
val baseCode = 270
val baseMajor = 2
val baseMinor = 10
val basePatch = 0

val isCiBuild = (System.getenv("CI") ?: "").equals("true", ignoreCase = true) ||
    !System.getenv("GITHUB_RUN_NUMBER").isNullOrBlank()

val buildOffset: Int = if (isCiBuild) {
    (System.getenv("GITHUB_RUN_NUMBER") ?: "1").trim().toIntOrNull()?.coerceAtLeast(1) ?: 1
} else {
    val counterFile = file("local_build_counter.txt")
    val prev = if (counterFile.isFile) {
        counterFile.readText().trim().toIntOrNull() ?: 0
    } else {
        0
    }
    val next = prev + 1
    val requestedTasks = gradle.startParameter.taskNames.joinToString(" ").lowercase()
    if (requestedTasks.contains("assemble") || requestedTasks.contains("bundle") || requestedTasks.contains("package")) {
        try {
            counterFile.writeText(next.toString())
        } catch (_: Exception) {
        }
    }
    next
}

val computedCode = baseCode + buildOffset
val computedName = "$baseMajor.$baseMinor.${basePatch + buildOffset}"
println(">>> PorivNet Auto-Version: v$computedName (code=$computedCode, CI=$isCiBuild)")

val abis = setOf("armeabi-v7a", "arm64-v8a")

android {
    namespace = "ru.muratoptimizer.smartdns"
    compileSdk = 35
    if (envNdkVersion.isNotEmpty()) {
        ndkVersion = envNdkVersion
    }

    defaultConfig {
        applicationId = "ru.muratoptimizer.smartdns"
        minSdk = 24
        targetSdk = 35
        versionCode = computedCode
        versionName = computedName

        buildConfigField("String", "DEFAULT_GITHUB_REPO", "\"$envGithubRepo\"")
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("armeabi-v7a", "arm64-v8a")
            isUniversalApk = true
        }
    }

    buildFeatures {
        buildConfig = true
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs", "src/main/xrayLibs", "src/main/tglibs")
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += "**/libxray.so"
            keepDebugSymbols += "**/libtgwsproxy.so"
        }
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
            isMinifyEnabled = true
            isShrinkResources = false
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
    implementation("net.java.dev.jna:jna:5.14.0@aar")
}

tasks.register("exportVersionInfo") {
    group = "versioning"
    description = "Exports computed version info for CI/CD release workflows"
    doLast {
        val outFile = layout.buildDirectory.file("version_info.env").get().asFile
        outFile.parentFile.mkdirs()
        outFile.writeText(
            "VERSION_NAME=$computedName\nVERSION_CODE=$computedCode\n"
        )
        println("Exported version info to ${outFile.absolutePath}")
    }
}

fun resolveNdkBuildExecutable(): File {
    val isWin = System.getProperty("os.name").startsWith("Windows", ignoreCase = true)
    val binName = if (isWin) "ndk-build.cmd" else "ndk-build"

    val candidates = mutableListOf<File>()
    for (envKey in listOf("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_NDK_LATEST_HOME")) {
        val dir = System.getenv(envKey)?.trim().orEmpty()
        if (dir.isNotEmpty()) candidates.add(File(dir, binName))
    }
    try {
        candidates.add(File(android.ndkDirectory, binName))
    } catch (_: Exception) {
    }
    for (sdkKey in listOf("ANDROID_SDK_ROOT", "ANDROID_HOME")) {
        val sdk = System.getenv(sdkKey)?.trim().orEmpty()
        if (sdk.isNotEmpty()) {
            val ndkParent = File(sdk, "ndk")
            if (ndkParent.isDirectory) {
                ndkParent.listFiles()
                    ?.filter { it.isDirectory }
                    ?.sortedByDescending { it.name }
                    ?.forEach { candidates.add(File(it, binName)) }
            }
        }
    }
    return candidates.firstOrNull { it.isFile }
        ?: throw GradleException(
            "ndk-build не найден! Проверены пути: " + candidates.joinToString(", ") { it.absolutePath }
        )
}

tasks.register("runNdkBuild") {
    group = "build"
    description = "Builds libhev-socks5-tunnel.so for all ABIs via ndk-build"
    doLast {
        val required = abis.map { file("src/main/jniLibs/$it/libhev-socks5-tunnel.so") }
        if (required.all { it.isFile }) {
            println("libhev-socks5-tunnel.so already built for all ABIs, skipping ndk-build")
            return@doLast
        }
        val hevAndroidMk = file("src/main/jni/hev-socks5-tunnel/Android.mk")
        if (!hevAndroidMk.isFile) {
            throw GradleException(
                "Отсутствуют исходники app/src/main/jni/hev-socks5-tunnel/Android.mk. " +
                    "Выполните: git clone --depth 1 --recursive https://github.com/heiher/hev-socks5-tunnel.git app/src/main/jni/hev-socks5-tunnel"
            )
        }
        val ndkBuild = resolveNdkBuildExecutable()
        println("Using ndk-build: ${ndkBuild.absolutePath}")
        exec {
            workingDir = projectDir
            executable = ndkBuild.absolutePath
            args(
                "-j4",
                "NDK_PROJECT_PATH=build/intermediates/ndkBuild",
                "NDK_LIBS_OUT=src/main/jniLibs",
                "APP_BUILD_SCRIPT=src/main/jni/Android.mk",
                "NDK_APPLICATION_MK=src/main/jni/Application.mk"
            )
        }
        val missing = required.filterNot { it.isFile }
        if (missing.isNotEmpty()) {
            throw GradleException(
                "libhev-socks5-tunnel.so не собран для ABI: " +
                    missing.joinToString { it.parentFile.name }
            )
        }
    }
}

tasks.matching { it.name == "preBuild" }.configureEach {
    dependsOn("runNdkBuild", "exportVersionInfo")
}
