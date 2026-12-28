package ru.muratoptimizer.smartdns

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.FileProvider
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import org.json.JSONObject
import ru.muratoptimizer.smartdns.mirage.MirageClient
import java.io.File
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit

data class ReleaseInfo(
    val tagName: String,
    val versionClean: String,
    val title: String,
    val notes: String,
    val apkUrl: String,
    val apkName: String,
    val apkSizeBytes: Long,
    val htmlUrl: String
)

data class UpdateCheckResult(
    val ok: Boolean,
    val hasUpdate: Boolean = false,
    val currentVersion: String = BuildConfig.VERSION_NAME,
    val release: ReleaseInfo? = null,
    val error: String = ""
)

enum class InstallLaunchStatus {
    LAUNCHED,
    NEEDS_PERMISSION,
    FAILED
}

object GithubUpdater {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    private val vkTurnClient: OkHttpClient = OkHttpClient.Builder()
        .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", MirageClient.LOCAL_MIRAGE_SOCKS_PORT)))
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val fake = MirageClient.allocateFakeIpForHost(hostname)
                if (fake != null) return listOf(fake)
                return Dns.SYSTEM.lookup(hostname)
            }
        })
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(120, TimeUnit.SECONDS)
        .writeTimeout(20, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    private fun executeRequest(req: Request, label: String): Response {
        if (MirageClient.isVkTurnRunning()) {
            DiagLogger.i("UPD", "$label через VK-TURN (SOCKS5 127.0.0.1:${MirageClient.LOCAL_MIRAGE_SOCKS_PORT})")
            try {
                return vkTurnClient.newCall(req).execute()
            } catch (exc: Exception) {
                DiagLogger.w("UPD", "VK-TURN для $label не ответил (${exc.message}) — пробую напрямую")
            }
        }
        return client.newCall(req).execute()
    }

    fun normalizeRepo(raw: String?): String {
        var s = (raw ?: "").trim()
        if (s.isEmpty()) return ""
        s = s.removePrefix("https://").removePrefix("http://")
        s = s.removePrefix("www.")
        if (s.startsWith("github.com/")) {
            s = s.removePrefix("github.com/")
        }
        s = s.trim('/')
        if (s.endsWith(".git")) {
            s = s.removeSuffix(".git")
        }
        val parts = s.split('/').filter { it.isNotBlank() }
        if (parts.size < 2) return ""
        val owner = parts[0]
        val repo = parts[1]
        if (owner.any { it.isWhitespace() } || repo.any { it.isWhitespace() }) return ""
        return "$owner/$repo"
    }

    fun cleanVersion(raw: String): String {
        return raw.trim().removePrefix("v").removePrefix("V").substringBefore('-').substringBefore('+').trim()
    }

    fun isNewerVersion(remoteTag: String, currentVersion: String): Boolean {
        val rParts = cleanVersion(remoteTag).split('.').mapNotNull { it.toIntOrNull() }
        val cParts = cleanVersion(currentVersion).split('.').mapNotNull { it.toIntOrNull() }
        if (rParts.isEmpty() || cParts.isEmpty()) return false
        val maxLen = maxOf(rParts.size, cParts.size)
        for (i in 0 until maxLen) {
            val rv = rParts.getOrElse(i) { 0 }
            val cv = cParts.getOrElse(i) { 0 }
            if (rv > cv) return true
            if (rv < cv) return false
        }
        return false
    }

    fun checkLatestRelease(rawRepo: String, currentVersion: String = BuildConfig.VERSION_NAME): UpdateCheckResult {
        val repo = normalizeRepo(rawRepo)
        if (repo.isEmpty()) {
            return UpdateCheckResult(
                ok = false,
                currentVersion = currentVersion,
                error = "Не указан GitHub-репозиторий (формат: owner/repo)"
            )
        }

        val apiUrl = "https://api.github.com/repos/$repo/releases/latest"
        DiagLogger.i("UPD", "Проверка обновлений: $apiUrl (текущая v$currentVersion)")
        val req = Request.Builder()
            .url(apiUrl)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "PorivNet-AndroidTV/$currentVersion")
            .get()
            .build()

        return try {
            executeRequest(req, "проверка GitHub").use { resp ->
                if (resp.code == 404) {
                    DiagLogger.w("UPD", "Релизы не найдены (HTTP 404) в $repo")
                    return UpdateCheckResult(
                        ok = false,
                        currentVersion = currentVersion,
                        error = "Релизы в $repo не найдены (HTTP 404). Проверьте имя репозитория и что он публичный."
                    )
                }
                if (!resp.isSuccessful) {
                    DiagLogger.w("UPD", "GitHub API вернул HTTP ${resp.code}")
                    return UpdateCheckResult(
                        ok = false,
                        currentVersion = currentVersion,
                        error = "GitHub API ответил HTTP ${resp.code}"
                    )
                }
                val bodyStr = resp.body?.string().orEmpty()
                val json = JSONObject(bodyStr)
                val tag = json.optString("tag_name", "").trim()
                val title = json.optString("name", tag).trim().ifEmpty { tag }
                val notes = json.optString("body", "").trim()
                val htmlUrl = json.optString("html_url", "https://github.com/$repo/releases/latest").trim()

                var bestApkUrl = ""
                var bestApkName = ""
                var bestApkSize = 0L
                var bestScore = Int.MIN_VALUE
                val supportedAbis = Build.SUPPORTED_ABIS?.toList().orEmpty()
                val primaryAbi = supportedAbis.firstOrNull().orEmpty().lowercase()
                val assets = json.optJSONArray("assets")
                if (assets != null) {
                    for (i in 0 until assets.length()) {
                        val a = assets.optJSONObject(i) ?: continue
                        val aName = a.optString("name", "").trim()
                        val aUrl = a.optString("browser_download_url", "").trim()
                        val aSize = a.optLong("size", 0L)
                        if (aName.endsWith(".apk", ignoreCase = true) && aUrl.startsWith("https://")) {
                            val low = aName.lowercase()
                            val isArm64 = low.contains("arm64") || low.contains("v8a")
                            val isArm32 = low.contains("armeabi") || low.contains("v7a") || low.contains("arm32")
                            val isX86_64 = low.contains("x86_64")
                            val isX86 = !isX86_64 && low.contains("x86")
                            val hasAbiTag = isArm64 || isArm32 || isX86_64 || isX86
                            val isUniversal = !hasAbiTag || low.contains("universal")

                            var score = 0
                            score += when {
                                primaryAbi == "arm64-v8a" && isArm64 -> 100
                                primaryAbi == "armeabi-v7a" && isArm32 -> 100
                                primaryAbi == "x86_64" && isX86_64 -> 100
                                primaryAbi == "x86" && isX86 -> 100
                                isUniversal -> 70
                                (isArm64 && supportedAbis.any { it.equals("arm64-v8a", true) }) -> 50
                                (isArm32 && supportedAbis.any { it.equals("armeabi-v7a", true) }) -> 50
                                else -> -100
                            }
                            if (low.contains("release")) score += 10
                            if (low.contains("debug")) score -= 60
                            if (score > bestScore) {
                                bestScore = score
                                bestApkUrl = aUrl
                                bestApkName = aName
                                bestApkSize = aSize
                            }
                        }
                    }
                }

                val verClean = cleanVersion(tag)
                val newer = isNewerVersion(tag, currentVersion)
                val rel = ReleaseInfo(
                    tagName = tag,
                    versionClean = verClean,
                    title = title,
                    notes = notes,
                    apkUrl = bestApkUrl,
                    apkName = bestApkName,
                    apkSizeBytes = bestApkSize,
                    htmlUrl = htmlUrl
                )
                DiagLogger.i("UPD", "Последний релиз: $tag (newer=$newer, apk=${bestApkName.ifEmpty { "none" }})")
                UpdateCheckResult(
                    ok = true,
                    hasUpdate = newer,
                    currentVersion = currentVersion,
                    release = rel
                )
            }
        } catch (exc: Exception) {
            DiagLogger.w("UPD", "Ошибка проверки обновлений: ${exc.javaClass.simpleName}: ${exc.message}")
            UpdateCheckResult(
                ok = false,
                currentVersion = currentVersion,
                error = "Ошибка сети при проверке GitHub: ${exc.message ?: exc.javaClass.simpleName}"
            )
        }
    }

    fun downloadApk(
        context: Context,
        release: ReleaseInfo,
        onProgress: (percent: Int) -> Unit
    ): Pair<File?, String> {
        if (release.apkUrl.isBlank()) {
            return null to "В релизе ${release.tagName} отсутствует прикреплённый .apk файл."
        }
        val updDir = File(context.cacheDir, "updates")
        if (!updDir.exists()) updDir.mkdirs()

        val safeTag = release.tagName.ifBlank { release.versionClean }
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
        val safeName = "PorivNet_${safeTag}.apk"
        val outFile = File(updDir, safeName)

        // Кэш APK с привязкой к версии: если эта же версия уже скачана и целая — не перекачиваем!
        if (outFile.exists() && outFile.length() >= 100_000L) {
            val sizeOk = release.apkSizeBytes <= 0L || outFile.length() == release.apkSizeBytes
            val zipMagicOk = try {
                outFile.inputStream().use { inp ->
                    val b0 = inp.read()
                    val b1 = inp.read()
                    b0 == 0x50 && b1 == 0x4B // 'PK'
                }
            } catch (_: Exception) { false }
            if (sizeOk && zipMagicOk) {
                DiagLogger.i("UPD", "Использую кэшированный APK для ${release.tagName}: ${outFile.name} (${outFile.length()} Б)")
                onProgress(100)
                return outFile to ""
            }
        }

        // Новая версия или битый кэш — удаляем старые APK и качаем заново
        updDir.listFiles()?.forEach { f ->
            try { f.delete() } catch (_: Exception) {}
        }

        DiagLogger.i("UPD", "Скачивание APK: ${release.apkUrl}")
        val req = Request.Builder()
            .url(release.apkUrl)
            .header("User-Agent", "PorivNet-AndroidTV/${BuildConfig.VERSION_NAME}")
            .get()
            .build()

        return try {
            executeRequest(req, "загрузка APK").use { resp ->
                if (!resp.isSuccessful) {
                    return null to "Ошибка загрузки APK (HTTP ${resp.code})"
                }
                val body = resp.body ?: return null to "Пустой ответ при загрузке APK"
                val total = if (body.contentLength() > 0) body.contentLength() else release.apkSizeBytes
                var downloaded = 0L
                var lastPct = -1

                body.byteStream().use { inp ->
                    FileOutputStream(outFile).use { out ->
                        val buf = ByteArray(16384)
                        while (true) {
                            val n = inp.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            downloaded += n
                            if (total > 0) {
                                val pct = ((downloaded * 100L) / total).toInt().coerceIn(0, 100)
                                if (pct != lastPct && (pct == 100 || pct - lastPct >= 4)) {
                                    lastPct = pct
                                    onProgress(pct)
                                }
                            }
                        }
                        out.flush()
                    }
                }
                if (outFile.length() < 100_000L) {
                    outFile.delete()
                    return null to "Скачанный файл слишком мал (${outFile.length()} Б) — возможно, ошибка загрузки"
                }
                DiagLogger.i("UPD", "APK скачан успешно: ${outFile.name} (${outFile.length()} Б)")
                outFile to ""
            }
        } catch (exc: Exception) {
            try { outFile.delete() } catch (_: Exception) {}
            DiagLogger.e("UPD", "Сбой скачивания APK: ${exc.javaClass.simpleName}: ${exc.message}")
            null to "Ошибка скачивания: ${exc.message ?: exc.javaClass.simpleName}"
        }
    }

    fun launchApkInstall(context: Context, apkFile: File): Pair<InstallLaunchStatus, String> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            if (!context.packageManager.canRequestPackageInstalls()) {
                DiagLogger.i("UPD", "Требуется разрешение «Установка неизвестных приложений»")
                return InstallLaunchStatus.NEEDS_PERMISSION to "Разрешите установку обновлений для PorivNet"
            }
        }
        return try {
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", apkFile)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
            DiagLogger.i("UPD", "Запущен системный установщик для ${apkFile.name}")
            InstallLaunchStatus.LAUNCHED to ""
        } catch (exc: Exception) {
            DiagLogger.e("UPD", "Ошибка запуска установщика APK: ${exc.javaClass.simpleName}: ${exc.message}")
            InstallLaunchStatus.FAILED to (exc.message ?: exc.javaClass.simpleName)
        }
    }
}
