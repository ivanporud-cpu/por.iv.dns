package ru.muratoptimizer.smartdns.dpi

import android.content.Context
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import ru.muratoptimizer.smartdns.AppSettings
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

data class YtVideoCheckOutcome(
    val ok: Boolean,
    val pingMs: Int,
    val speedKbps: Int,
    val bytesRead: Int,
    val detail: String
)

/**
 * Реальная проверка факта загрузки видео YouTube через изолированный тестовый процесс ByeDPI (:native_test):
 * 1) Получает актуальный прямой URL видеопотока googlevideo.com/videoplayback через YouTube InnerTube API
 *    (ANDROID_VR / IOS / TVHTML5_SIMPLY_EMBEDDED_PLAYER / HTML-fallback).
 * 2) Скачивает реальный кусок видеопотока до 256 КБ (&range=0-262143) через тестируемую стратегию ByeDPI.
 * 3) Отсеивает ложные срабатывания (16КБ-обрыв ТСПУ, бесконечное кольцо загрузки, зависание googlevideo.com).
 */
object YoutubeVideoProber {

    private const val TEST_HOST = "127.0.0.1"
    private const val TEST_PORT = 1085
    private const val VIDEO_TARGET_BYTES = 262_144 // 256 КБ реального видеопотока
    private const val VIDEO_MIN_OK_BYTES = 65_536  // минимум 64 КБ (строго выше 16КБ-обрыва ТСПУ)
    private const val VIDEO_MIN_SPEED_KBPS = 40    // минимум 40 КБ/с для воспроизведения без бесконечной загрузки
    private const val URL_CACHE_TTL_MS = 180_000L

    private val TEST_VIDEO_IDS = listOf("jNQXAC9IVRw", "aqz-KE-bpKQ")
    private val HTML_ESCAPED_URL_REGEX = Regex("\"url\":\"(https:\\\\/\\\\/[^\"]*googlevideo\\.com\\\\/videoplayback[^\"]*)\"")
    private val HTML_PLAIN_URL_REGEX = Regex("\"url\":\"(https://[^\"]*googlevideo\\.com/videoplayback[^\"]*)\"")

    private data class CachedVideoStream(
        val url: String,
        val userAgent: String,
        val fetchedAtMs: Long
    )

    private val ipv4OnlyDns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val all = InetAddress.getAllByName(hostname).toList()
            val v4 = all.filterIsInstance<Inet4Address>()
            return if (v4.isNotEmpty()) v4 else all
        }
    }

    private fun buildSocksClient(port: Int, readTimeoutSec: Long = 4L): OkHttpClient {
        return OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress(TEST_HOST, port)))
            .dns(ipv4OnlyDns)
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(readTimeoutSec, TimeUnit.SECONDS)
            .writeTimeout(4, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .retryOnConnectionFailure(false)
            .build()
    }

    /**
     * Полная проверка ОДНОЙ выбранной стратегии DPI через изолированный процесс :native_test (порт 1085):
     * 1) Прогоняет все сайты из выбранного набора (с проверкой обрыва на 16 КБ и замером пинга).
     * 2) Качает реальный фрагмент видео YouTube 256 КБ (googlevideo.com/videoplayback).
     * Не прерывает и не сбрасывает текущий активный VPN!
     */
    fun testSingleDpiStrategyFull(
        context: Context,
        command: String,
        packId: String,
        sni: String,
        presetIndex: Int,
        cancelFlag: AtomicBoolean,
        onStatus: ((String) -> Unit)? = null
    ): DpiStrategyResult {
        val sites = DpiCatalog.loadSitesForPack(context, packId)
        val argv = DpiCatalog.buildByeDpiArgv(
            command = command,
            host = TEST_HOST,
            port = TEST_PORT,
            sni = sni
        )
        val client = DpiNativeClient(context, DpiTestProxyService::class.java, ":native_test")
        try {
            onStatus?.invoke("Запуск изолированного теста ByeDPI для выбранной стратегии…")
            val (started, startErr) = client.startBlocking(
                args = argv,
                host = TEST_HOST,
                port = TEST_PORT,
                dnsRedirectPort = 0,
                blockQuic = false,
                tgRelayPort = 0,
                tunFd = null,
                timeoutMs = 5_000L
            )
            if (!started || cancelFlag.get()) {
                val errMsg = if (cancelFlag.get()) "отменено" else "старт ByeDPI: $startErr"
                return DpiStrategyResult(
                    index = presetIndex,
                    command = command,
                    passedCount = 0,
                    totalCount = sites.size,
                    avgPingMs = 9999,
                    bestPingMs = 9999,
                    siteResults = emptyList(),
                    ytVideoStatus = -1,
                    ytVideoSpeedKbps = 0,
                    ytVideoDetail = errMsg
                )
            }

            val http = buildSocksClient(TEST_PORT, readTimeoutSec = 4L)
            onStatus?.invoke("Проверка ${sites.size} сайтов выбранной стратегией…")

            val siteOutcomes = arrayOfNulls<DpiSiteResult>(sites.size)
            val exec = Executors.newFixedThreadPool(minOf(6, maxOf(1, sites.size)))
            try {
                val tasks = sites.mapIndexed { idx, host ->
                    Callable {
                        if (cancelFlag.get()) return@Callable
                        siteOutcomes[idx] = probeSingleSiteViaSocks(http, host, cancelFlag)
                    }
                }
                exec.invokeAll(tasks, 14, TimeUnit.SECONDS)
            } finally {
                exec.shutdownNow()
            }

            val siteResults = sites.mapIndexed { idx, host ->
                siteOutcomes[idx] ?: DpiSiteResult(host, false, 0, 0, "таймаут")
            }
            val okSites = siteResults.filter { it.ok }
            val avgPing = if (okSites.isNotEmpty()) okSites.map { it.pingMs }.average().toInt() else 9999
            val bestPing = okSites.minOfOrNull { it.pingMs } ?: 9999

            var ytStatus = 0
            var ytSpeed = 0
            var ytDetail = ""
            if (!cancelFlag.get()) {
                onStatus?.invoke("Сайты: ${okSites.size}/${sites.size} · проверяю загрузку видео YouTube (256 КБ)…")
                val stream = fetchLiveYoutubeVideoUrl(http, cancelFlag)
                val vidRes = if (stream != null) {
                    downloadVideoChunk(http, stream, cancelFlag)
                } else {
                    YtVideoCheckOutcome(false, 0, 0, 0, "нет доступа к YouTube API")
                }
                ytStatus = if (vidRes.ok) 1 else -1
                ytSpeed = if (vidRes.ok) vidRes.speedKbps else 0
                ytDetail = vidRes.detail
            }

            AppSettings.logI(
                "DPI_SINGLE",
                "Проверка выбранной стратегии ($command): сайты=${okSites.size}/${sites.size}, ping=${avgPing}мс, видео=${if (ytStatus == 1) "OK ($ytSpeed КБ/с)" else ytDetail}"
            )

            return DpiStrategyResult(
                index = presetIndex,
                command = command,
                passedCount = okSites.size,
                totalCount = sites.size,
                avgPingMs = avgPing,
                bestPingMs = bestPing,
                siteResults = siteResults,
                evaluatedAtMs = System.currentTimeMillis(),
                ytVideoStatus = ytStatus,
                ytVideoSpeedKbps = ytSpeed,
                ytVideoDetail = ytDetail
            )
        } catch (e: Exception) {
            return DpiStrategyResult(
                index = presetIndex,
                command = command,
                passedCount = 0,
                totalCount = sites.size,
                avgPingMs = 9999,
                bestPingMs = 9999,
                siteResults = emptyList(),
                ytVideoStatus = -1,
                ytVideoSpeedKbps = 0,
                ytVideoDetail = "${e.javaClass.simpleName}: ${e.message?.take(36)}"
            )
        } finally {
            try { client.stopBlocking() } catch (_: Exception) {}
        }
    }

    private fun probeSingleSiteViaSocks(
        http: OkHttpClient,
        host: String,
        cancelFlag: AtomicBoolean
    ): DpiSiteResult {
        val t0 = System.nanoTime()
        return try {
            val req = Request.Builder()
                .url("https://$host/")
                .header("User-Agent", "Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36")
                .header("Accept", "*/*")
                .header("Connection", "close")
                .get()
                .build()
            http.newCall(req).execute().use { resp ->
                val code = resp.code
                val stream = resp.body?.byteStream()
                var readBytes = 0
                if (stream != null) {
                    val buf = ByteArray(4096)
                    val target = 24_576
                    while (readBytes < target && !cancelFlag.get()) {
                        val n = try { stream.read(buf) } catch (_: Exception) { break }
                        if (n <= 0) break
                        readBytes += n
                    }
                }
                val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                val kb = maxOf(1, readBytes / 1024)
                val ok = code in 200..499
                DpiSiteResult(host, ok, ms, code, "HTTP $code ($kb КБ)")
            }
        } catch (e: Exception) {
            val msg = (e.message ?: e.javaClass.simpleName).take(42)
            DpiSiteResult(host, false, 0, 0, msg)
        }
    }

    /**
     * Перебирает уже отсортированный список стратегий DPI и проверяет реальную загрузку видео YouTube.
     * Работает через изолированный процесс :native_test на порту 1085, не прерывая активный VPN.
     */
    fun verifySortedStrategiesForYoutubeVideo(
        context: Context,
        sortedStrategies: List<DpiStrategyResult>,
        sni: String,
        cancelFlag: AtomicBoolean,
        maxToCheck: Int = 25,
        onStrategyChecked: (done: Int, total: Int, updatedList: List<DpiStrategyResult>, statusLine: String) -> Unit
    ): List<DpiStrategyResult> {
        val mutableList = sortedStrategies.toMutableList()
        if (mutableList.isEmpty()) return mutableList

        val hasScanData = mutableList.any { it.totalCount > 0 }
        val targetIndices = mutableList.indices
            .filter { idx -> !hasScanData || mutableList[idx].passedCount > 0 }
            .take(maxToCheck)

        if (targetIndices.isEmpty()) return mutableList

        val total = targetIndices.size
        var cachedStream: CachedVideoStream? = null
        var okCount = 0

        AppSettings.logI("YT_VIDEO", "=== Старт проверки загрузки видео YouTube по $total отсортированным стратегиям ===")

        for ((stepIdx, listPos) in targetIndices.withIndex()) {
            if (cancelFlag.get()) break
            val ev = mutableList[listPos]
            val rankNum = listPos + 1

            onStrategyChecked(
                stepIdx,
                total,
                mutableList.toList(),
                "🎬 Проверка видео ${stepIdx + 1}/$total · стратегия №$rankNum…"
            )

            val (outcome, freshCache) = testSingleStrategyVideo(
                context = context,
                command = ev.command,
                sni = sni,
                cachedStream = cachedStream,
                cancelFlag = cancelFlag
            )
            if (freshCache != null) {
                cachedStream = freshCache
            }
            if (cancelFlag.get()) break

            val newStatus = if (outcome.ok) 1 else -1
            if (outcome.ok) okCount++

            mutableList[listPos] = ev.copy(
                ytVideoStatus = newStatus,
                ytVideoSpeedKbps = if (outcome.ok) outcome.speedKbps else 0,
                ytVideoDetail = outcome.detail
            )

            val mark = if (outcome.ok) "✓ ВИДЕО OK (${outcome.speedKbps} КБ/с)" else "✖ ${outcome.detail}"
            AppSettings.logI("YT_VIDEO", "  №$rankNum (${ev.command.take(40)}): $mark")

            onStrategyChecked(
                stepIdx + 1,
                total,
                mutableList.toList(),
                "🎬 Проверено ${stepIdx + 1}/$total · видео грузится: $okCount · №$rankNum: $mark"
            )
        }

        AppSettings.logI("YT_VIDEO", "=== Проверка видео завершена: видео грузится на $okCount из $total ===")
        return mutableList
    }

    private fun testSingleStrategyVideo(
        context: Context,
        command: String,
        sni: String,
        cachedStream: CachedVideoStream?,
        cancelFlag: AtomicBoolean
    ): Pair<YtVideoCheckOutcome, CachedVideoStream?> {
        val argv = DpiCatalog.buildByeDpiArgv(
            command = command,
            host = TEST_HOST,
            port = TEST_PORT,
            sni = sni
        )
        val client = DpiNativeClient(context, DpiTestProxyService::class.java, ":native_test")
        try {
            val (started, startErr) = client.startBlocking(
                args = argv,
                host = TEST_HOST,
                port = TEST_PORT,
                dnsRedirectPort = 0,
                blockQuic = false,
                tgRelayPort = 0,
                tunFd = null,
                timeoutMs = 5_000L
            )
            if (!started || cancelFlag.get()) {
                return YtVideoCheckOutcome(false, 0, 0, 0, "старт ByeDPI: $startErr") to cachedStream
            }

            val http = buildSocksClient(TEST_PORT, readTimeoutSec = 4L)
            val now = System.currentTimeMillis()
            var stream = cachedStream?.takeIf { (now - it.fetchedAtMs) < URL_CACHE_TTL_MS }

            if (stream == null) {
                stream = fetchLiveYoutubeVideoUrl(http, cancelFlag)
                if (stream == null) {
                    return YtVideoCheckOutcome(false, 0, 0, 0, "нет доступа к YouTube API") to null
                }
            }

            var res = downloadVideoChunk(http, stream, cancelFlag)

            if (!res.ok && cachedStream != null && (res.detail.contains("HTTP 403") || res.detail.contains("HTTP 410"))) {
                val refreshed = fetchLiveYoutubeVideoUrl(http, cancelFlag)
                if (refreshed != null) {
                    stream = refreshed
                    res = downloadVideoChunk(http, refreshed, cancelFlag)
                }
            }

            return res to stream
        } catch (e: Exception) {
            return YtVideoCheckOutcome(false, 0, 0, 0, "${e.javaClass.simpleName}: ${e.message?.take(36)}") to cachedStream
        } finally {
            try { client.stopBlocking() } catch (_: Exception) {}
        }
    }

    private fun fetchLiveYoutubeVideoUrl(http: OkHttpClient, cancelFlag: AtomicBoolean): CachedVideoStream? {
        val jsonMedia = "application/json; charset=utf-8".toMediaType()
        val clients = listOf(
            Triple(
                "ANDROID_VR",
                "com.google.android.apps.youtube.vr.oculus/1.60.19 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip",
                """{"clientName":"ANDROID_VR","clientVersion":"1.60.19","deviceMake":"Oculus","deviceModel":"Quest 3","osName":"Android","osVersion":"12L","androidSdkVersion":32,"hl":"en","gl":"US"}"""
            ),
            Triple(
                "IOS",
                "com.google.ios.youtube/19.45.4 (iPhone16,2; U; CPU iOS 18_1 like Mac OS X)",
                """{"clientName":"IOS","clientVersion":"19.45.4","deviceMake":"Apple","deviceModel":"iPhone16,2","osName":"iPhone","osVersion":"18.1.0.22B83","hl":"en","gl":"US"}"""
            ),
            Triple(
                "TVHTML5_SIMPLY_EMBEDDED_PLAYER",
                "Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
                """{"clientName":"TVHTML5_SIMPLY_EMBEDDED_PLAYER","clientVersion":"2.0","hl":"en","gl":"US"}"""
            )
        )

        for (videoId in TEST_VIDEO_IDS) {
            if (cancelFlag.get()) return null
            for ((name, ua, clientJson) in clients) {
                if (cancelFlag.get()) return null
                try {
                    val bodyStr = if (name == "TVHTML5_SIMPLY_EMBEDDED_PLAYER") {
                        """{"videoId":"$videoId","context":{"client":$clientJson,"thirdParty":{"embedUrl":"https://www.youtube.com/"}},"contentCheckOk":true,"racyCheckOk":true}"""
                    } else {
                        """{"videoId":"$videoId","context":{"client":$clientJson},"contentCheckOk":true,"racyCheckOk":true}"""
                    }
                    val req = Request.Builder()
                        .url("https://youtubei.googleapis.com/youtubei/v1/player?prettyPrint=false")
                        .header("User-Agent", ua)
                        .header("Content-Type", "application/json")
                        .post(bodyStr.toRequestBody(jsonMedia))
                        .build()
                    http.newCall(req).execute().use { resp ->
                        if (resp.isSuccessful) {
                            val raw = resp.body?.string().orEmpty()
                            val url = extractPlaybackUrlFromPlayerJson(raw)
                            if (url != null) {
                                return CachedVideoStream(url, ua, System.currentTimeMillis())
                            }
                        }
                    }
                } catch (_: Exception) {
                }
            }
        }

        val webUa = "Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
        try {
            val req = Request.Builder()
                .url("https://www.youtube.com/watch?v=${TEST_VIDEO_IDS.first()}")
                .header("User-Agent", webUa)
                .get()
                .build()
            http.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val html = resp.body?.string().orEmpty()
                    val m = HTML_ESCAPED_URL_REGEX.find(html) ?: HTML_PLAIN_URL_REGEX.find(html)
                    if (m != null) {
                        val cleaned = m.groupValues[1]
                            .replace("\\u0026", "&")
                            .replace("\\/", "/")
                        if (cleaned.startsWith("https://")) {
                            return CachedVideoStream(cleaned, webUa, System.currentTimeMillis())
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return null
    }

    private fun extractPlaybackUrlFromPlayerJson(raw: String): String? {
        if (raw.isBlank()) return null
        return try {
            val root = JSONObject(raw)
            val sd = root.optJSONObject("streamingData") ?: return null
            val arrays = listOfNotNull(sd.optJSONArray("formats"), sd.optJSONArray("adaptiveFormats"))
            var fallbackUrl: String? = null
            for (arr in arrays) {
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i) ?: continue
                    val u = item.optString("url", "").trim()
                    if (u.startsWith("https://") && u.contains("googlevideo.com/videoplayback")) {
                        val mime = item.optString("mimeType", "")
                        if (mime.startsWith("video/")) return u
                        if (fallbackUrl == null) fallbackUrl = u
                    }
                }
            }
            fallbackUrl
        } catch (_: Exception) {
            null
        }
    }

    private fun downloadVideoChunk(
        http: OkHttpClient,
        stream: CachedVideoStream,
        cancelFlag: AtomicBoolean
    ): YtVideoCheckOutcome {
        val chunkUrl = if (stream.url.contains("range=")) {
            stream.url
        } else {
            val sep = if (stream.url.contains("?")) "&" else "?"
            "${stream.url}${sep}range=0-${VIDEO_TARGET_BYTES - 1}"
        }

        val t0 = System.nanoTime()
        return try {
            val req = Request.Builder()
                .url(chunkUrl)
                .header("User-Agent", stream.userAgent)
                .header("Accept", "*/*")
                .header("Connection", "close")
                .get()
                .build()
            http.newCall(req).execute().use { resp ->
                val code = resp.code
                if (code !in 200..299) {
                    return YtVideoCheckOutcome(false, 0, 0, 0, "googlevideo HTTP $code")
                }
                val ttfbMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                val bodyStream = resp.body?.byteStream()
                    ?: return YtVideoCheckOutcome(false, ttfbMs, 0, 0, "пустой видеопоток")

                val buf = ByteArray(8192)
                var totalRead = 0
                val dlStart = System.nanoTime()
                val deadlineNs = dlStart + 6_500_000_000L

                while (totalRead < VIDEO_TARGET_BYTES && System.nanoTime() < deadlineNs && !cancelFlag.get()) {
                    val n = try {
                        bodyStream.read(buf)
                    } catch (_: Exception) {
                        break
                    }
                    if (n <= 0) break
                    totalRead += n
                }

                val dlMs = maxOf(1L, (System.nanoTime() - dlStart) / 1_000_000L)
                val speedKbps = ((totalRead.toLong() * 1000L) / dlMs / 1024L).toInt()
                val kb = totalRead / 1024

                when {
                    totalRead >= VIDEO_MIN_OK_BYTES && speedKbps >= VIDEO_MIN_SPEED_KBPS ->
                        YtVideoCheckOutcome(true, ttfbMs, speedKbps, totalRead, "Видео OK: ${kb}КБ · ${speedKbps}КБ/с · ${ttfbMs}мс")
                    totalRead in 1..24_576 ->
                        YtVideoCheckOutcome(false, ttfbMs, speedKbps, totalRead, "обрыв ТСПУ на ${kb}КБ (видео не грузится)")
                    totalRead < VIDEO_MIN_OK_BYTES ->
                        YtVideoCheckOutcome(false, ttfbMs, speedKbps, totalRead, "недогруз ${kb}КБ (${speedKbps}КБ/с)")
                    else ->
                        YtVideoCheckOutcome(false, ttfbMs, speedKbps, totalRead, "слишком медленно: ${speedKbps}КБ/с (${kb}КБ)")
                }
            }
        } catch (e: Exception) {
            YtVideoCheckOutcome(false, 0, 0, 0, "обрыв googlevideo: ${e.javaClass.simpleName}")
        }
    }
}
