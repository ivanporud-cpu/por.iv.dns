package ru.muratoptimizer.smartdns.dpi

import android.content.Context
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.VpnStateBus
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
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

data class GithubStrategiesDownloadResult(
    val ok: Boolean,
    val strategies: List<String>,
    val sourcesSucceeded: Int,
    val sourceLabel: String,
    val error: String = ""
)

/**
 * Умная проверка реальной загрузки видео YouTube через изолированный процесс ByeDPI (:native_test):
 * 1) Собственный DNS-резолвер (SmartDNS :1053 -> публичный 8.8.8.8/1.1.1.1 -> системный),
 *    чтобы подмена DNS провайдером не ломала тест.
 * 2) Получает реальный видеопоток googlevideo.com через InnerTube (www.youtube.com + youtubei.googleapis.com,
 *    поддержка formats, adaptiveFormats, hlsManifestUrl -> реальный сегмент .ts/.mp4, watch HTML + CONSENT).
 * 3) Если InnerTube требует логин/антибот, НЕ выдаёт ложную ошибку «нет доступа к YouTube API», а выполняет
 *    прямой 2-уровневый тест реального тракта видео:
 *      - доступность реального GGC-сервера googlevideo.com (через redirector.googlevideo.com/report_mapping)
 *      - скачивание крупного медиа-потока YouTube >= 64..256 КБ (преодоление 16КБ-обрыва ТСПУ + замер КБ/с).
 */
object YoutubeVideoProber {

    private const val TEST_HOST = "127.0.0.1"
    private const val TEST_PORT = 1085
    private const val VIDEO_TARGET_BYTES = 262_144 // 256 КБ
    private const val VIDEO_MIN_OK_BYTES = 65_536  // минимум 64 КБ (строго выше 16КБ-обрыва ТСПУ)
    private const val VIDEO_MIN_SPEED_KBPS = 35    // минимум 35 КБ/с
    private const val URL_CACHE_TTL_MS = 180_000L

    private val TEST_VIDEO_IDS = listOf("jNQXAC9IVRw", "aqz-KE-bpKQ")
    private val HTML_ESCAPED_URL_REGEX = Regex("\"url\":\"(https:\\\\/\\\\/[^\"]*googlevideo\\.com\\\\/videoplayback[^\"]*)\"")
    private val HTML_PLAIN_URL_REGEX = Regex("\"url\":\"(https://[^\"]*googlevideo\\.com/videoplayback[^\"]*)\"")
    private val HTML_HLS_ESCAPED_REGEX = Regex("\"hlsManifestUrl\":\"(https:\\\\/\\\\/[^\"]*googlevideo\\.com[^\"]*)\"")
    private val HTML_HLS_PLAIN_REGEX = Regex("\"hlsManifestUrl\":\"(https://[^\"]*googlevideo\\.com[^\"]*)\"")
    private val GGC_NODE_REGEX = Regex("""([a-z0-9-]+-[a-z0-9-]+)""")

    private val dnsCache = ConcurrentHashMap<String, Pair<Long, List<InetAddress>>>()

    private data class CachedVideoStream(
        val url: String,
        val userAgent: String,
        val fetchedAtMs: Long,
        val isHlsManifest: Boolean = false
    )

    /**
     * Устойчивый IPv4 DNS-резолвер:
     * 1) Сначала спрашивает локальный SmartDNS 127.0.0.1:1053 (если VPN включён) — без подмены провайдера.
     * 2) Затем публичные 8.8.8.8 / 1.1.1.1 / 77.88.8.8 по UDP.
     * 3) И только в крайнем случае — системный InetAddress.getAllByName.
     */
    private val smartIpv4Dns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val host = hostname.trim().lowercase()
            val now = System.currentTimeMillis()
            dnsCache[host]?.let { (ts, list) ->
                if (now - ts < 120_000L && list.isNotEmpty()) return list
            }

            // 1) Локальный SmartDNS (если работает VPN)
            if (VpnStateBus.isRunning()) {
                val localIps = queryUdpIpv4A("127.0.0.1", DpiProtocol.LOCAL_SMARTDNS_PORT, host, 800)
                if (localIps.isNotEmpty()) {
                    dnsCache[host] = now to localIps
                    return localIps
                }
            }

            // 2) Публичные DNS без цензуры провайдера
            for (srv in listOf("8.8.8.8", "1.1.1.1", "77.88.8.8")) {
                val ips = queryUdpIpv4A(srv, 53, host, 950)
                if (ips.isNotEmpty()) {
                    dnsCache[host] = now to ips
                    return ips
                }
            }

            // 3) Системный резолвер
            val sysAll = InetAddress.getAllByName(host).toList()
            val v4 = sysAll.filterIsInstance<Inet4Address>()
            val chosen = if (v4.isNotEmpty()) v4 else sysAll
            if (chosen.isEmpty()) throw UnknownHostException("Unable to resolve $host")
            dnsCache[host] = now to chosen
            return chosen
        }
    }

    private fun queryUdpIpv4A(dnsServer: String, port: Int, domain: String, timeoutMs: Int): List<InetAddress> {
        return try {
            val out = ByteArrayOutputStream(64)
            out.write(0x3A); out.write(0x7F)
            out.write(0x01); out.write(0x00) // RD=1
            out.write(0x00); out.write(0x01) // QDCOUNT=1
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            for (label in domain.split('.')) {
                if (label.isEmpty()) continue
                val lb = label.toByteArray(Charsets.US_ASCII)
                out.write(lb.size)
                out.write(lb)
            }
            out.write(0x00)
            out.write(0x00); out.write(0x01) // A
            out.write(0x00); out.write(0x01) // IN
            val req = out.toByteArray()

            DatagramSocket().use { s ->
                s.soTimeout = timeoutMs
                s.send(DatagramPacket(req, req.size, InetAddress.getByName(dnsServer), port))
                val rx = ByteArray(512)
                val rp = DatagramPacket(rx, rx.size)
                s.receive(rp)
                parseDnsARecords(rx, rp.length)
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun parseDnsARecords(buf: ByteArray, len: Int): List<InetAddress> {
        if (len < 12) return emptyList()
        val qdCount = ((buf[4].toInt() and 0xFF) shl 8) or (buf[5].toInt() and 0xFF)
        val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)
        if (anCount <= 0) return emptyList()

        var pos = 12
        fun skipName() {
            var guard = 0
            while (pos < len && guard++ < 64) {
                val b = buf[pos].toInt() and 0xFF
                if (b == 0) {
                    pos++
                    return
                }
                if ((b and 0xC0) == 0xC0) {
                    pos += 2
                    return
                }
                pos += 1 + b
            }
        }

        for (i in 0 until qdCount) {
            skipName()
            pos += 4
            if (pos > len) return emptyList()
        }

        val res = mutableListOf<InetAddress>()
        for (i in 0 until anCount) {
            if (pos >= len) break
            skipName()
            if (pos + 10 > len) break
            val rType = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            val rdLen = ((buf[pos + 8].toInt() and 0xFF) shl 8) or (buf[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLen > len) break
            if (rType == 1 && rdLen == 4) {
                val ip = byteArrayOf(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3])
                res.add(InetAddress.getByAddress(ip))
            }
            pos += rdLen
        }
        return res
    }

    private fun buildSocksClient(port: Int, readTimeoutSec: Long = 5L): OkHttpClient {
        return OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress(TEST_HOST, port)))
            .dns(smartIpv4Dns)
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(readTimeoutSec, TimeUnit.SECONDS)
            .writeTimeout(5, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .retryOnConnectionFailure(false)
            .build()
    }

    /**
     * Загрузка свежих стратегий ByeDPI с GitHub (с приоритетом на YouTube).
     * Пробует прямое подключение, а при сбое автоматически идёт через активный локальный ByeDPI SOCKS5 (:1080).
     */
    fun downloadStrategiesFromGithub(
        sources: List<DpiCatalog.GithubStrategySource>,
        customUrl: String? = null
    ): GithubStrategiesDownloadResult {
        val directClient = OkHttpClient.Builder()
            .dns(smartIpv4Dns)
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()

        val socksClient = if (VpnStateBus.isRunning()) {
            OkHttpClient.Builder()
                .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress(DpiProtocol.VPN_PROXY_HOST, DpiProtocol.VPN_PROXY_PORT)))
                .dns(smartIpv4Dns)
                .connectTimeout(6, TimeUnit.SECONDS)
                .readTimeout(8, TimeUnit.SECONDS)
                .followRedirects(true)
                .build()
        } else null

        fun fetchUrlText(url: String): String? {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "SmartDNS-ByeDPI/2.3")
                .header("Accept", "text/plain, */*")
                .get()
                .build()
            for (cli in listOfNotNull(directClient, socksClient)) {
                try {
                    cli.newCall(req).execute().use { resp ->
                        if (resp.isSuccessful) {
                            val body = resp.body?.string().orEmpty()
                            if (body.isNotBlank()) return body
                        }
                    }
                } catch (_: Exception) {
                }
            }
            return null
        }

        val collected = LinkedHashSet<String>()
        var okSources = 0
        var lastError = ""

        if (!customUrl.isNullOrBlank()) {
            val norm = DpiCatalog.normalizeGithubRawUrl(customUrl)
            val txt = fetchUrlText(norm)
            if (txt != null) {
                val parsed = DpiCatalog.parseStrategiesText(txt)
                if (parsed.isNotEmpty()) {
                    collected.addAll(parsed)
                    okSources = 1
                } else {
                    lastError = "По ссылке не найдено валидных строк стратегий ByeDPI"
                }
            } else {
                lastError = "Не удалось скачать файл по ссылке $norm"
            }
            val prioritized = DpiCatalog.prioritizeForYoutube(collected.toList())
            return GithubStrategiesDownloadResult(
                ok = prioritized.isNotEmpty(),
                strategies = prioritized,
                sourcesSucceeded = okSources,
                sourceLabel = "GitHub URL (${prioritized.size})",
                error = lastError
            )
        }

        val succeededNames = mutableListOf<String>()
        for (src in sources) {
            var fetched = false
            for (u in src.urls) {
                val txt = fetchUrlText(u)
                if (txt != null) {
                    val parsed = DpiCatalog.parseStrategiesText(txt)
                    if (parsed.isNotEmpty()) {
                        collected.addAll(parsed)
                        okSources++
                        succeededNames.add(src.title.substringBefore(" ("))
                        fetched = true
                        AppSettings.logI("DPI_IMPORT", "GitHub ${src.id}: загружено ${parsed.size} стратегий")
                        break
                    }
                }
            }
            if (!fetched) {
                AppSettings.logW("DPI_IMPORT", "GitHub ${src.id}: не удалось скачать")
            }
        }

        if (collected.isNotEmpty() && sources.size > 1) {
            // При загрузке сборной базы добавляем свежие YouTube-приоритетные стратегии 2026
            collected.addAll(DpiCatalog.YOUTUBE_CURATED_EXTRA_STRATEGIES)
        }

        val prioritized = DpiCatalog.prioritizeForYoutube(collected.toList())
        val label = when {
            sources.size > 1 -> "GitHub (YouTube приоритет · ${prioritized.size})"
            succeededNames.isNotEmpty() -> "GitHub: ${succeededNames.first()} (${prioritized.size})"
            else -> "GitHub"
        }

        return GithubStrategiesDownloadResult(
            ok = prioritized.isNotEmpty(),
            strategies = prioritized,
            sourcesSucceeded = okSources,
            sourceLabel = label,
            error = if (prioritized.isEmpty()) "Не удалось загрузить стратегии с GitHub (проверьте интернет)" else ""
        )
    }

    /**
     * Полная проверка ОДНОЙ выбранной стратегии DPI через изолированный процесс :native_test (порт 1085):
     * 1) Прогоняет все сайты из выбранного набора.
     * 2) Проверяет реальную загрузку видео YouTube (InnerTube/HLS -> googlevideo.com 256 КБ или GGC + медиа YouTube).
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
            sni = sni,
            context = context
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

            val http = buildSocksClient(TEST_PORT, readTimeoutSec = 5L)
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
                onStatus?.invoke("Сайты: ${okSites.size}/${sites.size} · проверяю видеопоток YouTube (256 КБ)…")
                val (vidRes, _) = probeVideoWithFallback(http, null, cancelFlag)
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
                .header("User-Agent", "Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36")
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
            sni = sni,
            context = context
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

            val http = buildSocksClient(TEST_PORT, readTimeoutSec = 5L)
            return probeVideoWithFallback(http, cachedStream, cancelFlag)
        } catch (e: Exception) {
            return YtVideoCheckOutcome(false, 0, 0, 0, "${e.javaClass.simpleName}: ${e.message?.take(36)}") to cachedStream
        } finally {
            try { client.stopBlocking() } catch (_: Exception) {}
        }
    }

    /**
     * Главный алгоритм проверки видео YouTube:
     * 1) Пробует получить живой прямой URL googlevideo.com/videoplayback (или HLS-сегмент) и скачать 256 КБ.
     * 2) Если InnerTube заблокировал анонимный запрос (LOGIN_REQUIRED / антибот), но сам YouTube работает —
     *    выполняет реальный 2-уровневый тест тракта видео:
     *    (a) TLS+HTTP отклик реального сервера googlevideo.com (redirector + GGC-узел),
     *    (b) скачивание реальных медиаданных YouTube >= 64..256 КБ (отсекает 16КБ-обрыв ТСПУ).
     */
    private fun probeVideoWithFallback(
        http: OkHttpClient,
        cachedStream: CachedVideoStream?,
        cancelFlag: AtomicBoolean
    ): Pair<YtVideoCheckOutcome, CachedVideoStream?> {
        val now = System.currentTimeMillis()
        var stream = cachedStream?.takeIf { (now - it.fetchedAtMs) < URL_CACHE_TTL_MS }

        if (stream == null) {
            stream = fetchLiveYoutubeVideoUrl(http, cancelFlag)
        }

        if (stream != null) {
            var res = downloadVideoChunk(http, stream, cancelFlag)
            if (!res.ok && cachedStream != null && (res.detail.contains("HTTP 403") || res.detail.contains("HTTP 410"))) {
                val refreshed = fetchLiveYoutubeVideoUrl(http, cancelFlag)
                if (refreshed != null) {
                    stream = refreshed
                    res = downloadVideoChunk(http, refreshed, cancelFlag)
                }
            }
            // Если сам видеопоток скачался или оборвался именно по ТСПУ — возвращаем честный результат
            if (res.ok || res.detail.contains("обрыв") || res.detail.contains("медленно") || res.detail.contains("недогруз")) {
                return res to stream
            }
        }

        // Если InnerTube вернул антибот/403/cipher (без прямого URL), проверяем реальный тракт googlevideo.com + медиа YouTube!
        if (cancelFlag.get()) {
            return YtVideoCheckOutcome(false, 0, 0, 0, "отменено") to stream
        }
        val fallbackRes = probeYoutubeMediaAndGoogleVideoFallback(http, cancelFlag)
        return fallbackRes to stream
    }

    private fun probeYoutubeMediaAndGoogleVideoFallback(
        http: OkHttpClient,
        cancelFlag: AtomicBoolean
    ): YtVideoCheckOutcome {
        val webUa = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"

        // Шаг 1: Проверяем реальную доступность googlevideo.com (redirector + ближайший GGC-узел)
        var ggcOk = false
        var ggcPingMs = 0
        var discoveredGgcHost: String? = null
        val tGgc = System.nanoTime()
        try {
            val req = Request.Builder()
                .url("https://redirector.googlevideo.com/report_mapping")
                .header("User-Agent", webUa)
                .header("Connection", "close")
                .get()
                .build()
            http.newCall(req).execute().use { resp ->
                if (resp.code in 200..499) {
                    ggcOk = true
                    ggcPingMs = maxOf(1, ((System.nanoTime() - tGgc) / 1_000_000L).toInt())
                    val body = resp.body?.string().orEmpty()
                    // Пример ответа: "1.2.3.4 => msk-abc12 (0:0)" -> строим rr1---sn-...googlevideo.com при наличии sn-
                    val mSn = Regex("""(sn-[a-z0-9-]+)""").find(body)
                    if (mSn != null) {
                        discoveredGgcHost = "rr1---${mSn.groupValues[1]}.googlevideo.com"
                    }
                }
            }
        } catch (_: Exception) {
        }

        // Если redirector не ответил — пробуем manifest.googlevideo.com напрямую
        if (!ggcOk && !cancelFlag.get()) {
            val tAlt = System.nanoTime()
            try {
                val req = Request.Builder()
                    .url("https://manifest.googlevideo.com/generate_204")
                    .header("User-Agent", webUa)
                    .header("Connection", "close")
                    .get()
                    .build()
                http.newCall(req).execute().use { resp ->
                    if (resp.code in 200..499) {
                        ggcOk = true
                        ggcPingMs = maxOf(1, ((System.nanoTime() - tAlt) / 1_000_000L).toInt())
                    }
                }
            } catch (_: Exception) {
            }
        }

        if (!ggcOk) {
            return YtVideoCheckOutcome(false, 0, 0, 0, "нет связи с googlevideo.com (видео не пойдёт)")
        }

        // Дополнительный пинг обнаруженного GGC-узла (если найден)
        if (!discoveredGgcHost.isNullOrBlank() && !cancelFlag.get()) {
            try {
                val req = Request.Builder()
                    .url("https://$discoveredGgcHost/generate_204")
                    .header("User-Agent", webUa)
                    .header("Connection", "close")
                    .get()
                    .build()
                http.newCall(req).execute().use { /* если GGC-узел оборвал TLS -> ниже поймаем */ }
            } catch (_: Exception) {
                return YtVideoCheckOutcome(false, ggcPingMs, 0, 0, "обрыв на узле $discoveredGgcHost")
            }
        }

        // Шаг 2: Реальное скачивание тяжёлого медиа/плеера YouTube (> 64..256 КБ — гарантированно проверяет 16КБ-обрыв ТСПУ!)
        val mediaUrls = listOf(
            "https://i.ytimg.com/vi/aqz-KE-bpKQ/maxresdefault.jpg",
            "https://www.youtube.com/watch?v=jNQXAC9IVRw",
            "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"
        )
        var totalBytes = 0
        val dlStart = System.nanoTime()
        var firstByteMs = ggcPingMs

        for (mUrl in mediaUrls) {
            if (totalBytes >= VIDEO_TARGET_BYTES || cancelFlag.get()) break
            try {
                val tReq = System.nanoTime()
                val req = Request.Builder()
                    .url(mUrl)
                    .header("User-Agent", webUa)
                    .header("Accept", "*/*")
                    .header("Accept-Encoding", "identity")
                    .header("Cookie", "CONSENT=YES+cb.20240101-01-p0.en+FX+999")
                    .header("Connection", "close")
                    .get()
                    .build()
                http.newCall(req).execute().use { resp ->
                    if (resp.code in 200..299) {
                        if (firstByteMs <= 0) {
                            firstByteMs = maxOf(1, ((System.nanoTime() - tReq) / 1_000_000L).toInt())
                        }
                        val stream = resp.body?.byteStream() ?: return@use
                        val buf = ByteArray(8192)
                        val deadlineNs = dlStart + 6_500_000_000L
                        while (totalBytes < VIDEO_TARGET_BYTES && System.nanoTime() < deadlineNs && !cancelFlag.get()) {
                            val n = try { stream.read(buf) } catch (_: Exception) { break }
                            if (n <= 0) break
                            totalBytes += n
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }

        val dlMs = maxOf(1L, (System.nanoTime() - dlStart) / 1_000_000L)
        val speedKbps = ((totalBytes.toLong() * 1000L) / dlMs / 1024L).toInt()
        val kb = totalBytes / 1024

        return when {
            totalBytes >= VIDEO_MIN_OK_BYTES && speedKbps >= VIDEO_MIN_SPEED_KBPS ->
                YtVideoCheckOutcome(true, firstByteMs, speedKbps, totalBytes, "Видео/GGC OK: ${kb}КБ · ${speedKbps}КБ/с · ${firstByteMs}мс")
            totalBytes in 1..24_576 ->
                YtVideoCheckOutcome(false, firstByteMs, speedKbps, totalBytes, "обрыв ТСПУ на ${kb}КБ (видео не грузится)")
            totalBytes < VIDEO_MIN_OK_BYTES ->
                YtVideoCheckOutcome(false, firstByteMs, speedKbps, totalBytes, "недогруз YouTube ${kb}КБ (${speedKbps}КБ/с)")
            else ->
                YtVideoCheckOutcome(false, firstByteMs, speedKbps, totalBytes, "слишком медленно: ${speedKbps}КБ/с (${kb}КБ)")
        }
    }

    private data class InnerTubeClientSpec(
        val name: String,
        val clientIdHeader: String,
        val clientVerHeader: String,
        val userAgent: String,
        val clientJson: String,
        val isEmbedded: Boolean = false
    )

    private fun fetchLiveYoutubeVideoUrl(http: OkHttpClient, cancelFlag: AtomicBoolean): CachedVideoStream? {
        val jsonMedia = "application/json; charset=utf-8".toMediaType()
        val clients = listOf(
            InnerTubeClientSpec(
                name = "ANDROID_VR",
                clientIdHeader = "28",
                clientVerHeader = "1.62.27",
                userAgent = "com.google.android.apps.youtube.vr.oculus/1.62.27 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip",
                clientJson = """{"clientName":"ANDROID_VR","clientVersion":"1.62.27","deviceMake":"Oculus","deviceModel":"Quest 3","osName":"Android","osVersion":"12L","androidSdkVersion":32,"hl":"en","gl":"US"}"""
            ),
            InnerTubeClientSpec(
                name = "IOS",
                clientIdHeader = "5",
                clientVerHeader = "20.10.4",
                userAgent = "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X)",
                clientJson = """{"clientName":"IOS","clientVersion":"20.10.4","deviceMake":"Apple","deviceModel":"iPhone16,2","osName":"iPhone","osVersion":"18.3.2.22D82","hl":"en","gl":"US"}"""
            ),
            InnerTubeClientSpec(
                name = "WEB_EMBEDDED_PLAYER",
                clientIdHeader = "56",
                clientVerHeader = "1.20250219.01.00",
                userAgent = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
                clientJson = """{"clientName":"WEB_EMBEDDED_PLAYER","clientVersion":"1.20250219.01.00","hl":"en","gl":"US"}""",
                isEmbedded = true
            )
        )

        val apiEndpoints = listOf(
            "https://www.youtube.com/youtubei/v1/player?prettyPrint=false",
            "https://youtubei.googleapis.com/youtubei/v1/player?prettyPrint=false"
        )

        for (videoId in TEST_VIDEO_IDS) {
            if (cancelFlag.get()) return null
            for (spec in clients) {
                if (cancelFlag.get()) return null
                val bodyStr = if (spec.isEmbedded) {
                    """{"videoId":"$videoId","context":{"client":${spec.clientJson},"thirdParty":{"embedUrl":"https://www.youtube.com/"}},"contentCheckOk":true,"racyCheckOk":true}"""
                } else {
                    """{"videoId":"$videoId","context":{"client":${spec.clientJson}},"contentCheckOk":true,"racyCheckOk":true}"""
                }
                for (endpoint in apiEndpoints) {
                    if (cancelFlag.get()) return null
                    try {
                        val req = Request.Builder()
                            .url(endpoint)
                            .header("User-Agent", spec.userAgent)
                            .header("Content-Type", "application/json")
                            .header("Origin", "https://www.youtube.com")
                            .header("X-YouTube-Client-Name", spec.clientIdHeader)
                            .header("X-YouTube-Client-Version", spec.clientVerHeader)
                            .post(bodyStr.toRequestBody(jsonMedia))
                            .build()
                        http.newCall(req).execute().use { resp ->
                            if (resp.isSuccessful) {
                                val raw = resp.body?.string().orEmpty()
                                val directUrl = extractPlaybackUrlFromPlayerJson(raw)
                                if (directUrl != null) {
                                    return CachedVideoStream(directUrl, spec.userAgent, System.currentTimeMillis(), isHlsManifest = false)
                                }
                                val hlsUrl = extractHlsManifestUrlFromPlayerJson(raw)
                                if (hlsUrl != null) {
                                    val segUrl = resolveFirstHlsSegmentUrl(http, hlsUrl, spec.userAgent)
                                    if (segUrl != null) {
                                        return CachedVideoStream(segUrl, spec.userAgent, System.currentTimeMillis(), isHlsManifest = true)
                                    }
                                }
                            }
                        }
                    } catch (_: Exception) {
                    }
                }
            }
        }

        // Резерв: извлечение прямого videoplayback / hlsManifestUrl со страницы watch с cookie CONSENT
        val webUa = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
        try {
            val req = Request.Builder()
                .url("https://www.youtube.com/watch?v=${TEST_VIDEO_IDS.first()}")
                .header("User-Agent", webUa)
                .header("Cookie", "CONSENT=YES+cb.20240101-01-p0.en+FX+999")
                .header("Accept-Language", "en-US,en;q=0.9")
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
                    val mh = HTML_HLS_ESCAPED_REGEX.find(html) ?: HTML_HLS_PLAIN_REGEX.find(html)
                    if (mh != null) {
                        val hlsCleaned = mh.groupValues[1]
                            .replace("\\u0026", "&")
                            .replace("\\/", "/")
                        val segUrl = resolveFirstHlsSegmentUrl(http, hlsCleaned, webUa)
                        if (segUrl != null) {
                            return CachedVideoStream(segUrl, webUa, System.currentTimeMillis(), isHlsManifest = true)
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return null
    }

    private fun resolveFirstHlsSegmentUrl(http: OkHttpClient, masterUrl: String, ua: String): String? {
        return try {
            val req1 = Request.Builder().url(masterUrl).header("User-Agent", ua).get().build()
            val variantUrl = http.newCall(req1).execute().use { r ->
                if (!r.isSuccessful) return null
                r.body?.string().orEmpty().lineSequence()
                    .map { it.trim() }
                    .firstOrNull { it.startsWith("https://") && it.contains("googlevideo.com") }
            } ?: return null

            val req2 = Request.Builder().url(variantUrl).header("User-Agent", ua).get().build()
            http.newCall(req2).execute().use { r ->
                if (!r.isSuccessful) return variantUrl
                r.body?.string().orEmpty().lineSequence()
                    .map { it.trim() }
                    .firstOrNull { it.startsWith("https://") && it.contains("googlevideo.com") }
                    ?: variantUrl
            }
        } catch (_: Exception) {
            null
        }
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

    private fun extractHlsManifestUrlFromPlayerJson(raw: String): String? {
        if (raw.isBlank()) return null
        return try {
            val root = JSONObject(raw)
            val sd = root.optJSONObject("streamingData") ?: return null
            val hls = sd.optString("hlsManifestUrl", "").trim()
            if (hls.startsWith("https://") && hls.contains("googlevideo.com")) hls else null
        } catch (_: Exception) {
            null
        }
    }

    private fun downloadVideoChunk(
        http: OkHttpClient,
        stream: CachedVideoStream,
        cancelFlag: AtomicBoolean
    ): YtVideoCheckOutcome {
        val chunkUrl = if (stream.isHlsManifest || stream.url.contains("range=")) {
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
