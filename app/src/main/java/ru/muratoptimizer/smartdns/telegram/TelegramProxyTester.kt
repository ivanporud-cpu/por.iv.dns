package ru.muratoptimizer.smartdns.telegram

import ru.muratoptimizer.smartdns.AppSettings
import android.net.Uri
import android.os.Build
import okhttp3.OkHttpClient
import okhttp3.Request
import ru.muratoptimizer.smartdns.DiagLogger
import java.io.DataInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object TelegramProxyTester {

    private val ipPortRegex = Regex("""(?:socks5://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})""")
    private val tgProxyUrlRegex = Regex("""(?:tg://|https?://t\.me/)proxy\?[^\s"'<>]+""", RegexOption.IGNORE_CASE)

    // IP telegram.org в подсети Telegram 149.154.167.0/24 для реальной сквозной проверки TLS-потока
    private const val TG_TLS_TEST_IP = "149.154.167.99"
    private const val TG_TLS_TEST_HOST = "telegram.org"
    private const val TG_TLS_TEST_PORT = 443

    fun parseSocks5Lines(raw: String, sourceName: String): List<TelegramSocksProxy> {
        val seen = LinkedHashSet<String>()
        val out = mutableListOf<TelegramSocksProxy>()
        for (m in ipPortRegex.findAll(raw)) {
            val ip = m.groupValues[1]
            val port = m.groupValues[2].toIntOrNull() ?: continue
            if (port !in 1..65535) continue
            if (ip.startsWith("127.") || ip.startsWith("10.") || ip.startsWith("0.") || ip.startsWith("192.168.")) continue
            val key = "$ip:$port"
            if (seen.add(key)) {
                out.add(TelegramSocksProxy(host = ip, port = port, source = sourceName))
            }
        }
        return out
    }

    fun parseMtprotoLines(raw: String, sourceName: String): List<TelegramMtprotoProxy> {
        val seen = LinkedHashSet<String>()
        val out = mutableListOf<TelegramMtprotoProxy>()
        for (m in tgProxyUrlRegex.findAll(raw)) {
            val urlStr = m.value.trim().trimEnd(',', ';', ')')
            try {
                val uri = Uri.parse(urlStr)
                val server = (uri.getQueryParameter("server") ?: "").trim()
                val port = (uri.getQueryParameter("port") ?: "").trim().toIntOrNull() ?: continue
                val secret = (uri.getQueryParameter("secret") ?: "").trim()
                if (server.isEmpty() || port !in 1..65535 || secret.length < 16) continue
                val key = "$server:$port:${secret.take(12)}"
                if (seen.add(key)) {
                    out.add(TelegramMtprotoProxy(server = server, port = port, secret = secret, source = sourceName))
                }
            } catch (_: Exception) {
            }
        }
        return out
    }

    private fun buildHttpClient(protectSocket: ((Socket) -> Boolean)?): OkHttpClient {
        val b = OkHttpClient.Builder()
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .writeTimeout(6, TimeUnit.SECONDS)
            .followRedirects(true)
        if (protectSocket != null) {
            b.socketFactory(object : SocketFactory() {
                private val d = SocketFactory.getDefault()
                override fun createSocket(): Socket = d.createSocket().also { protectSocket(it) }
                override fun createSocket(h: String?, p: Int): Socket = createSocket().apply { connect(InetSocketAddress(h ?: "", p), 6000) }
                override fun createSocket(h: String?, p: Int, lh: InetAddress?, lp: Int): Socket = createSocket().apply {
                    if (lh != null) bind(InetSocketAddress(lh, lp))
                    connect(InetSocketAddress(h ?: "", p), 6000)
                }
                override fun createSocket(h: InetAddress?, p: Int): Socket = createSocket().apply { connect(InetSocketAddress(h, p), 6000) }
                override fun createSocket(a: InetAddress?, p: Int, la: InetAddress?, lp: Int): Socket = createSocket().apply {
                    if (la != null) bind(InetSocketAddress(la, lp))
                    connect(InetSocketAddress(a, p), 6000)
                }
            })
        }
        return b.build()
    }

    /**
     * Проверяет конкретный SOCKS5-прокси на реальный сквозной обмен с сервером Telegram:
     *   1) TCP + SOCKS5 greeting (no auth)
     *   2) SOCKS5 CONNECT -> 149.154.167.99:443 (подсеть Telegram)
     *   3) Настоящий TLS-хендшейк с проверкой сертификата telegram.org (отсеивает фейковые/пустые прокси)
     *
     * Возвращает:
     *   > 0  : реальный сквозной пинг в мс (SOCKS5 + TLS к Telegram прошёл)
     *   -1   : TCP до прокси не открылся (прокси мёртв / недоступен)
     *   -2   : TCP открылся, но SOCKS5 handshake не прошёл (не SOCKS5 / нужна авторизация)
     *   -3   : SOCKS5 ответил, но не пустил до Telegram (CONNECT отклонён / таймаут)
     *   -4   : SOCKS5 ответил 0x00, но реальный TLS-трафик не пошёл (фейк / blackhole)
     */
    fun probeSocks5ToTelegram(
        proxy: TelegramSocksProxy,
        protectSocket: ((Socket) -> Boolean)? = null,
        timeoutMs: Int = 2600
    ): Int {
        val dcBytes = try {
            InetAddress.getByName(TG_TLS_TEST_IP).address
        } catch (_: Exception) {
            return -1
        }
        if (dcBytes.size != 4) return -1

        val t0 = System.nanoTime()
        var sock: Socket? = null
        var sslSock: SSLSocket? = null
        var stage = -1
        return try {
            sock = Socket()
            protectSocket?.invoke(sock)
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(proxy.host, proxy.port), timeoutMs)
            sock.soTimeout = timeoutMs
            stage = -2

            val out = sock.getOutputStream()
            val inp = DataInputStream(sock.getInputStream())

            // 1. SOCKS5 greeting (no auth)
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val ver = inp.readUnsignedByte()
            val method = inp.readUnsignedByte()
            if (ver != 0x05 || method != 0x00) return -2
            stage = -3

            // 2. SOCKS5 CONNECT к Telegram IPv4:443 (разбиваем на 2 TCP-пакета против DPI-сигнатуры SOCKS5)
            sock.soTimeout = maxOf(timeoutMs, 3500)
            out.write(byteArrayOf(0x05, 0x01))
            out.flush()
            val reqRest = byteArrayOf(
                0x00, 0x01,
                dcBytes[0], dcBytes[1], dcBytes[2], dcBytes[3],
                ((TG_TLS_TEST_PORT shr 8) and 0xFF).toByte(),
                (TG_TLS_TEST_PORT and 0xFF).toByte()
            )
            out.write(reqRest)
            out.flush()

            val rVer = inp.readUnsignedByte()
            val rRep = inp.readUnsignedByte()
            inp.readUnsignedByte() // RSV
            val rAtyp = inp.readUnsignedByte()
            if (rVer != 0x05 || rRep != 0x00) {
                logSampleReject(proxy, "rVer=$rVer rRep=0x${rRep.toString(16)}")
                return -3
            }

            // Дочитываем BND.ADDR + BND.PORT
            when (rAtyp) {
                0x01 -> inp.readFully(ByteArray(6))
                0x04 -> inp.readFully(ByteArray(18))
                0x03 -> {
                    val len = inp.readUnsignedByte()
                    inp.readFully(ByteArray(len + 2))
                }
            }

            // 3. Проверка реальной двусторонней передачи данных: TLS handshake с telegram.org поверх туннеля
            stage = -4
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = factory.createSocket(sock, TG_TLS_TEST_HOST, TG_TLS_TEST_PORT, true) as SSLSocket
            sslSock.soTimeout = maxOf(timeoutMs, 3500)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                val params = sslSock.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                sslSock.sslParameters = params
            }
            sslSock.startHandshake()
            val session = sslSock.session
            if (!session.isValid || !HttpsURLConnection.getDefaultHostnameVerifier().verify(TG_TLS_TEST_HOST, session)) {
                logSampleReject(proxy, "TLS hostname/session invalid")
                return -4
            }

            maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
        } catch (e: Exception) {
            if (stage == -3 || stage == -4) {
                val tag = if (stage == -4) "TLS/Data" else "CONNECT"
                logSampleReject(proxy, "$tag: ${e.javaClass.simpleName}: ${e.message?.take(45)}")
            }
            stage
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    data class MediaProbeResult(
        val ok: Boolean,
        val pingMs: Int,
        val speedKbps: Int,
        val bytesRead: Int,
        val mediaDcOk: Boolean,
        val detail: String
    )

    private const val MEDIA_TEST_TARGET_BYTES = 131_072 // 128 КБ для проверки реальной скорости загрузки
    private const val MEDIA_MIN_BYTES_OK = 28_672       // минимум 28 КБ устойчивого потока (отсеивает 16КБ-обрывы)
    private const val MEDIA_MIN_SPEED_KBPS = 35         // минимум ~35 КБ/с для фото/видео
    private val MEDIA_EXTRA_DCS = listOf("149.154.167.51" to 443, "91.108.56.130" to 443)

    /**
     * Глубокая проверка SOCKS5 для загрузки медиа (фото/видео) в Telegram:
     * 1) SOCKS5 CONNECT + TLS к 149.154.167.99:443 (telegram.org)
     * 2) Скачивание реального блока до 128 КБ (GET /faq без сжатия) с замером скорости в КБ/с
     * 3) Проверка доступности медиа-DC Telegram (149.154.167.51 / 91.108.56.130)
     */
    fun probeSocks5MediaCapability(
        proxy: TelegramSocksProxy,
        protectSocket: ((Socket) -> Boolean)? = null,
        timeoutMs: Int = 4200
    ): MediaProbeResult {
        val dcBytes = try {
            InetAddress.getByName(TG_TLS_TEST_IP).address
        } catch (_: Exception) {
            return MediaProbeResult(false, -1, 0, 0, false, "bad DC IP")
        }
        if (dcBytes.size != 4) return MediaProbeResult(false, -1, 0, 0, false, "bad DC IP")

        val t0 = System.nanoTime()
        var sock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            sock = Socket()
            protectSocket?.invoke(sock)
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(proxy.host, proxy.port), minOf(timeoutMs, 2600))
            sock.soTimeout = minOf(timeoutMs, 3000)

            val out = sock.getOutputStream()
            val inp = DataInputStream(sock.getInputStream())

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            if (inp.readUnsignedByte() != 0x05 || inp.readUnsignedByte() != 0x00) {
                return MediaProbeResult(false, -2, 0, 0, false, "SOCKS5 auth/proto")
            }

            sock.soTimeout = maxOf(timeoutMs, 3500)
            out.write(byteArrayOf(0x05, 0x01))
            out.flush()
            out.write(
                byteArrayOf(
                    0x00, 0x01,
                    dcBytes[0], dcBytes[1], dcBytes[2], dcBytes[3],
                    ((TG_TLS_TEST_PORT shr 8) and 0xFF).toByte(),
                    (TG_TLS_TEST_PORT and 0xFF).toByte()
                )
            )
            out.flush()

            val rVer = inp.readUnsignedByte()
            val rRep = inp.readUnsignedByte()
            inp.readUnsignedByte()
            val rAtyp = inp.readUnsignedByte()
            if (rVer != 0x05 || rRep != 0x00) {
                return MediaProbeResult(false, -3, 0, 0, false, "CONNECT rep=$rRep")
            }
            when (rAtyp) {
                0x01 -> inp.readFully(ByteArray(6))
                0x04 -> inp.readFully(ByteArray(18))
                0x03 -> {
                    val len = inp.readUnsignedByte()
                    inp.readFully(ByteArray(len + 2))
                }
            }

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = factory.createSocket(sock, TG_TLS_TEST_HOST, TG_TLS_TEST_PORT, true) as SSLSocket
            sslSock.soTimeout = maxOf(timeoutMs, 3500)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                val params = sslSock.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                sslSock.sslParameters = params
            }
            sslSock.startHandshake()
            val session = sslSock.session
            if (!session.isValid || !HttpsURLConnection.getDefaultHostnameVerifier().verify(TG_TLS_TEST_HOST, session)) {
                return MediaProbeResult(false, -4, 0, 0, false, "TLS cert invalid")
            }
            val pingMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())

            // Запрашиваем крупную страницу /faq без gzip на том же IP Telegram для замера реального потока
            val req = (
                "GET /faq HTTP/1.1\r\n" +
                    "Host: $TG_TLS_TEST_HOST\r\n" +
                    "User-Agent: Mozilla/5.0\r\n" +
                    "Accept-Encoding: identity\r\n" +
                    "Connection: close\r\n\r\n"
                ).toByteArray(Charsets.US_ASCII)
            val dlStart = System.nanoTime()
            sslSock.outputStream.write(req)
            sslSock.outputStream.flush()

            val sslIn = sslSock.inputStream
            val buf = ByteArray(8192)
            var totalRead = 0
            val deadlineNs = dlStart + (timeoutMs.toLong() * 1_000_000L)
            while (totalRead < MEDIA_TEST_TARGET_BYTES && System.nanoTime() < deadlineNs) {
                val remMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt().coerceIn(300, 2200)
                sslSock.soTimeout = remMs
                val n = try {
                    sslIn.read(buf)
                } catch (_: Exception) {
                    break
                }
                if (n <= 0) break
                totalRead += n
            }

            val dlElapsedMs = maxOf(1L, (System.nanoTime() - dlStart) / 1_000_000L)
            val speedKbps = ((totalRead.toLong() * 1000L) / dlElapsedMs / 1024L).toInt()
            val mediaDcOk = probeMediaDcConnect(proxy, protectSocket, timeoutMs = 2000)

            val ok = totalRead >= MEDIA_MIN_BYTES_OK && speedKbps >= MEDIA_MIN_SPEED_KBPS && mediaDcOk
            val detail = "${totalRead / 1024}КБ · ${speedKbps}КБ/с · DC=${if (mediaDcOk) "OK" else "FAIL"}"
            MediaProbeResult(ok, pingMs, speedKbps, totalRead, mediaDcOk, detail)
        } catch (e: Exception) {
            MediaProbeResult(false, -4, 0, 0, false, "${e.javaClass.simpleName}: ${e.message?.take(36)}")
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    private fun probeMediaDcConnect(
        proxy: TelegramSocksProxy,
        protectSocket: ((Socket) -> Boolean)?,
        timeoutMs: Int
    ): Boolean {
        for ((dcIp, dcPort) in MEDIA_EXTRA_DCS) {
            val dcBytes = try { InetAddress.getByName(dcIp).address } catch (_: Exception) { continue }
            if (dcBytes.size != 4) continue
            var s: Socket? = null
            try {
                s = Socket()
                protectSocket?.invoke(s)
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(proxy.host, proxy.port), timeoutMs)
                s.soTimeout = timeoutMs
                val out = s.getOutputStream()
                val inp = DataInputStream(s.getInputStream())
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                if (inp.readUnsignedByte() != 0x05 || inp.readUnsignedByte() != 0x00) continue
                out.write(
                    byteArrayOf(
                        0x05, 0x01, 0x00, 0x01,
                        dcBytes[0], dcBytes[1], dcBytes[2], dcBytes[3],
                        ((dcPort shr 8) and 0xFF).toByte(),
                        (dcPort and 0xFF).toByte()
                    )
                )
                out.flush()
                val rVer = inp.readUnsignedByte()
                val rRep = inp.readUnsignedByte()
                if (rVer == 0x05 && rRep == 0x00) return true
            } catch (_: Exception) {
            } finally {
                try { s?.close() } catch (_: Exception) {}
            }
        }
        return false
    }

    private val rejectLogCount = AtomicInteger(0)

    private fun logSampleReject(proxy: TelegramSocksProxy, reason: String) {
        if (rejectLogCount.incrementAndGet() <= 10) {
            AppSettings.logD("TG_SCAN", "  SOCKS5 отказ ${proxy.host}:${proxy.port} (${proxy.source}) -> $reason")
        }
    }

    /**
     * Скачивает свежие списки SOCKS5 со всех включённых ботов параллельно,
     * приоритизирует компактные проверенные списки и проверяет сквозной TLS-коннект к Telegram.
     */
    fun scanSocks5FromBots(
        bots: List<TelegramBotSource>,
        cancelFlag: AtomicBoolean = AtomicBoolean(false),
        protectSocket: ((Socket) -> Boolean)? = null,
        maxCandidates: Int = 500,
        targetWorkingCount: Int = 15,
        onProgress: ((done: Int, total: Int, status: String) -> Unit)? = null
    ): List<TelegramSocksProxy> {
        val enabledBots = bots.filter { it.enabled && it.kind == TelegramBotKind.SOCKS5 }
        if (enabledBots.isEmpty()) return emptyList()

        onProgress?.invoke(0, 100, "Параллельная загрузка SOCKS5 с ${enabledBots.size} ботов…")
        val client = buildHttpClient(protectSocket)
        val perBotLists = java.util.Collections.synchronizedList(mutableListOf<Pair<String, List<TelegramSocksProxy>>>())

        val fetchPool = Executors.newFixedThreadPool(minOf(8, enabledBots.size))
        try {
            val fetchTasks = enabledBots.map { bot ->
                Callable {
                    if (cancelFlag.get()) return@Callable
                    try {
                        val req = Request.Builder()
                            .url(bot.url)
                            .header("User-Agent", "SmartDNS-ByeDPI/2.2")
                            .get()
                            .build()
                        client.newCall(req).execute().use { resp ->
                            if (resp.isSuccessful) {
                                val txt = resp.body?.string().orEmpty()
                                val parsed = parseSocks5Lines(txt, bot.name)
                                if (parsed.isNotEmpty()) {
                                    perBotLists.add(bot.name to parsed)
                                }
                                AppSettings.logI("TG_SCAN", "Бот ${bot.name}: получено ${parsed.size} SOCKS5")
                            }
                        }
                    } catch (e: Exception) {
                        AppSettings.logW("TG_SCAN", "Бот ${bot.name} недоступен: ${e.message}")
                    }
                }
            }
            fetchPool.invokeAll(fetchTasks, 12, TimeUnit.SECONDS)
        } finally {
            fetchPool.shutdownNow()
        }

        if (perBotLists.isEmpty()) {
            onProgress?.invoke(100, 100, "Не удалось загрузить списки SOCKS5")
            return emptyList()
        }

        val sortedBySize = perBotLists.sortedBy { it.second.size }
        val selected = LinkedHashMap<String, TelegramSocksProxy>()
        for ((_, list) in sortedBySize) {
            val quota = when {
                list.size <= 150 -> list.size
                list.size <= 450 -> 90
                else -> 45
            }
            for (p in list.shuffled().take(quota)) {
                selected.putIfAbsent(p.key(), p)
                if (selected.size >= maxCandidates) break
            }
            if (selected.size >= maxCandidates) break
        }

        val sample = selected.values.toList()
        rejectLogCount.set(0)
        val total = sample.size
        val doneCnt = AtomicInteger(0)
        val foundCnt = AtomicInteger(0)
        val tcpOkCnt = AtomicInteger(0)
        val socksOkCnt = AtomicInteger(0)
        val fakeDropCnt = AtomicInteger(0)
        val working = java.util.Collections.synchronizedList(mutableListOf<TelegramSocksProxy>())

        onProgress?.invoke(0, total, "Проверка $total SOCKS5 (CONNECT + TLS к Telegram)…")
        val pool = Executors.newFixedThreadPool(48)
        try {
            val tasks = sample.map { candidate ->
                Callable {
                    if (cancelFlag.get() || foundCnt.get() >= targetWorkingCount) return@Callable
                    val res = probeSocks5ToTelegram(candidate, protectSocket, timeoutMs = 2600)
                    val d = doneCnt.incrementAndGet()
                    when {
                        res > 0 -> {
                            tcpOkCnt.incrementAndGet()
                            socksOkCnt.incrementAndGet()
                            val okProxy = candidate.copy(pingMs = res, lastCheckedMs = System.currentTimeMillis(), ok = true)
                            working.add(okProxy)
                            foundCnt.incrementAndGet()
                        }
                        res == -4 -> {
                            tcpOkCnt.incrementAndGet()
                            socksOkCnt.incrementAndGet()
                            fakeDropCnt.incrementAndGet()
                        }
                        res == -3 -> {
                            tcpOkCnt.incrementAndGet()
                            socksOkCnt.incrementAndGet()
                        }
                        res == -2 -> {
                            tcpOkCnt.incrementAndGet()
                        }
                    }
                    if (d % 10 == 0 || d == total || res > 0) {
                        onProgress?.invoke(
                            d,
                            total,
                            "SOCKS5: $d/$total · TLS к Telegram: ${foundCnt.get()} (отсеяно пустых: ${fakeDropCnt.get()})"
                        )
                    }
                }
            }
            pool.invokeAll(tasks, 40, TimeUnit.SECONDS)
        } finally {
            pool.shutdownNow()
        }

        val baseSorted = working.sortedBy { it.pingMs }.take(20)
        val sorted = if (AppSettings.isTgMediaGuardEnabled && baseSorted.size > 1 && !cancelFlag.get()) {
            onProgress?.invoke(total, total, "Проверка загрузки медиа у топ-${minOf(6, baseSorted.size)} SOCKS5…")
            val topToCheck = baseSorted.take(6)
            val rest = baseSorted.drop(6)
            val mediaScores = java.util.concurrent.ConcurrentHashMap<String, MediaProbeResult>()
            val mPool = Executors.newFixedThreadPool(minOf(6, topToCheck.size))
            try {
                val mTasks = topToCheck.map { cand ->
                    Callable {
                        if (!cancelFlag.get()) {
                            mediaScores[cand.key()] = probeSocks5MediaCapability(cand, protectSocket, timeoutMs = 4000)
                        }
                    }
                }
                mPool.invokeAll(mTasks, 7, TimeUnit.SECONDS)
            } finally {
                mPool.shutdownNow()
            }
            val rankedTop = topToCheck.sortedWith(
                compareByDescending<TelegramSocksProxy> { mediaScores[it.key()]?.ok == true }
                    .thenByDescending { mediaScores[it.key()]?.speedKbps ?: 0 }
                    .thenBy { it.pingMs }
            )
            rankedTop + rest
        } else {
            baseSorted
        }
        AppSettings.logI(
            "TG_SCAN",
            "Подбор SOCKS5 завершён: проверено=${doneCnt.get()}/$total, tcpOk=${tcpOkCnt.get()}, socksOk=${socksOkCnt.get()}, пустых=${fakeDropCnt.get()}, TLS к Telegram=${sorted.size} (лучший=${sorted.firstOrNull()?.pingMs ?: -1}мс)"
        )
        return sorted
    }

    /**
     * Скачивает свежие списки MTProto со всех включённых ботов и проверяет TCP-доступность.
     */
    fun scanMtprotoFromBots(
        bots: List<TelegramBotSource>,
        cancelFlag: AtomicBoolean = AtomicBoolean(false),
        protectSocket: ((Socket) -> Boolean)? = null,
        maxCandidates: Int = 90,
        onProgress: ((done: Int, total: Int, status: String) -> Unit)? = null
    ): List<TelegramMtprotoProxy> {
        val enabledBots = bots.filter { it.enabled && it.kind == TelegramBotKind.MTPROTO }
        if (enabledBots.isEmpty()) return emptyList()

        onProgress?.invoke(0, 100, "Загрузка MTProto-списков с ${enabledBots.size} ботов…")
        val client = buildHttpClient(protectSocket)
        val allCandidates = LinkedHashMap<String, TelegramMtprotoProxy>()

        for (bot in enabledBots) {
            if (cancelFlag.get()) break
            try {
                val req = Request.Builder()
                    .url(bot.url)
                    .header("User-Agent", "SmartDNS-ByeDPI/2.1")
                    .get()
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) {
                        val txt = resp.body?.string().orEmpty()
                        val parsed = parseMtprotoLines(txt, bot.name)
                        for (p in parsed) {
                            allCandidates.putIfAbsent(p.key(), p)
                        }
                        AppSettings.logI("TG_SCAN", "Бот ${bot.name}: получено ${parsed.size} MTProto")
                    }
                }
            } catch (e: Exception) {
                AppSettings.logW("TG_SCAN", "Бот ${bot.name} недоступен: ${e.message}")
            }
        }

        if (allCandidates.isEmpty()) return emptyList()
        val sample = allCandidates.values.toList().shuffled().take(maxCandidates)
        val total = sample.size
        val doneCnt = AtomicInteger(0)
        val working = java.util.Collections.synchronizedList(mutableListOf<TelegramMtprotoProxy>())

        val pool = Executors.newFixedThreadPool(20)
        try {
            val tasks = sample.map { cand ->
                Callable {
                    if (cancelFlag.get()) return@Callable
                    val t0 = System.nanoTime()
                    val ping = try {
                        Socket().use { s ->
                            protectSocket?.invoke(s)
                            s.connect(InetSocketAddress(cand.server, cand.port), 2000)
                            maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                        }
                    } catch (_: Exception) {
                        -1
                    }
                    val d = doneCnt.incrementAndGet()
                    if (ping > 0) {
                        working.add(cand.copy(pingMs = ping, ok = true))
                    }
                    if (d % 8 == 0 || d == total) {
                        onProgress?.invoke(d, total, "MTProto: проверено $d/$total · живых: ${working.size}")
                    }
                }
            }
            pool.invokeAll(tasks, 18, TimeUnit.SECONDS)
        } finally {
            pool.shutdownNow()
        }

        val res = working.sortedWith(
            compareBy<TelegramMtprotoProxy>(
                { if (it.secret.startsWith("ee", ignoreCase = true)) 0 else 1 },
                { it.pingMs }
            )
        ).take(25)
        AppSettings.logI("TG_SCAN", "Подбор MTProto завершён: живых=${res.size} (лучший=${res.firstOrNull()?.pingMs ?: -1}мс)")
        return res
    }
}
