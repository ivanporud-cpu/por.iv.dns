package ru.muratoptimizer.smartdns.telegram

import android.net.Uri
import android.os.Build
import okhttp3.ConnectionPool
import okhttp3.OkHttpClient
import okhttp3.Request
import ru.muratoptimizer.smartdns.AppSettings
import java.io.DataInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Тестер SOCKS5 и MTProto прокси для Telegram.
 *
 * Исправления производительности и памяти:
 * - Устранена утечка OkHttpClient/Dispatcher: используется общий sharedBaseClient,
 *   а для защищённых сокетов переиспользуется его Dispatcher с мгновенным evictAll() в finally.
 * - Снижен пул SOCKS5-проб с 48 до 24 потоков + добавлена немедленная отмена оставшихся задач
 *   через ExecutorCompletionService, как только набрано targetWorkingCount рабочих прокси.
 * - Загрузка MTProto-списков переведена в параллельный режим (ускорение в 3–4 раза).
 */
object TelegramProxyTester {

    private val ipPortRegex = Regex("""(?:socks5://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})""")
    private val tgProxyUrlRegex = Regex("""(?:tg://|https?://t\.me/)proxy\?[^\s"'<>]+""", RegexOption.IGNORE_CASE)

    private const val TG_TLS_TEST_IP = "149.154.167.99"
    private const val TG_TLS_TEST_HOST = "telegram.org"
    private const val TG_TLS_TEST_PORT = 443

    private val sharedBaseClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .writeTimeout(6, TimeUnit.SECONDS)
            .followRedirects(true)
            .connectionPool(ConnectionPool(6, 20, TimeUnit.SECONDS))
            .build()
    }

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

    private fun acquireHttpClient(protectSocket: ((Socket) -> Boolean)?): Pair<OkHttpClient, ConnectionPool?> {
        if (protectSocket == null) return sharedBaseClient to null
        val tempPool = ConnectionPool(4, 15, TimeUnit.SECONDS)
        val cli = sharedBaseClient.newBuilder()
            .connectionPool(tempPool)
            .socketFactory(object : SocketFactory() {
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
            .build()
        return cli to tempPool
    }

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

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val ver = inp.readUnsignedByte()
            val method = inp.readUnsignedByte()
            if (ver != 0x05 || method != 0x00) return -2
            stage = -3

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
            inp.readUnsignedByte()
            val rAtyp = inp.readUnsignedByte()
            if (rVer != 0x05 || rRep != 0x00) {
                logSampleReject(proxy, "rVer=$rVer rRep=0x${rRep.toString(16)}")
                return -3
            }

            when (rAtyp) {
                0x01 -> inp.readFully(ByteArray(6))
                0x04 -> inp.readFully(ByteArray(18))
                0x03 -> {
                    val len = inp.readUnsignedByte()
                    inp.readFully(ByteArray(len + 2))
                }
            }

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

    private const val MEDIA_TEST_TARGET_BYTES = 131_072
    private const val MEDIA_MIN_BYTES_OK = 28_672
    private const val MEDIA_MIN_SPEED_KBPS = 35
    private val MEDIA_EXTRA_DCS = listOf("149.154.167.51" to 443, "91.108.56.130" to 443)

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
        val (client, tempPool) = acquireHttpClient(protectSocket)
        val perBotLists = Collections.synchronizedList(mutableListOf<Pair<String, List<TelegramSocksProxy>>>())

        val fetchPool = Executors.newFixedThreadPool(minOf(6, enabledBots.size))
        try {
            val fetchTasks = enabledBots.map { bot ->
                Callable {
                    if (cancelFlag.get()) return@Callable
                    try {
                        val req = Request.Builder()
                            .url(bot.url)
                            .header("User-Agent", "PorivNet/2.10")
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
            fetchPool.invokeAll(fetchTasks, 11, TimeUnit.SECONDS)
        } finally {
            fetchPool.shutdownNow()
            try { tempPool?.evictAll() } catch (_: Exception) {}
        }

        if (perBotLists.isEmpty() || cancelFlag.get()) {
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
        val working = Collections.synchronizedList(mutableListOf<TelegramSocksProxy>())

        onProgress?.invoke(0, total, "Проверка $total SOCKS5 (CONNECT + TLS к Telegram)…")
        val pool = Executors.newFixedThreadPool(minOf(24, maxOf(2, total)))
        val cs = ExecutorCompletionService<Unit>(pool)
        val futures = ArrayList<Future<Unit>>(total)
        val deadlineMs = System.currentTimeMillis() + 35_000L
        try {
            for (candidate in sample) {
                futures.add(
                    cs.submit(Callable {
                        if (cancelFlag.get() || foundCnt.get() >= targetWorkingCount) return@Callable
                        val res = probeSocks5ToTelegram(candidate, protectSocket, timeoutMs = 2400)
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
                    })
                )
            }
            var completed = 0
            while (completed < total && !cancelFlag.get() && foundCnt.get() < targetWorkingCount) {
                val remMs = deadlineMs - System.currentTimeMillis()
                if (remMs <= 0L) break
                val f = cs.poll(minOf(remMs, 500L), TimeUnit.MILLISECONDS)
                if (f != null) {
                    completed++
                }
            }
        } finally {
            for (f in futures) {
                if (!f.isDone) f.cancel(true)
            }
            pool.shutdownNow()
        }

        val baseSorted = working.sortedBy { it.pingMs }.take(20)
        val sorted = if (AppSettings.isTgMediaGuardEnabled && baseSorted.size > 1 && !cancelFlag.get()) {
            onProgress?.invoke(total, total, "Проверка загрузки медиа у топ-${minOf(6, baseSorted.size)} SOCKS5…")
            val topToCheck = baseSorted.take(6)
            val rest = baseSorted.drop(6)
            val mediaScores = ConcurrentHashMap<String, MediaProbeResult>()
            val mPool = Executors.newFixedThreadPool(minOf(6, topToCheck.size))
            try {
                val mTasks = topToCheck.map { cand ->
                    Callable {
                        if (!cancelFlag.get()) {
                            mediaScores[cand.key()] = probeSocks5MediaCapability(cand, protectSocket, timeoutMs = 3800)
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

    fun scanMtprotoFromBots(
        bots: List<TelegramBotSource>,
        cancelFlag: AtomicBoolean = AtomicBoolean(false),
        protectSocket: ((Socket) -> Boolean)? = null,
        maxCandidates: Int = 90,
        onProgress: ((done: Int, total: Int, status: String) -> Unit)? = null
    ): List<TelegramMtprotoProxy> {
        val enabledBots = bots.filter { it.enabled && it.kind == TelegramBotKind.MTPROTO }
        if (enabledBots.isEmpty()) return emptyList()

        onProgress?.invoke(0, 100, "Параллельная загрузка MTProto с ${enabledBots.size} ботов…")
        val (client, tempPool) = acquireHttpClient(protectSocket)
        val allCandidates = ConcurrentHashMap<String, TelegramMtprotoProxy>()

        val fetchPool = Executors.newFixedThreadPool(minOf(6, enabledBots.size))
        try {
            val fetchTasks = enabledBots.map { bot ->
                Callable {
                    if (cancelFlag.get()) return@Callable
                    try {
                        val req = Request.Builder()
                            .url(bot.url)
                            .header("User-Agent", "PorivNet/2.10")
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
            }
            fetchPool.invokeAll(fetchTasks, 11, TimeUnit.SECONDS)
        } finally {
            fetchPool.shutdownNow()
            try { tempPool?.evictAll() } catch (_: Exception) {}
        }

        if (allCandidates.isEmpty() || cancelFlag.get()) return emptyList()
        val sample = allCandidates.values.toList().shuffled().take(maxCandidates)
        val total = sample.size
        val doneCnt = AtomicInteger(0)
        val working = Collections.synchronizedList(mutableListOf<TelegramMtprotoProxy>())

        val pool = Executors.newFixedThreadPool(minOf(20, maxOf(2, total)))
        try {
            val tasks = sample.map { cand ->
                Callable {
                    if (cancelFlag.get()) return@Callable
                    val t0 = System.nanoTime()
                    val ping = try {
                        Socket().use { s ->
                            protectSocket?.invoke(s)
                            s.connect(InetSocketAddress(cand.server, cand.port), 1800)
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
            pool.invokeAll(tasks, 16, TimeUnit.SECONDS)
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
