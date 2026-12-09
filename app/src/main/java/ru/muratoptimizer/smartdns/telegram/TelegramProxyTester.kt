package ru.muratoptimizer.smartdns.telegram

import android.net.Uri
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

object TelegramProxyTester {

    private val ipPortRegex = Regex("""(?:socks5://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})""")
    private val tgProxyUrlRegex = Regex("""(?:tg://|https?://t\.me/)proxy\?[^\s"'<>]+""", RegexOption.IGNORE_CASE)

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
     * Проверяет конкретный SOCKS5-прокси на реальный коннект до дата-центра Telegram (149.154.167.50:443).
     * Возвращает пинг в мс (или -1 если прокси мёртв или не пускает к Telegram).
     */
    fun probeSocks5ToTelegram(
        proxy: TelegramSocksProxy,
        protectSocket: ((Socket) -> Boolean)? = null,
        timeoutMs: Int = 2600
    ): Int {
        val (dcIp, dcPort) = TelegramProxyCatalog.TELEGRAM_TEST_DCS.first()
        val dcBytes = try {
            InetAddress.getByName(dcIp).address
        } catch (_: Exception) {
            return -1
        }
        if (dcBytes.size != 4) return -1

        val t0 = System.nanoTime()
        var sock: Socket? = null
        return try {
            sock = Socket()
            protectSocket?.invoke(sock)
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(proxy.host, proxy.port), timeoutMs)
            sock.soTimeout = timeoutMs

            val out = sock.getOutputStream()
            val inp = DataInputStream(sock.getInputStream())

            // 1. SOCKS5 greeting (no auth)
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val ver = inp.readUnsignedByte()
            val method = inp.readUnsignedByte()
            if (ver != 0x05 || method != 0x00) return -1

            // 2. SOCKS5 CONNECT to Telegram DC IPv4:443
            val req = byteArrayOf(
                0x05, 0x01, 0x00, 0x01,
                dcBytes[0], dcBytes[1], dcBytes[2], dcBytes[3],
                ((dcPort shr 8) and 0xFF).toByte(),
                (dcPort and 0xFF).toByte()
            )
            out.write(req)
            out.flush()

            val rVer = inp.readUnsignedByte()
            val rRep = inp.readUnsignedByte()
            inp.readUnsignedByte() // RSV
            val rAtyp = inp.readUnsignedByte()
            if (rVer != 0x05 || rRep != 0x00) return -1

            // Дочитываем BND.ADDR + BND.PORT
            when (rAtyp) {
                0x01 -> inp.readFully(ByteArray(6))
                0x04 -> inp.readFully(ByteArray(18))
                0x03 -> {
                    val len = inp.readUnsignedByte()
                    inp.readFully(ByteArray(len + 2))
                }
            }

            maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
        } catch (_: Exception) {
            -1
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    /**
     * Скачивает свежие списки SOCKS5 со всех включённых ботов и проверяет их на реальный коннект к Telegram DC.
     * Возвращает отсортированный по пингу список рабочих прокси (Топ-20).
     */
    fun scanSocks5FromBots(
        bots: List<TelegramBotSource>,
        cancelFlag: AtomicBoolean = AtomicBoolean(false),
        protectSocket: ((Socket) -> Boolean)? = null,
        maxCandidates: Int = 220,
        targetWorkingCount: Int = 15,
        onProgress: ((done: Int, total: Int, status: String) -> Unit)? = null
    ): List<TelegramSocksProxy> {
        val enabledBots = bots.filter { it.enabled && it.kind == TelegramBotKind.SOCKS5 }
        if (enabledBots.isEmpty()) return emptyList()

        onProgress?.invoke(0, 100, "Загрузка SOCKS5-списков с ${enabledBots.size} ботов…")
        val client = buildHttpClient(protectSocket)
        val allCandidates = LinkedHashMap<String, TelegramSocksProxy>()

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
                        val parsed = parseSocks5Lines(txt, bot.name)
                        for (p in parsed) {
                            allCandidates.putIfAbsent(p.key(), p)
                        }
                        DiagLogger.i("TG_SCAN", "Бот ${bot.name}: получено ${parsed.size} SOCKS5")
                    }
                }
            } catch (e: Exception) {
                DiagLogger.w("TG_SCAN", "Бот ${bot.name} недоступен: ${e.message}")
            }
        }

        if (allCandidates.isEmpty()) {
            onProgress?.invoke(100, 100, "Не удалось загрузить списки SOCKS5")
            return emptyList()
        }

        val sample = allCandidates.values.toList().shuffled().take(maxCandidates)
        val total = sample.size
        val doneCnt = AtomicInteger(0)
        val foundCnt = AtomicInteger(0)
        val working = java.util.Collections.synchronizedList(mutableListOf<TelegramSocksProxy>())

        onProgress?.invoke(0, total, "Проверка $total SOCKS5 к серверам Telegram…")
        val pool = Executors.newFixedThreadPool(24)
        try {
            val tasks = sample.map { candidate ->
                Callable {
                    if (cancelFlag.get() || foundCnt.get() >= targetWorkingCount) return@Callable
                    val ping = probeSocks5ToTelegram(candidate, protectSocket, timeoutMs = 2400)
                    val d = doneCnt.incrementAndGet()
                    if (ping > 0) {
                        val okProxy = candidate.copy(pingMs = ping, lastCheckedMs = System.currentTimeMillis(), ok = true)
                        working.add(okProxy)
                        foundCnt.incrementAndGet()
                    }
                    if (d % 8 == 0 || d == total || ping > 0) {
                        onProgress?.invoke(
                            d,
                            total,
                            "SOCKS5: проверено $d/$total · рабочих к Telegram: ${foundCnt.get()}"
                        )
                    }
                }
            }
            pool.invokeAll(tasks, 28, TimeUnit.SECONDS)
        } finally {
            pool.shutdownNow()
        }

        val sorted = working.sortedBy { it.pingMs }.take(20)
        DiagLogger.i("TG_SCAN", "Подбор SOCKS5 завершён: найдено ${sorted.size} рабочих к Telegram (лучший=${sorted.firstOrNull()?.pingMs ?: -1}мс)")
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
                        DiagLogger.i("TG_SCAN", "Бот ${bot.name}: получено ${parsed.size} MTProto")
                    }
                }
            } catch (e: Exception) {
                DiagLogger.w("TG_SCAN", "Бот ${bot.name} недоступен: ${e.message}")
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

        return working.sortedWith(
            compareBy<TelegramMtprotoProxy>(
                { if (it.secret.startsWith("ee", ignoreCase = true)) 0 else 1 },
                { it.pingMs }
            )
        ).take(25)
    }
}
