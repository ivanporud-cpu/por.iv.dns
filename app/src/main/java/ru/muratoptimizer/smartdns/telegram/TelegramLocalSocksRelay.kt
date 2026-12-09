package ru.muratoptimizer.smartdns.telegram

import android.content.Context
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.DiagLogger
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Единый движок авто-прокси для Telegram:
 * 1) Вариант 1 (порт 1083): прозрачный роутер для перехваченных в byedpi-jni.c TCP-подключений на подсети Telegram.
 *    Читает 6-байтный заголовок [4B IPv4][2B port] и пробрасывает через активный быстрый SOCKS5-прокси.
 * 2) Вариант 2 (порт 1082): стандартный локальный SOCKS5-мост (tg://socks?server=127.0.0.1&port=1082).
 * 3) Встроенный watchdog каждые 5 минут проверяет активный прокси на коннект к Telegram DC;
 *    при обрыве (или ошибке соединения) мгновенно переключается на следующий быстрый прокси из пула,
 *    а при истощении пула сам подтягивает свежие прокси с GitHub-ботов.
 */
class TelegramLocalSocksRelay(
    private val context: Context,
    private val protectSocket: ((Socket) -> Boolean)? = null
) {
    private val running = AtomicBoolean(false)
    private val refreshing = AtomicBoolean(false)
    private val switchCounter = AtomicInteger(0)

    private var bridgeServer: ServerSocket? = null
    private var transparentServer: ServerSocket? = null
    private var ioPool: ExecutorService? = null
    private var watchdog: ScheduledExecutorService? = null

    private val hotPool = CopyOnWriteArrayList<TelegramSocksProxy>()

    @Volatile
    private var activeProxy: TelegramSocksProxy? = null

    @Volatile
    private var currentMode: TelegramProxyMode = TelegramProxyMode.AUTO_VPN_TRANSPARENT

    fun start(mode: TelegramProxyMode, initialPool: List<TelegramSocksProxy>): Boolean {
        currentMode = mode
        if (mode == TelegramProxyMode.OFF) {
            stop()
            return false
        }
        updatePool(initialPool)
        if (running.getAndSet(true)) {
            pushState("Активен (${mode.label})")
            return true
        }

        return try {
            val loopback = InetAddress.getByName("127.0.0.1")
            val bSrv = ServerSocket(TelegramProxyCatalog.LOCAL_SOCKS5_BRIDGE_PORT, 64, loopback)
            val tSrv = ServerSocket(TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT, 64, loopback)
            val pool = Executors.newCachedThreadPool()
            val sched = Executors.newSingleThreadScheduledExecutor()

            bridgeServer = bSrv
            transparentServer = tSrv
            ioPool = pool
            watchdog = sched

            Thread({ acceptBridgeLoop(bSrv, pool) }, "TgSocksBridgeAccept").apply {
                isDaemon = true
                start()
            }
            Thread({ acceptTransparentLoop(tSrv, pool) }, "TgTransparentAccept").apply {
                isDaemon = true
                start()
            }

            // Watchdog: проверка каждые 5 минут (и первый быстрый старт, если пул пуст)
            sched.scheduleWithFixedDelay(
                { runWatchdogTick() },
                if (hotPool.isEmpty()) 2L else 300L,
                300L,
                TimeUnit.SECONDS
            )

            DiagLogger.i(
                "TG_RELAY",
                "Запущен Telegram-релей (mode=${mode.code}, bridge=127.0.0.1:${TelegramProxyCatalog.LOCAL_SOCKS5_BRIDGE_PORT}, router=127.0.0.1:${TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT}, pool=${hotPool.size})"
            )
            pushState(
                if (activeProxy != null) "Подключено: ${activeProxy!!.displayLabel()}"
                else "Поиск быстрого SOCKS5-прокси для Telegram…"
            )
            true
        } catch (e: Exception) {
            DiagLogger.e("TG_RELAY", "Ошибка запуска Telegram-релея: ${e.message}")
            stop()
            false
        }
    }

    fun updatePool(proxies: List<TelegramSocksProxy>) {
        val clean = proxies.filter { it.ok && it.port in 1..65535 }.sortedBy { it.pingMs }
        if (clean.isEmpty()) return
        hotPool.clear()
        hotPool.addAll(clean)
        val cur = activeProxy
        if (cur == null || clean.none { it.key() == cur.key() }) {
            activeProxy = clean.first()
        }
        pushState("Активен: ${activeProxy?.displayLabel() ?: "—"}")
    }

    fun triggerImmediateCheck() {
        watchdog?.execute { runWatchdogTick(forceRefreshIfEmpty = true) }
    }

    private fun runWatchdogTick(forceRefreshIfEmpty: Boolean = true) {
        if (!running.get()) return
        if (!refreshing.compareAndSet(false, true)) return
        try {
            TelegramStateBus.update { it.copy(isChecking = true, statusText = "Проверка соединения Telegram-прокси…") }
            val cur = activeProxy
            if (cur != null) {
                val ping = TelegramProxyTester.probeSocks5ToTelegram(cur, protectSocket, timeoutMs = 2600)
                if (ping in 1..1800) {
                    activeProxy = cur.copy(pingMs = ping, lastCheckedMs = System.currentTimeMillis(), ok = true)
                    DiagLogger.d("TG_RELAY", "Watchdog OK: ${cur.host}:${cur.port} (${ping}мс)")
                    pushState("Активен: ${activeProxy!!.displayLabel()}")
                    return
                }
                DiagLogger.w("TG_RELAY", "Watchdog: прокси ${cur.host}:${cur.port} недоступен/медленный (ping=$ping), переключаю…")
                hotPool.removeAll { it.key() == cur.key() }
                activeProxy = null
            }

            // Пробуем следующий живой из горячего пула
            val promoted = promoteNextWorkingFromPool()
            if (promoted != null) {
                switchCounter.incrementAndGet()
                DiagLogger.i("TG_RELAY", "Авто-переключение на резервный прокси: ${promoted.displayLabel()}")
                pushState("Переключено: ${promoted.displayLabel()}")
                if (hotPool.size >= 3) return
            }

            // Если пул истощён — подкачиваем свежие списки с ботов
            if (forceRefreshIfEmpty || hotPool.size < 3) {
                val bots = AppSettings.loadTelegramBots(context)
                val fresh = TelegramProxyTester.scanSocks5FromBots(
                    bots = bots,
                    protectSocket = protectSocket,
                    maxCandidates = 180,
                    targetWorkingCount = 12
                )
                if (fresh.isNotEmpty()) {
                    hotPool.clear()
                    hotPool.addAll(fresh)
                    AppSettings.saveTelegramSocksPool(context, fresh)
                    if (activeProxy == null) {
                        activeProxy = fresh.first()
                        switchCounter.incrementAndGet()
                    }
                    pushState("Обновлён пул (${fresh.size}): ${activeProxy?.displayLabel() ?: "—"}")
                } else if (activeProxy == null) {
                    pushState("Не найдено живых SOCKS5 — попробуйте обновить ботов или MTProto")
                }
            }
        } catch (e: Exception) {
            DiagLogger.w("TG_RELAY", "Watchdog error: ${e.message}")
        } finally {
            refreshing.set(false)
            TelegramStateBus.update { it.copy(isChecking = false, lastCheckMs = System.currentTimeMillis()) }
        }
    }

    private fun promoteNextWorkingFromPool(): TelegramSocksProxy? {
        val snapshot = hotPool.toList()
        for (cand in snapshot) {
            val ping = TelegramProxyTester.probeSocks5ToTelegram(cand, protectSocket, timeoutMs = 2200)
            if (ping > 0) {
                val updated = cand.copy(pingMs = ping, lastCheckedMs = System.currentTimeMillis(), ok = true)
                activeProxy = updated
                return updated
            } else {
                hotPool.removeAll { it.key() == cand.key() }
            }
        }
        return null
    }

    private fun acceptBridgeLoop(server: ServerSocket, pool: ExecutorService) {
        while (running.get()) {
            try {
                val client = server.accept()
                pool.execute { handleSocks5BridgeClient(client) }
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private fun acceptTransparentLoop(server: ServerSocket, pool: ExecutorService) {
        while (running.get()) {
            try {
                val client = server.accept()
                pool.execute { handleTransparentClient(client) }
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    /** Вариант 1: читает 6-байтный заголовок [4B IPv4][2B port] от byedpi-jni.c и проксирует через активный SOCKS5 */
    private fun handleTransparentClient(client: Socket) {
        try {
            client.tcpNoDelay = true
            client.soTimeout = 10_000
            val inp = DataInputStream(client.getInputStream())
            val hdr = ByteArray(6)
            inp.readFully(hdr)
            val dstIp = InetAddress.getByAddress(hdr.copyOfRange(0, 4)).hostAddress ?: return
            val dstPort = ((hdr[4].toInt() and 0xFF) shl 8) or (hdr[5].toInt() and 0xFF)
            if (dstPort !in 1..65535) return

            val upstream = openUpstreamViaSocks5(dstIp, dstPort) ?: return
            client.soTimeout = 0
            upstream.soTimeout = 0
            pipeBidirectional(client, upstream)
        } catch (_: Exception) {
        } finally {
            try { client.close() } catch (_: Exception) {}
        }
    }

    /** Вариант 2: полноценный локальный SOCKS5-сервер 127.0.0.1:1082 для клиента Telegram */
    private fun handleSocks5BridgeClient(client: Socket) {
        try {
            client.tcpNoDelay = true
            client.soTimeout = 10_000
            val inp = DataInputStream(client.getInputStream())
            val out = client.getOutputStream()

            val ver = inp.readUnsignedByte()
            if (ver != 0x05) return
            val nMethods = inp.readUnsignedByte()
            inp.readFully(ByteArray(nMethods))
            // Отвечаем: без авторизации
            out.write(byteArrayOf(0x05, 0x00))
            out.flush()

            val rVer = inp.readUnsignedByte()
            val cmd = inp.readUnsignedByte()
            inp.readUnsignedByte() // RSV
            val atyp = inp.readUnsignedByte()
            if (rVer != 0x05 || cmd != 0x01) {
                out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                return
            }

            val dstHost: String = when (atyp) {
                0x01 -> {
                    val b = ByteArray(4)
                    inp.readFully(b)
                    InetAddress.getByAddress(b).hostAddress ?: return
                }
                0x03 -> {
                    val len = inp.readUnsignedByte()
                    val b = ByteArray(len)
                    inp.readFully(b)
                    String(b, Charsets.UTF_8)
                }
                0x04 -> {
                    val b = ByteArray(16)
                    inp.readFully(b)
                    InetAddress.getByAddress(b).hostAddress ?: return
                }
                else -> return
            }
            val dstPort = inp.readUnsignedShort()

            val upstream = openUpstreamViaSocks5(dstHost, dstPort)
            if (upstream == null) {
                out.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                return
            }

            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            client.soTimeout = 0
            upstream.soTimeout = 0
            pipeBidirectional(client, upstream)
        } catch (_: Exception) {
        } finally {
            try { client.close() } catch (_: Exception) {}
        }
    }

    /**
     * Открывает соединение к dstHost:dstPort через активный SOCKS5-прокси.
     * Если текущий прокси упал — мгновенно пробует до 3 резервных из hotPool и переключает activeProxy!
     */
    private fun openUpstreamViaSocks5(dstHost: String, dstPort: Int): Socket? {
        val candidates = ArrayList<TelegramSocksProxy>(4)
        activeProxy?.let { candidates.add(it) }
        for (p in hotPool) {
            if (candidates.none { it.key() == p.key() }) {
                candidates.add(p)
            }
            if (candidates.size >= 4) break
        }
        if (candidates.isEmpty()) {
            triggerImmediateCheck()
            return null
        }

        val initialActiveKey = activeProxy?.key()
        for (proxy in candidates) {
            val s = connectThroughSocks5(proxy, dstHost, dstPort)
            if (s != null) {
                if (proxy.key() != initialActiveKey) {
                    activeProxy = proxy
                    switchCounter.incrementAndGet()
                    DiagLogger.i("TG_RELAY", "Мгновенный failover на ${proxy.displayLabel()}")
                    pushState("Переключено: ${proxy.displayLabel()}")
                }
                return s
            } else {
                hotPool.removeAll { it.key() == proxy.key() }
                if (activeProxy?.key() == proxy.key()) {
                    activeProxy = null
                }
            }
        }
        triggerImmediateCheck()
        return null
    }

    private fun connectThroughSocks5(proxy: TelegramSocksProxy, dstHost: String, dstPort: Int): Socket? {
        var sock: Socket? = null
        return try {
            sock = Socket()
            protectSocket?.invoke(sock)
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(proxy.host, proxy.port), 3000)
            sock.soTimeout = 3500

            val out = sock.getOutputStream()
            val inp = DataInputStream(sock.getInputStream())

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            if (inp.readUnsignedByte() != 0x05 || inp.readUnsignedByte() != 0x00) {
                sock.close()
                return null
            }

            val ipMatch = dstHost.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))
            val req: ByteArray = if (ipMatch) {
                val b = InetAddress.getByName(dstHost).address
                byteArrayOf(
                    0x05, 0x01, 0x00, 0x01,
                    b[0], b[1], b[2], b[3],
                    ((dstPort shr 8) and 0xFF).toByte(),
                    (dstPort and 0xFF).toByte()
                )
            } else {
                val hb = dstHost.toByteArray(Charsets.UTF_8)
                ByteArray(4 + 1 + hb.size + 2).apply {
                    this[0] = 0x05
                    this[1] = 0x01
                    this[2] = 0x00
                    this[3] = 0x03
                    this[4] = hb.size.toByte()
                    System.arraycopy(hb, 0, this, 5, hb.size)
                    this[5 + hb.size] = ((dstPort shr 8) and 0xFF).toByte()
                    this[6 + hb.size] = (dstPort and 0xFF).toByte()
                }
            }
            sock.soTimeout = 4500
            out.write(byteArrayOf(0x05, 0x01))
            out.flush()
            out.write(req.copyOfRange(2, req.size))
            out.flush()

            val rVer = inp.readUnsignedByte()
            val rRep = inp.readUnsignedByte()
            inp.readUnsignedByte()
            val rAtyp = inp.readUnsignedByte()
            if (rVer != 0x05 || rRep != 0x00) {
                sock.close()
                return null
            }
            when (rAtyp) {
                0x01 -> inp.readFully(ByteArray(6))
                0x04 -> inp.readFully(ByteArray(18))
                0x03 -> {
                    val l = inp.readUnsignedByte()
                    inp.readFully(ByteArray(l + 2))
                }
            }
            sock
        } catch (_: Exception) {
            try { sock?.close() } catch (_: Exception) {}
            null
        }
    }

    private fun pipeBidirectional(a: Socket, b: Socket) {
        val pool = ioPool ?: return
        val t = pool.submit {
            copyStream(a.getInputStream(), b.getOutputStream())
            try { b.shutdownOutput() } catch (_: Exception) {}
        }
        try {
            copyStream(b.getInputStream(), a.getOutputStream())
            try { a.shutdownOutput() } catch (_: Exception) {}
            try { t.get(5, TimeUnit.SECONDS) } catch (_: Exception) {}
        } finally {
            try { a.close() } catch (_: Exception) {}
            try { b.close() } catch (_: Exception) {}
        }
    }

    private fun copyStream(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(16384)
        try {
            while (true) {
                val n = inp.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
                out.flush()
            }
        } catch (_: Exception) {
        }
    }

    private fun pushState(status: String) {
        TelegramStateBus.update {
            it.copy(
                relayRunning = running.get(),
                mode = currentMode,
                activeSocks = activeProxy,
                poolSize = hotPool.size,
                totalSwitches = switchCounter.get(),
                statusText = status
            )
        }
    }

    fun stop() {
        running.set(false)
        try { bridgeServer?.close() } catch (_: Exception) {}
        try { transparentServer?.close() } catch (_: Exception) {}
        try { watchdog?.shutdownNow() } catch (_: Exception) {}
        try { ioPool?.shutdownNow() } catch (_: Exception) {}
        bridgeServer = null
        transparentServer = null
        watchdog = null
        ioPool = null
        TelegramStateBus.update {
            it.copy(
                relayRunning = false,
                statusText = "Остановлен"
            )
        }
    }
}
