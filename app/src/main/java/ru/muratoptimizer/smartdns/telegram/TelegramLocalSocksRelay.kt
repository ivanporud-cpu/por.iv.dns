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
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Единый движок авто-прокси для Telegram:
 * 1) Вариант 1 (порт 1083): прозрачный роутер для перехваченных в byedpi-jni.c TCP-подключений на подсети Telegram.
 *    Читает 6-байтный заголовок [4B IPv4][2B port] и пробрасывает через активный быстрый SOCKS5-прокси.
 * 2) Вариант 2 (порт 1082): стандартный локальный SOCKS5-мост (tg://socks?server=127.0.0.1&port=1082).
 * 3) Детектор «глухой трубы» (blackhole) следит за реальными байтами в потоке:
 *    если Telegram отправил данные, а прокси не вернул ни байта за 6 с (или разорвал поток с 0 Б),
 *    мгновенно банит проблемный прокси, закрывает зависшие сокеты и переключается на следующий.
 * 4) Умный Watchdog каждые 30 секунд проверяет активный прокси реальным TLS-хендшейком к Telegram
 *    и заранее пополняет пул с GitHub-ботов при истощении.
 */
class TelegramLocalSocksRelay(
    private val context: Context,
    private val protectSocket: ((Socket) -> Boolean)? = null
) {
    companion object {
        private val IPV4_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
        private const val WATCHDOG_INTERVAL_SEC = 30L
        private const val WATCHDOG_MAX_OK_PING_MS = 5_500
        private const val IMMEDIATE_CHECK_COOLDOWN_MS = 5_000L
        private const val FIRST_RESPONSE_TIMEOUT_MS = 6_000L
        private const val MID_SESSION_STALL_MS = 12_000L
        private const val MEDIA_STALL_TIMEOUT_MS = 10_000L
        private const val MEDIA_SLOW_WINDOW_MS = 10_000L
        private const val MEDIA_MIN_BYTES_PER_WINDOW = 16_384L
        private const val SOCKET_POLL_TIMEOUT_MS = 2_000
        private const val PROXY_BAN_MS = 120_000L
        private const val RECENT_DATA_GRACE_MS = 20_000L
        private const val MAX_CONSECUTIVE_DATA_FAILS = 2
        private const val MAX_CONSECUTIVE_CONNECT_FAILS = 2
    }

    private val running = AtomicBoolean(false)
    private val refreshing = AtomicBoolean(false)
    private val checkQueued = AtomicBoolean(false)
    private val switchCounter = AtomicInteger(0)
    private val consecutiveDataFails = AtomicInteger(0)
    private val consecutiveConnectFails = AtomicInteger(0)
    private val lastRealDataOkMs = AtomicLong(0L)
    private val lastWatchdogDoneMs = AtomicLong(0L)
    private val activeConfirmed = AtomicBoolean(false)

    private val switchLock = Any()
    // Socket -> proxyKey (чтобы при смене/отказе закрывать ТОЛЬКО сокеты отвалившегося прокси)
    private val activeSockets = ConcurrentHashMap<Socket, String>()
    private val bannedUntilMs = ConcurrentHashMap<String, Long>()

    private var bridgeServer: ServerSocket? = null
    private var transparentServer: ServerSocket? = null
    private var ioPool: ExecutorService? = null
    private var watchdog: ScheduledExecutorService? = null

    private val hotPool = CopyOnWriteArrayList<TelegramSocksProxy>()

    @Volatile
    private var activeProxy: TelegramSocksProxy? = null

    @Volatile
    private var currentMode: TelegramProxyMode = TelegramProxyMode.AUTO_VPN_TRANSPARENT

    fun isRunning(): Boolean = running.get()

    fun activeMode(): TelegramProxyMode = currentMode

    fun start(mode: TelegramProxyMode, initialPool: List<TelegramSocksProxy>): Boolean {
        currentMode = mode
        if (mode == TelegramProxyMode.OFF) {
            stop()
            return false
        }
        updatePool(initialPool, forceSwitchToBest = false)
        if (running.getAndSet(true)) {
            pushState(
                when {
                    activeProxy != null && activeConfirmed.get() -> "Активен: ${activeProxy!!.displayLabel()}"
                    activeProxy != null -> "Проверка: ${activeProxy!!.displayLabel()}"
                    else -> "Поиск живого SOCKS5-прокси для Telegram…"
                }
            )
            return true
        }

        return try {
            val loopback = InetAddress.getByName("127.0.0.1")
            val bSrv = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(loopback, TelegramProxyCatalog.LOCAL_SOCKS5_BRIDGE_PORT), 64)
            }
            val tSrv = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(loopback, TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT), 64)
            }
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

            // Первая проверка сразу после запуска (через 3с, или 1с если пул пуст), далее каждые 30с
            sched.scheduleWithFixedDelay(
                { runWatchdogTick(forceRefreshIfEmpty = true, forceProbe = false) },
                if (hotPool.isEmpty()) 1L else 3L,
                WATCHDOG_INTERVAL_SEC,
                TimeUnit.SECONDS
            )

            AppSettings.logI(
                "TG_RELAY",
                "Запущен Telegram-релей (mode=${mode.code}, bridge=127.0.0.1:${TelegramProxyCatalog.LOCAL_SOCKS5_BRIDGE_PORT}, router=127.0.0.1:${TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT}, pool=${hotPool.size})"
            )
            pushState(
                if (activeProxy != null) "Проверка: ${activeProxy!!.displayLabel()}"
                else "Поиск быстрого SOCKS5-прокси для Telegram…"
            )
            true
        } catch (e: Exception) {
            AppSettings.logE("TG_RELAY", "Ошибка запуска Telegram-релея: ${e.message}")
            stop()
            false
        }
    }

    fun updatePool(proxies: List<TelegramSocksProxy>, forceSwitchToBest: Boolean = false, preVerified: Boolean = false) {
        val clean = proxies.filter { it.ok && it.port in 1..65535 }.sortedBy { it.pingMs }
        if (clean.isEmpty()) return

        var switchedOldKey: String? = null
        var newActive: TelegramSocksProxy? = null
        synchronized(switchLock) {
            for (p in clean) {
                bannedUntilMs.remove(p.key())
            }
            hotPool.clear()
            hotPool.addAll(clean)

            val cur = activeProxy
            val best = clean.first()
            val shouldSwitch = forceSwitchToBest ||
                cur == null ||
                clean.none { it.key() == cur.key() } ||
                consecutiveDataFails.get() > 0 ||
                (best.pingMs + 150 < cur.pingMs)

            if (shouldSwitch) {
                val oldKey = cur?.key()
                activeProxy = best
                newActive = best
                consecutiveDataFails.set(0)
                activeConfirmed.set(preVerified)
                if (preVerified) {
                    lastRealDataOkMs.set(System.currentTimeMillis())
                }
                if (oldKey != null && oldKey != best.key()) {
                    switchCounter.incrementAndGet()
                    switchedOldKey = oldKey
                }
            } else {
                newActive = cur
                if (preVerified && cur != null) {
                    activeConfirmed.set(true)
                    lastRealDataOkMs.set(System.currentTimeMillis())
                }
            }
        }

        if (switchedOldKey != null) {
            AppSettings.logI("TG_RELAY", "Обновлён пул (${clean.size}), переход на лучший: ${newActive?.displayLabel()}")
            closeSocketsForProxy(switchedOldKey!!)
        }
        if (running.get()) {
            pushState(
                if (activeConfirmed.get()) "Активен: ${newActive?.displayLabel() ?: "—"}"
                else "Проверка: ${newActive?.displayLabel() ?: "—"}"
            )
        }
    }

    fun triggerImmediateCheck(bypassCooldown: Boolean = false) {
        if (!running.get()) return
        val now = System.currentTimeMillis()
        if (!bypassCooldown && activeProxy != null && activeConfirmed.get() &&
            (now - lastWatchdogDoneMs.get()) < IMMEDIATE_CHECK_COOLDOWN_MS
        ) {
            return
        }
        if (!checkQueued.compareAndSet(false, true)) return
        try {
            watchdog?.execute {
                checkQueued.set(false)
                if (running.get()) {
                    runWatchdogTick(forceRefreshIfEmpty = true, forceProbe = true)
                }
            } ?: checkQueued.set(false)
        } catch (_: Exception) {
            checkQueued.set(false)
        }
    }

    private fun isBanned(proxy: TelegramSocksProxy, now: Long = System.currentTimeMillis()): Boolean {
        val until = bannedUntilMs[proxy.key()] ?: return false
        if (now >= until) {
            bannedUntilMs.remove(proxy.key())
            return false
        }
        return true
    }

    private fun closeSocketsForProxy(proxyKey: String) {
        for ((sock, key) in activeSockets.entries) {
            if (key == proxyKey) {
                activeSockets.remove(sock)
                try { sock.close() } catch (_: Exception) {}
            }
        }
    }

    private fun closeAllActiveSockets() {
        val snapshot = activeSockets.keys.toList()
        activeSockets.clear()
        for (s in snapshot) {
            try { s.close() } catch (_: Exception) {}
        }
    }

    private fun persistHotPoolSafe() {
        try {
            AppSettings.saveTelegramSocksPool(context, hotPool.toList())
        } catch (_: Exception) {
        }
    }

    private fun markProxyFailed(failed: TelegramSocksProxy, reason: String): Boolean {
        val now = System.currentTimeMillis()
        var wasActive = false
        synchronized(switchLock) {
            bannedUntilMs[failed.key()] = now + PROXY_BAN_MS
            hotPool.removeAll { it.key() == failed.key() }
            if (activeProxy?.key() == failed.key()) {
                activeProxy = null
                consecutiveDataFails.set(0)
                consecutiveConnectFails.set(0)
                activeConfirmed.set(false)
                wasActive = true
            }
        }
        closeSocketsForProxy(failed.key())
        if (wasActive) {
            AppSettings.logW("TG_RELAY", "Сбой прокси ${failed.host}:${failed.port} ($reason) — сброс соединений и failover")
            persistHotPoolSafe()
            pushState("Обрыв ($reason) — переключение прокси…")
        }
        return wasActive
    }

    private fun promoteActiveProxy(
        proxy: TelegramSocksProxy,
        reason: String,
        confirmed: Boolean = false,
        bypassBan: Boolean = false
    ) {
        var oldKey: String? = null
        var changed = false
        synchronized(switchLock) {
            if (!bypassBan && isBanned(proxy)) {
                return
            }
            if (bypassBan) {
                bannedUntilMs.remove(proxy.key())
            }
            val prev = activeProxy
            if (prev?.key() != proxy.key()) {
                oldKey = prev?.key()
                activeProxy = proxy
                consecutiveDataFails.set(0)
                consecutiveConnectFails.set(0)
                activeConfirmed.set(confirmed)
                switchCounter.incrementAndGet()
                changed = true
            } else if (confirmed) {
                activeConfirmed.set(true)
            }
        }
        if (changed) {
            oldKey?.let { closeSocketsForProxy(it) }
            AppSettings.logI("TG_RELAY", "Переключение ($reason) на ${proxy.displayLabel()}")
            pushState(
                if (confirmed) "Активен: ${proxy.displayLabel()}"
                else "Переключено: ${proxy.displayLabel()}"
            )
        }
    }

    private fun onDataPlaneSuccess(usedProxy: TelegramSocksProxy) {
        if (activeProxy?.key() == usedProxy.key()) {
            consecutiveDataFails.set(0)
            consecutiveConnectFails.set(0)
            lastRealDataOkMs.set(System.currentTimeMillis())
            if (activeConfirmed.compareAndSet(false, true)) {
                pushState("Активен: ${usedProxy.displayLabel()}")
            }
        }
    }

    private fun onDataPlaneFailure(usedProxy: TelegramSocksProxy, reason: String) {
        var triggerSwitch = false
        synchronized(switchLock) {
            if (activeProxy?.key() != usedProxy.key()) return
            val fails = consecutiveDataFails.incrementAndGet()
            if (fails >= MAX_CONSECUTIVE_DATA_FAILS) {
                triggerSwitch = true
            }
        }
        if (triggerSwitch) {
            if (markProxyFailed(usedProxy, reason)) {
                triggerImmediateCheck()
            }
        } else {
            AppSettings.logD("TG_RELAY", "Подозрение на сбой ${usedProxy.host}:${usedProxy.port} ($reason), ждём подтверждение")
        }
    }

    private fun onMediaStallDetected(usedProxy: TelegramSocksProxy, reason: String) {
        if (!AppSettings.isTgMediaGuardEnabled) return
        if (markProxyFailed(usedProxy, reason)) {
            triggerImmediateCheck(bypassCooldown = true)
        }
    }

    private fun runWatchdogTick(forceRefreshIfEmpty: Boolean = true, forceProbe: Boolean = false) {
        if (!running.get()) return
        if (!refreshing.compareAndSet(false, true)) return
        try {
            val now = System.currentTimeMillis()
            val cur = activeProxy

            // Если недавно шли живые байты от Telegram и сбоев нет — не дёргаем рабочий канал
            if (!forceProbe && cur != null && activeConfirmed.get() &&
                consecutiveDataFails.get() == 0 &&
                (now - lastRealDataOkMs.get()) < RECENT_DATA_GRACE_MS &&
                hotPool.size >= 3
            ) {
                return
            }

            TelegramStateBus.update {
                it.copy(
                    isChecking = true,
                    statusText = if (cur != null) "Проверка: ${cur.host}:${cur.port}…" else "Поиск живого прокси…"
                )
            }

            if (cur != null) {
                val ping = TelegramProxyTester.probeSocks5ToTelegram(cur, protectSocket, timeoutMs = 3500)
                if (ping in 1..WATCHDOG_MAX_OK_PING_MS) {
                    val updated = cur.copy(pingMs = ping, lastCheckedMs = System.currentTimeMillis(), ok = true)
                    synchronized(switchLock) {
                        if (activeProxy?.key() == cur.key()) {
                            activeProxy = updated
                            activeConfirmed.set(true)
                            consecutiveDataFails.set(0)
                            consecutiveConnectFails.set(0)
                        }
                    }
                    AppSettings.logD("TG_RELAY", "Watchdog TLS OK: ${cur.host}:${cur.port} (${ping}мс)")
                    pushState("Активен: ${updated.displayLabel()}")
                    if (hotPool.size >= 3) return
                } else {
                    markProxyFailed(cur, "Watchdog code=$ping")
                }
            }

            // Ищем следующий реально живой (прошедший TLS) прокси из горячего пула
            if (activeProxy == null) {
                val promoted = promoteNextWorkingFromPool()
                if (promoted != null) {
                    promoteActiveProxy(promoted, "Watchdog", confirmed = true, bypassBan = true)
                    persistHotPoolSafe()
                    if (hotPool.size >= 3) return
                }
            }

            // Если пул истощён или активного прокси нет — подтягиваем свежие списки с GitHub-ботов
            if (forceRefreshIfEmpty || hotPool.size < 3 || activeProxy == null) {
                val bots = AppSettings.loadTelegramBots(context)
                val fresh = TelegramProxyTester.scanSocks5FromBots(
                    bots = bots,
                    protectSocket = protectSocket,
                    maxCandidates = 240,
                    targetWorkingCount = 12
                )
                if (fresh.isNotEmpty()) {
                    AppSettings.saveTelegramSocksPool(context, fresh)
                    val needForce = (activeProxy == null)
                    updatePool(fresh, forceSwitchToBest = needForce, preVerified = true)
                } else if (activeProxy == null) {
                    pushState("Нет связи: живые SOCKS5 не найдены — повтор через ${WATCHDOG_INTERVAL_SEC}с")
                }
            }
        } catch (e: Exception) {
            AppSettings.logW("TG_RELAY", "Watchdog error: ${e.message}")
        } finally {
            val doneMs = System.currentTimeMillis()
            lastWatchdogDoneMs.set(doneMs)
            refreshing.set(false)
            TelegramStateBus.update { it.copy(isChecking = false, lastCheckMs = doneMs) }
        }
    }

    private fun promoteNextWorkingFromPool(): TelegramSocksProxy? {
        val now = System.currentTimeMillis()
        val snapshot = hotPool.toList()
        val checkMedia = AppSettings.isTgMediaGuardEnabled
        var fallbackBasic: TelegramSocksProxy? = null

        for (cand in snapshot) {
            if (!running.get()) return null
            if (isBanned(cand, now)) continue

            if (checkMedia) {
                val res = TelegramProxyTester.probeSocks5MediaCapability(cand, protectSocket, timeoutMs = 4200)
                if (res.ok && res.pingMs > 0) {
                    AppSettings.logI("TG_RELAY", "Запасной SOCKS5 прошёл медиа-тест: ${cand.host}:${cand.port} (${res.pingMs}мс, ${res.detail})")
                    return cand.copy(pingMs = res.pingMs, lastCheckedMs = System.currentTimeMillis(), ok = true)
                } else if (res.pingMs > 0) {
                    // TLS прошёл, но медиа-поток слабый/оборвался — держим как крайний резерв и ищем лучший
                    AppSettings.logW("TG_RELAY", "SOCKS5 ${cand.host}:${cand.port} слаб для медиа (${res.detail}) — ищу следующий")
                    if (fallbackBasic == null || res.pingMs < fallbackBasic.pingMs) {
                        fallbackBasic = cand.copy(pingMs = res.pingMs, lastCheckedMs = System.currentTimeMillis(), ok = true)
                    }
                } else {
                    bannedUntilMs[cand.key()] = System.currentTimeMillis() + PROXY_BAN_MS
                    hotPool.removeAll { it.key() == cand.key() }
                }
            } else {
                val ping = TelegramProxyTester.probeSocks5ToTelegram(cand, protectSocket, timeoutMs = 2600)
                if (ping > 0) {
                    return cand.copy(pingMs = ping, lastCheckedMs = System.currentTimeMillis(), ok = true)
                } else {
                    bannedUntilMs[cand.key()] = System.currentTimeMillis() + PROXY_BAN_MS
                    hotPool.removeAll { it.key() == cand.key() }
                }
            }
        }
        if (fallbackBasic != null) {
            AppSettings.logW("TG_RELAY", "Ни один резервный SOCKS5 не прошёл строгий медиа-тест — беру лучший TLS (${fallbackBasic.host}:${fallbackBasic.port})")
        }
        return fallbackBasic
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

            val opened = openUpstreamViaSocks5(dstIp, dstPort) ?: return
            pipeBidirectional(client, opened.first, opened.second, "$dstIp:$dstPort", dstPort)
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

            val opened = openUpstreamViaSocks5(dstHost, dstPort)
            if (opened == null) {
                out.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                return
            }

            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            pipeBidirectional(client, opened.first, opened.second, "$dstHost:$dstPort", dstPort)
        } catch (_: Exception) {
        } finally {
            try { client.close() } catch (_: Exception) {}
        }
    }

    /**
     * Открывает соединение к dstHost:dstPort через активный SOCKS5-прокси.
     * Если текущий прокси упал — банит его, исключает повторные зацикливания и мгновенно пробует до 5 резервных.
     */
    private fun openUpstreamViaSocks5(dstHost: String, dstPort: Int): Pair<Socket, TelegramSocksProxy>? {
        val tried = HashSet<String>(6)
        repeat(5) {
            if (!running.get()) return null
            val candidate = pickNextCandidate(tried) ?: run {
                pushState("Нет живых прокси — автопоиск…")
                triggerImmediateCheck()
                return null
            }
            tried.add(candidate.key())

            val s = connectThroughSocks5(candidate, dstHost, dstPort)
            if (s != null) {
                if (activeProxy?.key() == candidate.key()) {
                    consecutiveConnectFails.set(0)
                }
                promoteActiveProxy(candidate, "failover", confirmed = false, bypassBan = false)
                return s to candidate
            } else {
                val isPrimaryPort = (dstPort == 443 || dstPort == 80)
                val isConfirmedActive = activeProxy?.key() == candidate.key() && activeConfirmed.get()
                if (!isPrimaryPort && isConfirmedActive) {
                    // Многие SOCKS5 режут порт 5222, но отлично держат 443 — не убиваем рабочий прокси из-за 5222
                    return null
                }
                if (isConfirmedActive) {
                    val fails = consecutiveConnectFails.incrementAndGet()
                    if (fails >= MAX_CONSECUTIVE_CONNECT_FAILS) {
                        markProxyFailed(candidate, "SOCKS5 CONNECT:$dstPort")
                    }
                } else {
                    markProxyFailed(candidate, "SOCKS5 CONNECT:$dstPort")
                }
            }
        }
        triggerImmediateCheck()
        return null
    }

    private fun pickNextCandidate(excludeKeys: Set<String>): TelegramSocksProxy? {
        val now = System.currentTimeMillis()
        synchronized(switchLock) {
            val cur = activeProxy
            if (cur != null && cur.key() !in excludeKeys && !isBanned(cur, now)) {
                return cur
            }
            for (p in hotPool) {
                if (p.key() !in excludeKeys && !isBanned(p, now)) {
                    return p
                }
            }
        }
        return null
    }

    private fun connectThroughSocks5(proxy: TelegramSocksProxy, dstHost: String, dstPort: Int): Socket? {
        var sock: Socket? = null
        return try {
            sock = Socket()
            protectSocket?.invoke(sock)
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(proxy.host, proxy.port), 2800)
            sock.soTimeout = 3200

            val out = sock.getOutputStream()
            val inp = DataInputStream(sock.getInputStream())

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            if (inp.readUnsignedByte() != 0x05 || inp.readUnsignedByte() != 0x00) {
                sock.close()
                return null
            }

            val req: ByteArray = if (IPV4_REGEX.matches(dstHost)) {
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
            sock.soTimeout = 4000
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

    /**
     * Двусторонний проброс с детектором «глухой трубы» (blackhole):
     * 1) Если Telegram отправил стартовый пакет, а ответа от прокси нет 6 секунд (или разрыв с 0 Б) —
     *    фиксируем явный сбой прокси и рвём сокет.
     * 2) Если связь уже работала (bytesDown > 0), но Telegram повторно шлёт запросы без ответа > 12 с —
     *    не рвём тихий MTProto-сокет вслепую, а мгновенно запускаем внеочередную TLS-проверку Watchdog.
     */
    private fun pipeBidirectional(
        client: Socket,
        upstream: Socket,
        usedProxy: TelegramSocksProxy,
        dstLabel: String,
        dstPort: Int = 443
    ) {
        val pool = ioPool ?: return
        val proxyKey = usedProxy.key()
        activeSockets[client] = proxyKey
        activeSockets[upstream] = proxyKey

        val bytesUp = AtomicLong(0L)
        val bytesDown = AtomicLong(0L)
        val lastUpTimeMs = AtomicLong(0L)
        val lastDownTimeMs = AtomicLong(0L)
        val pendingSinceMs = AtomicLong(0L)
        val pendingUpBytes = AtomicLong(0L)
        val unansweredUpWrites = AtomicInteger(0)
        val mediaTransferActive = AtomicBoolean(false)
        val slowWindowStartMs = AtomicLong(0L)
        val slowWindowBytes = AtomicLong(0L)
        val midSessionProbeTriggered = AtomicBoolean(false)

        client.soTimeout = 0
        upstream.soTimeout = SOCKET_POLL_TIMEOUT_MS

        val upTask = pool.submit {
            val buf = ByteArray(16384)
            try {
                val inp: InputStream = client.getInputStream()
                val out: OutputStream = upstream.getOutputStream()
                while (running.get()) {
                    val n = inp.read(buf)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    out.flush()
                    val now = System.currentTimeMillis()
                    bytesUp.addAndGet(n.toLong())
                    lastUpTimeMs.set(now)
                    pendingSinceMs.compareAndSet(0L, now)
                    pendingUpBytes.addAndGet(n.toLong())
                    unansweredUpWrites.incrementAndGet()
                }
                try { upstream.shutdownOutput() } catch (_: Exception) {}
            } catch (_: Exception) {
            }
        }

        try {
            val inp: InputStream = upstream.getInputStream()
            val out: OutputStream = client.getOutputStream()
            val buf = ByteArray(16384)
            var stalled = false

            while (running.get()) {
                try {
                    val n = inp.read(buf)
                    if (n <= 0) {
                        if (bytesUp.get() > 0L && bytesDown.get() == 0L && (dstPort == 443 || dstPort == 80 || !activeConfirmed.get())) {
                            onDataPlaneFailure(usedProxy, "разрыв без ответа (0 Б к $dstLabel)")
                        }
                        break
                    }
                    out.write(buf, 0, n)
                    out.flush()
                    val now = System.currentTimeMillis()
                    val totalDown = bytesDown.addAndGet(n.toLong())
                    lastDownTimeMs.set(now)
                    pendingSinceMs.set(0L)
                    pendingUpBytes.set(0L)
                    unansweredUpWrites.set(0)
                    midSessionProbeTriggered.set(false)

                    // Если по сокету пошёл крупный поток (>=24 КБ) — это загрузка медиа (фото/видео/файл)
                    if (totalDown >= 24_576L && mediaTransferActive.compareAndSet(false, true)) {
                        slowWindowStartMs.set(now)
                        slowWindowBytes.set(0L)
                    }
                    if (mediaTransferActive.get()) {
                        val winBytes = slowWindowBytes.addAndGet(n.toLong())
                        val winStart = slowWindowStartMs.get()
                        if (winStart > 0L && (now - winStart) >= MEDIA_SLOW_WINDOW_MS) {
                            if (AppSettings.isTgMediaGuardEnabled && winBytes < MEDIA_MIN_BYTES_PER_WINDOW) {
                                // За 10 секунд активной медиа-загрузки пришло <16 КБ — прокси еле дышит
                                stalled = true
                                onMediaStallDetected(usedProxy, "просадка скорости медиа (${winBytes / 1024}КБ/10с на $dstLabel)")
                                break
                            }
                            slowWindowStartMs.set(now)
                            slowWindowBytes.set(0L)
                        }
                    }

                    onDataPlaneSuccess(usedProxy)
                } catch (_: SocketTimeoutException) {
                    val up = bytesUp.get()
                    val down = bytesDown.get()
                    val upTs = lastUpTimeMs.get()
                    val downTs = lastDownTimeMs.get()
                    val waitStart = pendingSinceMs.get()
                    val now = System.currentTimeMillis()

                    if (down == 0L && up > 0L && waitStart > 0L && (now - waitStart) >= FIRST_RESPONSE_TIMEOUT_MS) {
                        // Стартовый хендшейк повис с 0 байт ответа — 100% blackhole / мёртвый прокси
                        stalled = true
                        onDataPlaneFailure(usedProxy, "зависание на старте (up=${up}Б, down=0Б)")
                        break
                    } else if (AppSettings.isTgMediaGuardEnabled && down > 0L && waitStart > 0L &&
                        (now - waitStart) >= MEDIA_STALL_TIMEOUT_MS &&
                        (mediaTransferActive.get() || unansweredUpWrites.get() >= 2 || pendingUpBytes.get() >= 128L)
                    ) {
                        // Опция «Контроль медиа Telegram»: 10 секунд без ответа на активный запрос/загрузку медиа ->
                        // сразу переключаемся на запасной SOCKS5!
                        stalled = true
                        val sec = (now - waitStart) / 1000L
                        onMediaStallDetected(usedProxy, "медиа не грузится ${sec}с на $dstLabel")
                        break
                    } else if (!AppSettings.isTgMediaGuardEnabled && down > 0L && upTs > downTs &&
                        unansweredUpWrites.get() >= 2 && (now - upTs) >= MID_SESSION_STALL_MS
                    ) {
                        // При выключенном контроле медиа — только мягкая проверка Watchdog
                        if (midSessionProbeTriggered.compareAndSet(false, true)) {
                            AppSettings.logD("TG_RELAY", "Нет ответа >${MID_SESSION_STALL_MS / 1000}с на $dstLabel — внеочередная проверка Watchdog")
                            triggerImmediateCheck()
                        }
                    }
                }
            }
            if (!stalled) {
                try { client.shutdownOutput() } catch (_: Exception) {}
            }
        } catch (_: Exception) {
            if (running.get() && bytesUp.get() > 0L && bytesDown.get() == 0L) {
                onDataPlaneFailure(usedProxy, "ошибка потока (0 Б к $dstLabel)")
            }
        } finally {
            activeSockets.remove(client)
            activeSockets.remove(upstream)
            try { client.close() } catch (_: Exception) {}
            try { upstream.close() } catch (_: Exception) {}
            upTask.cancel(true)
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
                statusText = status,
                isConfirmed = activeConfirmed.get() && activeProxy != null
            )
        }
    }

    fun stop() {
        running.set(false)
        activeConfirmed.set(false)
        checkQueued.set(false)
        closeAllActiveSockets()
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
                activeSocks = null,
                isChecking = false,
                isConfirmed = false,
                statusText = "Остановлен"
            )
        }
    }
}
