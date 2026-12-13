package ru.muratoptimizer.smartdns.vless

import android.content.Context
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.WifiProfileMonitor
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.io.DataInputStream
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

/**
 * Нативный движок Xray-core (libxray.so) для обхода белых списков (БС) на Android:
 * - Запускается строго в фоновом потоке (НИКОГДА не блокирует главный UI-поток!).
 * - Хранит полный резерв пингующих узлов (в порядке убывания рейтинга).
 * - При обновлении пула/списков НЕ переключает текущий рабочий узел — переключение
 *   происходит ТОЛЬКО при потере пинга (Watchdog) или по ручной команде пользователя.
 */
class VlessXrayEngine(
    private val context: Context,
    private val onActiveNodeChanged: ((VlessNode) -> Unit)? = null
) {

    companion object {
        private val xrayLogLock = Any()
        private val xrayLogRing = ArrayDeque<String>(256)
        private const val MAX_XRAY_LOG_LINES = 400

        @Volatile
        var lastGeneratedConfigJson: String = ""
            private set

        @Volatile
        var lastStartErrorDetail: String = ""
            private set

        @Volatile
        var lastXrayExitCode: Int = Int.MIN_VALUE
            private set

        fun appendXrayLog(line: String) {
            val ts = java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.US).format(java.util.Date())
            val entry = "$ts | $line"
            synchronized(xrayLogLock) {
                xrayLogRing.addLast(entry)
                while (xrayLogRing.size > MAX_XRAY_LOG_LINES) xrayLogRing.removeFirst()
            }
        }

        fun recentXrayLogs(): List<String> = synchronized(xrayLogLock) { xrayLogRing.toList() }

        fun findXrayBinary(context: Context): File? {
            val nativeDir = context.applicationInfo.nativeLibraryDir ?: return null
            val bin = File(nativeDir, "libxray.so")
            return if (bin.isFile && bin.length() > 100_000L) bin else null
        }

        fun isXrayAvailable(context: Context): Boolean = findXrayBinary(context) != null
    }

    private val running = AtomicBoolean(false)
    private val switching = AtomicBoolean(false)
    private val reservePool = CopyOnWriteArrayList<VlessNode>()
    private val failedCooldownUntil = ConcurrentHashMap<String, Long>()
    private val failoversCount = AtomicInteger(0)

    @Volatile
    private var xrayProcess: Process? = null
    @Volatile
    private var activeNode: VlessNode? = null
    @Volatile
    private var activeIdx: Int = -1
    @Volatile
    private var autoFailoverEnabled: Boolean = true
    @Volatile
    private var bypassRuDirect: Boolean = true
    @Volatile
    private var lastLivePingMs: Int = -1
    @Volatile
    private var watchdogThread: Thread? = null

    fun isRunning(): Boolean = running.get()

    fun currentNode(): VlessNode? = activeNode

    /**
     * Вызывать ТОЛЬКО из фонового потока (DpiVpnStarter)!
     */
    fun start(
        pool: List<VlessNode>,
        preferredNodeId: String = "",
        autoFailover: Boolean = true,
        bypassRu: Boolean = true
    ): Pair<Boolean, String> {
        stop()
        val bin = findXrayBinary(context)
        if (bin == null) {
            val msg = "Ядро libxray.so не найдено в APK"
            VlessStateBus.update(
                VlessRuntimeSnapshot(
                    running = false,
                    xrayBinaryPresent = false,
                    reserveCount = pool.size,
                    statusText = msg
                )
            )
            return false to msg
        }
        if (pool.isEmpty()) {
            val msg = "Резерв VLESS пуст — на Wi-Fi нажмите «Загрузить списки» во вкладке БС/VLESS"
            VlessStateBus.update(
                VlessRuntimeSnapshot(
                    running = false,
                    xrayBinaryPresent = true,
                    reserveCount = 0,
                    statusText = msg
                )
            )
            return false to msg
        }

        reservePool.clear()
        reservePool.addAll(pool)
        failedCooldownUntil.clear()
        failoversCount.set(0)
        autoFailoverEnabled = autoFailover
        bypassRuDirect = bypassRu
        running.set(true)

        val startIdx = if (preferredNodeId.isNotBlank()) {
            reservePool.indexOfFirst { it.id == preferredNodeId }.takeIf { it >= 0 } ?: 0
        } else 0

        var launched = false
        var lastErr = "Не удалось запустить Xray"

        // 1. Сначала пробуем предпочтительный узел и ОБЯЗАТЕЛЬНО проверяем реальный HTTPS-туннель
        //    (на мобильных БС TCP SYN-ACK часто проходит, а TLS режется оператором!).
        val prefNode = reservePool[startIdx]
        if (quickTcpCheck(prefNode.host, prefNode.port, 1200) > 0) {
            val (ok, err) = launchXrayForNode(bin, prefNode, startIdx)
            if (ok) {
                val realMs = probeLocalXrayTunnel(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, 3200)
                if (realMs > 0) {
                    lastLivePingMs = realMs
                    launched = true
                    publishState("✓ Активен #${startIdx + 1}/${reservePool.size} · ${realMs} мс · ${prefNode.tier.badge}")
                } else {
                    failedCooldownUntil[prefNode.id] = System.currentTimeMillis() + 90_000L
                }
            } else {
                lastErr = err
            }
        }

        // 2. Если предпочтительный узел не прошёл реальный HTTPS на этом операторе —
        //    быстрый параллельный отбор живого узла (TCP 24 потока + пакетный Xray-тест по 16 узлов!)
        if (!launched && running.get()) {
            publishState("⚡ Ищу рабочий узел для этого оператора (из ${reservePool.size})…")
            val allOrdered = buildList {
                for (off in 0 until reservePool.size) {
                    val idx = (startIdx + off) % reservePool.size
                    if (idx != startIdx || reservePool.size == 1) add(idx)
                }
            }
            val tcpLive = findTcpReachableIndices(allOrdered, maxToReturn = 32, chunkSize = 80)
            val batchWinner = if (tcpLive.isNotEmpty()) findFirstRealWorkingByBatch(bin, tcpLive) else null
            if (batchWinner != null && running.get()) {
                val (winIdx, winPing) = batchWinner
                val (ok, err) = launchXrayForNode(bin, reservePool[winIdx], winIdx)
                if (ok) {
                    lastLivePingMs = winPing
                    launched = true
                    publishState("✓ Активен #${winIdx + 1}/${reservePool.size} · ${winPing} мс · ${reservePool[winIdx].tier.badge}")
                } else {
                    lastErr = err
                }
            }
            // Если реальный HTTPS не найден сразу — всё равно запускаем первый TCP-живой,
            // чтобы .ru/белые списки работали напрямую через 127.0.0.1:1053 (DNS оператора), пока Watchdog ищет!
            if (!launched && running.get()) {
                val fallbackIdx = tcpLive.firstOrNull() ?: startIdx
                val (ok, err) = launchXrayForNode(bin, reservePool[fallbackIdx], fallbackIdx)
                if (ok) {
                    launched = true
                    publishState("⚠ Запущен #${fallbackIdx + 1} (.ru работают напрямую, ищу живой зарубеж…)")
                } else {
                    lastErr = err
                }
            }
        }

        if (!launched) {
            stop()
            VlessStateBus.update(
                VlessRuntimeSnapshot(
                    running = false,
                    reserveCount = reservePool.size,
                    xrayBinaryPresent = true,
                    statusText = "✖ $lastErr"
                )
            )
            return false to lastErr
        }

        startWatchdogLoop(bin)
        return true to ""
    }

    /**
     * Обновляет резервный список в фоне БЕЗ переключения текущего активного узла!
     * Активный узел продолжает работать до тех пор, пока у него не пропадёт пинг.
     */
    fun updatePool(newPool: List<VlessNode>) {
        if (newPool.isEmpty()) return
        val cur = activeNode
        val nextList = ArrayList<VlessNode>(newPool.size + 1)
        nextList.addAll(newPool)
        if (cur != null && nextList.none { it.id == cur.id }) {
            nextList.add(0, cur)
        }
        reservePool.clear()
        reservePool.addAll(nextList)
        if (cur != null) {
            val idx = reservePool.indexOfFirst { it.id == cur.id }
            if (idx >= 0) activeIdx = idx
        }
        publishState("✓ Активен #${activeIdx + 1}/${reservePool.size} · резерв обновлён")
    }

    fun switchToNodeAsync(node: VlessNode) {
        if (!running.get()) return
        val bin = findXrayBinary(context) ?: return
        thread(name = "VlessManualSwitch", isDaemon = true) {
            if (!switching.compareAndSet(false, true)) return@thread
            try {
                var idx = reservePool.indexOfFirst { it.id == node.id }
                if (idx < 0) {
                    reservePool.add(0, node)
                    idx = 0
                }
                failedCooldownUntil.remove(node.id)
                publishState("Переключение на ${node.name.take(22)}…")
                val (ok, err) = launchXrayForNode(bin, node, idx)
                if (!ok) {
                    AppSettings.logW("VLESS", "Ошибка ручного переключения на ${node.name}: $err")
                    publishState("⚠ Ошибка запуска ${node.name.take(18)}: $err")
                }
            } finally {
                switching.set(false)
            }
        }
    }

    fun switchToNextReserveAsync(reason: String = "ручное переключение") {
        if (!running.get()) return
        val bin = findXrayBinary(context) ?: return
        thread(name = "VlessNextReserve", isDaemon = true) {
            failoverToNext(bin, reason)
        }
    }

    fun checkNowAsync() {
        if (!running.get()) return
        val bin = findXrayBinary(context) ?: return
        thread(name = "VlessCheckNow", isDaemon = true) {
            val ping = probeLocalXrayTunnel(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, timeoutMs = 3600)
            if (ping > 0) {
                lastLivePingMs = ping
                publishState("✓ Связь OK · ${ping} мс · резерв ${reservePool.size}")
            } else if (autoFailoverEnabled) {
                failoverToNext(bin, "обрыв при проверке пинга")
            } else {
                lastLivePingMs = -1
                publishState("⚠ Нет ответа через узел (автопереключение выкл.)")
            }
        }
    }

    fun stop() {
        running.set(false)
        try { watchdogThread?.interrupt() } catch (_: Exception) {}
        watchdogThread = null
        killCurrentProcess()
        activeNode = null
        activeIdx = -1
        lastLivePingMs = -1
        VlessStateBus.update(
            VlessRuntimeSnapshot(
                running = false,
                activeNode = null,
                activeIndex = -1,
                reserveCount = reservePool.size,
                lastPingMs = -1,
                failovers = failoversCount.get(),
                xrayBinaryPresent = isXrayAvailable(context),
                statusText = "Выключен"
            )
        )
    }

    private fun launchXrayForNode(bin: File, node: VlessNode, idx: Int): Pair<Boolean, String> {
        killCurrentProcess()
        return try {
            val cfgFile = File(context.cacheDir, "xray_active.json")
            val sysDns = WifiProfileMonitor.getUnderlyingIpv4DnsServers(context)
            val preResolvedIp = resolveServerHostIpv4(node.host)
            AppSettings.logI(
                "VLESS",
                "Запуск Xray #${idx + 1}: ${node.name} (${node.host}:${node.port}, resolved=$preResolvedIp, proto=${node.protocol}/${node.network}/${node.security}, sni=${node.sni}, sysDns=${sysDns.joinToString(",")})"
            )
            val json = VlessCatalog.buildSingleRunConfigJson(
                node = node,
                socksPort = VlessCatalog.LOCAL_VLESS_SOCKS_PORT,
                bypassRuDirect = bypassRuDirect,
                systemDnsIps = sysDns,
                preResolvedHostIp = preResolvedIp
            )
            lastGeneratedConfigJson = json
            cfgFile.writeText(json)
            appendXrayLog("=== LAUNCH #${idx + 1} ${node.host}:${node.port} (${node.network}/${node.security} sni=${node.sni}) ===")

            val pb = ProcessBuilder(bin.absolutePath, "run", "-c", cfgFile.absolutePath)
            pb.directory(context.cacheDir)
            pb.redirectErrorStream(true)
            pb.environment()["XRAY_LOCATION_ASSET"] = context.cacheDir.absolutePath
            val proc = pb.start()
            xrayProcess = proc

            val lastLines = CopyOnWriteArrayList<String>()
            thread(name = "XrayLogReader", isDaemon = true) {
                try {
                    proc.inputStream.bufferedReader().useLines { lines ->
                        for (l in lines) {
                            appendXrayLog(l)
                            if (lastLines.size > 20) lastLines.removeAt(0)
                            lastLines.add(l)
                            if (l.contains("Failed", ignoreCase = true) || l.contains("error", ignoreCase = true) || l.contains("rejected", ignoreCase = true)) {
                                AppSettings.logW("XRAY", l.take(220))
                            }
                        }
                    }
                    val ec = try { proc.waitFor() } catch (_: Exception) { -999 }
                    lastXrayExitCode = ec
                    appendXrayLog("=== XRAY EXITED code=$ec ===")
                } catch (_: Exception) {
                }
            }

            val ready = awaitSocksPortOpen(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, proc, timeoutMs = 4500L)
            if (!ready) {
                val tail = lastLines.takeLast(3).joinToString(" | ").take(180)
                    .ifBlank { "порт :${VlessCatalog.LOCAL_VLESS_SOCKS_PORT} не открылся (alive=${proc.isAlive})" }
                lastStartErrorDetail = tail
                AppSettings.logE("XRAY", "Xray не поднялся: $tail")
                killCurrentProcess()
                return false to tail
            }
            lastStartErrorDetail = ""

            activeNode = node
            activeIdx = idx
            lastLivePingMs = node.effectivePingMs().takeIf { it in 1..8999 } ?: -1
            AppSettings.logI(
                "VLESS",
                "✓ Xray запущен [#${idx + 1}/${reservePool.size}]: ${node.name} (${node.tier.badge}, ${node.host}:${node.port}, sni=${node.sni})"
            )
            publishState("✓ Активен #${idx + 1}/${reservePool.size} · ${node.tier.badge}")
            try { onActiveNodeChanged?.invoke(node) } catch (_: Exception) {}
            true to ""
        } catch (e: Exception) {
            killCurrentProcess()
            false to (e.message ?: e.javaClass.simpleName)
        }
    }

    private fun startWatchdogLoop(bin: File) {
        watchdogThread = thread(name = "VlessWatchdog", isDaemon = true) {
            var consecutiveFails = 0
            // Первая проверка через 2.5 сек после старта, чтобы сразу проверить живой пинг на мобильной сети
            try { Thread.sleep(2500L) } catch (_: InterruptedException) { return@thread }

            while (running.get()) {
                try {
                    val proc = xrayProcess
                    val procDead = proc == null || !proc.isAlive
                    if (procDead) {
                        AppSettings.logW("VLESS_WD", "Процесс Xray остановился — переключаю на резерв")
                        consecutiveFails = 2
                    } else {
                        val ping = probeLocalXrayTunnel(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, timeoutMs = 3800)
                        if (ping > 0) {
                            consecutiveFails = 0
                            lastLivePingMs = ping
                            val cur = activeNode
                            publishState(
                                "✓ Активен #${activeIdx + 1}/${reservePool.size} · ${ping} мс" +
                                    (if (cur != null) " · ${cur.tier.badge}" else "")
                            )
                        } else {
                            consecutiveFails++
                            AppSettings.logW("VLESS_WD", "Нет пинга ($consecutiveFails/2) на ${activeNode?.name}")
                        }
                    }

                    if (consecutiveFails >= 2 && autoFailoverEnabled && running.get()) {
                        consecutiveFails = 0
                        failoverToNext(bin, "потерян пинг (Watchdog)")
                    }

                    // Если был 1-й пропуск — быстро перепроверяем через 3 сек, иначе штатный интервал 12 сек
                    val sleepMs = if (consecutiveFails == 1) 3000L else 12_000L
                    Thread.sleep(sleepMs)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(4000L) } catch (_: InterruptedException) { break }
                }
            }
        }
    }

    private fun failoverToNext(bin: File, reason: String) {
        if (!running.get() || reservePool.isEmpty()) return
        if (!switching.compareAndSet(false, true)) return
        try {
            val prev = activeNode
            if (prev != null) {
                failedCooldownUntil[prev.id] = System.currentTimeMillis() + 90_000L
            }
            val total = reservePool.size
            val now = System.currentTimeMillis()

            // Идём строго по отсортированному резерву (в порядке убывания рейтинга),
            // начиная со следующего после отвалившегося узла и обходя весь пул.
            val orderedIndices = buildList {
                val start = ((activeIdx + 1).coerceAtLeast(0)) % total
                for (offset in 0 until total) {
                    val idx = (start + offset) % total
                    if (idx != activeIdx || total == 1) add(idx)
                }
            }

            val nonCool = orderedIndices.filter { (failedCooldownUntil[reservePool[it].id] ?: 0L) <= now }
            val candidates = if (nonCool.isNotEmpty()) nonCool else orderedIndices

            publishState("⟳ $reason — ищу живой резерв из ${candidates.size}…")
            val tcpReachable = findTcpReachableIndices(candidates, maxToReturn = 32, chunkSize = 80)
            val toTry = if (tcpReachable.isNotEmpty()) tcpReachable else candidates.take(16)

            var switched = false
            val batchWinner = findFirstRealWorkingByBatch(bin, toTry)
            if (batchWinner != null && running.get()) {
                val (winIdx, livePing) = batchWinner
                val cand = reservePool[winIdx]
                val (ok, _) = launchXrayForNode(bin, cand, winIdx)
                if (ok) {
                    lastLivePingMs = livePing
                    val cnt = failoversCount.incrementAndGet()
                    AppSettings.logI("VLESS_WD", "✓ Автопереключение #$cnt -> #${winIdx + 1} ${cand.name} (${livePing}мс)")
                    publishState("✓ Резерв #${winIdx + 1}/$total · ${livePing} мс · перекл.: $cnt")
                    switched = true
                }
            }
            if (!switched && running.get()) {
                publishState("⚠ Живой VLESS пока не найден (.ru работают напрямую) — нажмите «⚡ Проверить пинг»")
            }
        } finally {
            switching.set(false)
        }
    }

    /**
     * Запускает временный пакетный Xray на портах 11250..11265 и параллельно за ~3.5 сек проверяет
     * реальный HTTPS-выход сразу у 16 кандидатов. Возвращает (poolIndex, pingMs) самого быстрого живого узла!
     */
    private fun findFirstRealWorkingByBatch(bin: File, indices: List<Int>): Pair<Int, Int>? {
        val basePort = 11250
        val batchSize = 16
        var offset = 0
        while (offset < indices.size && running.get()) {
            val end = minOf(offset + batchSize, indices.size)
            val chunkIdx = indices.subList(offset, end)
            val chunkNodes = chunkIdx.mapNotNull { reservePool.getOrNull(it) }
            if (chunkNodes.isEmpty()) break

            val cfgFile = File(context.cacheDir, "xray_quick_pick.json")
            var proc: Process? = null
            try {
                val sysDns = WifiProfileMonitor.getUnderlyingIpv4DnsServers(context)
                cfgFile.writeText(VlessCatalog.buildBatchTestConfigJson(chunkNodes, basePort, sysDns))
                val pb = ProcessBuilder(bin.absolutePath, "run", "-c", cfgFile.absolutePath)
                pb.directory(context.cacheDir)
                pb.redirectErrorStream(true)
                pb.environment()["XRAY_LOCATION_ASSET"] = context.cacheDir.absolutePath
                proc = pb.start()

                val pRef = proc
                thread(name = "XrayQuickDrain", isDaemon = true) {
                    try { pRef.inputStream.bufferedReader().use { r -> while (r.readLine() != null) {} } } catch (_: Exception) {}
                }

                if (awaitSocksPortOpen(basePort, proc, 2500L)) {
                    val hits = Collections.synchronizedList(mutableListOf<Pair<Int, Int>>())
                    val ex = Executors.newFixedThreadPool(minOf(16, chunkNodes.size))
                    try {
                        val tasks = chunkIdx.mapIndexed { pos, poolIdx ->
                            Callable {
                                if (!running.get()) return@Callable
                                val ms = probeLocalXrayTunnel(basePort + pos, 3200)
                                if (ms > 0) {
                                    hits.add(poolIdx to ms)
                                } else {
                                    reservePool.getOrNull(poolIdx)?.let { n ->
                                        failedCooldownUntil[n.id] = System.currentTimeMillis() + 90_000L
                                    }
                                }
                            }
                        }
                        ex.invokeAll(tasks, 5, TimeUnit.SECONDS)
                    } finally {
                        ex.shutdownNow()
                    }
                    val best = hits.minByOrNull { it.second }
                    if (best != null) return best
                }
            } catch (_: Exception) {
            } finally {
                if (proc != null) {
                    try { proc.destroy() } catch (_: Exception) {}
                    try {
                        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O && proc.isAlive) {
                            proc.destroyForcibly()
                        }
                    } catch (_: Exception) {}
                }
            }
            offset = end
        }
        return null
    }

    private fun resolveServerHostIpv4(host: String): String {
        val h = host.trim()
        if (h.matches(Regex("""^\d+\.\d+\.\d+\.\d+$""")) || h.contains(':')) return ""
        return try {
            val net = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
            val addrs = if (net != null) net.getAllByName(h) else java.net.InetAddress.getAllByName(h)
            addrs.filterIsInstance<java.net.Inet4Address>().firstOrNull()?.hostAddress.orEmpty()
        } catch (_: Exception) {
            ""
        }
    }

    private fun quickTcpCheck(host: String, port: Int, timeoutMs: Int): Int {
        val t0 = System.nanoTime()
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), timeoutMs)
                maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            }
        } catch (_: Exception) {
            -1
        }
    }

    /**
     * Быстрый параллельный TCP-фильтр по всему пулу резерва (чанками по chunkSize в 24 потока).
     * Мгновенно отсекает IP, заблокированные белыми списками мобильного оператора, не тратя по 4 сек на запуск Xray.
     */
    private fun findTcpReachableIndices(
        orderedIndices: List<Int>,
        maxToReturn: Int = 20,
        chunkSize: Int = 60
    ): List<Int> {
        val found = ArrayList<Int>()
        var offset = 0
        while (offset < orderedIndices.size && found.size < maxToReturn && running.get()) {
            val end = minOf(offset + chunkSize, orderedIndices.size)
            val chunk = orderedIndices.subList(offset, end)
            val hits = Collections.synchronizedList(mutableListOf<Pair<Int, Int>>()) // (origOrder, poolIdx)
            val ex = Executors.newFixedThreadPool(minOf(24, chunk.size))
            try {
                val tasks = chunk.mapIndexed { posInChunk, poolIdx ->
                    Callable {
                        if (!running.get()) return@Callable
                        val n = reservePool.getOrNull(poolIdx) ?: return@Callable
                        if (quickTcpCheck(n.host, n.port, 1200) > 0) {
                            hits.add(posInChunk to poolIdx)
                        }
                    }
                }
                ex.invokeAll(tasks, 4, TimeUnit.SECONDS)
            } finally {
                ex.shutdownNow()
            }
            // Сохраняем исходный порядок убывания рейтинга!
            for ((_, poolIdx) in hits.sortedBy { it.first }) {
                found.add(poolIdx)
                if (found.size >= maxToReturn) break
            }
            offset = end
        }
        return found
    }

    private fun awaitSocksPortOpen(port: Int, proc: Process, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (running.get() && System.currentTimeMillis() < deadline && proc.isAlive) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 250)
                    s.soTimeout = 250
                    s.getOutputStream().write(byteArrayOf(5, 1, 0))
                    val inp = s.getInputStream()
                    if (inp.read() == 5 && inp.read() == 0) return true
                }
            } catch (_: Exception) {
            }
            try { Thread.sleep(60L) } catch (_: InterruptedException) { break }
        }
        return false
    }

    /**
     * Сквозной HTTPS-пинг через локальный Xray SOCKS5: сначала gstatic/generate_204, при отказе — cp.cloudflare.com.
     */
    private fun probeLocalXrayTunnel(port: Int, timeoutMs: Int): Int {
        val p1 = probeSingleHostViaSocks5(port, "www.gstatic.com", "/generate_204", timeoutMs)
        if (p1 > 0) return p1
        return probeSingleHostViaSocks5(port, "cp.cloudflare.com", "/generate_204", minOf(timeoutMs, 2600))
    }

    private fun probeSingleHostViaSocks5(port: Int, targetHost: String, path: String, timeoutMs: Int): Int {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = Socket()
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", port), 1400)
            raw.soTimeout = timeoutMs
            val out = raw.getOutputStream()
            val inp = DataInputStream(raw.getInputStream())

            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            if (inp.readUnsignedByte() != 5 || inp.readUnsignedByte() != 0) return -1

            val hb = targetHost.toByteArray(Charsets.US_ASCII)
            val req = ByteArray(4 + 1 + hb.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = hb.size.toByte()
            System.arraycopy(hb, 0, req, 5, hb.size)
            req[5 + hb.size] = 0x01; req[6 + hb.size] = 0xBB.toByte()
            out.write(req)
            out.flush()

            if (inp.readUnsignedByte() != 5 || inp.readUnsignedByte() != 0) return -1
            inp.readUnsignedByte()
            when (inp.readUnsignedByte()) {
                1 -> inp.readFully(ByteArray(6))
                4 -> inp.readFully(ByteArray(18))
                3 -> {
                    val l = inp.readUnsignedByte()
                    inp.readFully(ByteArray(l + 2))
                }
            }

            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, targetHost, 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()

            val httpReq = "GET $path HTTP/1.1\r\nHost: $targetHost\r\nConnection: close\r\n\r\n"
            ssl.outputStream.write(httpReq.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val buf = ByteArray(128)
            val n = ssl.inputStream.read(buf)
            if (n <= 0) return -1
            val resp = String(buf, 0, n, Charsets.US_ASCII)
            if (resp.startsWith("HTTP/1.") && (resp.contains(" 204") || resp.contains(" 200") || resp.contains(" 30"))) {
                maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            } else -1
        } catch (_: Exception) {
            -1
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun killCurrentProcess() {
        val p = xrayProcess
        xrayProcess = null
        if (p != null) {
            try { p.destroy() } catch (_: Exception) {}
            try {
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O && p.isAlive) {
                    p.destroyForcibly()
                }
            } catch (_: Exception) {}
        }
    }

    private fun publishState(status: String) {
        VlessStateBus.update(
            VlessRuntimeSnapshot(
                running = running.get(),
                activeNode = activeNode,
                activeIndex = activeIdx,
                reserveCount = reservePool.size,
                lastPingMs = lastLivePingMs,
                failovers = failoversCount.get(),
                xrayBinaryPresent = isXrayAvailable(context),
                statusText = status
            )
        )
    }
}
