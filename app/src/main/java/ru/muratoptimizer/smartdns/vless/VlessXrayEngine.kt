package ru.muratoptimizer.smartdns.vless

import android.content.Context
import android.os.Build
import android.os.PowerManager
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.AutoStartHelper
import ru.muratoptimizer.smartdns.SmartDnsLocalDnsServer
import ru.muratoptimizer.smartdns.WifiProfileMonitor
import java.io.DataInputStream
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.Date
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

/**
 * Нативный движок Xray-core (libxray.so) для обхода белых списков (БС) на Android.
 *
 * Исправления стабильности и производительности:
 * - Синхронное ожидание завершения старого процесса Xray и освобождения порта 1095
 *   перед новым запуском (устранены EADDRINUSE и прилипание к умирающему процессу).
 * - Передача реального `SmartDnsLocalDnsServer.activeBoundPort` в конфиг Xray.
 * - Горячий резерв (observatory/leastPing) подключается ТОЛЬКО из реально проверенных
 *   узлов (ok && hasRealData && !isLikelyRussianServer), не уводя трафик на мёртвые узлы.
 * - Быстрый старт (без долгого 24КБ/Gemini теста до открытия туннеля) + проверка
 *   физической сети в Watchdog (не банит рабочий узел при кратковременном пропадании сети).
 * - Корректное убийство временного батч-процесса Xray при вызове stop().
 */
class VlessXrayEngine(
    private val context: Context,
    private val onActiveNodeChanged: ((VlessNode) -> Unit)? = null
) {

    companion object {
        private val xrayLogLock = Any()
        private val xrayLogRing = ArrayDeque<String>(256)
        private const val MAX_XRAY_LOG_LINES = 400
        private val timeFmt = object : ThreadLocal<SimpleDateFormat>() {
            override fun initialValue(): SimpleDateFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
        }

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
            val ts = timeFmt.get()?.format(Date()).orEmpty()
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
    @Volatile private var tunnelVerifiedReady: Boolean = false
    private val switching = AtomicBoolean(false)
    private val processLock = Any()
    private val reservePool = CopyOnWriteArrayList<VlessNode>()
    private val failedCooldownUntil = ConcurrentHashMap<String, Long>()
    private val failoversCount = AtomicInteger(0)

    @Volatile private var xrayProcess: Process? = null
    @Volatile private var activeBatchProcess: Process? = null
    @Volatile private var activeNode: VlessNode? = null
    @Volatile private var activeIdx: Int = -1
    @Volatile private var autoFailoverEnabled: Boolean = true
    @Volatile private var bypassRuDirect: Boolean = true
    @Volatile private var localDnsPort: Int = SmartDnsLocalDnsServer.activeBoundPort
    @Volatile private var lastLivePingMs: Int = -1
    @Volatile private var lastLiveGeminiOk: Boolean = false
    @Volatile private var lastLiveDataOk: Boolean = false
    @Volatile private var lastLiveCountry: String = ""
    @Volatile private var watchdogThread: Thread? = null

    private data class TunnelHealth(
        val pingMs: Int,
        val geminiOk: Boolean = false,
        val dataOk: Boolean = false,
        val exitCountry: String = ""
    ) {
        val ok: Boolean get() = pingMs > 0
    }

    fun isRunning(): Boolean = running.get()

    fun currentNode(): VlessNode? = activeNode

    /**
     * Вызывать ТОЛЬКО из фонового потока (VpnLifecycleWorker)!
     */
    fun start(
        pool: List<VlessNode>,
        preferredNodeId: String = "",
        autoFailover: Boolean = true,
        bypassRu: Boolean = true,
        localNativeDnsPort: Int = SmartDnsLocalDnsServer.activeBoundPort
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

        val validNodes = pool.filter { VlessCatalog.isValidForXray26(it) }
        if (validNodes.isEmpty()) {
            val msg = "В резерве нет валидных узлов для Xray 26 (проверьте shortId/publicKey/подписки)"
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

        val scoringOp = MobileOperatorProfile.resolveScoringProfile(context, AppSettings.load(context).vlessOperatorCode)
        val curTransport = WifiProfileMonitor.queryCurrentNetwork(context).transportKey()
        val isMobileStrict = curTransport == "MOBILE" && scoringOp.preferRussianCidr
        fun isMobileFriendly(n: VlessNode): Boolean {
            val sni = n.sni.ifBlank { n.hostHeader }
            return n.isVerifiedForMobile() ||
                WhitelistCidrCache.isWhitelistedIp(n.host) ||
                MobileOperatorProfile.matchesOperatorSni(sni, scoringOp) ||
                WhitelistCidrCache.isWhitelistedSni(sni)
        }
        val expandedNodes = if (validNodes.size < 40) {
            val seenIds = validNodes.mapTo(HashSet()) { it.id }
            val extra = AppSettings.loadVlessDownloadedCache(context)
                .asSequence()
                .filter { VlessCatalog.isValidForXray26(it) && seenIds.add(it.id) }
                .sortedWith(
                    compareByDescending<VlessNode> { isMobileFriendly(it) }
                        .thenByDescending { it.isCuratedWhitelistSource() }
                        .thenByDescending { it.score }
                )
                .take(200)
                .toList()
            validNodes + extra
        } else {
            validNodes
        }
        val verifiedFirst = if (isMobileStrict) {
            expandedNodes.sortedWith(
                compareByDescending<VlessNode> { it.isVerifiedForMobile() }
                    .thenByDescending { isMobileFriendly(it) }
                    .thenByDescending { it.isRealVerified() }
            )
        } else {
            expandedNodes.filter { it.isRealVerified() } + expandedNodes.filterNot { it.isRealVerified() }
        }
        reservePool.clear()
        reservePool.addAll(verifiedFirst)
        failedCooldownUntil.clear()
        failoversCount.set(0)
        autoFailoverEnabled = autoFailover
        bypassRuDirect = bypassRu
        localDnsPort = if (localNativeDnsPort in 1..65535) localNativeDnsPort else SmartDnsLocalDnsServer.activeBoundPort
        tunnelVerifiedReady = false
        running.set(true)

        val startIdx = if (preferredNodeId.isNotBlank()) {
            reservePool.indexOfFirst { it.id == preferredNodeId }.takeIf { it >= 0 } ?: 0
        } else 0

        var launched = false
        var lastErr = "Живые узлы VLESS не найдены (TCP-призраки отсеяны)"

        // 1. Быстрый старт предпочтительного узла: TLS/SNI пре-проверка (+ auto-pcs) -> Xray -> проверка TLS/trace + payload >16КБ
        var prefNode = reservePool[startIdx]
        val skipWifiOnlyOnMobile = isMobileStrict &&
            prefNode.verifiedNet.equals("WIFI", ignoreCase = true) &&
            !isMobileFriendly(prefNode) &&
            reservePool.any { isMobileFriendly(it) }
        if (skipWifiOnlyOnMobile) {
            AppSettings.logI(
                "VLESS",
                "Пропуск Wi-Fi узла #${startIdx + 1} (${prefNode.host}, sni=${prefNode.sni}) на строгом БС — ищу РФ-CIDR/SNI узел"
            )
        } else {
            val prefProbeOk = if (prefNode.security == "tls" && prefNode.pinnedCertSha256.isBlank()) {
                val underNet = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
                val probe = VlessSubscriptionTester.probeTlsSniForNode(underNet, prefNode, connectTimeoutMs = 1100, tlsTimeoutMs = 1500)
                if (probe.tlsOk && probe.autoPinnedSha256.isNotEmpty()) {
                    prefNode = prefNode.copy(pinnedCertSha256 = probe.autoPinnedSha256)
                    runCatching { reservePool[startIdx] = prefNode }
                }
                probe.tlsOk
            } else {
                quickTcpCheck(prefNode.host, prefNode.port, 1100) > 0
            }
            if (prefProbeOk && running.get()) {
                val (ok, err) = launchXrayForNode(bin, prefNode, startIdx, publishReadyState = false)
                if (ok && running.get()) {
                    // Увеличенный таймаут 5500мс под медленный LTE + проверка Gemini вынесена в фоновый Watchdog
                    val h = probeTunnelHealth(
                        port = VlessCatalog.LOCAL_VLESS_SOCKS_PORT,
                        timeoutMs = 5500,
                        checkGeminiAndData = true,
                        checkGemini = false
                    )
                    if (h.ok && h.dataOk) {
                        applyHealth(h)
                        tunnelVerifiedReady = true
                        launched = true
                        publishState(formatActiveBanner(startIdx, prefNode, h))
                        try { onActiveNodeChanged?.invoke(prefNode) } catch (_: Exception) {}
                    } else {
                        AppSettings.logW("VLESS", "Узел #${startIdx + 1} (${prefNode.host}:${prefNode.port}) отсеян: ok=${h.ok}, data16k=${h.dataOk}")
                        failedCooldownUntil[prefNode.id] = System.currentTimeMillis() + 90_000L
                        killCurrentProcess()
                    }
                } else {
                    lastErr = err
                }
            }
        }

        // 2. Если предпочтительный узел не прошёл реальную проверку — пакетный поиск живого узла (>16КБ)
        if (!launched && running.get()) {
            publishState("⚡ Ищу реальный рабочий узел (>16КБ, из ${reservePool.size})…")
            val allOrdered = buildList {
                for (off in 0 until reservePool.size) {
                    val idx = (startIdx + off) % reservePool.size
                    if (idx != startIdx || reservePool.size == 1) add(idx)
                }
            }
            val rawPrioritized = allOrdered.sortedWith(
                compareByDescending<Int> { reservePool[it].isVerifiedForMobile() }
                    .thenByDescending {
                        val n = reservePool[it]
                        val sni = n.sni.ifBlank { n.hostHeader }
                        WhitelistCidrCache.isWhitelistedIp(n.host) &&
                            (MobileOperatorProfile.matchesOperatorSni(sni, scoringOp) || WhitelistCidrCache.isWhitelistedSni(sni))
                    }
                    .thenByDescending { WhitelistCidrCache.isWhitelistedIp(reservePool[it].host) }
                    .thenByDescending { reservePool[it].isCuratedWhitelistSource() }
                    .thenByDescending {
                        val n = reservePool[it]
                        val sni = n.sni.ifBlank { n.hostHeader }
                        MobileOperatorProfile.matchesOperatorSni(sni, scoringOp) || WhitelistCidrCache.isWhitelistedSni(sni)
                    }
                    .thenByDescending { reservePool[it].isRealVerified() }
                    .thenBy { reservePool[it].network == "grpc" }
                    .thenBy { reservePool[it].security == "reality" && reservePool[it].shortId.isEmpty() }
                    .thenBy { reservePool[it].tier.rank }
            )
            // 1 слот на host:port в первом проходе, чтобы 36 проверок покрывали 36 разных серверов
            val seenEp = HashSet<String>()
            val primaryDistinct = ArrayList<Int>(rawPrioritized.size)
            val secondaryDupes = ArrayList<Int>()
            for (idx in rawPrioritized) {
                val n = reservePool[idx]
                if (seenEp.add("${n.host}:${n.port}")) {
                    primaryDistinct.add(idx)
                } else {
                    secondaryDupes.add(idx)
                }
            }
            val prioritizedOrder = primaryDistinct + secondaryDupes
            val tcpLive = findTcpReachableIndices(prioritizedOrder, maxToReturn = 36, chunkSize = 48)
            val batchWinner = if (tcpLive.isNotEmpty() && running.get()) findFirstRealWorkingByBatch(bin, tcpLive) else null
            if (batchWinner != null && running.get()) {
                val (winIdx, winHealth) = batchWinner
                val winNode = reservePool[winIdx]
                val (ok, err) = launchXrayForNode(bin, winNode, winIdx, publishReadyState = false)
                if (ok) {
                    applyHealth(winHealth)
                    tunnelVerifiedReady = true
                    launched = true
                    publishState(formatActiveBanner(winIdx, winNode, winHealth))
                    try { onActiveNodeChanged?.invoke(winNode) } catch (_: Exception) {}
                } else {
                    lastErr = err
                }
            } else {
                lastErr = "Живые узлы VLESS не найдены (TCP-призраки отсеяны, проверено TCP: ${tcpLive.size})"
            }
        }

        if (!launched || !running.get()) {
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
            if (!AutoStartHelper.hasActiveNetwork(context)) return@thread
            val h = probeTunnelHealth(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, timeoutMs = 3400, checkGeminiAndData = true)
            if (h.ok) {
                applyHealth(h)
                val cur = activeNode
                publishState(if (cur != null) formatActiveBanner(activeIdx, cur, h) else "✓ Связь OK · ${h.pingMs} мс")
            } else if (autoFailoverEnabled) {
                failoverToNext(bin, "обрыв при проверке пинга")
            } else {
                lastLivePingMs = -1
                publishState("⚠ Нет реального интернета через узел (автопереключение выкл.)")
            }
        }
    }

    fun stop() {
        running.set(false)
        tunnelVerifiedReady = false
        try { watchdogThread?.interrupt() } catch (_: Exception) {}
        watchdogThread = null
        killBatchProcess()
        killCurrentProcess()
        activeNode = null
        activeIdx = -1
        lastLivePingMs = -1
        lastLiveGeminiOk = false
        lastLiveDataOk = false
        lastLiveCountry = ""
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

    private fun launchXrayForNode(bin: File, node: VlessNode, idx: Int, publishReadyState: Boolean = true): Pair<Boolean, String> {
        synchronized(processLock) {
            killCurrentProcessLocked()
            waitForPortClosed(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, maxWaitMs = 900L)
            if (!running.get()) return false to "Отменено"

            return try {
                val cfgFile = File(context.cacheDir, "xray_active.json")
                val sysDns = WifiProfileMonitor.getUnderlyingIpv4DnsServers(context)
                val preResolvedIp = resolveServerHostIpv4(node.host)
                val activeLocalDnsPort = SmartDnsLocalDnsServer.activeBoundPort.takeIf { it in 1..65535 } ?: localDnsPort
                AppSettings.logI(
                    "VLESS",
                    "Запуск Xray #${idx + 1}: ${node.name} (${node.host}:${node.port}, resolved=$preResolvedIp, proto=${node.protocol}/${node.network}/${node.security}, sni=${node.sni}, localDns=$activeLocalDnsPort)"
                )

                val preMap = HashMap<String, String>()
                if (preResolvedIp.isNotEmpty()) preMap[node.host] = preResolvedIp

                // Временно отключаем observatory/leastPing, чтобы proxy-1 не маскировал проблемы proxy-0 и не тянул gRPC-варнинги
                val json = VlessCatalog.buildSingleRunConfigJson(
                    node = node,
                    socksPort = VlessCatalog.LOCAL_VLESS_SOCKS_PORT,
                    bypassRuDirect = bypassRuDirect,
                    systemDnsIps = sysDns,
                    localNativeDnsPort = activeLocalDnsPort,
                    preResolvedHostIp = preResolvedIp,
                    backupNodes = emptyList(),
                    preResolvedMap = preMap,
                    enableObservatory = false
                )
                lastGeneratedConfigJson = json
                cfgFile.writeText(json)
                appendXrayLog("=== LAUNCH #${idx + 1} ${node.host}:${node.port} (${node.network}/${node.security} sni=${node.sni}) ===")

                val pb = ProcessBuilder(bin.absolutePath, "run", "-c", cfgFile.absolutePath)
                pb.directory(context.cacheDir)
                pb.redirectErrorStream(true)
                pb.environment()["XRAY_LOCATION_ASSET"] = context.cacheDir.absolutePath
                pb.environment()["GOMEMLIMIT"] = "48MiB"
                pb.environment()["GOGC"] = "20"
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
                                if (l.contains("Failed", ignoreCase = true) ||
                                    l.contains("error", ignoreCase = true) ||
                                    l.contains("rejected", ignoreCase = true)
                                ) {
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

                val ready = awaitSocksPortOpen(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, proc, timeoutMs = 4200L)
                if (!ready || !running.get()) {
                    val tail = lastLines.takeLast(3).joinToString(" | ").take(180)
                        .ifBlank { "порт :${VlessCatalog.LOCAL_VLESS_SOCKS_PORT} не открылся (alive=${proc.isAlive})" }
                    lastStartErrorDetail = tail
                    AppSettings.logE("XRAY", "Xray не поднялся: $tail")
                    killCurrentProcessLocked()
                    return false to tail
                }
                lastStartErrorDetail = ""

                activeNode = node
                activeIdx = idx
                lastLivePingMs = node.effectivePingMs().takeIf { it in 1..8999 } ?: -1
                AppSettings.logI(
                    "VLESS",
                    "✓ Xray запущен [#${idx + 1}/${reservePool.size}]: ${node.name} (${node.tier.badge}, ${node.host}:${node.port})"
                )
                if (publishReadyState) {
                    tunnelVerifiedReady = true
                    publishState("✓ Активен #${idx + 1}/${reservePool.size} · ${node.tier.badge}")
                    try { onActiveNodeChanged?.invoke(node) } catch (_: Exception) {}
                }
                true to ""
            } catch (e: Exception) {
                killCurrentProcessLocked()
                false to (e.message ?: e.javaClass.simpleName)
            }
        }
    }

    private fun startWatchdogLoop(bin: File) {
        watchdogThread = thread(name = "VlessWatchdog", isDaemon = true) {
            var consecutiveFails = 0
            var deepCheckedOnce = false
            try { Thread.sleep(3500L) } catch (_: InterruptedException) { return@thread }

            while (running.get()) {
                try {
                    val proc = xrayProcess
                    val procDead = proc == null || !proc.isAlive
                    if (procDead) {
                        AppSettings.logW("VLESS_WD", "Процесс Xray остановился — переключаю на резерв")
                        consecutiveFails = 2
                    } else if (!AutoStartHelper.hasActiveNetwork(context)) {
                        // Нет физической сети (лифт/тоннель/переключение) — не баним рабочий узел
                        consecutiveFails = 0
                    } else {
                        val doDeep = !deepCheckedOnce
                        val h = probeTunnelHealth(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, timeoutMs = 3400, checkGeminiAndData = doDeep)
                        if (h.ok) {
                            deepCheckedOnce = true
                            consecutiveFails = 0
                            lastLivePingMs = h.pingMs
                            if (doDeep) {
                                lastLiveGeminiOk = h.geminiOk
                                lastLiveDataOk = h.dataOk
                            } else if (h.dataOk) {
                                lastLiveDataOk = true
                            }
                            if (h.exitCountry.isNotEmpty()) lastLiveCountry = h.exitCountry
                            val cur = activeNode
                            publishState(
                                if (cur != null) {
                                    formatActiveBanner(
                                        activeIdx,
                                        cur,
                                        TunnelHealth(h.pingMs, lastLiveGeminiOk, lastLiveDataOk, lastLiveCountry)
                                    )
                                } else {
                                    "✓ Активен #${activeIdx + 1}/${reservePool.size} · ${h.pingMs} мс"
                                }
                            )
                        } else {
                            consecutiveFails++
                            AppSettings.logW("VLESS_WD", "Нет пинга ($consecutiveFails/2) на ${activeNode?.name}")
                        }
                    }

                    if (consecutiveFails >= 2 && autoFailoverEnabled && running.get() && AutoStartHelper.hasActiveNetwork(context)) {
                        consecutiveFails = 0
                        deepCheckedOnce = false
                        failoverToNext(bin, "потерян пинг (Watchdog)")
                    }

                    val screenOn = try {
                        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                        pm?.isInteractive ?: true
                    } catch (_: Exception) {
                        true
                    }
                    val sleepMs = when {
                        consecutiveFails == 1 -> 3_500L
                        !screenOn -> 60_000L
                        else -> 20_000L
                    }
                    Thread.sleep(sleepMs)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(5000L) } catch (_: InterruptedException) { break }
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
            val tcpReachable = findTcpReachableIndices(candidates, maxToReturn = 24, chunkSize = 48)
            val toTry = if (tcpReachable.isNotEmpty()) tcpReachable else candidates.take(12)

            var switched = false
            val batchWinner = findFirstRealWorkingByBatch(bin, toTry)
            if (batchWinner != null && running.get()) {
                val (winIdx, winHealth) = batchWinner
                val cand = reservePool[winIdx]
                val (ok, _) = launchXrayForNode(bin, cand, winIdx, publishReadyState = false)
                if (ok) {
                    applyHealth(winHealth)
                    tunnelVerifiedReady = true
                    val cnt = failoversCount.incrementAndGet()
                    val gemTag = if (winHealth.geminiOk) " Gem✓" else ""
                    AppSettings.logI("VLESS_WD", "✓ Автопереключение #$cnt -> #${winIdx + 1} ${cand.name} (${winHealth.pingMs}мс$gemTag)")
                    publishState("✓ Резерв #${winIdx + 1}/$total · ${winHealth.pingMs} мс$gemTag · перекл.: $cnt")
                    try { onActiveNodeChanged?.invoke(cand) } catch (_: Exception) {}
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

    private fun preResolveHostsMap(nodes: List<VlessNode>): Map<String, String> {
        val uniqueDomains = nodes.map { it.host.trim() }
            .filter { it.isNotEmpty() && !VlessCatalog.isIpv4(it) && !it.contains(':') }
            .distinct()
        if (uniqueDomains.isEmpty()) return emptyMap()
        val map = ConcurrentHashMap<String, String>()
        val ex = Executors.newFixedThreadPool(minOf(8, uniqueDomains.size))
        try {
            val tasks = uniqueDomains.map { dom ->
                Callable {
                    val ip = resolveServerHostIpv4(dom)
                    if (ip.isNotEmpty()) map[dom] = ip
                }
            }
            ex.invokeAll(tasks, 2500L, TimeUnit.MILLISECONDS)
        } finally {
            ex.shutdownNow()
        }
        return map
    }

    /**
     * Запускает временный пакетный Xray на портах 11250..11261 и параллельно проверяет
     * реальный HTTPS-выход сразу у 12 кандидатов (с предварительным резолвом доменов через сеть оператора).
     */
    private val badOutTagRegex = Regex("""with tag out_(\d+)""")

    private fun findFirstRealWorkingByBatch(bin: File, indices: List<Int>): Pair<Int, TunnelHealth>? {
        val basePort = 11250
        val batchSize = 12
        var offset = 0
        var bestFallback: Pair<Int, TunnelHealth>? = null

        while (offset < indices.size && running.get()) {
            val end = minOf(offset + batchSize, indices.size)
            val activePairs = indices.subList(offset, end)
                .mapNotNull { idx -> reservePool.getOrNull(idx)?.let { idx to it } }
                .toMutableList()
            if (activePairs.isEmpty()) break

            val cfgFile = File(context.cacheDir, "xray_quick_pick.json")
            val sysDns = WifiProfileMonitor.getUnderlyingIpv4DnsServers(context)
            val preMap = preResolveHostsMap(activePairs.map { it.second })
            val activeLocalDnsPort = SmartDnsLocalDnsServer.activeBoundPort.takeIf { it in 1..65535 } ?: localDnsPort
            var removedCount = 0
            val maxRemovals = (activePairs.size - 1).coerceAtLeast(3)

            while (activePairs.isNotEmpty() && running.get()) {
                var proc: Process? = null
                val errTail = Collections.synchronizedList(mutableListOf<String>())
                var retryWithoutBad = false
                try {
                    cfgFile.writeText(
                        VlessCatalog.buildBatchTestConfigJson(
                            nodes = activePairs.map { it.second },
                            basePort = basePort,
                            systemDnsIps = sysDns,
                            preResolvedHosts = preMap,
                            localNativeDnsPort = activeLocalDnsPort,
                            logLevel = "warning"
                        )
                    )

                    val pb = ProcessBuilder(bin.absolutePath, "run", "-c", cfgFile.absolutePath)
                    pb.directory(context.cacheDir)
                    pb.redirectErrorStream(true)
                    pb.environment()["XRAY_LOCATION_ASSET"] = context.cacheDir.absolutePath
                    pb.environment()["GOMEMLIMIT"] = "48MiB"
                    pb.environment()["GOGC"] = "20"
                    proc = pb.start()
                    activeBatchProcess = proc

                    val pRef = proc
                    thread(name = "XrayQuickDrain", isDaemon = true) {
                        try {
                            pRef.inputStream.bufferedReader().useLines { lines ->
                                for (ln in lines) {
                                    if (ln.contains("Error", ignoreCase = true) ||
                                        ln.contains("Failed", ignoreCase = true) ||
                                        ln.contains("invalid", ignoreCase = true)
                                    ) {
                                        if (errTail.size < 4) errTail.add(ln.take(450))
                                    }
                                }
                            }
                        } catch (_: Exception) {}
                    }

                    if (awaitSocksPortOpen(basePort, proc, 3200L) && running.get()) {
                        val hits = Collections.synchronizedList(mutableListOf<Pair<Int, TunnelHealth>>())
                        val ex = Executors.newFixedThreadPool(minOf(12, activePairs.size))
                        try {
                            val tasks = activePairs.mapIndexed { pos, (poolIdx, _) ->
                                Callable {
                                    if (!running.get()) return@Callable
                                    val h = probeTunnelHealth(basePort + pos, 5000, checkGeminiAndData = true, checkGemini = true)
                                    if (h.ok && h.dataOk) {
                                        hits.add(poolIdx to h)
                                    } else {
                                        reservePool.getOrNull(poolIdx)?.let { n ->
                                            failedCooldownUntil[n.id] = System.currentTimeMillis() + 90_000L
                                        }
                                    }
                                }
                            }
                            ex.invokeAll(tasks, 20, TimeUnit.SECONDS)
                        } finally {
                            ex.shutdownNow()
                        }
                        val winner = hits.sortedWith(
                            compareByDescending<Pair<Int, TunnelHealth>> { it.second.geminiOk }
                                .thenByDescending { it.second.dataOk }
                                .thenBy { it.second.exitCountry.equals("RU", true) || it.second.exitCountry.equals("BY", true) }
                                .thenBy { it.second.pingMs }
                        ).firstOrNull()
                        if (winner != null) {
                            if (winner.second.geminiOk || (winner.second.dataOk && winner.second.pingMs <= 1500)) {
                                return winner
                            }
                            if (bestFallback == null || winner.second.pingMs < bestFallback.second.pingMs) {
                                bestFallback = winner
                            }
                        }
                    } else if (running.get()) {
                        val reason = errTail.joinToString(" | ").ifBlank { "alive=${proc.isAlive}" }
                        val badIdx = badOutTagRegex.find(reason)?.groupValues?.getOrNull(1)?.toIntOrNull()
                        if (badIdx != null && badIdx in activePairs.indices && removedCount < maxRemovals) {
                            val (_, badNode) = activePairs.removeAt(badIdx)
                            removedCount++
                            retryWithoutBad = true
                            AppSettings.logW(
                                "VLESS_BATCH",
                                "Quick-pick исключил битый узел out_$badIdx (${badNode.host}:${badNode.port} ${badNode.protocol}/${badNode.network}/${badNode.security} sni=${badNode.sni}): $reason"
                            )
                        } else {
                            AppSettings.logW("VLESS_BATCH", "Quick-pick батч не стартовал: $reason")
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    if (activeBatchProcess === proc) activeBatchProcess = null
                    destroyProcessSync(proc)
                }
                if (!retryWithoutBad) break
            }
            offset = end
        }
        return bestFallback
    }

    private fun resolveServerHostIpv4(host: String): String {
        val h = host.trim()
        if (VlessCatalog.isIpv4(h) || h.contains(':')) return ""
        return try {
            val net = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
            val addrs = if (net != null) net.getAllByName(h) else InetAddress.getAllByName(h)
            addrs.filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress.orEmpty()
        } catch (_: Exception) {
            ""
        }
    }

    private fun quickTcpCheck(host: String, port: Int, timeoutMs: Int): Int {
        val t0 = System.nanoTime()
        return try {
            val net = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
            val addr = if (net != null && !VlessCatalog.isIpv4(host) && !host.contains(':')) {
                net.getAllByName(host).firstOrNull { it is Inet4Address } ?: InetAddress.getByName(host)
            } else {
                InetAddress.getByName(host)
            }
            val sock = if (net != null) net.socketFactory.createSocket() else Socket()
            sock.use { s ->
                s.connect(InetSocketAddress(addr, port), timeoutMs)
                maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            }
        } catch (_: Exception) {
            -1
        }
    }

    private fun findTcpReachableIndices(
        orderedIndices: List<Int>,
        maxToReturn: Int = 24,
        chunkSize: Int = 48
    ): List<Int> {
        val found = ArrayList<Int>()
        val tcpFallback = Collections.synchronizedList(mutableListOf<Int>())
        val underNet = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
        var offset = 0
        while (offset < orderedIndices.size && found.size < maxToReturn && running.get()) {
            val end = minOf(offset + chunkSize, orderedIndices.size)
            val chunk = orderedIndices.subList(offset, end)
            val hits = Collections.synchronizedList(mutableListOf<Pair<Int, Int>>())
            val ex = Executors.newFixedThreadPool(minOf(24, chunk.size))
            try {
                val tasks = chunk.mapIndexed { posInChunk, poolIdx ->
                    Callable {
                        if (!running.get()) return@Callable
                        val n = reservePool.getOrNull(poolIdx) ?: return@Callable
                        val res = VlessSubscriptionTester.probeTlsSniForNode(underNet, n, connectTimeoutMs = 1100, tlsTimeoutMs = 1500)
                        if (res.tcpMs > 0) {
                            if (res.tlsOk) {
                                if (res.autoPinnedSha256.isNotEmpty() && n.pinnedCertSha256.isBlank()) {
                                    runCatching { reservePool[poolIdx] = n.copy(pinnedCertSha256 = res.autoPinnedSha256) }
                                }
                                hits.add(posInChunk to poolIdx)
                            } else if (tcpFallback.size < 12) {
                                tcpFallback.add(poolIdx)
                            }
                        }
                    }
                }
                ex.invokeAll(tasks, 4500L, TimeUnit.MILLISECONDS)
            } finally {
                ex.shutdownNow()
            }
            for ((_, poolIdx) in hits.sortedBy { it.first }) {
                found.add(poolIdx)
                if (found.size >= maxToReturn) break
            }
            offset = end
        }
        return if (found.isNotEmpty()) found else tcpFallback.take(12)
    }

    private fun waitForPortClosed(port: Int, maxWaitMs: Long) {
        val deadline = System.currentTimeMillis() + maxWaitMs
        while (System.currentTimeMillis() < deadline) {
            val open = try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 80)
                    true
                }
            } catch (_: Exception) {
                false
            }
            if (!open) return
            try { Thread.sleep(35L) } catch (_: InterruptedException) { return }
        }
    }

    private fun awaitSocksPortOpen(port: Int, proc: Process, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (running.get() && System.currentTimeMillis() < deadline && proc.isAlive) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 220)
                    s.soTimeout = 220
                    s.getOutputStream().write(byteArrayOf(5, 1, 0))
                    val inp = s.getInputStream()
                    if (inp.read() == 5 && inp.read() == 0 && proc.isAlive) return true
                }
            } catch (_: Exception) {
            }
            try { Thread.sleep(45L) } catch (_: InterruptedException) { break }
        }
        return false
    }

    private fun applyHealth(h: TunnelHealth) {
        lastLivePingMs = h.pingMs
        lastLiveGeminiOk = h.geminiOk
        lastLiveDataOk = h.dataOk
        lastLiveCountry = h.exitCountry
    }

    private fun formatActiveBanner(idx: Int, node: VlessNode, h: TunnelHealth): String {
        val ccTag = if (h.exitCountry.isNotBlank()) " [${h.exitCountry}]" else ""
        val gemTag = if (h.geminiOk) " · Gem✓" else ""
        val dataTag = if (h.dataOk) " · 24КБ✓" else ""
        return "✓ Активен #${idx + 1}/${reservePool.size} · ${h.pingMs} мс$ccTag$gemTag$dataTag · ${node.tier.badge}"
    }

    private fun probeTunnelHealth(
        port: Int,
        timeoutMs: Int,
        checkGeminiAndData: Boolean,
        checkGemini: Boolean = true
    ): TunnelHealth {
        val (tracePing, cc) = probeCloudflareTrace(port, timeoutMs)
        val basePing = if (tracePing > 0) {
            tracePing
        } else {
            probeSingleHostViaSocks5(port, "www.gstatic.com", "/generate_204", timeoutMs, checkGeoblock = false)
        }
        if (basePing <= 0) return TunnelHealth(-1)

        if (!checkGeminiAndData) {
            return TunnelHealth(pingMs = basePing, dataOk = tracePing > 0, exitCountry = cc)
        }

        val dataOk = probeReal24KbPayload(port, maxOf(timeoutMs, 5500))
        if (!dataOk) {
            // Не тратим лишние секунды на проверку Gemini, если 16/24 КБ не прошли
            return TunnelHealth(pingMs = basePing, geminiOk = false, dataOk = false, exitCountry = cc)
        }
        val isRu = cc.equals("RU", true) || cc.equals("BY", true)
        val gemOk = if (checkGemini && !isRu) {
            probeSingleHostViaSocks5(port, "gemini.google.com", "/app", minOf(timeoutMs, 3500), checkGeoblock = true) > 0
        } else false

        return TunnelHealth(pingMs = basePing, geminiOk = gemOk, dataOk = true, exitCountry = cc)
    }

    private fun probeCloudflareTrace(port: Int, timeoutMs: Int): Pair<Int, String> {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = openSocks5DomainSocket(port, "cloudflare.com", 443, timeoutMs) ?: return -1 to ""
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, "cloudflare.com", 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()

            val req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
            ssl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val sb = StringBuilder(512)
            val buf = ByteArray(1024)
            var total = 0
            while (total < 2048) {
                val n = ssl.inputStream.read(buf)
                if (n <= 0) break
                sb.append(String(buf, 0, n, Charsets.UTF_8))
                total += n
                if (sb.contains("loc=") && sb.contains("ip=")) break
            }
            val text = sb.toString()
            val code = text.substringBefore("\r\n").split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            if (code !in 200..299 || !text.contains("ip=")) return -1 to ""
            val cc = Regex("""(?m)^loc=([A-Za-z]{2})\b""").find(text)?.groupValues?.getOrNull(1)?.uppercase().orEmpty()
            maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt()) to cc
        } catch (_: Exception) {
            -1 to ""
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun probeReal24KbPayload(port: Int, timeoutMs: Int): Boolean {
        if (downloadBodyBytes(port, "speed.cloudflare.com", "/__down?bytes=24576", 16_384, timeoutMs) >= 16_384) {
            return true
        }
        return downloadBodyBytes(port, "www.google.com", "/", 16_384, maxOf(timeoutMs, 5000)) >= 16_384
    }

    private fun downloadBodyBytes(port: Int, targetHost: String, path: String, minNeeded: Int, timeoutMs: Int): Int {
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = openSocks5DomainSocket(port, targetHost, 443, timeoutMs) ?: return -1
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, targetHost, 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()

            val req = "GET $path HTTP/1.1\r\n" +
                "Host: $targetHost\r\n" +
                "User-Agent: Mozilla/5.0 (Linux; Android 14) Chrome/131.0.0.0 Mobile Safari/537.36\r\n" +
                "Accept-Encoding: identity\r\n" +
                "Connection: close\r\n\r\n"
            ssl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val buf = ByteArray(4096)
            var headerParsed = false
            var headerBuf = ByteArray(0)
            var bodyBytes = 0
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline && bodyBytes < minNeeded) {
                val n = ssl.inputStream.read(buf)
                if (n <= 0) break
                if (!headerParsed) {
                    val prev = headerBuf.size
                    headerBuf = headerBuf.copyOf(prev + n)
                    System.arraycopy(buf, 0, headerBuf, prev, n)
                    val hdrStr = String(headerBuf, Charsets.ISO_8859_1)
                    val sep = hdrStr.indexOf("\r\n\r\n")
                    if (sep >= 0) {
                        val code = hdrStr.substringBefore("\r\n").split(' ').getOrNull(1)?.toIntOrNull() ?: 0
                        if (code !in 200..299) return -1
                        headerParsed = true
                        bodyBytes = (headerBuf.size - (sep + 4)).coerceAtLeast(0)
                    } else if (headerBuf.size > 8192) {
                        return -1
                    }
                } else {
                    bodyBytes += n
                }
            }
            if (headerParsed) bodyBytes else -1
        } catch (_: Exception) {
            -1
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun probeSingleHostViaSocks5(port: Int, targetHost: String, path: String, timeoutMs: Int, checkGeoblock: Boolean): Int {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = openSocks5DomainSocket(port, targetHost, 443, timeoutMs) ?: return -1
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, targetHost, 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()

            val httpReq = "GET $path HTTP/1.1\r\n" +
                "Host: $targetHost\r\n" +
                "User-Agent: Mozilla/5.0 (Linux; Android 14) Chrome/131.0.0.0 Mobile Safari/537.36\r\n" +
                "Accept-Language: en-US,en;q=0.9\r\n" +
                "Accept-Encoding: identity\r\n" +
                "Connection: close\r\n\r\n"
            ssl.outputStream.write(httpReq.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val buf = ByteArray(3072)
            val n = ssl.inputStream.read(buf)
            if (n <= 0) return -1
            val resp = String(buf, 0, n, Charsets.UTF_8)
            val code = resp.substringBefore("\r\n").split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            if (code !in 200..399) return -1
            if (checkGeoblock) {
                val low = resp.lowercase()
                if (code == 429 || code == 451 ||
                    low.contains("/sorry") ||
                    low.contains("available-regions") ||
                    low.contains("unsupported_country") ||
                    low.contains("country_not_supported") ||
                    low.contains("unusual traffic") ||
                    low.contains("not available in your") ||
                    low.contains("unavailable in your")
                ) {
                    return -1
                }
            }
            maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
        } catch (_: Exception) {
            -1
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun openSocks5DomainSocket(port: Int, targetHost: String, targetPort: Int, timeoutMs: Int): Socket? {
        val raw = Socket()
        return try {
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", port), 1200)
            raw.soTimeout = timeoutMs
            val out = raw.getOutputStream()
            val inp = DataInputStream(raw.getInputStream())

            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            if (inp.readUnsignedByte() != 5 || inp.readUnsignedByte() != 0) {
                raw.close(); return null
            }

            val hb = targetHost.toByteArray(Charsets.US_ASCII)
            val req = ByteArray(4 + 1 + hb.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = hb.size.toByte()
            System.arraycopy(hb, 0, req, 5, hb.size)
            req[5 + hb.size] = ((targetPort shr 8) and 0xFF).toByte()
            req[6 + hb.size] = (targetPort and 0xFF).toByte()
            out.write(req)
            out.flush()

            if (inp.readUnsignedByte() != 5 || inp.readUnsignedByte() != 0) {
                raw.close(); return null
            }
            inp.readUnsignedByte()
            when (inp.readUnsignedByte()) {
                1 -> inp.readFully(ByteArray(6))
                4 -> inp.readFully(ByteArray(18))
                3 -> {
                    val l = inp.readUnsignedByte()
                    inp.readFully(ByteArray(l + 2))
                }
            }
            raw
        } catch (_: Exception) {
            try { raw.close() } catch (_: Exception) {}
            null
        }
    }

    private fun destroyProcessSync(p: Process?) {
        if (p == null) return
        try { p.destroy() } catch (_: Exception) {}
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                if (!p.waitFor(350L, TimeUnit.MILLISECONDS) && p.isAlive) {
                    p.destroyForcibly()
                    p.waitFor(450L, TimeUnit.MILLISECONDS)
                }
            } else {
                val dl = System.currentTimeMillis() + 500L
                while (p.isAlive && System.currentTimeMillis() < dl) {
                    try { Thread.sleep(40L) } catch (_: InterruptedException) { break }
                }
            }
        } catch (_: Exception) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && p.isAlive) p.destroyForcibly()
            } catch (_: Exception) {}
        }
    }

    private fun killBatchProcess() {
        val bp = activeBatchProcess
        activeBatchProcess = null
        destroyProcessSync(bp)
    }

    private fun killCurrentProcess() {
        synchronized(processLock) {
            killCurrentProcessLocked()
        }
    }

    private fun killCurrentProcessLocked() {
        val p = xrayProcess
        xrayProcess = null
        destroyProcessSync(p)
    }

    private fun publishState(status: String) {
        VlessStateBus.update(
            VlessRuntimeSnapshot(
                running = running.get() && tunnelVerifiedReady,
                activeNode = activeNode,
                activeIndex = activeIdx,
                reserveCount = reservePool.size,
                lastPingMs = lastLivePingMs,
                failovers = failoversCount.get(),
                xrayBinaryPresent = isXrayAvailable(context),
                statusText = status,
                geminiOk = lastLiveGeminiOk,
                dataOk = lastLiveDataOk,
                exitCountry = lastLiveCountry
            )
        )
    }
}
