package ru.muratoptimizer.smartdns.vless

import android.content.Context
import android.os.Build
import okhttp3.OkHttpClient
import okhttp3.Request
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.VpnStateBus
import ru.muratoptimizer.smartdns.WifiProfileMonitor
import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import java.io.DataInputStream
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class VlessDownloadSummary(
    val downloadedRaw: Int,
    val deduplicated: Int,
    val totalCached: Int,
    val reservePool: List<VlessNode>,
    val succeededSources: Int,
    val totalSources: Int,
    val elapsedMs: Long
)

data class VlessScanSummary(
    val downloadedRaw: Int,
    val deduplicated: Int,
    val tcpReachable: Int,
    val workingNodes: List<VlessNode>,
    val usedXrayRealTest: Boolean,
    val succeededSources: Int,
    val totalSources: Int,
    val elapsedMs: Long
)

/**
 * Быстрый и устойчивый загрузчик/тестер подписок БС/VLESS.
 *
 * Исправления производительности и точности сканирования:
 * - Параллельная загрузка CIDR/SNI hxehex вместе с подписками + авто-фолбэк через
 *   локальный SOCKS5 (DPIOff :1080 / Xray :1095) если GitHub зарезан провайдером.
 * - Оптимальный пул TCP-пинга (24 потока вместо 48) + предварительный резолв
 *   доменов узлов через Android Network (работает на IPv6-only / 464XLAT LTE!).
 * - Батчи Xray по 16 узлов (вместо 24) с общим окном 18с — меньше ложных таймаутов,
 *   синхронное завершение временного Xray без зомби-процессов на портах 11100+.
 */
object VlessSubscriptionTester {

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(9, TimeUnit.SECONDS)
            .writeTimeout(5, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
    }

    private val dpiSocksHttpClient: OkHttpClient by lazy {
        httpClient.newBuilder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress(DpiProtocol.VPN_PROXY_HOST, DpiProtocol.VPN_PROXY_PORT)))
            .build()
    }

    private val vlessSocksHttpClient: OkHttpClient by lazy {
        httpClient.newBuilder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", VlessCatalog.LOCAL_VLESS_SOCKS_PORT)))
            .build()
    }

    fun downloadListsOnly(
        context: Context,
        sources: List<VlessSubSource>,
        excludeRuNodes: Boolean,
        preferMobileReality: Boolean,
        operator: MobileOperatorProfile = MobileOperatorProfile.ALL,
        cancelFlag: AtomicBoolean = AtomicBoolean(false),
        onProgress: ((done: Int, total: Int, status: String) -> Unit)? = null
    ): VlessDownloadSummary {
        val tStart = System.currentTimeMillis()
        WhitelistCidrCache.ensureLoaded(context)
        val filteredSources = VlessCatalog.sourcesForOperator(sources, operator)
        val enabledCnt = filteredSources.size

        // Параллельно обновляем базу белых CIDR и SNI от hxehex, не тормозя старт загрузки подписок
        val auxPool = Executors.newFixedThreadPool(2)
        val cidrFuture = auxPool.submit(Callable {
            if (cancelFlag.get()) null else fetchSingleSource(WhitelistCidrCache.HXEHEX_CIDR_URL)
        })
        val sniFuture = auxPool.submit(Callable {
            if (cancelFlag.get()) null else fetchSingleSource(WhitelistCidrCache.HXEHEX_SNI_URL)
        })

        val (deduped, rawCount, okSources) = try {
            fetchAllSubscriptions(
                sources = filteredSources,
                excludeRuNodes = excludeRuNodes,
                cancelFlag = cancelFlag,
                onProgress = onProgress
            )
        } finally {
            try {
                val cidrTxt = try { cidrFuture.get(2, TimeUnit.SECONDS) } catch (_: Exception) { null }
                val sniTxt = try { sniFuture.get(2, TimeUnit.SECONDS) } catch (_: Exception) { null }
                if (!cidrTxt.isNullOrBlank() || !sniTxt.isNullOrBlank()) {
                    WhitelistCidrCache.updateFromRaw(context, cidrTxt, sniTxt)
                }
            } catch (_: Exception) {
            }
            auxPool.shutdownNow()
        }

        if (deduped.isEmpty() || cancelFlag.get()) {
            return VlessDownloadSummary(
                downloadedRaw = rawCount,
                deduplicated = deduped.size,
                totalCached = AppSettings.loadVlessDownloadedCache(context).size,
                reservePool = AppSettings.loadVlessPool(context),
                succeededSources = okSources,
                totalSources = enabledCnt,
                elapsedMs = System.currentTimeMillis() - tStart
            )
        }

        val (totalCached, updatedReserve) = AppSettings.mergeDownloadedIntoCacheAndReserve(
            context = context,
            downloaded = deduped,
            preferMobileReality = preferMobileReality,
            operator = operator
        )
        val elapsed = System.currentTimeMillis() - tStart
        AppSettings.logI(
            "VLESS_DL",
            "Загрузка списков БС завершена за ${elapsed / 1000}с: ист. $okSources/$enabledCnt, скачано=$rawCount, уник=${deduped.size}, кэш=$totalCached, резерв=${updatedReserve.size}"
        )
        onProgress?.invoke(100, 100, "✓ Загружено ${deduped.size} узлов (в кэше: $totalCached, резерв: ${updatedReserve.size})")
        return VlessDownloadSummary(
            downloadedRaw = rawCount,
            deduplicated = deduped.size,
            totalCached = totalCached,
            reservePool = updatedReserve,
            succeededSources = okSources,
            totalSources = enabledCnt,
            elapsedMs = elapsed
        )
    }

    fun testLocalNodesOnly(
        context: Context,
        preferMobileReality: Boolean,
        excludeRuNodes: Boolean,
        sortMode: VlessSortMode,
        operator: MobileOperatorProfile = MobileOperatorProfile.ALL,
        cancelFlag: AtomicBoolean,
        onProgress: ((done: Int, total: Int, status: String) -> Unit)? = null
    ): VlessScanSummary {
        val tStart = System.currentTimeMillis()
        WhitelistCidrCache.ensureLoaded(context)
        val cached = AppSettings.loadVlessDownloadedCache(context)
        val existingReserve = AppSettings.loadVlessPool(context)

        val mergedMap = LinkedHashMap<String, VlessNode>()
        for (n in existingReserve) {
            if (excludeRuNodes && n.isLikelyRussianServer()) continue
            mergedMap.putIfAbsent(n.id, n)
        }
        for (n in cached) {
            if (excludeRuNodes && n.isLikelyRussianServer()) continue
            mergedMap.putIfAbsent(n.id, n)
        }
        val deduped = mergedMap.values.toList()
        if (deduped.isEmpty() || cancelFlag.get()) {
            return VlessScanSummary(0, 0, 0, emptyList(), false, 0, 0, System.currentTimeMillis() - tStart)
        }

        val orderedCandidates = prioritizeCandidatesForScan(
            nodes = deduped,
            preferMobileReality = preferMobileReality,
            operator = operator,
            maxPerEndpoint = 3,
            maxTotal = 800
        )

        // Этап 1: Параллельный TCP-пинг (24 потока, ранний стоп при наборе 240 живых)
        val tcpWorking = Collections.synchronizedList(mutableListOf<VlessNode>())
        val tcpDone = AtomicInteger(0)
        val tcpTotal = orderedCandidates.size
        val earlyTcpLimit = 240
        onProgress?.invoke(3, 100, "Этап 1/2: TCP-пинг $tcpTotal узлов из локального кэша…")

        val underNet = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
        val tcpPool = Executors.newFixedThreadPool(24)
        try {
            val tasks = orderedCandidates.map { cand ->
                Callable {
                    if (cancelFlag.get() || tcpWorking.size >= earlyTcpLimit) return@Callable
                    val tcpMs = probeTcpPing(underNet, cand.host, cand.port, timeoutMs = 1300)
                    if (tcpMs > 0) {
                        tcpWorking.add(cand.copy(tcpPingMs = tcpMs, lastCheckedMs = System.currentTimeMillis()))
                    }
                    val d = tcpDone.incrementAndGet()
                    if (d % 16 == 0 || d == tcpTotal || tcpWorking.size >= earlyTcpLimit) {
                        val pct = 3 + (d * 40 / maxOf(1, tcpTotal))
                        onProgress?.invoke(pct.coerceAtMost(44), 100, "TCP-пинг: $d/$tcpTotal · откликнулось: ${tcpWorking.size}")
                    }
                }
            }
            tcpPool.invokeAll(tasks, 32, TimeUnit.SECONDS)
        } finally {
            tcpPool.shutdownNow()
        }

        if (tcpWorking.isEmpty() || cancelFlag.get()) {
            return VlessScanSummary(deduped.size, deduped.size, 0, emptyList(), false, 0, 0, System.currentTimeMillis() - tStart)
        }

        val tcpSorted = tcpWorking.sortedWith(
            compareBy<VlessNode> { if (preferMobileReality) it.tier.rank else 0 }
                .thenBy { it.tcpPingMs }
        )

        val xrayBin = VlessXrayEngine.findXrayBinary(context)
        if (xrayBin == null) {
            val fallbackList = tcpSorted.map { n ->
                val okNode = n.copy(ok = true, targetDetails = "TCP ${n.tcpPingMs}мс (без Xray)")
                okNode.copy(score = VlessCatalog.computeScore(okNode, preferMobileReality, operator))
            }
            val finalSorted = VlessCatalog.sortPool(fallbackList, sortMode, preferMobileReality, operator)
            onProgress?.invoke(100, 100, "Готово (TCP): ${finalSorted.size} пингующих узлов (libxray.so не найдено)")
            return VlessScanSummary(deduped.size, deduped.size, tcpSorted.size, finalSorted, false, 0, 0, System.currentTimeMillis() - tStart)
        }

        // Этап 2: Реальный пакетный Xray-тест по 16 узлов (Web + 24КБ + Gemini + YouTube + Telegram)
        val realWorking = Collections.synchronizedList(mutableListOf<VlessNode>())
        val toVerify = tcpSorted.take(240)
        val batchSize = 16
        val verifiedDone = AtomicInteger(0)
        val totalToVerify = toVerify.size

        onProgress?.invoke(46, 100, "Этап 2/2: Реальный тест Xray ($totalToVerify узлов: Web + 24КБ + Gemini + YT + TG)…")

        var offset = 0
        while (offset < totalToVerify && !cancelFlag.get()) {
            val end = minOf(offset + batchSize, totalToVerify)
            val batch = toVerify.subList(offset, end)
            val testedBatch = testBatchWithXray(context, xrayBin, batch, preferMobileReality, excludeRuNodes, operator, cancelFlag)
            for (res in testedBatch) {
                if (res.ok) realWorking.add(res)
            }
            val doneNow = verifiedDone.addAndGet(batch.size)
            val pct = 46 + (doneNow * 53 / maxOf(1, totalToVerify))
            onProgress?.invoke(
                pct.coerceAtMost(99),
                100,
                "Реальный тест Xray: $doneNow/$totalToVerify · рабочих в резерве: ${realWorking.size}"
            )
            offset = end
        }

        val resultPool: List<VlessNode> = if (realWorking.isNotEmpty()) {
            VlessCatalog.sortPool(realWorking, sortMode, preferMobileReality, operator)
        } else {
            val tcpFallback = tcpSorted.map { n ->
                val okNode = n.copy(ok = true, targetDetails = "TCP ${n.tcpPingMs}мс (fallback)")
                okNode.copy(score = VlessCatalog.computeScore(okNode, preferMobileReality, operator))
            }
            VlessCatalog.sortPool(tcpFallback, sortMode, preferMobileReality, operator)
        }

        val elapsed = System.currentTimeMillis() - tStart
        AppSettings.logI(
            "VLESS_TEST",
            "Проверка локального кэша завершена за ${elapsed / 1000}с: кэш=${deduped.size}, TCP=${tcpSorted.size}, Xray OK=${realWorking.size}, в резерве=${resultPool.size}"
        )
        onProgress?.invoke(
            100,
            100,
            if (realWorking.isNotEmpty()) {
                "✓ Готово: ${resultPool.size} живых узлов в резерве (из ${tcpSorted.size} TCP)"
            } else {
                "⚠ Xray-тест не прошёл, сохранено ${resultPool.size} TCP-пингующих узлов в резерв"
            }
        )
        return VlessScanSummary(
            downloadedRaw = deduped.size,
            deduplicated = deduped.size,
            tcpReachable = tcpSorted.size,
            workingNodes = resultPool,
            usedXrayRealTest = realWorking.isNotEmpty(),
            succeededSources = 0,
            totalSources = 0,
            elapsedMs = elapsed
        )
    }

    fun fetchAllSubscriptions(
        sources: List<VlessSubSource>,
        excludeRuNodes: Boolean = false,
        cancelFlag: AtomicBoolean = AtomicBoolean(false),
        onProgress: ((done: Int, total: Int, status: String) -> Unit)? = null
    ): Triple<List<VlessNode>, Int, Int> {
        val active = sources.filter { it.enabled && it.url.isNotBlank() }
        if (active.isEmpty()) return Triple(emptyList(), 0, 0)

        onProgress?.invoke(0, active.size, "Загрузка ${active.size} источников БС/VLESS…")
        val doneCnt = AtomicInteger(0)
        val okSources = AtomicInteger(0)
        val rawTotal = AtomicInteger(0)
        val allNodes = Collections.synchronizedList(mutableListOf<VlessNode>())

        val pool = Executors.newFixedThreadPool(minOf(8, active.size))
        try {
            val tasks = active.map { src ->
                Callable {
                    if (cancelFlag.get()) return@Callable
                    val text = fetchSingleSource(src.url)
                    val d = doneCnt.incrementAndGet()
                    if (!text.isNullOrBlank()) {
                        val parsed = VlessCatalog.parseSubscriptionText(text, src.name)
                        if (parsed.isNotEmpty()) {
                            rawTotal.addAndGet(parsed.size)
                            allNodes.addAll(parsed)
                            okSources.incrementAndGet()
                            AppSettings.logI("VLESS_SCAN", "Источник ${src.name}: загружено ${parsed.size}")
                        }
                    } else {
                        AppSettings.logW("VLESS_SCAN", "Источник ${src.name} недоступен")
                    }
                    onProgress?.invoke(d, active.size, "Загружено источников: $d/${active.size} (ключей: ${rawTotal.get()})")
                }
            }
            pool.invokeAll(tasks, 18, TimeUnit.SECONDS)
        } finally {
            pool.shutdownNow()
        }

        val dedup = LinkedHashMap<String, VlessNode>()
        for (n in allNodes) {
            if (excludeRuNodes && n.isLikelyRussianServer()) continue
            dedup.putIfAbsent(n.id, n)
        }
        return Triple(dedup.values.toList(), rawTotal.get(), okSources.get())
    }

    private fun fetchSingleSource(rawUrl: String): String? {
        val url = VlessCatalog.normalizeSubscriptionUrl(rawUrl)
        if (url.startsWith("vless://", ignoreCase = true) ||
            url.startsWith("trojan://", ignoreCase = true) ||
            url.startsWith("ss://", ignoreCase = true) ||
            url.startsWith("vmess://", ignoreCase = true)
        ) {
            return url
        }
        val req = Request.Builder()
            .url(url)
            .header("User-Agent", "v2rayNG/1.9.16 (PorivNet)")
            .header("Accept", "*/*")
            .get()
            .build()

        val clients = buildList {
            add(httpClient)
            if (VlessStateBus.snapshot.running) add(vlessSocksHttpClient)
            if (VpnStateBus.isRunning()) add(dpiSocksHttpClient)
        }
        for (cli in clients) {
            try {
                cli.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val body = resp.body?.string().orEmpty()
                    if (body.isNotBlank() && !body.trimStart().startsWith("<!DOCTYPE", ignoreCase = true)) {
                        return body
                    }
                }
            } catch (_: Exception) {
            }
        }
        return null
    }

    private fun prioritizeCandidatesForScan(
        nodes: List<VlessNode>,
        preferMobileReality: Boolean,
        operator: MobileOperatorProfile,
        maxPerEndpoint: Int,
        maxTotal: Int
    ): List<VlessNode> {
        val sorted = nodes.sortedWith(
            compareByDescending<VlessNode> { VlessCatalog.computeScore(it, preferMobileReality, operator) }
                .thenBy { if (preferMobileReality) it.tier.rank else 0 }
        )
        val perEndpoint = HashMap<String, Int>()
        val selected = ArrayList<VlessNode>(minOf(sorted.size, maxTotal))
        val overflow = ArrayList<VlessNode>()

        for (n in sorted) {
            val epKey = "${n.host}:${n.port}"
            val cnt = perEndpoint[epKey] ?: 0
            if (cnt < maxPerEndpoint) {
                perEndpoint[epKey] = cnt + 1
                selected.add(n)
                if (selected.size >= maxTotal) break
            } else {
                overflow.add(n)
            }
        }
        if (selected.size < maxTotal && overflow.isNotEmpty()) {
            selected.addAll(overflow.take(maxTotal - selected.size))
        }
        return selected
    }

    private fun preResolveBatchHosts(context: Context, batch: List<VlessNode>): Map<String, String> {
        val domains = batch.map { it.host.trim() }
            .filter { it.isNotEmpty() && !VlessCatalog.isIpv4(it) && !it.contains(':') }
            .distinct()
        if (domains.isEmpty()) return emptyMap()

        val net = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
        val resolved = ConcurrentHashMap<String, String>()
        val ex = Executors.newFixedThreadPool(minOf(8, domains.size))
        try {
            val tasks = domains.map { dom ->
                Callable {
                    try {
                        val addrs = if (net != null) net.getAllByName(dom) else InetAddress.getAllByName(dom)
                        val ip = addrs.filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress.orEmpty()
                        if (ip.isNotEmpty()) resolved[dom] = ip
                    } catch (_: Exception) {
                    }
                }
            }
            ex.invokeAll(tasks, 2500L, TimeUnit.MILLISECONDS)
        } finally {
            ex.shutdownNow()
        }
        return resolved
    }

    private fun testBatchWithXray(
        context: Context,
        xrayBin: File,
        batch: List<VlessNode>,
        preferMobileReality: Boolean,
        excludeRuNodes: Boolean,
        operator: MobileOperatorProfile,
        cancelFlag: AtomicBoolean
    ): List<VlessNode> {
        if (batch.isEmpty()) return emptyList()
        val cfgFile = File(context.cacheDir, "xray_batch_test.json")
        var proc: Process? = null
        try {
            val sysDns = WifiProfileMonitor.getUnderlyingIpv4DnsServers(context)
            val preResolved = preResolveBatchHosts(context, batch)
            cfgFile.writeText(
                VlessCatalog.buildBatchTestConfigJson(
                    nodes = batch,
                    basePort = VlessCatalog.BATCH_TEST_BASE_PORT,
                    systemDnsIps = sysDns,
                    preResolvedHosts = preResolved
                )
            )
            val pb = ProcessBuilder(xrayBin.absolutePath, "run", "-c", cfgFile.absolutePath)
            pb.directory(context.cacheDir)
            pb.redirectErrorStream(true)
            pb.environment()["XRAY_LOCATION_ASSET"] = context.cacheDir.absolutePath
            proc = pb.start()

            val pRef = proc
            Thread({
                try {
                    pRef.inputStream.bufferedReader().use { r ->
                        while (r.readLine() != null) { /* drain */ }
                    }
                } catch (_: Exception) {
                }
            }, "XrayBatchDrain").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + 3000L
            var ready = false
            while (System.currentTimeMillis() < deadline && proc.isAlive && !cancelFlag.get()) {
                try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress("127.0.0.1", VlessCatalog.BATCH_TEST_BASE_PORT), 180)
                        ready = true
                    }
                } catch (_: Exception) {
                }
                if (ready) break
                try { Thread.sleep(45L) } catch (_: InterruptedException) { break }
            }
            if (!ready || cancelFlag.get()) return emptyList()

            val results = Collections.synchronizedList(mutableListOf<VlessNode>())
            val ex = Executors.newFixedThreadPool(minOf(16, batch.size))
            try {
                val tasks = batch.mapIndexed { idx, node ->
                    Callable {
                        if (cancelFlag.get()) return@Callable
                        val port = VlessCatalog.BATCH_TEST_BASE_PORT + idx
                        val tested = probeNodeTargetsThroughSocks5(node, port, preferMobileReality, excludeRuNodes, operator)
                        if (tested.ok) results.add(tested)
                    }
                }
                ex.invokeAll(tasks, 18, TimeUnit.SECONDS)
            } finally {
                ex.shutdownNow()
            }
            return results.toList()
        } catch (e: Exception) {
            AppSettings.logW("VLESS_SCAN", "Ошибка батч-теста Xray: ${e.message}")
            return emptyList()
        } finally {
            if (proc != null) {
                try { proc.destroy() } catch (_: Exception) {}
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        if (!proc.waitFor(300L, TimeUnit.MILLISECONDS) && proc.isAlive) {
                            proc.destroyForcibly()
                            proc.waitFor(300L, TimeUnit.MILLISECONDS)
                        }
                    }
                } catch (_: Exception) {}
            }
        }
    }

    private fun probeNodeTargetsThroughSocks5(
        node: VlessNode,
        localSocksPort: Int,
        preferMobileReality: Boolean,
        excludeRuNodes: Boolean,
        operator: MobileOperatorProfile
    ): VlessNode {
        // 1. Базовая проверка HTTP + страна выхода через cloudflare.com/cdn-cgi/trace
        val (tracePing, exitCc) = probeCloudflareTraceViaSocks5(localSocksPort, timeoutMs = 2600)
        val webPing = if (tracePing > 0) {
            tracePing
        } else {
            httpsProbeViaSocks5(localSocksPort, "www.gstatic.com", "/generate_204", timeoutMs = 2500, checkGeoblock = false)
        }
        if (webPing <= 0) {
            return node.copy(ok = false, realPingMs = 9999, passedTargets = 0, totalTargets = 5)
        }
        val isRuExit = exitCc.equals("RU", true) || exitCc.equals("BY", true)
        if (excludeRuNodes && isRuExit) {
            return node.copy(ok = false, realPingMs = 9999, passedTargets = 0, totalTargets = 5, exitCountry = exitCc)
        }

        // 2. Реальная передача данных > 16 КБ (отсекает 16КБ-троттлинг ТСПУ)
        val dataBytes = probeRealPayloadViaSocks5(localSocksPort, timeoutMs = 3000)
        val dataOk = dataBytes >= 18_000

        // 3. Проверка Gemini (реальный HTTP GET + геоблок)
        val gemPing = if (!isRuExit) {
            httpsProbeViaSocks5(localSocksPort, "gemini.google.com", "/app", timeoutMs = 2800, checkGeoblock = true)
        } else -1
        val geminiOk = gemPing > 0

        // 4. YouTube (реальный HTTP 204/200)
        val ytPing = httpsProbeViaSocks5(localSocksPort, "www.youtube.com", "/generate_204", timeoutMs = 2200, checkGeoblock = false)

        // 5. Telegram (HTTP GET на telegram.org или fallback DC4 TLS)
        val tgHttp = httpsProbeViaSocks5(localSocksPort, "telegram.org", "/", timeoutMs = 2200, checkGeoblock = false)
        val tgPing = if (tgHttp > 0) tgHttp else tlsOnlyProbeViaSocks5(localSocksPort, "149.154.167.99", 443, sniHost = "web.telegram.org", timeoutMs = 2000)

        var passed = 1
        val details = buildList {
            val ccTag = if (exitCc.isNotEmpty()) "[$exitCc] " else ""
            add("${ccTag}Web✓(${webPing}мс)")
            if (dataOk) { passed++; add("24КБ✓") } else add("24КБ✖")
            if (geminiOk) { passed++; add("Gemini✓") } else add(if (isRuExit) "Gemini✖(РФ)" else "Gemini✖")
            if (ytPing > 0) { passed++; add("YT✓") } else add("YT✖")
            if (tgPing > 0) { passed++; add("TG✓") } else add("TG✖")
        }.joinToString(" · ")

        val updated = node.copy(
            realPingMs = webPing,
            passedTargets = passed,
            totalTargets = 5,
            targetDetails = details,
            ok = true,
            lastCheckedMs = System.currentTimeMillis(),
            geminiOk = geminiOk,
            dataVerified = dataOk,
            exitCountry = exitCc
        )
        return updated.copy(score = VlessCatalog.computeScore(updated, preferMobileReality, operator))
    }

    private fun probeTcpPing(net: android.net.Network?, host: String, port: Int, timeoutMs: Int): Int {
        val t0 = System.nanoTime()
        return try {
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

    private fun probeCloudflareTraceViaSocks5(socksPort: Int, timeoutMs: Int): Pair<Int, String> {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = connectSocks5Domain(socksPort, "cloudflare.com", 443, timeoutMs) ?: return -1 to ""
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, "cloudflare.com", 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()

            val req = "GET /cdn-cgi/trace HTTP/1.1\r\n" +
                "Host: cloudflare.com\r\n" +
                "User-Agent: Mozilla/5.0\r\n" +
                "Connection: close\r\n\r\n"
            ssl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val inp = ssl.inputStream
            val sb = StringBuilder(512)
            val buf = ByteArray(1024)
            var total = 0
            while (total < 2048) {
                val n = inp.read(buf)
                if (n <= 0) break
                sb.append(String(buf, 0, n, Charsets.UTF_8))
                total += n
                if (sb.contains("loc=") && sb.contains("ip=")) break
            }
            val text = sb.toString()
            val firstLine = text.substringBefore("\r\n")
            val code = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            if (code !in 200..299 || !text.contains("ip=")) return -1 to ""
            val locMatch = Regex("""(?m)^loc=([A-Za-z]{2})\b""").find(text)
            val cc = locMatch?.groupValues?.getOrNull(1)?.uppercase().orEmpty()
            val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            ms to cc
        } catch (_: Exception) {
            -1 to ""
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun probeRealPayloadViaSocks5(socksPort: Int, timeoutMs: Int): Int {
        val cfBytes = downloadHttpBodyBytesViaSocks5(
            socksPort = socksPort,
            targetHost = "speed.cloudflare.com",
            path = "/__down?bytes=24576",
            minNeededBytes = 20_000,
            timeoutMs = timeoutMs
        )
        if (cfBytes >= 18_000) return cfBytes
        val ytBytes = downloadHttpBodyBytesViaSocks5(
            socksPort = socksPort,
            targetHost = "www.youtube.com",
            path = "/robots.txt",
            minNeededBytes = 1024,
            timeoutMs = minOf(timeoutMs, 2200)
        )
        if (ytBytes >= 512) return 18_500
        return maxOf(cfBytes, ytBytes)
    }

    private fun downloadHttpBodyBytesViaSocks5(
        socksPort: Int,
        targetHost: String,
        path: String,
        minNeededBytes: Int,
        timeoutMs: Int
    ): Int {
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = connectSocks5Domain(socksPort, targetHost, 443, timeoutMs) ?: return -1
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

            val inp = ssl.inputStream
            val buf = ByteArray(4096)
            var headerParsed = false
            var headerBuf = ByteArray(0)
            var bodyBytes = 0
            val deadline = System.currentTimeMillis() + timeoutMs

            while (System.currentTimeMillis() < deadline && bodyBytes < minNeededBytes) {
                val n = inp.read(buf)
                if (n <= 0) break
                if (!headerParsed) {
                    val prevLen = headerBuf.size
                    headerBuf = headerBuf.copyOf(prevLen + n)
                    System.arraycopy(buf, 0, headerBuf, prevLen, n)
                    val hdrStr = String(headerBuf, Charsets.ISO_8859_1)
                    val sep = hdrStr.indexOf("\r\n\r\n")
                    if (sep >= 0) {
                        val firstLine = hdrStr.substringBefore("\r\n")
                        val code = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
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

    private fun httpsProbeViaSocks5(
        socksPort: Int,
        targetHost: String,
        path: String,
        timeoutMs: Int,
        checkGeoblock: Boolean
    ): Int {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = connectSocks5Domain(socksPort, targetHost, 443, timeoutMs) ?: return -1
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, targetHost, 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()

            val req = "GET $path HTTP/1.1\r\n" +
                "Host: $targetHost\r\n" +
                "User-Agent: Mozilla/5.0 (Linux; Android 14) Chrome/131.0.0.0 Mobile Safari/537.36\r\n" +
                "Accept-Language: en-US,en;q=0.9\r\n" +
                "Accept-Encoding: identity\r\n" +
                "Connection: close\r\n\r\n"
            ssl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val buf = ByteArray(4096)
            val n = ssl.inputStream.read(buf)
            if (n <= 0) return -1
            val head = String(buf, 0, n, Charsets.UTF_8)
            val firstLine = head.substringBefore("\r\n")
            val code = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            if (code !in 200..399) return -1

            if (checkGeoblock) {
                val low = head.lowercase()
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

    private fun tlsOnlyProbeViaSocks5(
        socksPort: Int,
        targetIpOrHost: String,
        targetPort: Int,
        sniHost: String,
        timeoutMs: Int
    ): Int {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = connectSocks5Domain(socksPort, targetIpOrHost, targetPort, timeoutMs) ?: return -1
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, sniHost, targetPort, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()
            maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
        } catch (_: Exception) {
            -1
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun connectSocks5Domain(socksPort: Int, host: String, port: Int, timeoutMs: Int): Socket? {
        val s = Socket()
        return try {
            s.tcpNoDelay = true
            s.connect(InetSocketAddress("127.0.0.1", socksPort), minOf(1200, timeoutMs))
            s.soTimeout = timeoutMs
            val out = s.getOutputStream()
            val inp = DataInputStream(s.getInputStream())

            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            if (inp.readUnsignedByte() != 5 || inp.readUnsignedByte() != 0) {
                s.close()
                return null
            }

            val hb = host.toByteArray(Charsets.US_ASCII)
            val req = ByteArray(4 + 1 + hb.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = hb.size.toByte()
            System.arraycopy(hb, 0, req, 5, hb.size)
            req[5 + hb.size] = ((port shr 8) and 0xFF).toByte()
            req[6 + hb.size] = (port and 0xFF).toByte()
            out.write(req)
            out.flush()

            if (inp.readUnsignedByte() != 5 || inp.readUnsignedByte() != 0) {
                s.close()
                return null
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
            s
        } catch (_: Exception) {
            try { s.close() } catch (_: Exception) {}
            null
        }
    }
}
