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
import java.io.EOFException
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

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

    internal data class TlsSniProbeResult(
        val tcpMs: Int,
        val tlsOk: Boolean,
        val tlsMs: Int,
        val autoPinnedSha256: String = ""
    )

    private val trustAllSslFactory: SSLSocketFactory by lazy {
        val tm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        SSLContext.getInstance("TLS").apply {
            init(null, tm, SecureRandom())
        }.socketFactory
    }

    private val systemTrustManager: X509TrustManager? by lazy {
        try {
            TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        } catch (_: Exception) {
            null
        }
    }

    internal fun probeTlsSniForNode(
        net: android.net.Network?,
        node: VlessNode,
        connectTimeoutMs: Int = 1100,
        tlsTimeoutMs: Int = 1500
    ): TlsSniProbeResult {
        val t0 = System.nanoTime()
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        var tcpMs = -1
        return try {
            val addr = if (net != null && !VlessCatalog.isIpv4(node.host) && !node.host.contains(':')) {
                net.getAllByName(node.host).firstOrNull { it is Inet4Address } ?: InetAddress.getByName(node.host)
            } else {
                InetAddress.getByName(node.host)
            }
            val rs: Socket = if (net != null) {
                net.socketFactory.createSocket() ?: Socket()
            } else {
                Socket()
            }
            rawSock = rs
            rs.connect(InetSocketAddress(addr, node.port), connectTimeoutMs)
            tcpMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())

            if (node.security != "reality" && node.security != "tls") {
                return TlsSniProbeResult(tcpMs, true, tcpMs)
            }

            val sni = node.sni.ifBlank { node.hostHeader.ifBlank { node.host } }
            val ss = (trustAllSslFactory.createSocket(rs, sni, node.port, true) as? SSLSocket)
                ?: return TlsSniProbeResult(tcpMs, false, -1)
            sslSock = ss
            ss.soTimeout = tlsTimeoutMs
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N &&
                sni.contains('.') && !VlessCatalog.isIpv4(sni) && !sni.contains(':')
            ) {
                runCatching {
                    val params = ss.sslParameters
                    params.serverNames = listOf(SNIHostName(sni))
                    ss.sslParameters = params
                }
            }
            ss.startHandshake()
            val tlsMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            var autoPin = ""
            if (node.security == "tls" && node.pinnedCertSha256.isBlank()) {
                val chain = runCatching {
                    ss.session?.peerCertificates?.filterIsInstance<X509Certificate>()?.toTypedArray()
                }.getOrNull()
                if (!chain.isNullOrEmpty()) {
                    val systemValid = try {
                        val tm = systemTrustManager
                        if (tm != null) {
                            tm.checkServerTrusted(chain, "RSA")
                            HttpsURLConnection.getDefaultHostnameVerifier().verify(sni, ss.session)
                        } else false
                    } catch (_: Exception) {
                        false
                    }
                    if (!systemValid) {
                        autoPin = runCatching {
                            val digest = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
                            digest.joinToString("") { "%02x".format(it) }
                        }.getOrDefault("")
                    }
                }
            }
            TlsSniProbeResult(tcpMs, true, tlsMs, autoPin)
        } catch (e: SSLException) {
            val msg = (e.message ?: "").lowercase()
            if (tcpMs > 0 && msg.contains("alert")) {
                TlsSniProbeResult(tcpMs, true, maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt()))
            } else {
                TlsSniProbeResult(tcpMs, false, -1)
            }
        } catch (_: Exception) {
            TlsSniProbeResult(tcpMs, false, -1)
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { rawSock?.close() } catch (_: Exception) {}
        }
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
                totalCached = AppSettings.getVlessDownloadedCacheCount(context),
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

        val scoringOp = MobileOperatorProfile.resolveScoringProfile(context, operator.code)
        val curTransport = WifiProfileMonitor.queryCurrentNetwork(context).transportKey()
        val isMobileStrict = curTransport == "MOBILE" && scoringOp.preferRussianCidr
        val mergedMap = LinkedHashMap<String, VlessNode>()
        for (n in existingReserve) {
            if (!VlessCatalog.isValidForXray26(n)) continue
            if (excludeRuNodes && n.isRussianExitCountry()) continue
            mergedMap.putIfAbsent(n.id, n)
        }
        for (n in cached) {
            if (!VlessCatalog.isValidForXray26(n)) continue
            if (excludeRuNodes && n.isRussianExitCountry()) continue
            mergedMap.putIfAbsent(n.id, n)
        }
        val deduped = mergedMap.values.toList()
        if (deduped.isEmpty() || cancelFlag.get()) {
            return VlessScanSummary(0, 0, 0, emptyList(), false, 0, 0, System.currentTimeMillis() - tStart)
        }

        val priorityNodes = ArrayList<VlessNode>()
        val genericNodes = ArrayList<VlessNode>()
        for (n in deduped) {
            if (isWhitelistPriorityNode(n, scoringOp, isMobileStrict)) {
                priorityNodes.add(n)
            } else {
                genericNodes.add(n)
            }
        }
        val tierACandidates = prioritizeCandidatesForScan(
            nodes = priorityNodes,
            preferMobileReality = preferMobileReality,
            operator = scoringOp,
            maxPerEndpoint = 1,
            maxTotal = 900,
            isMobileStrict = isMobileStrict
        )
        val tierBCandidates = prioritizeCandidatesForScan(
            nodes = genericNodes,
            preferMobileReality = preferMobileReality,
            operator = scoringOp,
            maxPerEndpoint = 1,
            maxTotal = 400,
            isMobileStrict = isMobileStrict
        )

        // Этап 1: Двухволновой SNI-осведомлённый TLS ClientHello пре-фильтр (сразу отсеивает чёрные дыры ТСПУ и авто-захватывает SHA-256 сертификатов)
        val tlsWorking = Collections.synchronizedList(mutableListOf<VlessNode>())
        val tcpFallbackOnly = Collections.synchronizedList(mutableListOf<VlessNode>())
        val tcpReachableCount = AtomicInteger(0)
        val tlsAutoPinnedCount = AtomicInteger(0)
        val tcpDone = AtomicInteger(0)
        val tcpTotal = tierACandidates.size + tierBCandidates.size
        val wave1Target = 96
        val earlyTlsLimit = 120
        onProgress?.invoke(3, 100, "Этап 1/2: TLS-фильтр БС (${tierACandidates.size} из $tcpTotal)…")

        val underNet = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
        fun runTlsWave(wave: List<VlessNode>, limit: Int, timeoutSec: Long, label: String) {
            if (wave.isEmpty() || cancelFlag.get() || tlsWorking.size >= limit) return
            val pool = Executors.newFixedThreadPool(32)
            try {
                val tasks = wave.map { cand ->
                    Callable {
                        if (cancelFlag.get() || tlsWorking.size >= limit) return@Callable
                        val probe = probeTlsSniForNode(underNet, cand, connectTimeoutMs = 1100, tlsTimeoutMs = 1500)
                        if (probe.tcpMs > 0) {
                            tcpReachableCount.incrementAndGet()
                            if (probe.tlsOk) {
                                val nextPin = if (probe.autoPinnedSha256.isNotEmpty()) {
                                    tlsAutoPinnedCount.incrementAndGet()
                                    probe.autoPinnedSha256
                                } else cand.pinnedCertSha256
                                tlsWorking.add(
                                    cand.copy(
                                        tcpPingMs = probe.tlsMs,
                                        lastCheckedMs = System.currentTimeMillis(),
                                        pinnedCertSha256 = nextPin
                                    )
                                )
                            } else if (tcpFallbackOnly.size < 24) {
                                tcpFallbackOnly.add(
                                    cand.copy(tcpPingMs = probe.tcpMs, lastCheckedMs = System.currentTimeMillis())
                                )
                            }
                        }
                        val d = tcpDone.incrementAndGet()
                        if (d % 16 == 0 || d == tcpTotal || tlsWorking.size >= limit) {
                            val pct = 3 + (d * 40 / maxOf(1, tcpTotal))
                            onProgress?.invoke(
                                pct.coerceAtMost(44),
                                100,
                                "$label: $d/$tcpTotal · пробило TLS: ${tlsWorking.size} (TCP: ${tcpReachableCount.get()})"
                            )
                        }
                    }
                }
                pool.invokeAll(tasks, timeoutSec, TimeUnit.SECONDS)
            } finally {
                pool.shutdownNow()
            }
        }

        runTlsWave(tierACandidates, wave1Target, 32L, "TLS-фильтр БС-ядра")
        if (tlsWorking.size < earlyTlsLimit && !cancelFlag.get()) {
            runTlsWave(tierBCandidates, earlyTlsLimit, 16L, "TLS-фильтр резерва")
        }

        val stage1Winners = if (tlsWorking.isNotEmpty()) tlsWorking else tcpFallbackOnly.take(24)
        if (stage1Winners.isEmpty() || cancelFlag.get()) {
            return VlessScanSummary(deduped.size, deduped.size, tcpReachableCount.get(), emptyList(), false, 0, 0, System.currentTimeMillis() - tStart)
        }

        val tcpSorted = stage1Winners.sortedWith(
            compareByDescending<VlessNode> {
                val sni = it.sni.ifBlank { it.hostHeader }
                WhitelistCidrCache.isWhitelistedIp(it.host) &&
                    (MobileOperatorProfile.matchesOperatorSni(sni, scoringOp) || WhitelistCidrCache.isWhitelistedSni(sni))
            }
                .thenByDescending { WhitelistCidrCache.isWhitelistedIp(it.host) }
                .thenByDescending { it.isCuratedWhitelistSource() }
                .thenByDescending {
                    val sni = it.sni.ifBlank { it.hostHeader }
                    MobileOperatorProfile.matchesOperatorSni(sni, scoringOp) || WhitelistCidrCache.isWhitelistedSni(sni)
                }
                .thenBy { if (preferMobileReality) it.tier.rank else 0 }
                .thenBy { it.network == "grpc" }
                .thenBy { it.security == "reality" && it.shortId.isEmpty() }
                .thenBy { it.tcpPingMs }
        )

        val xrayBin = VlessXrayEngine.findXrayBinary(context)
        if (xrayBin == null) {
            onProgress?.invoke(100, 100, "✖ libxray.so не найдено в APK — реальный Xray-тест невозможен")
            return VlessScanSummary(deduped.size, deduped.size, tcpSorted.size, emptyList(), false, 0, 0, System.currentTimeMillis() - tStart)
        }

        // Этап 2: Жёсткий реальный батч-тест Xray по 12 узлов (TLS/Reality + cloudflare trace + payload >=16КБ)
        val realWorking = Collections.synchronizedList(mutableListOf<VlessNode>())
        val excludedRuExit = AtomicInteger(0)
        val failedPayload16k = AtomicInteger(0)
        val xrayBatchErr = AtomicInteger(0)
        val failSocks = AtomicInteger(0)
        val failTlsReset = AtomicInteger(0)
        val failTlsTimeout = AtomicInteger(0)
        val failHttp = AtomicInteger(0)
        val runtimeLogBudget = AtomicInteger(5)
        // Гарантируем квоту для XHTTP/WS/HTTPUpgrade и VLESS Encryption (на БС Yota/МегаФон 2026 голый RAW+Reality часто режется ТСПУ)
        val xhttpAndAlt = tcpSorted.filter {
            it.network == "xhttp" || it.network == "splithttp" || it.network == "ws" || it.network == "httpupgrade" ||
                VlessCatalog.isVlessEncryptionValue(it.encryption)
        }
        val rawRealityAndOther = tcpSorted.filterNot {
            it.network == "xhttp" || it.network == "splithttp" || it.network == "ws" || it.network == "httpupgrade" ||
                VlessCatalog.isVlessEncryptionValue(it.encryption)
        }
        val toVerify = buildList(120) {
            var iA = 0
            var iB = 0
            while (size < 120 && (iA < xhttpAndAlt.size || iB < rawRealityAndOther.size)) {
                if (iA < xhttpAndAlt.size) add(xhttpAndAlt[iA++])
                if (size < 120 && iB < rawRealityAndOther.size) add(rawRealityAndOther[iB++])
            }
        }
        val batchSize = 12
        val verifiedDone = AtomicInteger(0)
        val totalToVerify = toVerify.size

        onProgress?.invoke(46, 100, "Этап 2/2: Реальный тест Xray ($totalToVerify узлов: Reality/TLS + trace + >16КБ + AI/YT/TG)…")

        var offset = 0
        while (offset < totalToVerify && !cancelFlag.get()) {
            val end = minOf(offset + batchSize, totalToVerify)
            val batch = toVerify.subList(offset, end)
            val testedBatch = testBatchWithXray(
                context = context,
                xrayBin = xrayBin,
                batch = batch,
                preferMobileReality = preferMobileReality,
                excludeRuNodes = excludeRuNodes,
                operator = scoringOp,
                cancelFlag = cancelFlag,
                excludedRuCounter = excludedRuExit,
                failedPayloadCounter = failedPayload16k,
                batchErrCounter = xrayBatchErr,
                failSocksCounter = failSocks,
                failTlsResetCounter = failTlsReset,
                failTlsTimeoutCounter = failTlsTimeout,
                failHttpCounter = failHttp,
                verifiedTransport = curTransport,
                runtimeLogBudget = runtimeLogBudget
            )
            for (res in testedBatch) {
                if (res.isRealVerified() && res.hasRealData()) realWorking.add(res)
            }
            val doneNow = verifiedDone.addAndGet(batch.size)
            val pct = 46 + (doneNow * 53 / maxOf(1, totalToVerify))
            onProgress?.invoke(
                pct.coerceAtMost(99),
                100,
                "Реальный тест Xray: $doneNow/$totalToVerify · живых: ${realWorking.size} (16КБ✖: ${failedPayload16k.get()}, RU✖: ${excludedRuExit.get()})"
            )
            offset = end
        }

        val resultPool: List<VlessNode> = if (realWorking.isNotEmpty()) {
            VlessCatalog.sortPool(realWorking, sortMode, preferMobileReality, scoringOp)
        } else {
            emptyList()
        }

        val elapsed = System.currentTimeMillis() - tStart
        AppSettings.logI(
            "VLESS_TEST",
            "Проверка локального кэша завершена за ${elapsed / 1000}с: op=${scoringOp.code}, кэш=${deduped.size}, tierA=${tierACandidates.size}, tierB=${tierBCandidates.size}, TCP=${tcpReachableCount.get()}, TLS_OK=${tlsWorking.size}, autoPin=${tlsAutoPinnedCount.get()}, Xray OK=${realWorking.size}, 16КБ✖=${failedPayload16k.get()}, RU✖=${excludedRuExit.get()}, batchErr=${xrayBatchErr.get()}, fail(socks=${failSocks.get()}, tlsRst=${failTlsReset.get()}, tlsTmo=${failTlsTimeout.get()}, http=${failHttp.get()}), в резерве=${resultPool.size}"
        )
        onProgress?.invoke(
            100,
            100,
            if (realWorking.isNotEmpty()) {
                "✓ Готово: ${resultPool.size} живых (>16КБ✓) · TLS: ${tlsWorking.size} (autoPin: ${tlsAutoPinnedCount.get()})"
            } else {
                "✖ Xray-тест: 0 живых (TCP: ${tcpReachableCount.get()}, TLS: ${tlsWorking.size}, autoPin: ${tlsAutoPinnedCount.get()})"
            }
        )
        return VlessScanSummary(
            downloadedRaw = deduped.size,
            deduplicated = deduped.size,
            tcpReachable = tlsWorking.size.takeIf { it > 0 } ?: tcpReachableCount.get(),
            workingNodes = resultPool,
            usedXrayRealTest = true,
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
            // Каскадные РФ-мосты (вход в белых облаках/подсетях РФ, выход за рубежом) не отсекаем при скачивании:
            // excludeRuNodes проверяется строго по реальной стране выхода (cloudflare/trace) во время Xray-теста.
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
        val isYandexTranslateMirror = url.contains("translate.yandex.", ignoreCase = true)
        for (cli in clients) {
            try {
                cli.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val body = resp.body?.string().orEmpty()
                    if (body.isBlank()) return@use
                    val trimmed = body.trimStart()
                    if (trimmed.startsWith("<!DOCTYPE", ignoreCase = true) || trimmed.startsWith("<html", ignoreCase = true)) {
                        if (isYandexTranslateMirror) {
                            val extracted = body
                                .replace("&amp;", "&")
                                .replace("&lt;", "<")
                                .replace("&gt;", ">")
                                .replace("&#39;", "'")
                                .replace("&quot;", "\"")
                                .replace(Regex("<[^>]+>"), "\n")
                                .lineSequence()
                                .map { it.trim() }
                                .filter {
                                    it.startsWith("vless://", ignoreCase = true) ||
                                        it.startsWith("trojan://", ignoreCase = true) ||
                                        it.startsWith("ss://", ignoreCase = true) ||
                                        it.startsWith("vmess://", ignoreCase = true)
                                }
                                .joinToString("\n")
                            if (extracted.isNotBlank()) return extracted
                        }
                        return@use
                    }
                    return body
                }
            } catch (_: Exception) {
            }
        }
        return null
    }

    private fun isWhitelistPriorityNode(
        node: VlessNode,
        operator: MobileOperatorProfile,
        isMobileStrict: Boolean = false
    ): Boolean {
        val effSni = node.sni.ifBlank { node.hostHeader }
        val verifiedMatch = if (isMobileStrict) node.isVerifiedForMobile() else node.isRealVerified()
        return verifiedMatch ||
            node.isCuratedWhitelistSource() ||
            WhitelistCidrCache.isWhitelistedIp(node.host) ||
            MobileOperatorProfile.matchesOperatorSni(effSni, operator) ||
            WhitelistCidrCache.isWhitelistedSni(effSni)
    }

    private fun prioritizeCandidatesForScan(
        nodes: List<VlessNode>,
        preferMobileReality: Boolean,
        operator: MobileOperatorProfile,
        maxPerEndpoint: Int,
        maxTotal: Int,
        isMobileStrict: Boolean = false
    ): List<VlessNode> {
        val sorted = nodes.sortedWith(
            compareByDescending<VlessNode> { if (isMobileStrict) it.isVerifiedForMobile() else it.isRealVerified() }
                .thenByDescending {
                    val sni = it.sni.ifBlank { it.hostHeader }
                    WhitelistCidrCache.isWhitelistedIp(it.host) &&
                        (MobileOperatorProfile.matchesOperatorSni(sni, operator) || WhitelistCidrCache.isWhitelistedSni(sni))
                }
                .thenByDescending { WhitelistCidrCache.isWhitelistedIp(it.host) }
                .thenByDescending { it.isCuratedWhitelistSource() }
                .thenByDescending {
                    val sni = it.sni.ifBlank { it.hostHeader }
                    MobileOperatorProfile.matchesOperatorSni(sni, operator) || WhitelistCidrCache.isWhitelistedSni(sni)
                }
                .thenByDescending { it.isRealVerified() }
                .thenByDescending { VlessCatalog.computeScore(it, preferMobileReality, operator) }
                .thenBy { if (preferMobileReality) it.tier.rank else 0 }
        )
        val perEndpoint = HashMap<String, Int>()
        val selected = ArrayList<VlessNode>(minOf(sorted.size, maxTotal))
        val overflow = ArrayList<VlessNode>()

        for (n in sorted) {
            val epKey = "${n.host}:${n.port}:${n.network}"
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

    private val BAD_OUT_TAG_REGEX = Regex("""with tag out_(\d+)""")

    private enum class ProbeFailKind { NONE, SOCKS_FAIL, TLS_RESET, TLS_TIMEOUT, HTTP_FAIL }

    private fun testBatchWithXray(
        context: Context,
        xrayBin: File,
        batch: List<VlessNode>,
        preferMobileReality: Boolean,
        excludeRuNodes: Boolean,
        operator: MobileOperatorProfile,
        cancelFlag: AtomicBoolean,
        excludedRuCounter: AtomicInteger,
        failedPayloadCounter: AtomicInteger,
        batchErrCounter: AtomicInteger,
        failSocksCounter: AtomicInteger,
        failTlsResetCounter: AtomicInteger,
        failTlsTimeoutCounter: AtomicInteger,
        failHttpCounter: AtomicInteger,
        verifiedTransport: String = "",
        runtimeLogBudget: AtomicInteger = AtomicInteger(0)
    ): List<VlessNode> {
        if (batch.isEmpty()) return emptyList()
        val cfgFile = File(context.cacheDir, "xray_batch_test.json")
        val sysDns = WifiProfileMonitor.getUnderlyingIpv4DnsServers(context)
        val preResolved = preResolveBatchHosts(context, batch)
        val activeBatch = batch.toMutableList()
        var removedCount = 0
        val maxRemovals = (batch.size - 1).coerceAtLeast(3)
        val localDnsIfRunning = if (VpnStateBus.isRunning()) {
            ru.muratoptimizer.smartdns.SmartDnsLocalDnsServer.activeBoundPort
        } else 0

        while (activeBatch.isNotEmpty() && !cancelFlag.get()) {
            var proc: Process? = null
            val errTail = Collections.synchronizedList(mutableListOf<String>())
            val runtimeErrs = Collections.synchronizedList(mutableListOf<String>())
            var shouldRetryWithoutBad = false
            try {
                cfgFile.writeText(
                    VlessCatalog.buildBatchTestConfigJson(
                        nodes = activeBatch,
                        basePort = VlessCatalog.BATCH_TEST_BASE_PORT,
                        systemDnsIps = sysDns,
                        preResolvedHosts = preResolved,
                        localNativeDnsPort = localDnsIfRunning,
                        logLevel = "warning"
                    )
                )
                val pb = ProcessBuilder(xrayBin.absolutePath, "run", "-c", cfgFile.absolutePath)
                pb.directory(context.cacheDir)
                pb.redirectErrorStream(true)
                pb.environment()["XRAY_LOCATION_ASSET"] = context.cacheDir.absolutePath
                pb.environment()["GOMEMLIMIT"] = "48MiB"
                pb.environment()["GOGC"] = "20"
                proc = pb.start()

                val pRef = proc
                Thread({
                    try {
                        pRef.inputStream.bufferedReader().useLines { lines ->
                            for (ln in lines) {
                                if (ln.contains("Error", ignoreCase = true) ||
                                    ln.contains("Failed", ignoreCase = true) ||
                                    ln.contains("invalid", ignoreCase = true)
                                ) {
                                    if (errTail.size < 6) errTail.add(ln.take(500))
                                }
                                if (!ln.startsWith("Xray 26.") && !ln.contains("Reading config") &&
                                    (ln.contains("failed", ignoreCase = true) ||
                                        ln.contains("rejected", ignoreCase = true) ||
                                        ln.contains("error", ignoreCase = true) ||
                                        ln.contains("x509", ignoreCase = true) ||
                                        ln.contains("timeout", ignoreCase = true) ||
                                        ln.contains("reset", ignoreCase = true) ||
                                        ln.contains("EOF", ignoreCase = true) ||
                                        ln.contains("closed", ignoreCase = true))
                                ) {
                                    if (runtimeErrs.size < 6) runtimeErrs.add(ln.take(260))
                                }
                            }
                        }
                    } catch (_: Exception) {
                    }
                }, "XrayBatchDrain").apply { isDaemon = true; start() }

                val deadline = System.currentTimeMillis() + 3600L
                var ready = false
                while (System.currentTimeMillis() < deadline && proc.isAlive && !cancelFlag.get()) {
                    try {
                        Socket().use { s ->
                            s.connect(InetSocketAddress("127.0.0.1", VlessCatalog.BATCH_TEST_BASE_PORT), 200)
                            ready = true
                        }
                    } catch (_: Exception) {
                    }
                    if (ready) break
                    try { Thread.sleep(45L) } catch (_: InterruptedException) { break }
                }
                if (!ready || cancelFlag.get()) {
                    if (!cancelFlag.get()) {
                        val reason = errTail.joinToString(" | ").ifBlank { "alive=${proc.isAlive}" }
                        val badIdx = BAD_OUT_TAG_REGEX.find(reason)?.groupValues?.getOrNull(1)?.toIntOrNull()
                        if (badIdx != null && badIdx in activeBatch.indices && removedCount < maxRemovals) {
                            val badNode = activeBatch.removeAt(badIdx)
                            removedCount++
                            shouldRetryWithoutBad = true
                            AppSettings.logW(
                                "VLESS_BATCH",
                                "Исключён битый узел out_$badIdx (${badNode.host}:${badNode.port} ${badNode.protocol}/${badNode.network}/${badNode.security} sni=${badNode.sni} enc=${badNode.encryption}): $reason"
                            )
                        } else {
                            batchErrCounter.incrementAndGet()
                            AppSettings.logW("VLESS_BATCH", "Батч (${activeBatch.size} узлов) не стартовал: $reason")
                        }
                    }
                    if (shouldRetryWithoutBad) continue
                    return emptyList()
                }

                val results = Collections.synchronizedList(mutableListOf<VlessNode>())
                val ex = Executors.newFixedThreadPool(minOf(12, activeBatch.size))
                try {
                    val tasks = activeBatch.mapIndexed { idx, node ->
                        Callable {
                            if (cancelFlag.get()) return@Callable
                            val port = VlessCatalog.BATCH_TEST_BASE_PORT + idx
                            val tested = probeNodeTargetsThroughSocks5(
                                node = node,
                                localSocksPort = port,
                                preferMobileReality = preferMobileReality,
                                excludeRuNodes = excludeRuNodes,
                                operator = operator,
                                excludedRuCounter = excludedRuCounter,
                                failedPayloadCounter = failedPayloadCounter,
                                failSocksCounter = failSocksCounter,
                                failTlsResetCounter = failTlsResetCounter,
                                failTlsTimeoutCounter = failTlsTimeoutCounter,
                                failHttpCounter = failHttpCounter,
                                verifiedTransport = verifiedTransport
                            )
                            if (tested.ok && tested.dataVerified) results.add(tested)
                        }
                    }
                    ex.invokeAll(tasks, 26, TimeUnit.SECONDS)
                } finally {
                    ex.shutdownNow()
                }
                if (results.isEmpty() && !cancelFlag.get() && runtimeErrs.isNotEmpty() && runtimeLogBudget.getAndDecrement() > 0) {
                    AppSettings.logW(
                        "VLESS_XRAY",
                        "Батч OK=0 (${activeBatch.size} узл.): ${runtimeErrs.distinct().take(2).joinToString(" | ")}"
                    )
                }
                return results.toList()
            } catch (e: Exception) {
                batchErrCounter.incrementAndGet()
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
        return emptyList()
    }

    private fun probeNodeTargetsThroughSocks5(
        node: VlessNode,
        localSocksPort: Int,
        preferMobileReality: Boolean,
        excludeRuNodes: Boolean,
        operator: MobileOperatorProfile,
        excludedRuCounter: AtomicInteger,
        failedPayloadCounter: AtomicInteger,
        failSocksCounter: AtomicInteger,
        failTlsResetCounter: AtomicInteger,
        failTlsTimeoutCounter: AtomicInteger,
        failHttpCounter: AtomicInteger,
        verifiedTransport: String = ""
    ): VlessNode {
        // 1. Базовая проверка Reality/TLS handshake + страна выхода через cloudflare.com/cdn-cgi/trace
        val (tracePing, exitCc, traceFail) = probeCloudflareTraceViaSocks5(localSocksPort, timeoutMs = 3800)
        val (webPing, gstaticFail) = if (tracePing > 0) {
            tracePing to ProbeFailKind.NONE
        } else {
            httpsProbeViaSocks5WithReason(localSocksPort, "www.gstatic.com", "/generate_204", timeoutMs = 3200, checkGeoblock = false)
        }
        if (webPing <= 0) {
            val effFail = if (gstaticFail != ProbeFailKind.NONE) gstaticFail else traceFail
            when (effFail) {
                ProbeFailKind.SOCKS_FAIL -> failSocksCounter.incrementAndGet()
                ProbeFailKind.TLS_RESET -> failTlsResetCounter.incrementAndGet()
                ProbeFailKind.TLS_TIMEOUT -> failTlsTimeoutCounter.incrementAndGet()
                ProbeFailKind.HTTP_FAIL, ProbeFailKind.NONE -> failHttpCounter.incrementAndGet()
            }
            return node.copy(ok = false, realPingMs = 9999, passedTargets = 0, totalTargets = 5, dataVerified = false, geminiOk = false)
        }
        val isRuExit = exitCc.equals("RU", true) || exitCc.equals("BY", true)
        if (excludeRuNodes && isRuExit) {
            excludedRuCounter.incrementAndGet()
            return node.copy(ok = false, realPingMs = 9999, passedTargets = 0, totalTargets = 5, exitCountry = exitCc, dataVerified = false, geminiOk = false)
        }

        // 2. Жёсткая проверка реальной передачи данных >= 16 КБ (отсекает TCP-призраков и 16КБ-фриз ТСПУ!)
        val dataBytes = probeRealPayloadViaSocks5(localSocksPort, timeoutMs = 4000)
        val dataOk = dataBytes >= 16_384
        if (!dataOk) {
            failedPayloadCounter.incrementAndGet()
            return node.copy(
                ok = false,
                realPingMs = 9999,
                passedTargets = 0,
                totalTargets = 5,
                exitCountry = exitCc,
                dataVerified = false,
                geminiOk = false,
                targetDetails = "Отсеян: payload=${dataBytes}Б (<16КБ)"
            )
        }

        // 3. Проверка Gemini (реальный HTTP GET + геоблок)
        val gemPing = if (!isRuExit) {
            httpsProbeViaSocks5(localSocksPort, "gemini.google.com", "/app", timeoutMs = 3200, checkGeoblock = true)
        } else -1
        val geminiOk = gemPing > 0

        // 4. YouTube (реальный HTTP 204/200)
        val ytPing = httpsProbeViaSocks5(localSocksPort, "www.youtube.com", "/generate_204", timeoutMs = 2600, checkGeoblock = false)

        // 5. Telegram (HTTP GET на telegram.org или fallback DC4 TLS)
        val tgHttp = httpsProbeViaSocks5(localSocksPort, "telegram.org", "/", timeoutMs = 2600, checkGeoblock = false)
        val tgPing = if (tgHttp > 0) tgHttp else tlsOnlyProbeViaSocks5(localSocksPort, "149.154.167.99", 443, sniHost = "web.telegram.org", timeoutMs = 2400)

        var passed = 2 // Web/trace + >16KB payload оба подтверждены
        val details = buildList {
            val ccTag = if (exitCc.isNotEmpty()) "[$exitCc] " else ""
            add("${ccTag}Web✓(${webPing}мс)")
            add("24КБ✓(${dataBytes / 1024}КБ)")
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
            dataVerified = true,
            exitCountry = exitCc,
            verifiedNet = verifiedTransport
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

    private fun classifyProbeException(e: Exception): ProbeFailKind = when (e) {
        is SocketTimeoutException -> ProbeFailKind.TLS_TIMEOUT
        is SSLHandshakeException, is SSLException, is EOFException, is SocketException -> ProbeFailKind.TLS_RESET
        else -> ProbeFailKind.HTTP_FAIL
    }

    private fun probeCloudflareTraceViaSocks5(socksPort: Int, timeoutMs: Int): Triple<Int, String, ProbeFailKind> {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = connectSocks5Domain(socksPort, "cloudflare.com", 443, timeoutMs)
                ?: return Triple(-1, "", ProbeFailKind.SOCKS_FAIL)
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
            if (code !in 200..299 || !text.contains("ip=")) return Triple(-1, "", ProbeFailKind.HTTP_FAIL)
            val locMatch = Regex("""(?m)^loc=([A-Za-z]{2})\b""").find(text)
            val cc = locMatch?.groupValues?.getOrNull(1)?.uppercase().orEmpty()
            val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            Triple(ms, cc, ProbeFailKind.NONE)
        } catch (e: Exception) {
            Triple(-1, "", classifyProbeException(e))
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
        if (cfBytes >= 16_384) return cfBytes
        val googleBytes = downloadHttpBodyBytesViaSocks5(
            socksPort = socksPort,
            targetHost = "www.google.com",
            path = "/",
            minNeededBytes = 16_384,
            timeoutMs = minOf(timeoutMs, 3200)
        )
        if (googleBytes >= 16_384) return googleBytes
        return maxOf(cfBytes, googleBytes)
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
    ): Int = httpsProbeViaSocks5WithReason(socksPort, targetHost, path, timeoutMs, checkGeoblock).first

    private fun httpsProbeViaSocks5WithReason(
        socksPort: Int,
        targetHost: String,
        path: String,
        timeoutMs: Int,
        checkGeoblock: Boolean
    ): Pair<Int, ProbeFailKind> {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = connectSocks5Domain(socksPort, targetHost, 443, timeoutMs)
                ?: return -1 to ProbeFailKind.SOCKS_FAIL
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
            if (n <= 0) return -1 to ProbeFailKind.TLS_RESET
            val head = String(buf, 0, n, Charsets.UTF_8)
            val firstLine = head.substringBefore("\r\n")
            val code = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            if (code !in 200..399) return -1 to ProbeFailKind.HTTP_FAIL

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
                    return -1 to ProbeFailKind.HTTP_FAIL
                }
            }
            maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt()) to ProbeFailKind.NONE
        } catch (e: Exception) {
            -1 to classifyProbeException(e)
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
