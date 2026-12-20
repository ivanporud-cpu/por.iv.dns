package ru.muratoptimizer.smartdns

import android.net.Network
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import ru.muratoptimizer.smartdns.plus.PlusDotResolver
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Future
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory

data class DohProviderSpec(
    val name: String,
    val url: String,
    val host: String,
    val bootstrapIps: List<String>
)

/**
 * Высокопроизводительный SmartDNS резолвер (DoH / UDP / DoT / пины / операторский DNS).
 *
 * Исправления производительности и стабильности:
 * - Неблокирующий liveness-чек IP: tryResolveFromPins() отвечает мгновенно (<1мс) из кэша
 *   статусов, а TCP:443 проверка свежести выполняется асинхронно в фоне (убраны 1.2–3.6с паузы).
 * - Быстрая гонка DoH (ExecutorCompletionService): сразу возвращает первый валидный
 *   подменённый IP и отменяет остальные запросы вместо ожидания самого медленного провайдера (3.6с).
 * - Ограниченный ThreadPoolExecutor вместо безлимитного CachedThreadPool и ограничение размера dnsCache.
 * - Фолбэк DNS внутри OkHttp учитывает активную физическую сеть Android (underlyingNetwork).
 */
class SmartDnsResolver(
    private val protectSocket: ((Socket) -> Boolean)? = null,
    private val protectDatagram: ((DatagramSocket) -> Boolean)? = null
) {
    private data class CacheEntry(
        val savedAtMs: Long,
        val responseWire: ByteArray,
        val provider: String,
        val firstIp: String
    )

    private data class LivenessEntry(
        val alive: Boolean,
        val checkedAtMs: Long
    )

    private val dnsCache = ConcurrentHashMap<String, CacheEntry>()
    private val inflightLocks = ConcurrentHashMap<String, Any>()
    private val livenessCache = ConcurrentHashMap<String, LivenessEntry>()
    private val livenessProbing = ConcurrentHashMap.newKeySet<String>()
    private val providerCooldownUntil = ConcurrentHashMap<String, Long>()
    private val providerFailStreak = ConcurrentHashMap<String, Int>()

    @Volatile
    private var pinnedRoutes: Map<String, RankedHost> = emptyMap()
    @Volatile
    private var systemDirectDnsIps: List<String> = emptyList()
    @Volatile
    private var extraFallbackProviders: List<DohProviderSpec> = emptyList()

    @Volatile
    private var underlyingNetworkProvider: (() -> Network?)? = null

    fun setUnderlyingNetworkProvider(provider: (() -> Network?)?) {
        underlyingNetworkProvider = provider
    }

    fun updateSystemDirectDns(ips: List<String>) {
        systemDirectDnsIps = ips.filter { it.isNotBlank() && !it.startsWith("127.") && it != "10.215.0.2" && it != "10.215.0.3" }.distinct()
    }

    private fun resolveViaUnderlyingAndroidNetwork(queryWire: ByteArray, host: String, qType: Int): ByteArray? {
        if (qType == DnsCodec.TYPE_AAAA || qType == DnsCodec.TYPE_HTTPS || qType == DnsCodec.TYPE_SVCB) {
            return DnsCodec.buildEmptyNoErrorResponse(queryWire)
        }
        if (qType != DnsCodec.TYPE_A) return null
        return try {
            val net = underlyingNetworkProvider?.invoke()
            val addrs = if (net != null) net.getAllByName(host) else InetAddress.getAllByName(host)
            val v4 = addrs.filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .filter { !isBogusSinkholeIp(it) }
                .distinct()
            if (v4.isNotEmpty()) {
                DnsCodec.buildSyntheticAResponse(queryWire, v4, ttlSec = 60)
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    private val dohSemaphore = Semaphore(8, true)
    private val raceTid = AtomicInteger(1)
    private val racePool = ThreadPoolExecutor(
        2,
        12,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue(64),
        ThreadFactory { r -> Thread(r, "DnsRace-${raceTid.getAndIncrement()}").apply { isDaemon = true } },
        ThreadPoolExecutor.DiscardOldestPolicy()
    ).apply { allowCoreThreadTimeOut(true) }

    private val livenessTid = AtomicInteger(1)
    private val livenessPool = ThreadPoolExecutor(
        1,
        4,
        20L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue(32),
        ThreadFactory { r -> Thread(r, "DnsLiveness-${livenessTid.getAndIncrement()}").apply { isDaemon = true } },
        ThreadPoolExecutor.DiscardPolicy()
    ).apply { allowCoreThreadTimeOut(true) }

    private val freshTtlMs = 300_000L
    private val staleTtlMs = 600_000L
    private val maxCacheEntries = 1500
    private val livenessAliveTtlMs = 90_000L
    private val livenessDeadTtlMs = 25_000L
    private val dnsMediaType = "application/dns-message".toMediaType()

    private val protectedSocketFactory = object : SocketFactory() {
        private val delegate = SocketFactory.getDefault()
        override fun createSocket(): Socket = delegate.createSocket().also { protectSocket?.invoke(it) }
        override fun createSocket(host: String?, port: Int): Socket = createSocket().apply {
            connect(InetSocketAddress(host ?: "", port), 4000)
        }
        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            createSocket().apply {
                if (localHost != null) bind(InetSocketAddress(localHost, localPort))
                connect(InetSocketAddress(host ?: "", port), 4000)
            }
        override fun createSocket(host: InetAddress?, port: Int): Socket = createSocket().apply {
            connect(InetSocketAddress(host, port), 4000)
        }
        override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            createSocket().apply {
                if (localAddress != null) bind(InetSocketAddress(localAddress, localPort))
                connect(InetSocketAddress(address, port), 4000)
            }
    }

    private val bootstrapMap = ConcurrentHashMap<String, List<InetAddress>>()

    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(2800, TimeUnit.MILLISECONDS)
        .readTimeout(2800, TimeUnit.MILLISECONDS)
        .writeTimeout(2800, TimeUnit.MILLISECONDS)
        .connectionPool(ConnectionPool(12, 2, TimeUnit.MINUTES))
        .socketFactory(protectedSocketFactory)
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val preset = bootstrapMap[hostname.lowercase()]
                if (!preset.isNullOrEmpty()) return preset
                val net = underlyingNetworkProvider?.invoke()
                if (net != null) {
                    try {
                        val list = net.getAllByName(hostname).toList()
                        if (list.isNotEmpty()) return list
                    } catch (_: Exception) {
                    }
                }
                return Dns.SYSTEM.lookup(hostname)
            }
        })
        .build()

    private val scanHttpClient: OkHttpClient = httpClient.newBuilder()
        .connectTimeout(2300, TimeUnit.MILLISECONDS)
        .readTimeout(2300, TimeUnit.MILLISECONDS)
        .writeTimeout(2300, TimeUnit.MILLISECONDS)
        .build()

    init {
        for (p in DnsCatalog.ALL_PROVIDERS) {
            if (p.dohHost.isNotEmpty() && p.bootstrapIps.isNotEmpty()) {
                registerBootstrap(p.dohHost, p.bootstrapIps)
            }
        }
    }

    fun updatePinnedRoutes(routes: Map<String, RankedHost>) {
        pinnedRoutes = routes
    }

    fun registerBootstrap(host: String, ips: List<String>) {
        if (host.isBlank() || ips.isEmpty()) return
        val addrs = ips.mapNotNull { ip ->
            try { InetAddress.getByName(ip) } catch (_: Exception) { null }
        }
        if (addrs.isNotEmpty()) {
            bootstrapMap[host.lowercase()] = addrs
        }
    }

    private fun recordDnsJournal(
        host: String,
        qType: Int,
        route: String,
        ip: String,
        ms: Int,
        ok: Boolean,
        fromCache: Boolean = false
    ) {
        if (AppSettings.isLoggingEnabled) {
            VpnStateBus.recordEvent(host, qType, route, ip, ms, ok, fromCache = fromCache)
        }
    }

    private fun putCache(key: String, entry: CacheEntry) {
        if (dnsCache.size >= maxCacheEntries) {
            val cutoff = System.currentTimeMillis() - freshTtlMs
            val it = dnsCache.entries.iterator()
            var removed = 0
            while (it.hasNext() && removed < 300) {
                val e = it.next()
                if (e.value.savedAtMs < cutoff) {
                    it.remove()
                    removed++
                }
            }
            if (dnsCache.size >= maxCacheEntries) {
                dnsCache.clear()
            }
        }
        dnsCache[key] = entry
    }

    fun clearCache() {
        dnsCache.clear()
        livenessCache.clear()
        providerCooldownUntil.clear()
        providerFailStreak.clear()
    }

    fun resetConnections() {
        clearCache()
        inflightLocks.clear()
        try { httpClient.connectionPool.evictAll() } catch (_: Exception) {}
        try { scanHttpClient.connectionPool.evictAll() } catch (_: Exception) {}
    }

    fun setExtraFallbackProviders(strategies: List<StrategyCandidate>) {
        val extras = mutableListOf<DohProviderSpec>()
        val seenHosts = HashSet<String>()
        for (st in strategies) {
            if (st.transport == StrategyTransport.DOH &&
                (st.category == "Online-SmartDNS" || st.category == "Bot-SmartDNS" || st.category == "SmartDNS-AI") &&
                st.endpoint.startsWith("https://", ignoreCase = true)
            ) {
                val h = (st.host.ifBlank {
                    try { URI(st.endpoint).host.orEmpty() } catch (_: Exception) { "" }
                }).trim().lowercase()
                if (h.isEmpty() || !seenHosts.add(h)) continue
                if (st.bootstrapIps.isNotEmpty()) {
                    registerBootstrap(h, st.bootstrapIps)
                }
                extras.add(DohProviderSpec(st.name, st.endpoint, h, st.bootstrapIps))
                if (extras.size >= 6) break
            }
        }
        extraFallbackProviders = extras
    }

    fun buildProviderList(settings: SettingsSnapshot): List<DohProviderSpec> {
        val out = mutableListOf<DohProviderSpec>()
        val custom = parseCustomDoh(settings.customDohUrl)
        if (custom != null) {
            if (custom.bootstrapIps.isNotEmpty()) {
                registerBootstrap(custom.host, custom.bootstrapIps)
            }
            out.add(custom)
        }
        if (settings.useGeohide) {
            out.add(
                DohProviderSpec(
                    name = "eu.geohide.ru",
                    url = "https://eu.geohide.ru/dns-query",
                    host = "eu.geohide.ru",
                    bootstrapIps = listOf("217.60.245.219", "217.60.245.233")
                )
            )
        }
        if (settings.useBezmezhau) {
            out.add(
                DohProviderSpec(
                    name = "sync.bezmezhau.com",
                    url = "https://sync.bezmezhau.com/dns-query",
                    host = "sync.bezmezhau.com",
                    bootstrapIps = listOf("185.236.10.189", "31.58.216.201")
                )
            )
        }
        if (settings.useDnsAi) {
            out.add(
                DohProviderSpec(
                    name = "dns-ai.ru",
                    url = "https://dns.dns-ai.ru/dns-query",
                    host = "dns.dns-ai.ru",
                    bootstrapIps = listOf("45.151.102.219", "194.87.196.13")
                )
            )
        }
        val seenHosts = out.map { it.host.lowercase() }.toHashSet()
        for (ex in extraFallbackProviders) {
            if (seenHosts.add(ex.host.lowercase())) {
                out.add(ex)
            }
        }
        if (out.isEmpty()) {
            out.add(
                DohProviderSpec(
                    name = "eu.geohide.ru",
                    url = "https://eu.geohide.ru/dns-query",
                    host = "eu.geohide.ru",
                    bootstrapIps = listOf("217.60.245.219", "217.60.245.233")
                )
            )
        }
        return out
    }

    fun queryStrategyIpv4(
        strategy: StrategyCandidate,
        host: String,
        timeoutMs: Int = 2500
    ): Triple<List<String>, Int, String> {
        val t0 = System.nanoTime()
        return when (strategy.transport) {
            StrategyTransport.DIRECT_RELAY -> Triple(listOf(strategy.endpoint), 0, "")
            StrategyTransport.UDP53 -> {
                val qWire = DnsCodec.buildQueryPacket(host, DnsCodec.TYPE_A)
                val (resp, err) = queryUdpRaw(strategy.endpoint, qWire, timeoutMs)
                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                if (resp != null) {
                    val ips = DnsCodec.parseAnswerIpv4s(resp)
                    if (ips.isNotEmpty()) Triple(ips, ms, "") else Triple(emptyList(), ms, "пустой A-ответ")
                } else {
                    Triple(emptyList(), ms, err)
                }
            }
            StrategyTransport.DOH -> {
                if (strategy.host.isNotEmpty() && strategy.bootstrapIps.isNotEmpty()) {
                    registerBootstrap(strategy.host, strategy.bootstrapIps)
                }
                val qWire = DnsCodec.buildQueryPacket(host, DnsCodec.TYPE_A)
                val (resp, err) = queryDohRawForScan(strategy.endpoint, qWire)
                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                if (resp != null) {
                    val ips = DnsCodec.parseAnswerIpv4s(resp)
                    if (ips.isNotEmpty()) Triple(ips, ms, "") else Triple(emptyList(), ms, "пустой A-ответ")
                } else {
                    Triple(emptyList(), ms, err)
                }
            }
            StrategyTransport.MULTI_AUTO -> {
                val pinIps = pinnedRoutes[host]?.ips?.map { it.ip }.orEmpty()
                if (pinIps.isNotEmpty()) Triple(pinIps, 0, "") else Triple(emptyList(), 0, "нет пина")
            }
        }
    }

    fun queryDirectIpv4(
        dnsServerIp: String,
        host: String,
        timeoutMs: Int = 1800
    ): List<String> {
        val targetDns = dnsServerIp.trim().ifEmpty { "77.88.8.8" }
        val qWire = DnsCodec.buildQueryPacket(host, DnsCodec.TYPE_A)
        val (resp, _) = queryUdpRaw(targetDns, qWire, timeoutMs)
        return if (resp != null) DnsCodec.parseAnswerIpv4s(resp) else emptyList()
    }

    fun resolvePacket(queryWire: ByteArray, settings: SettingsSnapshot): ByteArray {
        val q = DnsCodec.parseQuestion(queryWire) ?: return DnsCodec.buildServFailResponse(queryWire)
        val host = q.qName
        val t0 = System.nanoTime()

        if (settings.vlessEnabled) {
            if (q.qType == DnsCodec.TYPE_AAAA || q.qType == DnsCodec.TYPE_HTTPS || q.qType == DnsCodec.TYPE_SVCB) {
                return DnsCodec.buildEmptyNoErrorResponse(queryWire)
            }
            val vCacheKey = "vless_dir:$host:${q.qType}"
            val vCached = getFreshCache(vCacheKey)
            if (vCached != null) {
                return DnsCodec.rewriteTxId(vCached.responseWire, queryWire)
            }
            val nativeResp = resolveViaUnderlyingAndroidNetwork(queryWire, host, q.qType)
                ?: forwardDirectUdp(queryWire, settings.directUpstreamDns, q.qType, requireCleanAnswer = false)
            val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
            if (nativeResp != null) {
                val ip = DnsCodec.parseAnswerIpv4s(nativeResp).firstOrNull() ?: "ok"
                putCache(vCacheKey, CacheEntry(System.currentTimeMillis(), nativeResp, "CARRIER-DNS", ip))
                recordDnsJournal(host, q.qType, "CARRIER-DNS", ip, ms, true)
                return DnsCodec.rewriteTxId(nativeResp, queryWire)
            }
            recordDnsJournal(host, q.qType, "CARRIER-ERR", "no answer", ms, false)
            return DnsCodec.buildServFailResponse(queryWire)
        }

        val useSmart = settings.shouldRouteViaSmartDns(host)

        if (!useSmart) {
            if (settings.blockIpv6OnSmartDns && settings.dpiEnabled &&
                (q.qType == DnsCodec.TYPE_AAAA || q.qType == DnsCodec.TYPE_HTTPS || q.qType == DnsCodec.TYPE_SVCB) &&
                !host.endsWith(".ru") && !host.endsWith(".su") && !host.endsWith(".by") && !host.endsWith(".local")
            ) {
                return DnsCodec.buildEmptyNoErrorResponse(queryWire)
            }
            val routeLabel = if (settings.isGeminiExcludedInAllMode(host)) "DIRECT-NO-GEM" else "DIRECT"
            val cacheKey = "dir:$host:${q.qType}"
            val cached = getFreshCache(cacheKey)
            if (cached != null) {
                recordDnsJournal(host, q.qType, routeLabel, cached.firstIp, 0, true, fromCache = true)
                return DnsCodec.rewriteTxId(cached.responseWire, queryWire)
            }
            val isDpiDirect = settings.dpiEnabled && SettingsSnapshot.matchesDomainSet(host, AppSettings.DPI_DIRECT_DNS_SET)
            val directResp = forwardDirectUdp(queryWire, settings.directUpstreamDns, q.qType, requireCleanAnswer = isDpiDirect)
                ?: resolveViaUnderlyingAndroidNetwork(queryWire, host, q.qType)
            val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
            if (directResp != null) {
                val ip = DnsCodec.parseAnswerIpv4s(directResp).firstOrNull() ?: "ok"
                val shouldCache = DnsCodec.getRcode(directResp) == 0 &&
                    !(q.qType == DnsCodec.TYPE_A && DnsCodec.hasSinkholeARecord(directResp))
                if (shouldCache) {
                    putCache(cacheKey, CacheEntry(System.currentTimeMillis(), directResp, routeLabel, ip))
                }
                recordDnsJournal(host, q.qType, routeLabel, ip, ms, true)
                return DnsCodec.rewriteTxId(directResp, queryWire)
            }
            recordDnsJournal(host, q.qType, routeLabel, "timeout", ms, false)
            return DnsCodec.buildServFailResponse(queryWire)
        }

        if (settings.blockIpv6OnSmartDns && (q.qType == DnsCodec.TYPE_AAAA || q.qType == DnsCodec.TYPE_HTTPS || q.qType == DnsCodec.TYPE_SVCB)) {
            return DnsCodec.buildEmptyNoErrorResponse(queryWire)
        }

        if (q.qType == DnsCodec.TYPE_A) {
            val pinResp = tryResolveFromPins(host, queryWire)
            if (pinResp != null) return pinResp
        }

        val cacheKey = "sdns:$host:${q.qType}"
        val cached = getFreshCache(cacheKey)
        if (cached != null) {
            recordDnsJournal(host, q.qType, cached.provider, cached.firstIp, 0, true, fromCache = true)
            return DnsCodec.rewriteTxId(cached.responseWire, queryWire)
        }

        val lock = inflightLocks.computeIfAbsent(cacheKey) { Any() }
        synchronized(lock) {
            try {
                val cached2 = getFreshCache(cacheKey)
                if (cached2 != null) {
                    recordDnsJournal(host, q.qType, cached2.provider, cached2.firstIp, 0, true, fromCache = true)
                    return DnsCodec.rewriteTxId(cached2.responseWire, queryWire)
                }

                var finalResp: ByteArray? = null
                var finalProv = ""
                var finalIp = ""

                if (settings.plusAiMalwDotEnabled && isAiPlusDotHost(host)) {
                    val dotRes = PlusDotResolver.resolveAiOverDot(
                        queryWire = queryWire,
                        customEndpoint = settings.plusCustomAiDotEndpoint,
                        protectSocket = protectSocket
                    )
                    if (dotRes != null && hasValidAAnswer(dotRes.first, q.qType)) {
                        val firstDotIp = DnsCodec.parseAnswerIpv4s(dotRes.first).firstOrNull().orEmpty()
                        val isGeoDirect = q.qType == DnsCodec.TYPE_A && firstDotIp.isNotEmpty() &&
                            isKnownDirectGeoBlockedIp(host, firstDotIp)
                        if (!isGeoDirect) {
                            finalResp = dotRes.first
                            finalProv = dotRes.second
                            finalIp = firstDotIp.ifEmpty { "ok" }
                        }
                    }
                }

                val activeStrat = if (finalResp == null) settings.activeStrategyOrNull() else null
                if (activeStrat != null) {
                    val outcome = resolveViaActiveStrategy(activeStrat, q.qType, queryWire)
                    if (hasValidAAnswer(outcome.resp, q.qType)) {
                        val isGeoDirect = q.qType == DnsCodec.TYPE_A && outcome.firstIp.isNotEmpty() &&
                            isKnownDirectGeoBlockedIp(host, outcome.firstIp)
                        if (!isGeoDirect) {
                            finalResp = outcome.resp
                            finalProv = outcome.provider
                            finalIp = outcome.firstIp
                        }
                    }
                }

                if (finalResp == null) {
                    val providers = buildProviderList(settings)
                    val (bestResp, bestProvider, bestIp, _) = raceDohProviders(providers, queryWire)
                    if (hasValidAAnswer(bestResp, q.qType)) {
                        val isGeoDirect = q.qType == DnsCodec.TYPE_A && bestIp.isNotEmpty() &&
                            isKnownDirectGeoBlockedIp(host, bestIp)
                        if (!isGeoDirect) {
                            finalResp = bestResp
                            finalProv = bestProvider
                            finalIp = bestIp
                        }
                    }
                }

                if (finalResp == null && q.qType == DnsCodec.TYPE_A) {
                    val exactPin = pinnedRoutes[host]?.ips?.map { it.ip }
                        ?.filter { !isBogusSinkholeIp(it) && !isKnownDirectGeoBlockedIp(host, it) }.orEmpty()
                    val fallbackIps = if (exactPin.isNotEmpty()) {
                        exactPin
                    } else if (isGoogleAiRelayHost(host)) {
                        findBestGoogleAiRelayFallbackIps()
                    } else {
                        emptyList()
                    }
                    if (fallbackIps.isNotEmpty()) {
                        val chosen = filterAliveNonBlocking(fallbackIps)
                        finalResp = DnsCodec.buildSyntheticAResponse(queryWire, chosen, ttlSec = 25)
                        finalProv = if (exactPin.isNotEmpty()) "pin-fallback" else "AI-RELAY-PIN"
                        finalIp = chosen.first()
                    }
                }

                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                if (finalResp != null) {
                    putCache(cacheKey, CacheEntry(System.currentTimeMillis(), finalResp, finalProv, finalIp))
                    recordDnsJournal(host, q.qType, finalProv, finalIp, ms, true)
                    return DnsCodec.rewriteTxId(finalResp, queryWire)
                }

                val stale = getStaleCache(cacheKey)
                if (stale != null) {
                    recordDnsJournal(host, q.qType, "stale", stale.firstIp, ms, true, fromCache = true)
                    return DnsCodec.rewriteTxId(stale.responseWire, queryWire)
                }

                val fallback = forwardDirectUdp(queryWire, settings.directUpstreamDns, q.qType, requireCleanAnswer = false)
                    ?: resolveViaUnderlyingAndroidNetwork(queryWire, host, q.qType)
                if (fallback != null) {
                    val ip = DnsCodec.parseAnswerIpv4s(fallback).firstOrNull() ?: "ok"
                    recordDnsJournal(host, q.qType, "DIRECT", ip, ms, true)
                    return DnsCodec.rewriteTxId(fallback, queryWire)
                }

                recordDnsJournal(host, q.qType, "ERROR", "no answer", ms, false)
                return DnsCodec.buildServFailResponse(queryWire)
            } finally {
                inflightLocks.remove(cacheKey, lock)
            }
        }
    }

    private fun resolveViaActiveStrategy(
        strat: StrategyCandidate,
        qType: Int,
        queryWire: ByteArray
    ): RaceOutcome {
        return when (strat.transport) {
            StrategyTransport.DOH -> {
                if (strat.host.isNotEmpty() && strat.bootstrapIps.isNotEmpty()) {
                    registerBootstrap(strat.host, strat.bootstrapIps)
                }
                val spec = DohProviderSpec(strat.name, strat.endpoint, strat.host, strat.bootstrapIps)
                val ans = queryDohOnce(spec, queryWire)
                if (ans != null) {
                    val ip = DnsCodec.parseAnswerIpv4s(ans).firstOrNull() ?: "ok"
                    RaceOutcome(ans, strat.name, ip, !looksGoogle(ip))
                } else RaceOutcome(null, "", "", false)
            }
            StrategyTransport.UDP53 -> {
                val (ans, _) = queryUdpRaw(strat.endpoint, queryWire, timeoutMs = 2000)
                if (ans != null) {
                    val ip = DnsCodec.parseAnswerIpv4s(ans).firstOrNull() ?: "ok"
                    RaceOutcome(ans, strat.name, ip, !looksGoogle(ip))
                } else RaceOutcome(null, "", "", false)
            }
            StrategyTransport.DIRECT_RELAY -> {
                if (qType == DnsCodec.TYPE_A && isIpAliveNonBlocking(strat.endpoint)) {
                    val wire = DnsCodec.buildSyntheticAResponse(queryWire, listOf(strat.endpoint), ttlSec = 25)
                    RaceOutcome(wire, strat.name, strat.endpoint, true)
                } else RaceOutcome(null, "", "", false)
            }
            StrategyTransport.MULTI_AUTO -> {
                val ep = strat.endpoint.trim()
                if (ep.startsWith("https://")) {
                    val parsed = parseCustomDoh(ep)
                    if (parsed != null) {
                        if (strat.bootstrapIps.isNotEmpty()) registerBootstrap(parsed.host, strat.bootstrapIps)
                        val ans = queryDohOnce(parsed, queryWire)
                        if (ans != null) {
                            val ip = DnsCodec.parseAnswerIpv4s(ans).firstOrNull() ?: "ok"
                            return RaceOutcome(ans, "COMBO→${parsed.name}", ip, !looksGoogle(ip))
                        }
                    }
                } else if (ep.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) {
                    val (ans, _) = queryUdpRaw(ep, queryWire, timeoutMs = 2000)
                    if (ans != null) {
                        val ip = DnsCodec.parseAnswerIpv4s(ans).firstOrNull() ?: "ok"
                        return RaceOutcome(ans, "COMBO→$ep", ip, !looksGoogle(ip))
                    }
                }
                RaceOutcome(null, "", "", false)
            }
        }
    }

    private fun tryResolveFromPins(host: String, queryWire: ByteArray): ByteArray? {
        val exact = pinnedRoutes[host]
        if (exact != null && exact.ips.isNotEmpty()) {
            val safeIps = exact.ips.map { it.ip }.filter { !isKnownDirectGeoBlockedIp(host, it) }
            if (safeIps.isEmpty()) return null
            val chosen = filterAliveNonBlocking(safeIps)
            val wire = DnsCodec.buildSyntheticAResponse(queryWire, chosen, ttlSec = 30)
            recordDnsJournal(host, DnsCodec.TYPE_A, "PIN", chosen.first(), 0, true, fromCache = true)
            return DnsCodec.rewriteTxId(wire, queryWire)
        }
        return null
    }

    private fun findBestGoogleAiRelayFallbackIps(): List<String> {
        val anchorHosts = listOf(
            "robinfrontend-pa.googleapis.com",
            "geller-pa.googleapis.com",
            "gemini.google.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "alkalicore-pa.clients6.google.com"
        )
        for (ah in anchorHosts) {
            val ips = pinnedRoutes[ah]?.ips?.map { it.ip }
                ?.filter { !isBogusSinkholeIp(it) && !looksGoogle(it) && !looksCloudflare(it) }.orEmpty()
            if (ips.isNotEmpty()) return ips
        }
        return emptyList()
    }

    /**
     * Неблокирующая проверка доступности IP: возвращает результат из кэша мгновенно,
     * а при устаревании записи запускает асинхронную проверку TCP:443 в фоне.
     */
    private fun isIpAliveNonBlocking(ip: String): Boolean {
        val now = System.currentTimeMillis()
        val prev = livenessCache[ip]
        if (prev != null) {
            val ttl = if (prev.alive) livenessAliveTtlMs else livenessDeadTtlMs
            if (now - prev.checkedAtMs < ttl) return prev.alive
        }
        scheduleBackgroundLivenessProbe(ip)
        return prev?.alive ?: true
    }

    private fun filterAliveNonBlocking(ips: List<String>): List<String> {
        val alive = ips.filter { isIpAliveNonBlocking(it) }
        return if (alive.isNotEmpty()) alive else ips
    }

    private fun scheduleBackgroundLivenessProbe(ip: String) {
        if (!livenessProbing.add(ip)) return
        try {
            livenessPool.execute {
                try {
                    val alive = try {
                        protectedSocketFactory.createSocket().use { s ->
                            s.connect(InetSocketAddress(ip, 443), 1100)
                            true
                        }
                    } catch (_: Exception) {
                        false
                    }
                    livenessCache[ip] = LivenessEntry(alive, System.currentTimeMillis())
                } finally {
                    livenessProbing.remove(ip)
                }
            }
        } catch (_: RejectedExecutionException) {
            livenessProbing.remove(ip)
        }
    }

    private data class RaceOutcome(
        val resp: ByteArray?,
        val provider: String,
        val firstIp: String,
        val substituted: Boolean
    )

    /**
     * Быстрая гонка DoH-провайдеров: возвращает первый валидный подменённый ответ
     * сразу по мере поступления и отменяет остальные запросы.
     */
    private fun raceDohProviders(providers: List<DohProviderSpec>, queryWire: ByteArray): RaceOutcome {
        if (providers.isEmpty()) return RaceOutcome(null, "", "", false)
        if (providers.size == 1) {
            val p = providers[0]
            val ans = queryDohOnce(p, queryWire)
            if (ans != null) {
                val ip = DnsCodec.parseAnswerIpv4s(ans).firstOrNull() ?: ""
                return RaceOutcome(ans, p.name, ip.ifEmpty { "ok" }, ip.isNotEmpty() && !looksGoogle(ip))
            }
            return RaceOutcome(null, "", "", false)
        }

        val nowRace = System.currentTimeMillis()
        val readyProviders = providers.filter { (providerCooldownUntil[it.name] ?: 0L) <= nowRace }
        val capped = (if (readyProviders.isNotEmpty()) readyProviders else providers).take(4)
        val cs = ExecutorCompletionService<RaceOutcome>(racePool)
        val futures = ArrayList<Future<RaceOutcome>>(capped.size)
        var best = RaceOutcome(null, "", "", false)
        var bestScore = 99
        val deadlineMs = System.currentTimeMillis() + 3000L

        try {
            for (prov in capped) {
                try {
                    futures.add(
                        cs.submit(Callable {
                            val ans = queryDohOnce(prov, queryWire)
                            val ip = if (ans != null) DnsCodec.parseAnswerIpv4s(ans).firstOrNull() ?: "" else ""
                            if (ans == null || (ip.isNotEmpty() && isBogusSinkholeIp(ip))) {
                                RaceOutcome(null, "", "", false)
                            } else {
                                val sub = ip.isNotEmpty() && !looksGoogle(ip)
                                RaceOutcome(ans, prov.name, ip.ifEmpty { "ok" }, sub)
                            }
                        })
                    )
                } catch (_: RejectedExecutionException) {
                }
            }

            var received = 0
            while (received < futures.size) {
                val remMs = deadlineMs - System.currentTimeMillis()
                if (remMs <= 0L) break
                val waitMs = if (best.resp != null) minOf(remMs, 550L) else remMs
                val f = cs.poll(waitMs, TimeUnit.MILLISECONDS) ?: break
                received++
                val res = try { f.get() } catch (_: Exception) { null } ?: continue
                if (res.resp == null) continue
                val score = when {
                    res.substituted -> 0
                    res.firstIp.isNotEmpty() -> 1
                    else -> 2
                }
                if (score < bestScore) {
                    bestScore = score
                    best = res
                    if (score == 0) break // Первый валидный подменённый IP — мгновенный выход!
                }
            }
        } catch (_: Exception) {
        } finally {
            for (f in futures) {
                if (!f.isDone) f.cancel(true)
            }
        }
        return best
    }

    private fun getFreshCache(key: String): CacheEntry? {
        val entry = dnsCache[key] ?: return null
        return if (System.currentTimeMillis() - entry.savedAtMs < freshTtlMs) entry else null
    }

    private fun getStaleCache(key: String): CacheEntry? {
        val entry = dnsCache[key] ?: return null
        if (System.currentTimeMillis() - entry.savedAtMs < staleTtlMs) return entry
        dnsCache.remove(key, entry)
        return null
    }

    private fun queryDohRawForScan(url: String, queryWire: ByteArray): Pair<ByteArray?, String> {
        val req = Request.Builder()
            .url(url)
            .header("Accept", "application/dns-message")
            .header("User-Agent", "PorivNet/2.10")
            .post(queryWire.toRequestBody(dnsMediaType))
            .build()
        return try {
            scanHttpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null to "HTTP ${resp.code}"
                val body = resp.body?.bytes()
                if (body != null && body.size >= 12) body to "" else null to "пустой ответ"
            }
        } catch (exc: Exception) {
            null to "${exc.javaClass.simpleName}: ${exc.message ?: ""}".take(90)
        }
    }

    private fun queryDohOnce(provider: DohProviderSpec, queryWire: ByteArray, ignoreCooldown: Boolean = false): ByteArray? {
        val now = System.currentTimeMillis()
        if (!ignoreCooldown) {
            val coolUntil = providerCooldownUntil[provider.name] ?: 0L
            if (now < coolUntil) return null
        }

        val acquired = try { dohSemaphore.tryAcquire(2200, TimeUnit.MILLISECONDS) } catch (_: InterruptedException) { false }
        if (!acquired) return null

        val req = Request.Builder()
            .url(provider.url)
            .header("Accept", "application/dns-message")
            .header("User-Agent", "PorivNet/2.10")
            .post(queryWire.toRequestBody(dnsMediaType))
            .build()
        val qHost = DnsCodec.parseQuestion(queryWire)?.qName ?: "?"
        val tReq = System.nanoTime()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                val rMs = ((System.nanoTime() - tReq) / 1_000_000L).toInt()
                if (resp.code == 429 || resp.code == 403) {
                    providerCooldownUntil[provider.name] = System.currentTimeMillis() + 30_000L
                    AppSettings.logW("DOH", "${provider.name} HTTP ${resp.code} для $qHost (${rMs}мс) -> cooldown 30с")
                    return null
                }
                if (!resp.isSuccessful) {
                    val streak = (providerFailStreak[provider.name] ?: 0) + 1
                    providerFailStreak[provider.name] = streak
                    val coolNote = if (streak >= 2) {
                        val coolMs = if (streak >= 4) 10 * 60_000L else 5 * 60_000L
                        providerCooldownUntil[provider.name] = System.currentTimeMillis() + coolMs
                        " -> cooldown ${coolMs / 60_000L}м"
                    } else ""
                    AppSettings.logW("DOH", "${provider.name} HTTP ${resp.code} для $qHost (${rMs}мс)$coolNote")
                    return null
                }
                val body = resp.body?.bytes()
                if (body != null && body.size >= 12) {
                    providerFailStreak.remove(provider.name)
                    providerCooldownUntil.remove(provider.name)
                    val ips = DnsCodec.parseAnswerIpv4s(body)
                    AppSettings.logD("DOH", "${provider.name} OK ${rMs}мс $qHost -> [${ips.joinToString(",")}]")
                    body
                } else null
            }
        } catch (exc: Exception) {
            val rMs = ((System.nanoTime() - tReq) / 1_000_000L).toInt()
            val streak = (providerFailStreak[provider.name] ?: 0) + 1
            providerFailStreak[provider.name] = streak
            val coolNote = if (streak >= 2) {
                val coolMs = if (streak >= 4) 10 * 60_000L else 5 * 60_000L
                providerCooldownUntil[provider.name] = System.currentTimeMillis() + coolMs
                " -> cooldown ${coolMs / 60_000L}м"
            } else ""
            AppSettings.logW("DOH", "${provider.name} ошибка для $qHost (${rMs}мс): ${exc.javaClass.simpleName}: ${exc.message}$coolNote")
            null
        } finally {
            dohSemaphore.release()
        }
    }

    private fun queryUdpRaw(serverIp: String, queryWire: ByteArray, timeoutMs: Int): Pair<ByteArray?, String> {
        var sock: DatagramSocket? = null
        return try {
            sock = DatagramSocket()
            protectDatagram?.invoke(sock)
            sock.soTimeout = timeoutMs
            val addr = InetAddress.getByName(serverIp)
            sock.send(DatagramPacket(queryWire, queryWire.size, addr, 53))
            val recvBuf = ByteArray(2048)
            val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
            sock.receive(recvPkt)
            if (recvPkt.length >= 12) recvBuf.copyOf(recvPkt.length) to "" else null to "короткий пакет"
        } catch (exc: Exception) {
            null to "${exc.javaClass.simpleName}: ${exc.message ?: ""}".take(90)
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    private val cleanDirectDohProviders: List<DohProviderSpec> = listOf(
        DohProviderSpec(
            name = "cloudflare-dns.com",
            url = "https://cloudflare-dns.com/dns-query",
            host = "cloudflare-dns.com",
            bootstrapIps = listOf("1.1.1.1", "1.0.0.1")
        ),
        DohProviderSpec(
            name = "dns.google",
            url = "https://dns.google/dns-query",
            host = "dns.google",
            bootstrapIps = listOf("8.8.8.8", "8.8.4.4")
        )
    )

    private fun forwardDirectUdp(
        queryWire: ByteArray,
        primaryDns: String,
        qType: Int = DnsCodec.TYPE_A,
        requireCleanAnswer: Boolean = false
    ): ByteArray? {
        val servers = (systemDirectDnsIps + listOf(primaryDns.ifBlank { "77.88.8.8" }, "1.1.1.1", "8.8.8.8"))
            .distinct()
            .take(5)
        val qHost = DnsCodec.parseQuestion(queryWire)?.qName ?: "?"
        var fallbackNxDomain: ByteArray? = null
        for (srv in servers) {
            val (resp, err) = queryUdpRaw(srv, queryWire, timeoutMs = 1500)
            if (resp == null) {
                AppSettings.logW("UDP", "Прямой DNS $srv не ответил для $qHost: $err")
                continue
            }
            val rcode = DnsCodec.getRcode(resp)
            if (rcode == 3) {
                if (!requireCleanAnswer) return resp
                if (fallbackNxDomain == null) fallbackNxDomain = resp
                AppSettings.logW("UDP", "Прямой DNS $srv вернул NXDOMAIN для $qHost")
                continue
            }
            if (rcode != 0) {
                AppSettings.logW("UDP", "Прямой DNS $srv вернул RCODE=$rcode для $qHost")
                continue
            }
            if (qType == DnsCodec.TYPE_A && DnsCodec.hasSinkholeARecord(resp)) {
                AppSettings.logW("UDP", "Прямой DNS $srv вернул sinkhole IP для $qHost")
                continue
            }
            if (requireCleanAnswer && qType == DnsCodec.TYPE_A && DnsCodec.parseAnswerIpv4s(resp).isEmpty()) {
                AppSettings.logW("UDP", "Прямой DNS $srv вернул пустой A-ответ для $qHost")
                continue
            }
            return resp
        }
        if (requireCleanAnswer || qType == DnsCodec.TYPE_A) {
            for (prov in cleanDirectDohProviders) {
                val dohResp = queryDohOnce(prov, queryWire)
                if (dohResp != null &&
                    DnsCodec.getRcode(dohResp) == 0 &&
                    !(qType == DnsCodec.TYPE_A && DnsCodec.hasSinkholeARecord(dohResp))
                ) {
                    if (!requireCleanAnswer || qType != DnsCodec.TYPE_A || DnsCodec.parseAnswerIpv4s(dohResp).isNotEmpty()) {
                        return dohResp
                    }
                }
            }
        }
        return fallbackNxDomain
    }

    companion object {
        val GEOHIDE_FALLBACK_V4 = listOf(
            "45.131.64.204",
            "185.236.10.57",
            "193.233.112.68",
            "193.233.112.88",
            "5.175.161.40",
            "5.175.161.3",
            "45.13.237.213",
            "159.194.200.33",
            "193.233.112.67",
            "37.221.93.141",
            "143.20.64.192",
            "37.221.93.128"
        )

        fun isBogusSinkholeIp(ip: String?): Boolean {
            val s = (ip ?: "").trim()
            return s.isEmpty() || s == "0.0.0.0" || s.startsWith("127.") || s == "255.255.255.255"
        }

        fun hasValidAAnswer(packet: ByteArray?, qType: Int): Boolean {
            if (packet == null || packet.size < 12 || DnsCodec.getRcode(packet) != 0) return false
            if (qType != DnsCodec.TYPE_A) return true
            if (DnsCodec.hasSinkholeARecord(packet)) return false
            val ips = DnsCodec.parseAnswerIpv4s(packet)
            if (ips.isEmpty()) return true
            return ips.any { !isBogusSinkholeIp(it) }
        }

        fun isAiPlusDotHost(host: String): Boolean {
            val h = host.lowercase().trimEnd('.')
            if (isGoogleAiRelayHost(h)) return true
            if (SettingsSnapshot.matchesAny(h, AppSettings.PACK_OPENAI)) return true
            if (SettingsSnapshot.matchesAny(h, AppSettings.PACK_CLAUDE)) return true
            if (SettingsSnapshot.matchesAny(h, AppSettings.PACK_DEV_AI)) return true
            return false
        }

        fun isGoogleAiRelayHost(host: String): Boolean {
            val h = host.lowercase().trimEnd('.')
            if (h == "gemini.gstatic.com") return true
            if (h == "gstatic.com" || h.endsWith(".gstatic.com")) return false
            return SettingsSnapshot.matchesAny(h, AppSettings.PACK_GOOGLE_AI) ||
                (AppSettings.importedAiDomainsCached.isNotEmpty() &&
                    (h.contains("google") || h.contains("gemini") || h.contains("deepmind") || h.contains("antigravity")) &&
                    SettingsSnapshot.matchesAny(h, AppSettings.importedAiDomainsCached))
        }

        private val GOOGLE_V4_CIDRS: List<Pair<Long, Long>> = listOf(
            "64.233.0.0" to 16,
            "66.102.0.0" to 16,
            "66.249.0.0" to 16,
            "72.14.0.0" to 16,
            "74.125.0.0" to 16,
            "108.177.0.0" to 17,
            "142.250.0.0" to 15,
            "172.217.0.0" to 16,
            "172.253.0.0" to 16,
            "173.194.0.0" to 16,
            "192.178.0.0" to 15,
            "209.85.128.0" to 17,
            "216.58.0.0" to 16,
            "216.239.0.0" to 16
        ).map { (ip, prefix) ->
            val mask = if (prefix == 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
            (ipv4ToLong(ip) and mask) to mask
        }

        private fun ipv4ToLong(ip: String): Long {
            val parts = ip.trim().split('.')
            if (parts.size != 4) return 0L
            return ((parts[0].toLongOrNull() ?: 0L) shl 24) or
                ((parts[1].toLongOrNull() ?: 0L) shl 16) or
                ((parts[2].toLongOrNull() ?: 0L) shl 8) or
                (parts[3].toLongOrNull() ?: 0L)
        }

        private val ANTHROPIC_V4_CIDRS: List<Pair<Long, Long>> = listOf(
            "160.79.104.0" to 23
        ).map { (ip, prefix) ->
            val mask = if (prefix == 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
            (ipv4ToLong(ip) and mask) to mask
        }

        private val CLOUDFLARE_V4_CIDRS: List<Pair<Long, Long>> = listOf(
            "104.16.0.0" to 12,
            "162.158.0.0" to 15,
            "172.64.0.0" to 13,
            "188.114.96.0" to 22,
            "8.47.69.0" to 24,
            "8.6.112.0" to 24
        ).map { (ip, prefix) ->
            val mask = if (prefix == 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
            (ipv4ToLong(ip) and mask) to mask
        }

        private fun matchesCidrs(ip: String, cidrs: List<Pair<Long, Long>>): Boolean {
            val v = ipv4ToLong(ip)
            if (v == 0L) return false
            for ((net, mask) in cidrs) {
                if ((v and mask) == net) return true
            }
            return false
        }

        fun looksGoogle(ip: String): Boolean = matchesCidrs(ip, GOOGLE_V4_CIDRS)

        fun looksAnthropicDirect(ip: String): Boolean = matchesCidrs(ip, ANTHROPIC_V4_CIDRS)

        fun looksCloudflare(ip: String): Boolean = matchesCidrs(ip, CLOUDFLARE_V4_CIDRS)

        private val GITHUB_V4_CIDRS: List<Pair<Long, Long>> = listOf(
            "140.82.112.0" to 20
        ).map { (ip, prefix) ->
            val mask = if (prefix == 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
            (ipv4ToLong(ip) and mask) to mask
        }

        private val VERCEL_V4_CIDRS: List<Pair<Long, Long>> = listOf(
            "76.76.21.0" to 24
        ).map { (ip, prefix) ->
            val mask = if (prefix == 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
            (ipv4ToLong(ip) and mask) to mask
        }

        fun looksGitHubDirect(ip: String): Boolean = matchesCidrs(ip, GITHUB_V4_CIDRS)

        fun looksVercelDirect(ip: String): Boolean = matchesCidrs(ip, VERCEL_V4_CIDRS)

        fun isKnownDirectGeoBlockedIp(host: String, ip: String): Boolean {
            val h = host.lowercase().trimEnd('.')
            if (isGoogleAiRelayHost(h) && looksGoogle(ip)) return true
            if (SettingsSnapshot.matchesAny(h, AppSettings.PACK_CLAUDE)) {
                if (looksAnthropicDirect(ip) || looksCloudflare(ip)) return true
            }
            if (SettingsSnapshot.matchesAny(h, AppSettings.PACK_OPENAI) ||
                h == "grok.com" || h.endsWith(".grok.com") ||
                h == "x.ai" || h.endsWith(".x.ai")
            ) {
                if (looksCloudflare(ip)) return true
            }
            if (h == "copilot.github.com" || h == "api.githubcopilot.com") {
                if (looksGitHubDirect(ip)) return true
            }
            if (h == "cursor.com" || h.endsWith(".cursor.com") || h == "cursor.sh" || h.endsWith(".cursor.sh")) {
                if (looksVercelDirect(ip) || looksCloudflare(ip)) return true
            }
            if (h == "elevenlabs.io" || h.endsWith(".elevenlabs.io")) {
                if (looksCloudflare(ip) || looksGoogle(ip)) return true
            }
            return false
        }

        fun parseCustomDoh(raw: String): DohProviderSpec? {
            val s = raw.trim()
            if (!s.startsWith("https://")) return null
            val parts = s.split('|', limit = 2)
            val urlPart = parts[0].trim()
            val bs = if (parts.size > 1) {
                parts[1].replace(';', ',').split(',').map { it.trim() }.filter { it.isNotEmpty() }
            } else {
                emptyList()
            }
            val host = try { URI(urlPart).host?.lowercase() ?: "" } catch (_: Exception) { "" }
            if (host.isEmpty()) return null
            return DohProviderSpec(name = host, url = urlPart, host = host, bootstrapIps = bs)
        }
    }
}
