package ru.muratoptimizer.smartdns

import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

data class DohProviderSpec(
    val name: String,
    val url: String,
    val host: String,
    val bootstrapIps: List<String>
)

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
    private val providerCooldownUntil = ConcurrentHashMap<String, Long>()

    @Volatile
    private var pinnedRoutes: Map<String, RankedHost> = emptyMap()

    // Ограничиваем параллельные запросы к DoH (макс. 4 одновременно), чтобы шквал запросов приложения Gemini не вызывал 429/бан
    private val dohSemaphore = Semaphore(4, true)
    private val racePool = Executors.newCachedThreadPool()

    private val freshTtlMs = 300_000L   // 5 минут свежий кэш
    private val staleTtlMs = 600_000L   // до 10 минут аварийный stale-ответ при сбое DoH
    private val livenessAliveTtlMs = 60_000L
    private val livenessDeadTtlMs = 20_000L
    private val dnsMediaType = "application/dns-message".toMediaType()

    private val protectedSocketFactory = object : SocketFactory() {
        private val delegate = SocketFactory.getDefault()
        override fun createSocket(): Socket = delegate.createSocket().also { protectSocket?.invoke(it) }
        override fun createSocket(host: String?, port: Int): Socket = createSocket().apply {
            connect(InetSocketAddress(host ?: "", port), 4500)
        }
        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            createSocket().apply {
                if (localHost != null) bind(InetSocketAddress(localHost, localPort))
                connect(InetSocketAddress(host ?: "", port), 4500)
            }
        override fun createSocket(host: InetAddress?, port: Int): Socket = createSocket().apply {
            connect(InetSocketAddress(host, port), 4500)
        }
        override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            createSocket().apply {
                if (localAddress != null) bind(InetSocketAddress(localAddress, localPort))
                connect(InetSocketAddress(address, port), 4500)
            }
    }

    private val bootstrapMap = ConcurrentHashMap<String, List<InetAddress>>()

    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(3500, TimeUnit.MILLISECONDS)
        .readTimeout(3500, TimeUnit.MILLISECONDS)
        .writeTimeout(3500, TimeUnit.MILLISECONDS)
        .connectionPool(ConnectionPool(8, 2, TimeUnit.MINUTES))
        .socketFactory(protectedSocketFactory)
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val preset = bootstrapMap[hostname.lowercase()]
                if (!preset.isNullOrEmpty()) return preset
                return Dns.SYSTEM.lookup(hostname)
            }
        })
        .build()

    init {
        registerBootstrap("eu.geohide.ru", listOf("217.60.245.219", "217.60.245.233"))
        registerBootstrap("dns.dns-ai.ru", listOf("45.151.102.219", "194.87.196.13"))
    }

    fun updatePinnedRoutes(routes: Map<String, RankedHost>) {
        pinnedRoutes = routes
    }

    private fun registerBootstrap(host: String, ips: List<String>) {
        val addrs = ips.mapNotNull { ip ->
            try {
                InetAddress.getByName(ip)
            } catch (_: Exception) {
                null
            }
        }
        if (addrs.isNotEmpty()) {
            bootstrapMap[host.lowercase()] = addrs
        }
    }

    fun clearCache() {
        dnsCache.clear()
        livenessCache.clear()
        providerCooldownUntil.clear()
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

    /**
     * Параллельный сбор всех IP-кандидатов со всех включённых DoH-провайдеров (используется в RouteRanker).
     */
    fun collectCandidateIpsParallel(host: String, settings: SettingsSnapshot): List<Pair<String, String>> {
        val providers = buildProviderList(settings)
        val query = DnsCodec.buildQueryPacket(host, DnsCodec.TYPE_A)
        val tasks = providers.map { prov ->
            Callable {
                val ans = queryDohOnce(prov, query, ignoreCooldown = true)
                val ips = if (ans != null) DnsCodec.parseAnswerIpv4s(ans) else emptyList()
                prov.name to ips
            }
        }
        val out = mutableListOf<Pair<String, String>>()
        val seen = HashSet<String>()
        try {
            val futures = racePool.invokeAll(tasks, 4200L, TimeUnit.MILLISECONDS)
            for (f in futures) {
                if (f.isCancelled) continue
                val pair = try {
                    f.get()
                } catch (_: Exception) {
                    null
                } ?: continue
                for (ip in pair.second) {
                    if (seen.add(ip)) {
                        out.add(ip to pair.first)
                    }
                }
            }
        } catch (_: Exception) {
        }
        return out
    }

    fun resolvePacket(queryWire: ByteArray, settings: SettingsSnapshot): ByteArray {
        val q = DnsCodec.parseQuestion(queryWire) ?: return DnsCodec.buildServFailResponse(queryWire)
        val host = q.qName
        val t0 = System.nanoTime()
        val useSmart = settings.shouldRouteViaSmartDns(host)

        // 1) Прямые домены (.ru / .рф / gstatic.com / телеметрия Android / LAN) — быстрый прямой UDP-запрос
        if (!useSmart) {
            val cacheKey = "dir:$host:${q.qType}"
            val cached = getFreshCache(cacheKey)
            if (cached != null) {
                VpnStateBus.recordEvent(host, q.qType, "DIRECT", cached.firstIp, 0, true, fromCache = true)
                return DnsCodec.rewriteTxId(cached.responseWire, queryWire)
            }
            val directResp = forwardDirectUdp(queryWire, settings.directUpstreamDns)
            val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
            if (directResp != null) {
                val ip = DnsCodec.parseAnswerIpv4s(directResp).firstOrNull() ?: "ok"
                dnsCache[cacheKey] = CacheEntry(System.currentTimeMillis(), directResp, "DIRECT", ip)
                VpnStateBus.recordEvent(host, q.qType, "DIRECT", ip, ms, true)
                return DnsCodec.rewriteTxId(directResp, queryWire)
            }
            VpnStateBus.recordEvent(host, q.qType, "DIRECT", "timeout", ms, false)
            return DnsCodec.buildServFailResponse(queryWire)
        }

        // 2) Защита от утечки IPv6 / QUIC для зарубежных доменов (как answered_locally в relay.rs)
        if (settings.blockIpv6OnSmartDns && (q.qType == DnsCodec.TYPE_AAAA || q.qType == DnsCodec.TYPE_HTTPS || q.qType == DnsCodec.TYPE_SVCB)) {
            return DnsCodec.buildEmptyNoErrorResponse(queryWire)
        }

        // 3) ПРИОРИТЕТ 0: Локально закреплённые проверенные IP от RouteRanker (0 мс, 0 запросов в DoH!)
        if (q.qType == DnsCodec.TYPE_A) {
            val pinResp = tryResolveFromPins(host, queryWire)
            if (pinResp != null) {
                return pinResp
            }
        }

        // 4) ПРИОРИТЕТ 1: Свежий кэш SmartDNS (5 минут)
        val cacheKey = "sdns:$host:${q.qType}"
        val cached = getFreshCache(cacheKey)
        if (cached != null) {
            VpnStateBus.recordEvent(host, q.qType, cached.provider, cached.firstIp, 0, true, fromCache = true)
            return DnsCodec.rewriteTxId(cached.responseWire, queryWire)
        }

        // 5) ПРИОРИТЕТ 2: Параллельная гонка DoH-провайдеров (с singleflight и защитой от rate-limit)
        val lock = inflightLocks.computeIfAbsent(cacheKey) { Any() }
        synchronized(lock) {
            try {
                val cached2 = getFreshCache(cacheKey)
                if (cached2 != null) {
                    VpnStateBus.recordEvent(host, q.qType, cached2.provider, cached2.firstIp, 0, true, fromCache = true)
                    return DnsCodec.rewriteTxId(cached2.responseWire, queryWire)
                }

                val providers = buildProviderList(settings)
                val (bestResp, bestProvider, bestIp, gotSubstituted) = raceDohProviders(providers, queryWire)

                var finalResp = bestResp
                var finalProv = bestProvider
                var finalIp = bestIp

                // Если DoH не дал подмену для известных Google AI-хостов — берём проверенный пин-лидер или GeoHide TLS-фронтенды
                if (!gotSubstituted && q.qType == DnsCodec.TYPE_A && isGoogleAiRelayHost(host)) {
                    val pinnedFallbackIps = bestPinnedRelayIps()
                    if (pinnedFallbackIps.isNotEmpty()) {
                        finalResp = DnsCodec.buildSyntheticAResponse(queryWire, pinnedFallbackIps, ttlSec = 120)
                        finalProv = "pin-relay"
                        finalIp = pinnedFallbackIps.first()
                    } else if (settings.useGeohide) {
                        val aliveSeeds = GEOHIDE_FALLBACK_V4.filter { isIpAlive(it) }.ifEmpty { GEOHIDE_FALLBACK_V4.take(4) }
                        finalResp = DnsCodec.buildSyntheticAResponse(queryWire, aliveSeeds.take(3), ttlSec = 120)
                        finalProv = "geohide-tls"
                        finalIp = aliveSeeds.first()
                    }
                }

                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                if (finalResp != null) {
                    dnsCache[cacheKey] = CacheEntry(System.currentTimeMillis(), finalResp, finalProv, finalIp)
                    VpnStateBus.recordEvent(host, q.qType, finalProv, finalIp, ms, true)
                    return DnsCodec.rewriteTxId(finalResp, queryWire)
                }

                // Аварийный stale-кэш (до 10 минут), если DoH временно замолчал
                val stale = getStaleCache(cacheKey)
                if (stale != null) {
                    VpnStateBus.recordEvent(host, q.qType, "stale", stale.firstIp, ms, true, fromCache = true)
                    return DnsCodec.rewriteTxId(stale.responseWire, queryWire)
                }

                // Последний фоллбек: прямой UDP DNS, чтобы браузер не зависал
                val fallback = forwardDirectUdp(queryWire, settings.directUpstreamDns)
                if (fallback != null) {
                    val ip = DnsCodec.parseAnswerIpv4s(fallback).firstOrNull() ?: "ok"
                    VpnStateBus.recordEvent(host, q.qType, "DIRECT", ip, ms, true)
                    return DnsCodec.rewriteTxId(fallback, queryWire)
                }

                VpnStateBus.recordEvent(host, q.qType, "ERROR", "no answer", ms, false)
                return DnsCodec.buildServFailResponse(queryWire)
            } finally {
                inflightLocks.remove(cacheKey, lock)
            }
        }
    }

    private fun tryResolveFromPins(host: String, queryWire: ByteArray): ByteArray? {
        val exact = pinnedRoutes[host]
        if (exact != null && exact.ips.isNotEmpty()) {
            val aliveIps = exact.ips.map { it.ip }.filter { isIpAlive(it) }
            val chosen = if (aliveIps.isNotEmpty()) aliveIps else exact.ips.map { it.ip }
            val wire = DnsCodec.buildSyntheticAResponse(queryWire, chosen, ttlSec = 90)
            VpnStateBus.recordEvent(host, DnsCodec.TYPE_A, "PIN", chosen.first(), 0, true, fromCache = true)
            return DnsCodec.rewriteTxId(wire, queryWire)
        }
        // Для вспомогательных доменов мобильного приложения Gemini (waa-pa, signaler-pa, assistant-s3-pa, robin-pa и др.)
        // сразу отдаём проверенный лучший релей, чтобы при открытии Gemini App вообще не слать шквал в DoH!
        if (isGoogleAiRelayHost(host)) {
            val relayIps = bestPinnedRelayIps()
            if (relayIps.isNotEmpty()) {
                val wire = DnsCodec.buildSyntheticAResponse(queryWire, relayIps, ttlSec = 90)
                VpnStateBus.recordEvent(host, DnsCodec.TYPE_A, "PIN-AI", relayIps.first(), 0, true, fromCache = true)
                return DnsCodec.rewriteTxId(wire, queryWire)
            }
        }
        return null
    }

    private fun bestPinnedRelayIps(): List<String> {
        val preferred = pinnedRoutes["gemini.google.com"]
            ?: pinnedRoutes["generativelanguage.googleapis.com"]
            ?: pinnedRoutes["aistudio.google.com"]
            ?: pinnedRoutes.values.firstOrNull()
            ?: return emptyList()
        val alive = preferred.ips.map { it.ip }.filter { isIpAlive(it) }
        return if (alive.isNotEmpty()) alive else preferred.ips.map { it.ip }
    }

    private fun isIpAlive(ip: String): Boolean {
        val now = System.currentTimeMillis()
        val prev = livenessCache[ip]
        if (prev != null) {
            val ttl = if (prev.alive) livenessAliveTtlMs else livenessDeadTtlMs
            if (now - prev.checkedAtMs < ttl) {
                return prev.alive
            }
        }
        val alive = try {
            protectedSocketFactory.createSocket().use { s ->
                s.connect(InetSocketAddress(ip, 443), 1200)
                true
            }
        } catch (exc: Exception) {
            DiagLogger.w("ALIVE", "TCP:443 до $ip недоступен: ${exc.javaClass.simpleName}: ${exc.message}")
            false
        }
        livenessCache[ip] = LivenessEntry(alive, now)
        return alive
    }

    private data class RaceOutcome(
        val resp: ByteArray?,
        val provider: String,
        val firstIp: String,
        val substituted: Boolean
    )

    private fun raceDohProviders(providers: List<DohProviderSpec>, queryWire: ByteArray): RaceOutcome {
        if (providers.size == 1) {
            val p = providers[0]
            val ans = queryDohOnce(p, queryWire)
            if (ans != null) {
                val ip = DnsCodec.parseAnswerIpv4s(ans).firstOrNull() ?: ""
                return RaceOutcome(ans, p.name, ip.ifEmpty { "ok" }, ip.isNotEmpty() && !looksGoogle(ip))
            }
            return RaceOutcome(null, "", "", false)
        }

        val tasks = providers.mapIndexed { idx, prov ->
            Callable {
                val ans = queryDohOnce(prov, queryWire)
                val ip = if (ans != null) DnsCodec.parseAnswerIpv4s(ans).firstOrNull() ?: "" else ""
                val sub = ip.isNotEmpty() && !looksGoogle(ip)
                Triple(idx, prov.name, Triple(ans, ip, sub))
            }
        }

        var best: RaceOutcome = RaceOutcome(null, "", "", false)
        var bestScore = 99
        try {
            val futures = racePool.invokeAll(tasks, 3800L, TimeUnit.MILLISECONDS)
            for (f in futures) {
                if (f.isCancelled) continue
                val res = try {
                    f.get()
                } catch (_: Exception) {
                    null
                } ?: continue
                val provName = res.second
                val ans = res.third.first ?: continue
                val ip = res.third.second
                val sub = res.third.third
                val score = when {
                    sub -> 0
                    ip.isNotEmpty() -> 1
                    else -> 2
                }
                if (score < bestScore) {
                    bestScore = score
                    best = RaceOutcome(ans, provName, ip.ifEmpty { "ok" }, sub)
                }
            }
        } catch (_: Exception) {
        }
        return best
    }

    private fun getFreshCache(key: String): CacheEntry? {
        val entry = dnsCache[key] ?: return null
        if (System.currentTimeMillis() - entry.savedAtMs < freshTtlMs) {
            return entry
        }
        return null
    }

    private fun getStaleCache(key: String): CacheEntry? {
        val entry = dnsCache[key] ?: return null
        if (System.currentTimeMillis() - entry.savedAtMs < staleTtlMs) {
            return entry
        }
        dnsCache.remove(key, entry)
        return null
    }

    private fun queryDohOnce(provider: DohProviderSpec, queryWire: ByteArray, ignoreCooldown: Boolean = false): ByteArray? {
        val now = System.currentTimeMillis()
        if (!ignoreCooldown) {
            val coolUntil = providerCooldownUntil[provider.name] ?: 0L
            if (now < coolUntil) return null
        }

        val acquired = try {
            dohSemaphore.tryAcquire(2500, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            false
        }
        if (!acquired) return null

        val req = Request.Builder()
            .url(provider.url)
            .header("Accept", "application/dns-message")
            .header("User-Agent", "SmartDNS-AndroidTV/1.1")
            .post(queryWire.toRequestBody(dnsMediaType))
            .build()
        val qHost = DnsCodec.parseQuestion(queryWire)?.qName ?: "?"
        val tReq = System.nanoTime()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                val rMs = ((System.nanoTime() - tReq) / 1_000_000L).toInt()
                if (resp.code == 429 || resp.code == 403) {
                    // Мягкая пауза 30 сек при rate-limit, чтобы не усугублять временный бан IP
                    providerCooldownUntil[provider.name] = System.currentTimeMillis() + 30_000L
                    DiagLogger.w("DOH", "${provider.name} HTTP ${resp.code} для $qHost (${rMs}мс) -> cooldown 30с")
                    return null
                }
                if (!resp.isSuccessful) {
                    DiagLogger.w("DOH", "${provider.name} HTTP ${resp.code} для $qHost (${rMs}мс)")
                    return null
                }
                val body = resp.body?.bytes()
                if (body != null && body.size >= 12) {
                    val ips = DnsCodec.parseAnswerIpv4s(body)
                    DiagLogger.d("DOH", "${provider.name} OK ${rMs}мс $qHost -> [${ips.joinToString(",")}]")
                    body
                } else {
                    DiagLogger.w("DOH", "${provider.name} пустой DNS-ответ для $qHost (${body?.size ?: 0} Б)")
                    null
                }
            }
        } catch (exc: Exception) {
            val rMs = ((System.nanoTime() - tReq) / 1_000_000L).toInt()
            DiagLogger.w("DOH", "${provider.name} ошибка для $qHost (${rMs}мс): ${exc.javaClass.simpleName}: ${exc.message}")
            null
        } finally {
            dohSemaphore.release()
        }
    }

    private fun forwardDirectUdp(queryWire: ByteArray, primaryDns: String): ByteArray? {
        val servers = listOf(primaryDns.ifBlank { "77.88.8.8" }, "1.1.1.1").distinct()
        for (srv in servers) {
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket()
                protectDatagram?.invoke(sock)
                sock.soTimeout = 2200
                val addr = InetAddress.getByName(srv)
                sock.send(DatagramPacket(queryWire, queryWire.size, addr, 53))
                val recvBuf = ByteArray(2048)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                sock.receive(recvPkt)
                if (recvPkt.length >= 12) {
                    return recvBuf.copyOf(recvPkt.length)
                }
            } catch (exc: Exception) {
                val qHost = DnsCodec.parseQuestion(queryWire)?.qName ?: "?"
                DiagLogger.w("UDP", "Прямой DNS $srv не ответил для $qHost: ${exc.javaClass.simpleName}: ${exc.message}")
            } finally {
                try {
                    sock?.close()
                } catch (_: Exception) {
                }
            }
        }
        return null
    }

    companion object {
        // Все 10 резервных GeoHide TLS-фронтендов из antigravity-bypass-russia (src/net/provider.rs)
        val GEOHIDE_FALLBACK_V4 = listOf(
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

        fun isGoogleAiRelayHost(host: String): Boolean {
            val h = host.lowercase().trimEnd('.')
            if (h == "gstatic.com" || h.endsWith(".gstatic.com")) return false
            return SettingsSnapshot.matchesAny(h, AppSettings.PACK_GOOGLE_AI)
        }

        // Точные IPv4-диапазоны Google для определения подмены SmartDNS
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

        fun looksGoogle(ip: String): Boolean {
            val v = ipv4ToLong(ip)
            if (v == 0L) return false
            for ((net, mask) in GOOGLE_V4_CIDRS) {
                if ((v and mask) == net) return true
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
            val host = try {
                URI(urlPart).host?.lowercase() ?: ""
            } catch (_: Exception) {
                ""
            }
            if (host.isEmpty()) return null
            return DohProviderSpec(name = host, url = urlPart, host = host, bootstrapIps = bs)
        }
    }
}
