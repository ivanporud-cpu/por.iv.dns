package ru.muratoptimizer.smartdns

import android.net.VpnService
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class DohProviderSpec(
    val name: String,
    val url: String,
    val host: String,
    val bootstrapIps: List<String>
)

data class DomainTestResult(
    val ok: Boolean,
    val host: String,
    val ip: String = "",
    val provider: String = "",
    val substituted: Boolean = false,
    val dnsMs: Int = 0,
    val tlsMs: Int = 0,
    val totalMs: Int = 0,
    val cipher: String = "",
    val error: String = ""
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

    private val dnsCache = ConcurrentHashMap<String, CacheEntry>()
    private val inflightLocks = ConcurrentHashMap<String, Any>()
    private val cacheTtlMs = 180_000L
    private val dnsMediaType = "application/dns-message".toMediaType()

    private val protectedSocketFactory = object : SocketFactory() {
        private val delegate = getDefault()
        override fun createSocket(): Socket = delegate.createSocket().also { protectSocket?.invoke(it) }
        override fun createSocket(host: String?, port: Int): Socket = createSocket().apply {
            connect(InetSocketAddress(host, port), 4500)
        }
        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            createSocket().apply {
                if (localHost != null) bind(InetSocketAddress(localHost, localPort))
                connect(InetSocketAddress(host, port), 4500)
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
        .connectTimeout(4, TimeUnit.SECONDS)
        .readTimeout(4, TimeUnit.SECONDS)
        .writeTimeout(4, TimeUnit.SECONDS)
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

    fun resolvePacket(queryWire: ByteArray, settings: SettingsSnapshot): ByteArray {
        val q = DnsCodec.parseQuestion(queryWire) ?: return DnsCodec.buildServFailResponse(queryWire)
        val host = q.qName
        val t0 = System.nanoTime()
        val useSmart = settings.shouldRouteViaSmartDns(host)

        // 1) Прямые домены (.ru / .рф / gstatic.com / LAN) — быстрый прямой UDP-запрос мимо SmartDNS
        if (!useSmart) {
            val cacheKey = "dir:$host:${q.qType}"
            val cached = getValidCache(cacheKey)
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

        // 2) Защита от утечки IPv6 / QUIC для доменов, идущих через SmartDNS SNI-релей
        if (settings.blockIpv6OnSmartDns && (q.qType == DnsCodec.TYPE_AAAA || q.qType == DnsCodec.TYPE_HTTPS || q.qType == DnsCodec.TYPE_SVCB)) {
            return DnsCodec.buildEmptyNoErrorResponse(queryWire)
        }

        // 3) SmartDNS DoH (с кэшем и singleflight по домену)
        val cacheKey = "sdns:$host:${q.qType}"
        val cached = getValidCache(cacheKey)
        if (cached != null) {
            VpnStateBus.recordEvent(host, q.qType, cached.provider, cached.firstIp, 0, true, fromCache = true)
            return DnsCodec.rewriteTxId(cached.responseWire, queryWire)
        }

        val lock = inflightLocks.computeIfAbsent(cacheKey) { Any() }
        synchronized(lock) {
            try {
                val cached2 = getValidCache(cacheKey)
                if (cached2 != null) {
                    VpnStateBus.recordEvent(host, q.qType, cached2.provider, cached2.firstIp, 0, true, fromCache = true)
                    return DnsCodec.rewriteTxId(cached2.responseWire, queryWire)
                }

                val providers = buildProviderList(settings)
                var bestResp: ByteArray? = null
                var bestProvider = ""
                var bestIp = ""
                var gotSubstituted = false

                for (prov in providers) {
                    val ans = queryDohOnce(prov, queryWire) ?: continue
                    val ips = DnsCodec.parseAnswerIpv4s(ans)
                    val firstIp = ips.firstOrNull() ?: ""
                    val sub = firstIp.isNotEmpty() && !looksGoogle(firstIp)

                    if (bestResp == null || sub) {
                        bestResp = ans
                        bestProvider = prov.name
                        bestIp = firstIp.ifEmpty { "ok" }
                    }
                    if (sub) {
                        gotSubstituted = true
                        break
                    }
                }

                // Резервные GeoHide TLS-фронтенды строго для 8 проверенных Google AI-хостов (НИКОГДА для gstatic.com!)
                if (!gotSubstituted && q.qType == DnsCodec.TYPE_A && settings.useGeohide && GEOHIDE_SNI_HOSTS.contains(host)) {
                    val synth = DnsCodec.buildSyntheticAResponse(queryWire, GEOHIDE_FALLBACK_V4.take(4), ttlSec = 120)
                    bestResp = synth
                    bestProvider = "geohide-tls"
                    bestIp = GEOHIDE_FALLBACK_V4[0]
                    gotSubstituted = true
                }

                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                if (bestResp != null) {
                    dnsCache[cacheKey] = CacheEntry(System.currentTimeMillis(), bestResp, bestProvider, bestIp)
                    VpnStateBus.recordEvent(host, q.qType, bestProvider, bestIp, ms, true)
                    return DnsCodec.rewriteTxId(bestResp, queryWire)
                }

                // Аварийный фоллбек на прямой UDP DNS, чтобы браузер не зависал при временном сбое DoH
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

    private fun getValidCache(key: String): CacheEntry? {
        val entry = dnsCache[key] ?: return null
        if (System.currentTimeMillis() - entry.savedAtMs < cacheTtlMs) {
            return entry
        }
        dnsCache.remove(key, entry)
        return null
    }

    private fun queryDohOnce(provider: DohProviderSpec, queryWire: ByteArray): ByteArray? {
        val req = Request.Builder()
            .url(provider.url)
            .header("Accept", "application/dns-message")
            .header("User-Agent", "SmartDNS-AndroidTV/1.0")
            .post(queryWire.toRequestBody(dnsMediaType))
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val body = resp.body?.bytes()
                if (body != null && body.size >= 12) body else null
            }
        } catch (_: Exception) {
            null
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
            } catch (_: Exception) {
            } finally {
                try {
                    sock?.close()
                } catch (_: Exception) {
                }
            }
        }
        return null
    }

    fun testDomain(rawHost: String, settings: SettingsSnapshot): DomainTestResult {
        val host = SettingsSnapshot.normalizeDomain(rawHost).ifEmpty { "gemini.google.com" }
        val tAll = System.nanoTime()
        val providers = buildProviderList(settings)
        val query = DnsCodec.buildQueryPacket(host, DnsCodec.TYPE_A)

        var chosenIp = ""
        var chosenProv = ""
        var substituted = false

        val tDns0 = System.nanoTime()
        for (prov in providers) {
            val ans = queryDohOnce(prov, query) ?: continue
            val ips = DnsCodec.parseAnswerIpv4s(ans)
            for (ip in ips) {
                val sub = !looksGoogle(ip)
                if (chosenIp.isEmpty() || sub) {
                    chosenIp = ip
                    chosenProv = prov.name
                    substituted = sub
                }
                if (sub) break
            }
            if (substituted) break
        }
        if (!substituted && settings.useGeohide && GEOHIDE_SNI_HOSTS.contains(host)) {
            chosenIp = GEOHIDE_FALLBACK_V4[0]
            chosenProv = "geohide-tls"
            substituted = true
        }
        val dnsMs = ((System.nanoTime() - tDns0) / 1_000_000L).toInt()

        if (chosenIp.isEmpty()) {
            return DomainTestResult(
                ok = false,
                host = host,
                dnsMs = dnsMs,
                totalMs = ((System.nanoTime() - tAll) / 1_000_000L).toInt(),
                error = "DoH-провайдеры не вернули IP для $host"
            )
        }

        val tTls0 = System.nanoTime()
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            rawSock = protectedSocketFactory.createSocket()
            rawSock.connect(InetSocketAddress(chosenIp, 443), 5000)
            rawSock.soTimeout = 5000
            val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = sslFactory.createSocket(rawSock, host, 443, true) as SSLSocket
            sslSock.startHandshake()
            val cipher = sslSock.session?.cipherSuite ?: "TLS"
            val tlsMs = ((System.nanoTime() - tTls0) / 1_000_000L).toInt()
            DomainTestResult(
                ok = true,
                host = host,
                ip = chosenIp,
                provider = chosenProv,
                substituted = substituted,
                dnsMs = dnsMs,
                tlsMs = tlsMs,
                totalMs = ((System.nanoTime() - tAll) / 1_000_000L).toInt(),
                cipher = cipher
            )
        } catch (exc: Exception) {
            DomainTestResult(
                ok = false,
                host = host,
                ip = chosenIp,
                provider = chosenProv,
                substituted = substituted,
                dnsMs = dnsMs,
                totalMs = ((System.nanoTime() - tAll) / 1_000_000L).toInt(),
                error = "TLS к $host ($chosenIp) не прошёл: ${exc.message ?: exc.javaClass.simpleName}"
            )
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { rawSock?.close() } catch (_: Exception) {}
        }
    }

    companion object {
        val GEOHIDE_FALLBACK_V4 = listOf(
            "193.233.112.68",
            "193.233.112.88",
            "5.175.161.40",
            "5.175.161.3",
            "45.13.237.213",
            "159.194.200.33"
        )

        val GEOHIDE_SNI_HOSTS = setOf(
            "gemini.google.com",
            "aistudio.google.com",
            "makersuite.google.com",
            "generativelanguage.googleapis.com",
            "notebooklm.google.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "aicode.googleapis.com"
        )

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
