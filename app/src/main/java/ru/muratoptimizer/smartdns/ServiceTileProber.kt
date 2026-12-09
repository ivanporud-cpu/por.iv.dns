package ru.muratoptimizer.smartdns

import android.content.Context
import android.os.Build
import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import ru.muratoptimizer.smartdns.telegram.TelegramProxyTester
import ru.muratoptimizer.smartdns.telegram.TelegramSocksProxy
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class TileProbeOutcome(
    val key: String,
    val ok: Boolean,
    val pingMs: Int = 0,
    val sub: String = "",
    val checkedAtMs: Long = System.currentTimeMillis()
)

/**
 * Лёгкий живой пингер для плиток сервисов и нейросетей на Главном экране.
 * - YouTube и Perplexity проверяются через локальный ByeDPI SOCKS5 (127.0.0.1:1080) при активном VPN+DPI.
 * - Telegram проверяет активный SOCKS5-прокси (или лучший из пула / ByeDPI) реальным TLS к DC Telegram.
 * - Нейросети SmartDNS (Gemini, ChatGPT, Claude, Grok, Cursor, Copilot, ElevenLabs) резолвятся через
 *   пины / локальный SmartDNS / активный DoH-резолвер и замеряют короткий TLS-хендшейк (~2 КБ).
 */
object ServiceTileProber {

    val CAROUSEL_KEYS: List<String> = listOf(
        "youtube",
        "gemini",
        "chatgpt",
        "claude",
        "grok",
        "cursor",
        "copilot",
        "elevenlabs",
        "perplexity"
    )

    private val AI_PRIMARY_HOSTS: Map<String, List<String>> = mapOf(
        "gemini" to listOf("gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com"),
        "chatgpt" to listOf("chatgpt.com", "api.openai.com"),
        "claude" to listOf("claude.ai"),
        "grok" to listOf("grok.com"),
        "cursor" to listOf("cursor.com"),
        "copilot" to listOf("copilot.github.com"),
        "elevenlabs" to listOf("elevenlabs.io")
    )

    private val YOUTUBE_HOSTS: List<String> = listOf(
        "www.youtube.com",
        "i.ytimg.com",
        "youtubei.googleapis.com"
    )

    private val PERPLEXITY_HOSTS: List<String> = listOf(
        "www.perplexity.ai",
        "perplexity.ai"
    )

    private const val PROBE_TIMEOUT_MS = 2600
    private val resolvedIpCache = ConcurrentHashMap<String, Pair<String, Long>>()
    private val fallbackResolver: SmartDnsResolver by lazy { SmartDnsResolver() }

    fun clearCache() {
        resolvedIpCache.clear()
        fallbackResolver.clearCache()
    }

    fun probeTile(
        context: Context,
        key: String,
        settings: SettingsSnapshot,
        vpnRunning: Boolean,
        aiResults: List<StrategyEvalResult>,
        tgSocksPool: List<TelegramSocksProxy>,
        activeTgSocks: TelegramSocksProxy? = null,
        forceFresh: Boolean = false
    ): TileProbeOutcome {
        return when (key) {
            "youtube" -> probeDpiService("youtube", YOUTUBE_HOSTS, settings, vpnRunning, forceFresh)
            "perplexity" -> probeDpiService("perplexity", PERPLEXITY_HOSTS, settings, vpnRunning, forceFresh)
            "telegram" -> probeTelegram(settings, vpnRunning, activeTgSocks, tgSocksPool)
            else -> probeAiTile(context, key, settings, vpnRunning, aiResults, forceFresh)
        }
    }

    private fun probeDpiService(
        key: String,
        hosts: List<String>,
        settings: SettingsSnapshot,
        vpnRunning: Boolean,
        forceFresh: Boolean
    ): TileProbeOutcome {
        val useByeDpi = vpnRunning && settings.dpiEnabled
        var lastErr = "нет доступа"

        for (host in hosts) {
            val ip = resolveDirectIp(host, settings, vpnRunning, forceFresh)
            if (ip.isEmpty()) {
                lastErr = "нет DNS"
                continue
            }
            if (useByeDpi) {
                val (ok, ms, err) = tlsHandshakeViaLocalSocks5(ip, host, PROBE_TIMEOUT_MS)
                if (ok) {
                    return TileProbeOutcome(key, true, ms, "DPI · ${ms} мс")
                }
                lastErr = err
            } else {
                val (ok, ms, err) = tlsHandshakeDirect(ip, host, PROBE_TIMEOUT_MS)
                if (ok) {
                    return TileProbeOutcome(key, true, ms, "${ms} мс")
                }
                lastErr = err
            }
        }
        return TileProbeOutcome(key, false, 0, lastErr)
    }

    private fun probeTelegram(
        settings: SettingsSnapshot,
        vpnRunning: Boolean,
        activeTgSocks: TelegramSocksProxy?,
        tgSocksPool: List<TelegramSocksProxy>
    ): TileProbeOutcome {
        // 1. Если есть активный или резервный SOCKS5-прокси — пингуем реальным TLS к DC Telegram
        val proxyToTest = activeTgSocks ?: tgSocksPool.firstOrNull()
        if (proxyToTest != null) {
            val ping = TelegramProxyTester.probeSocks5ToTelegram(proxyToTest, timeoutMs = PROBE_TIMEOUT_MS)
            if (ping > 0) {
                return TileProbeOutcome("telegram", true, ping, "Прокси · ${ping} мс")
            }
        }
        // 2. Если включён ByeDPI — проверяем telegram.org через локальный SOCKS5 ByeDPI
        if (vpnRunning && settings.dpiEnabled) {
            val (okDpi, msDpi, _) = tlsHandshakeViaLocalSocks5("149.154.167.99", "telegram.org", PROBE_TIMEOUT_MS)
            if (okDpi) {
                return TileProbeOutcome("telegram", true, msDpi, "DPI · ${msDpi} мс")
            }
        }
        // 3. Прямая проверка DC Telegram
        val (ok, ms, err) = tlsHandshakeDirect("149.154.167.99", "telegram.org", PROBE_TIMEOUT_MS)
        return if (ok) {
            TileProbeOutcome("telegram", true, ms, "прямой · ${ms} мс")
        } else {
            TileProbeOutcome("telegram", false, 0, if (proxyToTest != null) "прокси недоступен" else err)
        }
    }

    private fun probeAiTile(
        context: Context,
        key: String,
        settings: SettingsSnapshot,
        vpnRunning: Boolean,
        aiResults: List<StrategyEvalResult>,
        forceFresh: Boolean
    ): TileProbeOutcome {
        if (!settings.dnsEnabled) {
            return TileProbeOutcome(key, false, 0, "SmartDNS выкл.")
        }

        val hosts = AI_PRIMARY_HOSTS[key] ?: return TileProbeOutcome(key, false, 0, "неизвестно")
        val pinnedMap = AppSettings.loadRankedRoutes(context)
        val activeAiEval = aiResults.firstOrNull { it.strategy.id == settings.activeStrategyId && it.targetResults.isNotEmpty() }
            ?: aiResults.firstOrNull { it.targetResults.isNotEmpty() }

        var lastErr = "недоступен"
        for (host in hosts) {
            val ip = resolveAiTargetIp(host, settings, vpnRunning, pinnedMap, activeAiEval, forceFresh)
            if (ip.isEmpty()) {
                lastErr = "нет маршрута"
                continue
            }
            if (SmartDnsResolver.isKnownDirectGeoBlockedIp(host, ip)) {
                lastErr = "геоблок РФ"
                continue
            }

            val (okDirect, msDirect, errDirect) = tlsHandshakeDirect(ip, host, PROBE_TIMEOUT_MS)
            if (okDirect) {
                return TileProbeOutcome(key, true, msDirect, "${msDirect} мс")
            }

            // Если прямой TLS до релея оборвался при включённом ByeDPI — пробуем через локальный SOCKS5:1080
            if (vpnRunning && settings.dpiEnabled) {
                val (okDpi, msDpi, errDpi) = tlsHandshakeViaLocalSocks5(ip, host, PROBE_TIMEOUT_MS)
                if (okDpi) {
                    return TileProbeOutcome(key, true, msDpi, "${msDpi} мс")
                }
                lastErr = errDpi
            } else {
                lastErr = errDirect
            }
        }
        return TileProbeOutcome(key, false, 0, lastErr)
    }

    private fun resolveDirectIp(
        host: String,
        settings: SettingsSnapshot,
        vpnRunning: Boolean,
        forceFresh: Boolean
    ): String {
        val now = System.currentTimeMillis()
        val cacheKey = "dir:$host"
        if (!forceFresh) {
            resolvedIpCache[cacheKey]?.let { (cachedIp, ts) ->
                if (now - ts < 90_000L && cachedIp.isNotEmpty()) return cachedIp
            }
        }
        if (vpnRunning && settings.dpiEnabled) {
            val localIp = queryUdpSingleA("127.0.0.1", DpiProtocol.LOCAL_SMARTDNS_PORT, host, 900)
            if (localIp.isNotEmpty()) {
                resolvedIpCache[cacheKey] = localIp to now
                return localIp
            }
        }
        val primaryDns = settings.directUpstreamDns.trim().ifEmpty { "77.88.8.8" }
        for (dnsIp in listOf("1.1.1.1", "8.8.8.8", primaryDns).distinct()) {
            val ip = queryUdpSingleA(dnsIp, 53, host, 1000)
            if (ip.isNotEmpty()) {
                resolvedIpCache[cacheKey] = ip to now
                return ip
            }
        }
        return ""
    }

    private fun resolveAiTargetIp(
        host: String,
        settings: SettingsSnapshot,
        vpnRunning: Boolean,
        pinnedMap: Map<String, RankedHost>,
        activeAiEval: StrategyEvalResult?,
        forceFresh: Boolean
    ): String {
        // 1. Закреплённые пины (именно их отдаёт SmartDnsResolver в первую очередь)
        val pinned = pinnedMap[host]?.ips
            ?.map { it.ip }
            ?.firstOrNull { it.isNotBlank() && !SmartDnsResolver.isKnownDirectGeoBlockedIp(host, it) }
        if (!pinned.isNullOrEmpty()) return pinned

        // 2. Локальный SmartDNS-сервер 127.0.0.1:1053 (если VPN + DPI запущен)
        if (vpnRunning && settings.dpiEnabled) {
            val localIp = queryUdpSingleA("127.0.0.1", DpiProtocol.LOCAL_SMARTDNS_PORT, host, 1100)
            if (localIp.isNotEmpty() && !SmartDnsResolver.isKnownDirectGeoBlockedIp(host, localIp)) {
                return localIp
            }
        }

        // 3. Результат активной стратегии из последнего скана
        val evalIp = activeAiEval?.targetResults
            ?.firstOrNull { it.host == host && it.ok && it.ip.isNotBlank() && !SmartDnsResolver.isKnownDirectGeoBlockedIp(host, it.ip) }
            ?.ip
        if (!evalIp.isNullOrEmpty()) return evalIp

        // 4. Кэш быстрого резолва
        val now = System.currentTimeMillis()
        val cacheKey = "ai:${settings.activeStrategyId}:$host"
        if (!forceFresh) {
            resolvedIpCache[cacheKey]?.let { (cachedIp, ts) ->
                if (now - ts < 60_000L && cachedIp.isNotEmpty()) return cachedIp
            }
        }

        // 5. Активная стратегия или встроенные DoH-провайдеры (GeoHide / Bezmezhau / dns-ai / свой DoH)
        val strat = settings.activeStrategyOrNull()
        if (strat != null && strat.transport != StrategyTransport.MULTI_AUTO) {
            val (ips, _, _) = fallbackResolver.queryStrategyIpv4(strat, host, 1500)
            val good = ips.firstOrNull { !SmartDnsResolver.isKnownDirectGeoBlockedIp(host, it) }
            if (!good.isNullOrEmpty()) {
                resolvedIpCache[cacheKey] = good to now
                return good
            }
        } else {
            val qWire = DnsCodec.buildQueryPacket(host, DnsCodec.TYPE_A)
            val resp = fallbackResolver.resolvePacket(qWire, settings)
            val ips = DnsCodec.parseAnswerIpv4s(resp)
            val good = ips.firstOrNull { !SmartDnsResolver.isKnownDirectGeoBlockedIp(host, it) }
            if (!good.isNullOrEmpty()) {
                resolvedIpCache[cacheKey] = good to now
                return good
            }
        }
        return ""
    }

    private fun queryUdpSingleA(serverIp: String, port: Int, host: String, timeoutMs: Int): String {
        var dg: DatagramSocket? = null
        return try {
            dg = DatagramSocket()
            dg.soTimeout = timeoutMs
            val q = DnsCodec.buildQueryPacket(host, DnsCodec.TYPE_A)
            val pkt = DatagramPacket(q, q.size, InetAddress.getByName(serverIp), port)
            dg.send(pkt)
            val buf = ByteArray(1024)
            val resp = DatagramPacket(buf, buf.size)
            dg.receive(resp)
            val ips = DnsCodec.parseAnswerIpv4s(buf.copyOf(resp.length))
            ips.firstOrNull { !it.startsWith("0.") && !it.startsWith("127.") && !it.startsWith("10.") } ?: ""
        } catch (_: Exception) {
            ""
        } finally {
            try { dg?.close() } catch (_: Exception) {}
        }
    }

    private fun tlsHandshakeDirect(ip: String, sniHost: String, timeoutMs: Int): Triple<Boolean, Int, String> {
        val t0 = System.nanoTime()
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            rawSock = Socket()
            rawSock.tcpNoDelay = true
            rawSock.connect(InetSocketAddress(ip, 443), timeoutMs)
            rawSock.soTimeout = timeoutMs

            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = sf.createSocket(rawSock, sniHost, 443, true) as SSLSocket
            sslSock.soTimeout = timeoutMs
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                val p = sslSock.sslParameters
                p.endpointIdentificationAlgorithm = "HTTPS"
                sslSock.sslParameters = p
            }
            sslSock.startHandshake()
            val sess = sslSock.session
            if (!sess.isValid || !HttpsURLConnection.getDefaultHostnameVerifier().verify(sniHost, sess)) {
                return Triple(false, 0, "чужой серт.")
            }
            val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            Triple(true, ms, "OK")
        } catch (_: SocketTimeoutException) {
            Triple(false, 0, "таймаут")
        } catch (_: SSLPeerUnverifiedException) {
            Triple(false, 0, "чужой серт.")
        } catch (_: SSLHandshakeException) {
            Triple(false, 0, "обрыв TLS")
        } catch (_: Exception) {
            Triple(false, 0, "нет связи")
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { rawSock?.close() } catch (_: Exception) {}
        }
    }

    private fun tlsHandshakeViaLocalSocks5(ip: String, sniHost: String, timeoutMs: Int): Triple<Boolean, Int, String> {
        val ipBytes = try {
            InetAddress.getByName(ip).address
        } catch (_: Exception) {
            return Triple(false, 0, "ошибка IP")
        }
        if (ipBytes.size != 4) return Triple(false, 0, "ошибка IP")

        val t0 = System.nanoTime()
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            rawSock = Socket()
            rawSock.tcpNoDelay = true
            rawSock.connect(InetSocketAddress(DpiProtocol.VPN_PROXY_HOST, DpiProtocol.VPN_PROXY_PORT), 1200)
            rawSock.soTimeout = timeoutMs

            val out = rawSock.getOutputStream()
            val inp = DataInputStream(rawSock.getInputStream())

            // SOCKS5 greeting
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            if (inp.readUnsignedByte() != 0x05 || inp.readUnsignedByte() != 0x00) {
                return Triple(false, 0, "DPI не готов")
            }

            // SOCKS5 CONNECT to ip:443
            val req = byteArrayOf(
                0x05, 0x01, 0x00, 0x01,
                ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3],
                0x01, 0xBB.toByte()
            )
            out.write(req)
            out.flush()

            val rVer = inp.readUnsignedByte()
            val rRep = inp.readUnsignedByte()
            inp.readUnsignedByte() // RSV
            val rAtyp = inp.readUnsignedByte()
            if (rVer != 0x05 || rRep != 0x00) {
                return Triple(false, 0, "недоступен")
            }
            when (rAtyp) {
                0x01 -> inp.readFully(ByteArray(6))
                0x04 -> inp.readFully(ByteArray(18))
                0x03 -> {
                    val l = inp.readUnsignedByte()
                    inp.readFully(ByteArray(l + 2))
                }
            }

            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = sf.createSocket(rawSock, sniHost, 443, true) as SSLSocket
            sslSock.soTimeout = timeoutMs
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                val p = sslSock.sslParameters
                p.endpointIdentificationAlgorithm = "HTTPS"
                sslSock.sslParameters = p
            }
            sslSock.startHandshake()
            val sess = sslSock.session
            if (!sess.isValid || !HttpsURLConnection.getDefaultHostnameVerifier().verify(sniHost, sess)) {
                return Triple(false, 0, "чужой серт.")
            }
            val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            Triple(true, ms, "OK")
        } catch (_: SocketTimeoutException) {
            Triple(false, 0, "таймаут")
        } catch (_: SSLPeerUnverifiedException) {
            Triple(false, 0, "чужой серт.")
        } catch (_: SSLHandshakeException) {
            Triple(false, 0, "обрыв TLS")
        } catch (_: Exception) {
            Triple(false, 0, "нет связи")
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { rawSock?.close() } catch (_: Exception) {}
        }
    }
}
