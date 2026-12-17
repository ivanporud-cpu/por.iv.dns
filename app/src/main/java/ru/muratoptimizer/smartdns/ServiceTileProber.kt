package ru.muratoptimizer.smartdns

import android.content.Context
import android.os.Build
import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import ru.muratoptimizer.smartdns.telegram.TelegramProxyTester
import ru.muratoptimizer.smartdns.telegram.TelegramSocksProxy
import ru.muratoptimizer.smartdns.vless.VlessCatalog
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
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

    val VLESS_CAROUSEL_KEYS: List<String> = listOf(
        "gemini",
        "youtube",
        "telegram",
        "chatgpt",
        "claude",
        "grok",
        "cursor",
        "copilot",
        "elevenlabs",
        "perplexity"
    )

    private val AI_PRIMARY_HOSTS: Map<String, List<String>> = mapOf(
        "gemini" to listOf("gemini.google.com", "generativelanguage.googleapis.com"),
        "chatgpt" to listOf("chatgpt.com", "api.openai.com"),
        "claude" to listOf("claude.ai"),
        "grok" to listOf("grok.com"),
        "cursor" to listOf("cursor.com"),
        "copilot" to listOf("copilot.github.com"),
        "elevenlabs" to listOf("elevenlabs.io")
    )

    private val HOST_PROBE_PATHS: Map<String, String?> = mapOf(
        "gemini.google.com" to "/app",
        "generativelanguage.googleapis.com" to "/v1beta/models",
        "aistudio.google.com" to "/welcome",
        "antigravity.google" to "/",
        "chatgpt.com" to "/",
        "claude.ai" to "/",
        "grok.com" to "/",
        "cursor.com" to "/",
        "elevenlabs.io" to "/",
        "daily-cloudcode-pa.googleapis.com" to null,
        "cloudcode-pa.googleapis.com" to null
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

    private const val PROBE_TIMEOUT_MS = 2800
    private const val VLESS_PROBE_TIMEOUT_MS = 3400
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
        if (vpnRunning && settings.vlessEnabled) {
            return probeTileViaVlessXray(key)
        }
        return when (key) {
            "youtube" -> probeDpiService("youtube", YOUTUBE_HOSTS, settings, vpnRunning, forceFresh)
            "perplexity" -> probeDpiService("perplexity", PERPLEXITY_HOSTS, settings, vpnRunning, forceFresh)
            "telegram" -> probeTelegram(settings, vpnRunning, activeTgSocks, tgSocksPool)
            else -> probeAiTile(context, key, settings, vpnRunning, aiResults, forceFresh)
        }
    }

    private fun probeTileViaVlessXray(key: String): TileProbeOutcome {
        val port = VlessCatalog.LOCAL_VLESS_SOCKS_PORT
        return when (key) {
            "gemini" -> {
                val (ok, ms, err) = httpProbeViaVlessSocks5(port, "gemini.google.com", "/app", checkGeoblock = true, allowCfChallenge = false)
                if (ok) TileProbeOutcome(key, true, ms, "VLESS · ${ms} мс")
                else TileProbeOutcome(key, false, 0, err)
            }
            "youtube" -> {
                val (ok, ms, err) = httpProbeViaVlessSocks5(port, "www.youtube.com", "/generate_204", checkGeoblock = false, allowCfChallenge = false)
                if (ok) TileProbeOutcome(key, true, ms, "VLESS · ${ms} мс")
                else TileProbeOutcome(key, false, 0, err)
            }
            "telegram" -> {
                val (okHttp, msHttp, errHttp) = httpProbeViaVlessSocks5(port, "telegram.org", "/", checkGeoblock = false, allowCfChallenge = false)
                if (okHttp) return TileProbeOutcome(key, true, msHttp, "VLESS · ${msHttp} мс")
                val (okDc, msDc, _) = tlsViaVlessDomainOrIp(port, "149.154.167.99", "web.telegram.org")
                if (okDc) TileProbeOutcome(key, true, msDc, "VLESS · ${msDc} мс")
                else TileProbeOutcome(key, false, 0, errHttp)
            }
            "chatgpt" -> {
                val (ok1, ms1, err1) = httpProbeViaVlessSocks5(port, "chatgpt.com", "/robots.txt", checkGeoblock = true, allowCfChallenge = false)
                if (ok1) TileProbeOutcome(key, true, ms1, "VLESS · ${ms1} мс")
                else TileProbeOutcome(key, false, 0, err1)
            }
            "claude" -> {
                val (ok1, ms1, err1) = httpProbeViaVlessSocks5(port, "claude.ai", "/robots.txt", checkGeoblock = true, allowCfChallenge = false)
                if (ok1) TileProbeOutcome(key, true, ms1, "VLESS · ${ms1} мс")
                else TileProbeOutcome(key, false, 0, err1)
            }
            "grok" -> {
                val (ok, ms, err) = httpProbeViaVlessSocks5(port, "grok.com", "/robots.txt", checkGeoblock = true, allowCfChallenge = false)
                if (ok) TileProbeOutcome(key, true, ms, "VLESS · ${ms} мс")
                else TileProbeOutcome(key, false, 0, err)
            }
            "cursor" -> {
                val (ok, ms, err) = httpProbeViaVlessSocks5(port, "cursor.com", "/robots.txt", checkGeoblock = true, allowCfChallenge = false)
                if (ok) TileProbeOutcome(key, true, ms, "VLESS · ${ms} мс")
                else TileProbeOutcome(key, false, 0, err)
            }
            "copilot" -> {
                val (ok, ms, err) = httpProbeViaVlessSocks5(port, "copilot.github.com", "/", checkGeoblock = true, allowCfChallenge = false)
                if (ok) TileProbeOutcome(key, true, ms, "VLESS · ${ms} мс")
                else TileProbeOutcome(key, false, 0, err)
            }
            "elevenlabs" -> {
                val (ok, ms, err) = httpProbeViaVlessSocks5(port, "elevenlabs.io", "/robots.txt", checkGeoblock = true, allowCfChallenge = false)
                if (ok) TileProbeOutcome(key, true, ms, "VLESS · ${ms} мс")
                else TileProbeOutcome(key, false, 0, err)
            }
            "perplexity" -> {
                val (ok, ms, err) = httpProbeViaVlessSocks5(port, "www.perplexity.ai", "/robots.txt", checkGeoblock = true, allowCfChallenge = false)
                if (ok) TileProbeOutcome(key, true, ms, "VLESS · ${ms} мс")
                else TileProbeOutcome(key, false, 0, err)
            }
            else -> TileProbeOutcome(key, false, 0, "неизвестно")
        }
    }

    private fun openVlessSocks5DomainSocket(socksPort: Int, targetHost: String, targetPort: Int, timeoutMs: Int): Pair<Socket?, String> {
        val s = Socket()
        return try {
            s.tcpNoDelay = true
            s.connect(InetSocketAddress("127.0.0.1", socksPort), 1200)
            s.soTimeout = timeoutMs
            val out = s.getOutputStream()
            val inp = DataInputStream(s.getInputStream())

            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            if (inp.readUnsignedByte() != 5 || inp.readUnsignedByte() != 0) {
                s.close(); return null to "Xray не готов"
            }

            val hb = targetHost.toByteArray(Charsets.US_ASCII)
            val req = ByteArray(4 + 1 + hb.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = hb.size.toByte()
            System.arraycopy(hb, 0, req, 5, hb.size)
            req[5 + hb.size] = ((targetPort shr 8) and 0xFF).toByte()
            req[6 + hb.size] = (targetPort and 0xFF).toByte()
            out.write(req)
            out.flush()

            val rv = inp.readUnsignedByte()
            val rep = inp.readUnsignedByte()
            inp.readUnsignedByte()
            val atyp = inp.readUnsignedByte()
            if (rv != 5 || rep != 0) {
                s.close(); return null to "узел не ответил"
            }
            when (atyp) {
                1 -> inp.readFully(ByteArray(6))
                4 -> inp.readFully(ByteArray(18))
                3 -> {
                    val l = inp.readUnsignedByte()
                    inp.readFully(ByteArray(l + 2))
                }
            }
            s to ""
        } catch (_: SocketTimeoutException) {
            try { s.close() } catch (_: Exception) {}
            null to "таймаут"
        } catch (_: Exception) {
            try { s.close() } catch (_: Exception) {}
            null to "Xray выкл."
        }
    }

    private fun httpProbeViaVlessSocks5(
        socksPort: Int,
        targetHost: String,
        path: String,
        checkGeoblock: Boolean,
        allowCfChallenge: Boolean
    ): Triple<Boolean, Int, String> {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            val (sock, connErr) = openVlessSocks5DomainSocket(socksPort, targetHost, 443, VLESS_PROBE_TIMEOUT_MS)
            if (sock == null) return Triple(false, 0, connErr)
            raw = sock

            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, targetHost, 443, true) as SSLSocket
            ssl.soTimeout = VLESS_PROBE_TIMEOUT_MS
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                val p = ssl.sslParameters
                p.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = p
            }
            ssl.startHandshake()
            val sess = ssl.session
            if (!sess.isValid || !HttpsURLConnection.getDefaultHostnameVerifier().verify(targetHost, sess)) {
                return Triple(false, 0, "чужой серт.")
            }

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
            if (n <= 0) return Triple(false, 0, "нет данных")
            val head = String(buf, 0, n, Charsets.UTF_8)
            val firstLine = head.substringBefore("\r\n")
            val code = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            val low = head.lowercase()

            if (checkGeoblock) {
                if (code == 429 ||
                    low.contains("/sorry") ||
                    low.contains("sorry.google") ||
                    low.contains("unusual traffic") ||
                    low.contains("подозрительный трафик") ||
                    low.contains("необычный трафик") ||
                    low.contains("g-recaptcha") ||
                    low.contains("captcha-form")
                ) {
                    return Triple(false, 0, "антибот /sorry/")
                }
                if (code == 451 ||
                    low.contains("available-regions") ||
                    low.contains("unsupported_country") ||
                    low.contains("country_not_supported") ||
                    low.contains("location is not supported") ||
                    low.contains("user is ineligible") ||
                    low.contains("not available in your") ||
                    low.contains("unavailable in your") ||
                    low.contains("недоступен в вашем регионе")
                ) {
                    return Triple(false, 0, "геоблок РФ")
                }
            }

            val isValidHttp = code in 200..399 ||
                (code == 401 && targetHost == "api.openai.com") ||
                (allowCfChallenge && code == 403 && (low.contains("cf-ray") || low.contains("cf-mitigated") || low.contains("just a moment")))

            if (!isValidHttp) {
                return Triple(false, 0, if (code > 0) "HTTP $code" else "нет HTTP")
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
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun tlsViaVlessDomainOrIp(socksPort: Int, targetHostOrIp: String, sniHost: String): Triple<Boolean, Int, String> {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            val (sock, connErr) = openVlessSocks5DomainSocket(socksPort, targetHostOrIp, 443, VLESS_PROBE_TIMEOUT_MS)
            if (sock == null) return Triple(false, 0, connErr)
            raw = sock
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, sniHost, 443, true) as SSLSocket
            ssl.soTimeout = VLESS_PROBE_TIMEOUT_MS
            ssl.startHandshake()
            val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            Triple(true, ms, "OK")
        } catch (_: SocketTimeoutException) {
            Triple(false, 0, "таймаут")
        } catch (_: Exception) {
            Triple(false, 0, "нет связи")
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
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
                    return TileProbeOutcome(key, true, ms, "DPIOff · ${ms} мс")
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
        val proxyToTest = activeTgSocks ?: tgSocksPool.firstOrNull()
        if (proxyToTest != null) {
            val ping = TelegramProxyTester.probeSocks5ToTelegram(proxyToTest, timeoutMs = PROBE_TIMEOUT_MS)
            if (ping > 0) {
                return TileProbeOutcome("telegram", true, ping, "Прокси · ${ping} мс")
            }
        }
        if (vpnRunning && settings.dpiEnabled) {
            val (okDpi, msDpi, _) = tlsHandshakeViaLocalSocks5("149.154.167.99", "telegram.org", PROBE_TIMEOUT_MS)
            if (okDpi) {
                return TileProbeOutcome("telegram", true, msDpi, "DPIOff · ${msDpi} мс")
            }
        }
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

        val primaryHost = hosts.first()
        val primaryIp = resolveAiTargetIp(primaryHost, settings, vpnRunning, pinnedMap, activeAiEval, forceFresh)
        if (primaryIp.isEmpty()) {
            return TileProbeOutcome(key, false, 0, if (vpnRunning) "DNS не отвечает" else "нет маршрута")
        }
        if (SmartDnsResolver.isKnownDirectGeoBlockedIp(primaryHost, primaryIp)) {
            return TileProbeOutcome(key, false, 0, "геоблок РФ")
        }

        val (okDirect, msDirect, errDirect) = tlsHandshakeDirect(primaryIp, primaryHost, PROBE_TIMEOUT_MS, checkHttp = true)
        if (okDirect) {
            if (key == "gemini" && hosts.size > 1) {
                val secHost = hosts[1]
                val secIp = resolveAiTargetIp(secHost, settings, vpnRunning, pinnedMap, activeAiEval, forceFresh)
                if (secIp.isNotEmpty() && SmartDnsResolver.isKnownDirectGeoBlockedIp(secHost, secIp)) {
                    return TileProbeOutcome(key, false, 0, "геоблок API")
                }
            }
            return TileProbeOutcome(key, true, msDirect, "${msDirect} мс")
        }
        if (errDirect.contains("заблок") || errDirect.contains("/sorry/") || errDirect.contains("геоблок") ||
            errDirect.contains("429") || errDirect.contains("403") || errDirect.contains("чужой серт")
        ) {
            return TileProbeOutcome(key, false, 0, errDirect)
        }

        if (vpnRunning && settings.dpiEnabled) {
            val (okDpi, msDpi, errDpi) = tlsHandshakeViaLocalSocks5(primaryIp, primaryHost, PROBE_TIMEOUT_MS, checkHttp = true)
            if (okDpi) {
                return TileProbeOutcome(key, true, msDpi, "${msDpi} мс")
            }
            return TileProbeOutcome(key, false, 0, errDpi.ifBlank { errDirect })
        }
        return TileProbeOutcome(key, false, 0, errDirect)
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
        // Когда VPN работает, проверяем ТОЛЬКО живой резолв через текущий туннель (не старый кэш/пин!)
        if (vpnRunning) {
            return if (settings.dpiEnabled) {
                queryUdpSingleA("127.0.0.1", DpiProtocol.LOCAL_SMARTDNS_PORT, host, 1400)
            } else {
                try {
                    InetAddress.getAllByName(host)
                        .filterIsInstance<Inet4Address>()
                        .mapNotNull { it.hostAddress }
                        .firstOrNull { !it.startsWith("0.") && !it.startsWith("127.") && !it.startsWith("10.") }
                        .orEmpty()
                } catch (_: Exception) {
                    ""
                }
            }
        }

        val pinned = pinnedMap[host]?.ips
            ?.map { it.ip }
            ?.firstOrNull { it.isNotBlank() && !SmartDnsResolver.isKnownDirectGeoBlockedIp(host, it) }
        if (!pinned.isNullOrEmpty()) return pinned

        val evalIp = activeAiEval?.targetResults
            ?.firstOrNull { it.host == host && it.ok && it.ip.isNotBlank() && !SmartDnsResolver.isKnownDirectGeoBlockedIp(host, it.ip) }
            ?.ip
        if (!evalIp.isNullOrEmpty()) return evalIp

        val now = System.currentTimeMillis()
        val cacheKey = "ai:${settings.activeStrategyId}:$host"
        if (!forceFresh) {
            resolvedIpCache[cacheKey]?.let { (cachedIp, ts) ->
                if (now - ts < 60_000L && cachedIp.isNotEmpty()) return cachedIp
            }
        }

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

    private fun verifyHttpOnSslSocket(sslSock: SSLSocket, host: String): Pair<Boolean, String> {
        val probePath = if (HOST_PROBE_PATHS.containsKey(host)) {
            HOST_PROBE_PATHS[host] ?: return true to "TLS OK"
        } else {
            "/"
        }
        val reqBytes = (
            "GET $probePath HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36\r\n" +
                "Accept: text/html,application/json,*/*;q=0.8\r\n" +
                "Accept-Encoding: identity\r\n" +
                "Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
        sslSock.outputStream.write(reqBytes)
        sslSock.outputStream.flush()

        val inp = sslSock.inputStream
        val out = ByteArrayOutputStream()
        val buf = ByteArray(2048)
        while (out.size() < 8192) {
            val n = try { inp.read(buf) } catch (_: Exception) { break }
            if (n <= 0) break
            out.write(buf, 0, n)
            val s = String(out.toByteArray(), Charsets.UTF_8)
            if (s.contains("\r\n\r\n") && out.size() >= 1536) break
        }
        val raw = String(out.toByteArray(), Charsets.UTF_8)
        val headEnd = raw.indexOf("\r\n\r\n")
        val headerPart = if (headEnd > 0) raw.substring(0, headEnd) else raw
        val bodyPart = if (headEnd > 0) raw.substring(headEnd + 4) else ""
        val firstLine = headerPart.lineSequence().firstOrNull()?.trim() ?: ""
        val code = if (firstLine.startsWith("HTTP/")) {
            firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
        } else 0
        if (code == 0) return false to "нет HTTP-ответа"
        val loc = headerPart.lineSequence()
            .firstOrNull { it.startsWith("location:", ignoreCase = true) }
            ?.substringAfter(':')
            ?.trim()
            ?: ""
        val (okCls, _, detCls) = RouteRanker.classifyHttpResponse(
            statusCode = code,
            location = loc,
            headerPart = headerPart,
            bodyPart = bodyPart,
            targetHost = host,
            hasBrowserPath = true
        )
        return okCls to detCls
    }

    private fun tlsHandshakeDirect(ip: String, sniHost: String, timeoutMs: Int, checkHttp: Boolean = false): Triple<Boolean, Int, String> {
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
            if (checkHttp) {
                val (okHttp, errHttp) = verifyHttpOnSslSocket(sslSock, sniHost)
                if (!okHttp) return Triple(false, 0, errHttp)
            }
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

    private fun tlsHandshakeViaLocalSocks5(ip: String, sniHost: String, timeoutMs: Int, checkHttp: Boolean = false): Triple<Boolean, Int, String> {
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

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            if (inp.readUnsignedByte() != 0x05 || inp.readUnsignedByte() != 0x00) {
                return Triple(false, 0, "DPIOff не готов")
            }

            val req = byteArrayOf(
                0x05, 0x01, 0x00, 0x01,
                ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3],
                0x01, 0xBB.toByte()
            )
            out.write(req)
            out.flush()

            val rVer = inp.readUnsignedByte()
            val rRep = inp.readUnsignedByte()
            inp.readUnsignedByte()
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
            if (checkHttp) {
                val (okHttp, errHttp) = verifyHttpOnSslSocket(sslSock, sniHost)
                if (!okHttp) return Triple(false, 0, errHttp)
            }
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
