package ru.muratoptimizer.smartdns

import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

enum class FailureStage(val label: String, val advice: String) {
    NO_ADDRESSES(
        "DoH не вернул адресов",
        "Ни один DoH-провайдер не ответил. Проверьте сеть, отключите Частный DNS или включите dns-ai.ru / свой DoH."
    ),
    TCP(
        "TCP:443 недоступен",
        "Оператор блокирует TCP до IP релея. Включите второй DoH-провайдер или проверьте Wi-Fi."
    ),
    TLS(
        "обрыв TLS-рукопожатия",
        "Соединение рвётся на этапе TLS (релей не поддерживает SNI или DPI). Попробуйте другой DoH-провайдер."
    ),
    CERTIFICATE(
        "ошибка сертификата",
        "IP вернул чужой сертификат (не Google) и был отклонён ради безопасности."
    ),
    REGION_BLOCK(
        "региональный редирект",
        "Релей открывается, но Google перенаправляет на /available-regions. Попробуйте другой DoH-провайдер."
    ),
    HTTP(
        "ошибка HTTP 5xx",
        "Релей ответил ошибкой сервера (5xx). Повторите подбор через минуту."
    )
}

data class ProbeTarget(
    val host: String,
    val label: String,
    val browserPath: String? = null // non-null -> GET <path> + check /sorry and /available-regions
)

data class HostRankFailure(
    val host: String,
    val label: String,
    val attempted: Int,
    val stage: FailureStage,
    val sampleError: String
)

data class RouteDiscoveryReport(
    val ranked: List<RankedHost>,
    val failures: List<HostRankFailure>,
    val totalMs: Int
)

private data class SingleIpProbeResult(
    val ip: String,
    val provider: String,
    val ok: Boolean,
    val rttMs: Int = 0,
    val stage: FailureStage = FailureStage.TCP,
    val error: String = ""
)

object RouteRanker {
    private const val MAX_FALLBACKS = 3
    private const val PROBE_TIMEOUT_MS = 4000
    private const val RETRY_PAUSE_MS = 1800L

    val CORE_TARGETS: List<ProbeTarget> = listOf(
        ProbeTarget("gemini.google.com", "Gemini Web", browserPath = "/app"),
        ProbeTarget("generativelanguage.googleapis.com", "Gemini API", browserPath = null),
        ProbeTarget("aistudio.google.com", "AI Studio", browserPath = "/welcome"),
        ProbeTarget("alkalicore-pa.clients6.google.com", "Gemini Backend", browserPath = null),
        ProbeTarget("robinfrontend-pa.googleapis.com", "Gemini App", browserPath = null),
        ProbeTarget("signaler-pa.googleapis.com", "Gemini Stream", browserPath = null),
        ProbeTarget("subscriptionsfirstparty-pa.googleapis.com", "Gemini Sub", browserPath = null)
    )

    fun discoverAndRank(
        resolver: SmartDnsResolver,
        settings: SettingsSnapshot,
        previousPins: Map<String, RankedHost>,
        targets: List<ProbeTarget> = CORE_TARGETS,
        onProgress: (String) -> Unit
    ): RouteDiscoveryReport {
        val tAll = System.nanoTime()
        DiagLogger.i("RANK", "Старт автоподбора (${targets.size} хостов): providers=${settings.enabledProviderNames()}, customDoh=${settings.customDohUrl.ifBlank { "none" }}")
        val rankedList = mutableListOf<RankedHost>()
        var failures = mutableListOf<HostRankFailure>()
        val triedByHost = HashMap<String, List<Pair<String, String>>>()
        val discoveredRelays = LinkedHashMap<String, String>() // живые IP релеев, найденные в текущем прогоне

        for ((idx, target) in targets.withIndex()) {
            onProgress("Подбор ${idx + 1}/${targets.size}: ищу адреса для ${target.label}…")
            val candidates = collectCandidates(
                resolver = resolver,
                settings = settings,
                host = target.host,
                previous = previousPins[target.host],
                discoveredRelays = discoveredRelays
            )
            triedByHost[target.host] = candidates

            if (candidates.isEmpty()) {
                DiagLogger.w("RANK", "✖ ${target.host}: нет IP-кандидатов")
                failures.add(
                    HostRankFailure(
                        host = target.host,
                        label = target.label,
                        attempted = 0,
                        stage = FailureStage.NO_ADDRESSES,
                        sampleError = "Нет подменённых IP"
                    )
                )
                continue
            }

            onProgress("Подбор ${idx + 1}/${targets.size}: проверяю ${candidates.size} IP (TCP→TLS→HTTP) для ${target.label}…")
            val (okIps, failStage, sampleErr) = probeAllCandidates(target, candidates)
            if (okIps.isNotEmpty()) {
                val top = okIps.take(MAX_FALLBACKS)
                rankedList.add(RankedHost(target.host, top, System.currentTimeMillis()))
                for (r in top) {
                    discoveredRelays.putIfAbsent(r.ip, r.provider)
                }
                DiagLogger.i("RANK", "✓ ${target.host}: ${okIps.size}/${candidates.size} OK, топ=${top.joinToString(",") { "${it.ip}(${it.rttMs}ms)" }}")
                onProgress("✓ ${target.label}: прошли ${okIps.size}/${candidates.size}, лучший ${top.first().rttMs} мс (${top.first().ip})")
            } else {
                DiagLogger.w("RANK", "✖ ${target.host}: 0/${candidates.size} OK, стадия=${failStage.name}, err=$sampleErr")
                failures.add(HostRankFailure(target.host, target.label, candidates.size, failStage, sampleErr))
            }
        }

        // Одна автоматическая повторная попытка только если сбои не связаны с отсутствием поддержки SNI на релее
        if (failures.isNotEmpty() && rankedList.isEmpty()) {
            onProgress("Повторная проверка ${failures.size} хост(ов) через 2 сек…")
            try {
                Thread.sleep(RETRY_PAUSE_MS)
            } catch (_: InterruptedException) {
            }
            val stillFailed = mutableListOf<HostRankFailure>()
            for (fail in failures) {
                val target = targets.firstOrNull { it.host == fail.host } ?: continue
                val prevCands = triedByHost[fail.host].orEmpty()
                val freshCands = collectCandidates(resolver, settings, fail.host, previousPins[fail.host], discoveredRelays)
                val merged = mergeCandidates(prevCands, freshCands)
                if (merged.isEmpty()) {
                    stillFailed.add(fail)
                    continue
                }
                onProgress("Повтор: проверяю ${merged.size} IP для ${target.label}…")
                val (okIps, failStage, sampleErr) = probeAllCandidates(target, merged)
                if (okIps.isNotEmpty()) {
                    val top = okIps.take(MAX_FALLBACKS)
                    rankedList.add(RankedHost(target.host, top, System.currentTimeMillis()))
                    for (r in top) discoveredRelays.putIfAbsent(r.ip, r.provider)
                } else {
                    stillFailed.add(HostRankFailure(target.host, target.label, merged.size, failStage, sampleErr))
                }
            }
            failures = stillFailed
        }

        val totalMs = ((System.nanoTime() - tAll) / 1_000_000L).toInt()
        return RouteDiscoveryReport(rankedList, failures, totalMs)
    }

    private fun collectCandidates(
        resolver: SmartDnsResolver,
        settings: SettingsSnapshot,
        host: String,
        previous: RankedHost?,
        discoveredRelays: Map<String, String>
    ): List<Pair<String, String>> {
        val seen = LinkedHashMap<String, String>() // ip -> provider

        // 1) Параллельно опрашиваем ВСЕ включённые DoH-провайдеры (eu.geohide.ru, dns-ai.ru, custom DoH)
        val dohHits = resolver.collectCandidateIpsParallel(host, settings)
        for ((ip, prov) in dohHits) {
            if (!SmartDnsResolver.looksGoogle(ip) && !seen.containsKey(ip)) {
                seen[ip] = prov
            }
        }

        // 2) Подкладываем уже найденные в этом прогоне рабочие IP релеев (напр. 45.131.64.204 от gemini.google.com),
        //    чтобы проверить, принимает ли этот же релей SNI мобильного Gemini (robinfrontend-pa / signaler-pa)!
        for ((ip, prov) in discoveredRelays) {
            if (!SmartDnsResolver.looksGoogle(ip) && !seen.containsKey(ip)) {
                seen[ip] = "$prov-relay"
            }
        }

        // 3) Предыдущие проверенные пины этого хоста
        if (previous != null) {
            for (r in previous.ips) {
                if (!SmartDnsResolver.looksGoogle(r.ip) && !seen.containsKey(r.ip)) {
                    seen[r.ip] = r.provider
                }
            }
        }

        // 4) Старые резервные сиды GeoHide используем ТОЛЬКО в аварийном случае, если DoH вообще не вернул ни одного IP
        if (seen.isEmpty() && settings.useGeohide) {
            for (seedIp in SmartDnsResolver.GEOHIDE_FALLBACK_V4) {
                if (!seen.containsKey(seedIp)) {
                    seen[seedIp] = "geohide-tls"
                }
            }
        }

        return seen.entries.take(16).map { it.key to it.value }
    }

    private fun mergeCandidates(
        a: List<Pair<String, String>>,
        b: List<Pair<String, String>>
    ): List<Pair<String, String>> {
        val seen = LinkedHashMap<String, String>()
        for ((ip, prov) in a) seen.putIfAbsent(ip, prov)
        for ((ip, prov) in b) seen.putIfAbsent(ip, prov)
        return seen.entries.take(16).map { it.key to it.value }
    }

    private fun probeAllCandidates(
        target: ProbeTarget,
        candidates: List<Pair<String, String>>
    ): Triple<List<RankedIp>, FailureStage, String> {
        val poolSize = minOf(8, maxOf(1, candidates.size))
        val pool = Executors.newFixedThreadPool(poolSize)
        return try {
            val tasks = candidates.map { (ip, prov) ->
                Callable { probeSingleIp(ip, prov, target) }
            }
            val futures = pool.invokeAll(tasks, PROBE_TIMEOUT_MS.toLong() + 1000L, TimeUnit.MILLISECONDS)
            val passed = mutableListOf<RankedIp>()
            var furthest = FailureStage.TCP
            var sampleErr = ""

            for (f in futures) {
                if (f.isCancelled) continue
                val res = try {
                    f.get()
                } catch (_: Exception) {
                    null
                } ?: continue
                if (res.ok) {
                    DiagLogger.d("PROBE", "OK  ${target.host} via ${res.ip} (${res.provider}) ${res.rttMs}мс")
                    passed.add(RankedIp(res.ip, res.rttMs, res.provider))
                } else {
                    DiagLogger.d("PROBE", "ERR ${target.host} via ${res.ip} (${res.provider}) [${res.stage.name}] ${res.error}")
                    if (res.stage.ordinal >= furthest.ordinal) {
                        furthest = res.stage
                        if (res.error.isNotBlank()) sampleErr = res.error
                    }
                }
            }
            passed.sortBy { it.rttMs }
            Triple(passed, furthest, sampleErr)
        } finally {
            pool.shutdownNow()
        }
    }

    private fun probeSingleIp(ip: String, provider: String, target: ProbeTarget): SingleIpProbeResult {
        val t0 = System.nanoTime()
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        try {
            rawSock = SocketFactory.getDefault().createSocket()
            rawSock.tcpNoDelay = true
            rawSock.connect(InetSocketAddress(ip, 443), PROBE_TIMEOUT_MS)
            rawSock.soTimeout = PROBE_TIMEOUT_MS

            val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = sslFactory.createSocket(rawSock, target.host, 443, true) as SSLSocket
            sslSock.soTimeout = PROBE_TIMEOUT_MS
            try {
                sslSock.startHandshake()
            } catch (e: SSLPeerUnverifiedException) {
                return SingleIpProbeResult(ip, provider, false, stage = FailureStage.CERTIFICATE, error = e.message ?: "cert error")
            } catch (e: SSLHandshakeException) {
                val msg = (e.message ?: "").lowercase()
                val st = if (msg.contains("cert") || msg.contains("trust") || msg.contains("anchor")) {
                    FailureStage.CERTIFICATE
                } else {
                    FailureStage.TLS
                }
                return SingleIpProbeResult(ip, provider, false, stage = st, error = e.message ?: "tls handshake failed")
            }

            val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!verifier.verify(target.host, sslSock.session)) {
                return SingleIpProbeResult(ip, provider, false, stage = FailureStage.CERTIFICATE, error = "hostname mismatch")
            }

            val reqLine = if (target.browserPath != null) {
                "GET ${target.browserPath} HTTP/1.1\r\n"
            } else {
                "HEAD / HTTP/1.1\r\n"
            }
            val reqBytes = (
                reqLine +
                "Host: ${target.host}\r\n" +
                "User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36\r\n" +
                "Accept-Encoding: identity\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)

            sslSock.outputStream.write(reqBytes)
            sslSock.outputStream.flush()

            val headerBytes = readHttpHeaders(sslSock, maxBytes = 16384)
            val headerStr = String(headerBytes, Charsets.ISO_8859_1)
            val firstLine = headerStr.lineSequence().firstOrNull()?.trim() ?: ""
            val statusCode = parseHttpStatus(firstLine)
                ?: return SingleIpProbeResult(ip, provider, false, stage = FailureStage.HTTP, error = "некорректный HTTP-ответ")

            if (target.browserPath != null) {
                if (statusCode !in 200..399) {
                    return SingleIpProbeResult(ip, provider, false, stage = FailureStage.HTTP, error = "HTTP $statusCode")
                }
                if (statusCode in 300..399) {
                    val loc = headerStr.lineSequence()
                        .firstOrNull { it.startsWith("location:", ignoreCase = true) }
                        ?.substringAfter(':')
                        ?.trim()
                        ?.substringBefore('?')
                        ?.lowercase()
                        ?: ""
                    if (loc.contains("/sorry") || loc.contains("/available-regions")) {
                        return SingleIpProbeResult(ip, provider, false, stage = FailureStage.REGION_BLOCK, error = "редирект на $loc")
                    }
                }
            } else {
                if (statusCode >= 500) {
                    return SingleIpProbeResult(ip, provider, false, stage = FailureStage.HTTP, error = "HTTP $statusCode")
                }
            }

            val rttMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            return SingleIpProbeResult(ip, provider, true, rttMs = rttMs)
        } catch (exc: Exception) {
            return SingleIpProbeResult(
                ip = ip,
                provider = provider,
                ok = false,
                stage = FailureStage.TCP,
                error = exc.message ?: exc.javaClass.simpleName
            )
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { rawSock?.close() } catch (_: Exception) {}
        }
    }

    private fun readHttpHeaders(sock: SSLSocket, maxBytes: Int): ByteArray {
        val inp = sock.inputStream
        val out = ByteArrayOutputStream()
        val buf = ByteArray(2048)
        while (out.size() < maxBytes) {
            val n = try {
                inp.read(buf)
            } catch (_: Exception) {
                break
            }
            if (n <= 0) break
            out.write(buf, 0, n)
            val arr = out.toByteArray()
            if (containsHeaderEnd(arr)) return arr
        }
        return out.toByteArray()
    }

    private fun containsHeaderEnd(bytes: ByteArray): Boolean {
        for (i in 0 until bytes.size - 3) {
            if (bytes[i] == 13.toByte() && bytes[i + 1] == 10.toByte() &&
                bytes[i + 2] == 13.toByte() && bytes[i + 3] == 10.toByte()
            ) {
                return true
            }
        }
        return false
    }

    private fun parseHttpStatus(statusLine: String): Int? {
        if (!statusLine.startsWith("HTTP/")) return null
        val parts = statusLine.split(' ')
        if (parts.size < 2) return null
        return parts[1].toIntOrNull()
    }
}
