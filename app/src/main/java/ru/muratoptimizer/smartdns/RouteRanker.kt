package ru.muratoptimizer.smartdns

import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

enum class FailureStage(val label: String, val advice: String) {
    NO_ADDRESSES("DNS не ответил", "DNS-сервер не вернул IP. Выберите другую стратегию."),
    TCP("TCP:443 недоступен", "Оператор блокирует TCP до IP релея."),
    TLS("обрыв TLS / DPI", "Обрыв TLS (SNI-фильтрация провайдера). Включите DPIOff или выберите другой релей."),
    CERTIFICATE("ошибка сертификата", "IP вернул чужой сертификат."),
    REGION_BLOCK("геоблок региона", "Региональное ограничение сервиса."),
    HTTP("ошибка HTTP 5xx", "Сервер ответил ошибкой 5xx.")
}

data class IpHostProbeOutcome(
    val ok: Boolean,
    val rttMs: Int = 0,
    val httpCode: Int = 0,
    val stage: FailureStage? = null,
    val detail: String = ""
)

private data class Phase1Item(
    val strategy: StrategyCandidate,
    val dnsAlive: Boolean,
    val canaryPassed: Int,
    val canaryResults: Map<String, TargetProbeResult>
)

object RouteRanker {
    private const val PROBE_TIMEOUT_MS = 3200
    private const val DNS_SCAN_TIMEOUT_MS = 2300

    fun runExhaustiveStrategyScan(
        scope: StrategyScope,
        resolver: SmartDnsResolver,
        settings: SettingsSnapshot,
        cancelFlag: AtomicBoolean,
        onProgress: (done: Int, total: Int, statusText: String) -> Unit
    ): FullStrategyScanReport {
        val tStart = System.nanoTime()
        val allStrategies = DnsCatalog.buildAllStrategies(settings)
        val fullTargets = DnsCatalog.targetsFor(scope)
        val canaryTargets = DnsCatalog.canaryTargetsFor(scope)

        AppSettings.logI(
            "SCAN",
            "=== Старт полного подбора [${scope.title}]: стратегий=${allStrategies.size}, целей=${fullTargets.size} ==="
        )

        val directIpsByHost = ConcurrentHashMap<String, Set<String>>()
        val directSlash24ByHost = ConcurrentHashMap<String, Set<String>>()
        val knownRelayIps = DnsCatalog.DIRECT_RELAY_SEEDS.map { it.first }.toHashSet()

        // Быстрый базовый снимок прямых (неподменённых) IP через прямой DNS, чтобы отличать реальный SmartDNS-релей от прямых IP
        val baselinePool = Executors.newFixedThreadPool(minOf(10, maxOf(1, fullTargets.size)))
        try {
            val baseTasks = fullTargets.map { target ->
                Callable {
                    if (cancelFlag.get()) return@Callable
                    val ips = LinkedHashSet<String>()
                    val primary = settings.directUpstreamDns.trim().ifEmpty { "77.88.8.8" }
                    ips.addAll(resolver.queryDirectIpv4(primary, target.host, 1500))
                    if (ips.isEmpty() && primary != "8.8.8.8") {
                        ips.addAll(resolver.queryDirectIpv4("8.8.8.8", target.host, 1500))
                    }
                    if (ips.isNotEmpty()) {
                        directIpsByHost[target.host] = ips.toSet()
                        directSlash24ByHost[target.host] = ips.mapNotNull { ipToSlash24(it) }.toSet()
                    }
                }
            }
            baselinePool.invokeAll(baseTasks)
        } finally {
            baselinePool.shutdownNow()
        }

        fun isDirectOriginIp(host: String, ip: String): Boolean {
            if (ip.isBlank() || SmartDnsResolver.isBogusSinkholeIp(ip)) return true
            if (knownRelayIps.contains(ip)) return false
            if (SmartDnsResolver.isKnownDirectGeoBlockedIp(host, ip)) return true
            if (directIpsByHost[host]?.contains(ip) == true) return true
            val p24 = ipToSlash24(ip)
            if (p24 != null && directSlash24ByHost[host]?.contains(p24) == true) return true
            return false
        }

        val probeCache = ConcurrentHashMap<String, IpHostProbeOutcome>()
        val probeInflight = ConcurrentHashMap<String, Any>()

        fun cachedProbe(target: ProbeTarget, ip: String): IpHostProbeOutcome {
            if (target.requireSubstituted && isDirectOriginIp(target.host, ip)) {
                return IpHostProbeOutcome(false, 0, 0, FailureStage.REGION_BLOCK, "прямой IP сервиса (геоблок РФ, нужен SmartDNS)")
            }
            val key = "${target.host}|$ip"
            probeCache[key]?.let { return it }
            val lock = probeInflight.computeIfAbsent(key) { Any() }
            synchronized(lock) {
                try {
                    probeCache[key]?.let { return it }
                    val res = probeSingleHostIp(ip, target)
                    probeCache[key] = res
                    return res
                } finally {
                    probeInflight.remove(key, lock)
                }
            }
        }

        val phase1Total = allStrategies.size
        val phase1Done = AtomicInteger(0)
        onProgress(0, phase1Total * 2, "Фаза 1/2: опрос всех ${allStrategies.size} DNS и релеев…")

        val screenPool = Executors.newFixedThreadPool(14)
        val phase1Items: List<Phase1Item> = try {
            val tasks = allStrategies.map { strat ->
                Callable {
                    if (cancelFlag.get()) return@Callable Phase1Item(strat, false, 0, emptyMap())
                    var anyDnsOk = false
                    var passed = 0
                    val resMap = LinkedHashMap<String, TargetProbeResult>()
                    var consecutiveDnsFails = 0

                    for (target in canaryTargets) {
                        if (cancelFlag.get()) break
                        if (consecutiveDnsFails >= 2 && strat.transport != StrategyTransport.DIRECT_RELAY) {
                            resMap[target.host] = TargetProbeResult(
                                target.host, target.label, target.group, false, false, "", 0, 0, 0,
                                FailureStage.NO_ADDRESSES, "пропущено (DNS не отвечает)"
                            )
                            continue
                        }
                        val tr = testStrategyOnTarget(strat, target, resolver, { h, ip -> isDirectOriginIp(h, ip) }, { t, ip -> cachedProbe(t, ip) })
                        resMap[target.host] = tr
                        if (tr.ip.isNotEmpty()) {
                            anyDnsOk = true
                            consecutiveDnsFails = 0
                        } else {
                            consecutiveDnsFails++
                        }
                        if (tr.ok) passed++
                    }

                    val doneNow = phase1Done.incrementAndGet()
                    val mark = when {
                        passed > 0 -> "✓ $passed/${canaryTargets.size}"
                        anyDnsOk -> "DNS OK"
                        else -> "нет ответа"
                    }
                    onProgress(doneNow, phase1Total * 2, "Фаза 1/2 ($doneNow/$phase1Total): ${strat.name} → $mark")
                    Phase1Item(strat, anyDnsOk, passed, resMap)
                }
            }
            screenPool.invokeAll(tasks).mapNotNull { try { it.get() } catch (_: Exception) { null } }
        } finally {
            screenPool.shutdownNow()
        }

        val liveForPhase2 = phase1Items.filter { item ->
            if (item.strategy.transport == StrategyTransport.DIRECT_RELAY) item.canaryPassed > 0 else item.dnsAlive
        }
        val deadPhase1 = phase1Items.filter { it !in liveForPhase2 }

        AppSettings.logI("SCAN", "Фаза 1 завершена: живых=${liveForPhase2.size}, не ответили=${deadPhase1.size}, IP=${probeCache.size}")

        val finalResults = mutableListOf<StrategyEvalResult>()
        for (dead in deadPhase1) {
            val fullList = fullTargets.map { t ->
                dead.canaryResults[t.host] ?: TargetProbeResult(
                    t.host, t.label, t.group, false, false, "", 0, 0, 0,
                    if (dead.strategy.transport == StrategyTransport.DIRECT_RELAY) FailureStage.TLS else FailureStage.NO_ADDRESSES,
                    if (dead.strategy.transport == StrategyTransport.DIRECT_RELAY) "релей недоступен" else "DNS не ответил"
                )
            }
            finalResults.add(
                StrategyEvalResult(dead.strategy, scope, 0, fullTargets.size, 0, 9999, 9999, dead.dnsAlive, fullList, emptyList())
            )
        }

        if (liveForPhase2.isNotEmpty() && !cancelFlag.get()) {
            val phase2Total = liveForPhase2.size
            val phase2Done = AtomicInteger(0)
            val deepPool = Executors.newFixedThreadPool(10)
            val deepEvaluated: List<StrategyEvalResult> = try {
                val tasks = liveForPhase2.map { item ->
                    Callable {
                        val strat = item.strategy
                        val tResults = mutableListOf<TargetProbeResult>()
                        val hostPins = mutableListOf<RankedHost>()
                        var consecutiveDnsFails = 0

                        for (target in fullTargets) {
                            if (cancelFlag.get()) break
                            val prev = item.canaryResults[target.host]
                            val tr = if (prev != null) {
                                prev
                            } else if (consecutiveDnsFails >= 3 && strat.transport != StrategyTransport.DIRECT_RELAY) {
                                TargetProbeResult(
                                    target.host, target.label, target.group, false, false, "", 0, 0, 0,
                                    FailureStage.NO_ADDRESSES, "таймаут DNS"
                                )
                            } else {
                                val fresh = testStrategyOnTarget(strat, target, resolver, { h, ip -> isDirectOriginIp(h, ip) }, { t, ip -> cachedProbe(t, ip) })
                                if (fresh.ip.isEmpty()) consecutiveDnsFails++ else consecutiveDnsFails = 0
                                fresh
                            }
                            tResults.add(tr)
                            if (tr.ok && tr.ip.isNotEmpty()) {
                                val pinOk = !target.requireSubstituted || !isDirectOriginIp(target.host, tr.ip)
                                if (pinOk) {
                                    hostPins.add(RankedHost(target.host, listOf(RankedIp(tr.ip, tr.tlsMs.coerceAtLeast(1), strat.name))))
                                }
                            }
                        }

                        val okList = tResults.filter { it.ok }
                        val subOkCount = okList.count { it.substituted }
                        val pings = okList.map { it.tlsMs + it.dnsMs }.filter { it > 0 }
                        val avgPing = if (pings.isNotEmpty()) (pings.sum() / pings.size) else 9999
                        val bestPing = pings.minOrNull() ?: 9999

                        val done2 = phase2Done.incrementAndGet()
                        val overallProgress = phase1Total + (done2 * phase1Total / maxOf(1, phase2Total))
                        onProgress(
                            overallProgress,
                            phase1Total * 2,
                            "Фаза 2/2 ($done2/$phase2Total): ${strat.name} → ${okList.size}/${fullTargets.size} (${if (avgPing < 9000) "${avgPing} мс" else "—"})"
                        )
                        AppSettings.logI("SCAN", "  [${strat.transport.label}] ${strat.name}: OK=${okList.size}/${fullTargets.size}, SmartDNS=$subOkCount, avgPing=${avgPing}ms")
                        StrategyEvalResult(strat, scope, okList.size, fullTargets.size, subOkCount, avgPing, bestPing, item.dnsAlive, tResults, hostPins)
                    }
                }
                deepPool.invokeAll(tasks).mapNotNull { try { it.get() } catch (_: Exception) { null } }
            } finally {
                deepPool.shutdownNow()
            }
            finalResults.addAll(deepEvaluated)
        }

        buildComboStrategyResult(scope, fullTargets, finalResults, { h, ip -> isDirectOriginIp(h, ip) })?.let { finalResults.add(it) }

        val sorted = sortResults(finalResults, StrategySortMode.BY_COVERAGE)
        val elapsedMs = ((System.nanoTime() - tStart) / 1_000_000L).toInt()
        AppSettings.logI("SCAN", "=== Подбор [${scope.title}] завершён за ${elapsedMs} мс: всего=${sorted.size}, рабочих=${sorted.count { it.passedCount > 0 }} ===")

        val report = FullStrategyScanReport(
            scope = scope,
            results = sorted,
            totalStrategiesTested = allStrategies.size,
            totalTargets = fullTargets.size,
            uniqueIpsProbed = probeCache.size,
            elapsedMs = elapsedMs,
            cancelled = cancelFlag.get()
        )
        DiagLogger.storeScanReport(report)
        return report
    }

    fun sortResults(list: List<StrategyEvalResult>, mode: StrategySortMode): List<StrategyEvalResult> {
        return when (mode) {
            StrategySortMode.BY_PING -> list.sortedWith(
                compareBy<StrategyEvalResult>(
                    { if (it.passedCount > 0) 0 else 1 },
                    { if (it.strategy.transport == StrategyTransport.MULTI_AUTO && it.passedCount > 0) 0 else 1 },
                    { it.avgPingMs },
                    { -it.passedCount },
                    { -it.substitutedCount },
                    { if (it.dnsWorking) 0 else 1 }
                )
            )
            StrategySortMode.BY_COVERAGE -> list.sortedWith(
                compareBy<StrategyEvalResult>(
                    { -it.passedCount },
                    { -it.substitutedCount },
                    { it.avgPingMs },
                    { if (it.dnsWorking) 0 else 1 }
                )
            )
        }
    }

    private fun buildComboStrategyResult(
        scope: StrategyScope,
        targets: List<ProbeTarget>,
        evaluated: List<StrategyEvalResult>,
        isDirectOriginIp: (String, String) -> Boolean
    ): StrategyEvalResult? {
        val workingNonCombo = evaluated.filter { it.passedCount > 0 && it.strategy.transport != StrategyTransport.MULTI_AUTO }
        if (workingNonCombo.isEmpty()) return null

        val bestBase = workingNonCombo
            .filter {
                (it.strategy.transport == StrategyTransport.DOH || it.strategy.transport == StrategyTransport.UDP53) &&
                    isSmartDnsCategory(it.strategy.category)
            }
            .sortedWith(compareBy<StrategyEvalResult>({ -it.passedCount }, { it.avgPingMs }))
            .firstOrNull()
            ?: workingNonCombo
                .filter { it.strategy.transport == StrategyTransport.DOH || it.strategy.transport == StrategyTransport.UDP53 }
                .sortedWith(compareBy<StrategyEvalResult>({ -it.passedCount }, { it.avgPingMs }))
                .firstOrNull()
            ?: workingNonCombo.minByOrNull { it.avgPingMs }
            ?: return null

        val comboTargets = mutableListOf<TargetProbeResult>()
        val comboPins = mutableListOf<RankedHost>()

        for (t in targets) {
            val candidatesForHost = mutableListOf<Triple<TargetProbeResult, String, String>>()
            for (ev in workingNonCombo) {
                val tr = ev.targetResults.firstOrNull { it.host == t.host && it.ok && it.ip.isNotEmpty() } ?: continue
                candidatesForHost.add(Triple(tr, ev.strategy.name, ev.strategy.category))
            }
            val preferSmartRelay = scope == StrategyScope.AI || t.requireSubstituted || isGeoBlockedAiOrMedia(t.host)
            val filteredCandidates = if (t.requireSubstituted) {
                candidatesForHost.filter { !isDirectOriginIp(t.host, it.first.ip) }
            } else {
                candidatesForHost
            }
            if (filteredCandidates.isNotEmpty()) {
                val rankedCandidates = filteredCandidates.sortedWith(
                    compareBy<Triple<TargetProbeResult, String, String>>(
                        { if (preferSmartRelay && !isDirectOriginIp(t.host, it.first.ip)) 0 else if (preferSmartRelay) 1 else 0 },
                        { if (preferSmartRelay && isSmartDnsCategory(it.third)) 0 else if (preferSmartRelay) 1 else 0 },
                        { if (it.first.substituted) 0 else 1 },
                        { if (it.first.detail.contains("CF 403", ignoreCase = true)) 1 else 0 },
                        { it.first.tlsMs }
                    )
                )
                val best = rankedCandidates.first()
                comboTargets.add(best.first.copy(detail = "${best.first.detail} [${best.second}]"))

                val uniqueIps = LinkedHashMap<String, RankedIp>()
                for ((tr, provName, _) in rankedCandidates) {
                    if (t.requireSubstituted && isDirectOriginIp(t.host, tr.ip)) continue
                    if (!uniqueIps.containsKey(tr.ip)) {
                        uniqueIps[tr.ip] = RankedIp(tr.ip, tr.tlsMs.coerceAtLeast(1), provName)
                    }
                    if (uniqueIps.size >= 3) break
                }
                if (uniqueIps.isNotEmpty()) {
                    comboPins.add(RankedHost(t.host, uniqueIps.values.toList()))
                }
            } else {
                comboTargets.add(
                    TargetProbeResult(t.host, t.label, t.group, false, false, "", 0, 0, 0, FailureStage.TLS, "ни одна стратегия не прошла")
                )
            }
        }

        val okList = comboTargets.filter { it.ok }
        if (okList.isEmpty()) return null
        val avgPing = okList.map { it.tlsMs }.filter { it > 0 }.let { if (it.isEmpty()) 9999 else it.sum() / it.size }
        val bestPing = okList.map { it.tlsMs }.filter { it > 0 }.minOrNull() ?: 9999

        val comboStrat = StrategyCandidate(
            id = "combo:${scope.key}",
            name = "⚡ Авто-комбо (Лучшие IP · база: ${bestBase.strategy.name})",
            category = "Combo",
            transport = StrategyTransport.MULTI_AUTO,
            endpoint = bestBase.strategy.endpoint,
            host = bestBase.strategy.host,
            bootstrapIps = bestBase.strategy.bootstrapIps,
            note = "Для каждого сервиса закреплён самый быстрый IP из всех проверенных DNS"
        )
        return StrategyEvalResult(comboStrat, scope, okList.size, targets.size, okList.count { it.substituted }, avgPing, bestPing, true, comboTargets, comboPins)
    }

    private fun isSmartDnsCategory(category: String): Boolean {
        val c = category.lowercase()
        return c.startsWith("smartdns") || c == "bot-smartdns" || c == "online-smartdns" || c == "directrelay" || c == "custom"
    }

    private fun isGeoBlockedAiOrMedia(host: String): Boolean {
        val h = host.lowercase()
        return h.contains("openai") || h.contains("chatgpt") || h.contains("claude") ||
            h.contains("anthropic") || h.contains("gemini") || h.contains("googleapis") ||
            h.contains("perplexity") || h.contains("grok") || h.contains("deepl") ||
            h.contains("notion") || h.contains("miro") || h.contains("netflix")
    }

    private fun ipToSlash24(ip: String): String? {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return null
        return "${parts[0]}.${parts[1]}.${parts[2]}"
    }

    private fun testStrategyOnTarget(
        strategy: StrategyCandidate,
        target: ProbeTarget,
        resolver: SmartDnsResolver,
        isDirectOriginIp: (String, String) -> Boolean,
        cachedProbe: (ProbeTarget, String) -> IpHostProbeOutcome
    ): TargetProbeResult {
        val (ips, dnsMs, dnsErr) = resolver.queryStrategyIpv4(strategy, target.host, DNS_SCAN_TIMEOUT_MS)
        if (ips.isEmpty()) {
            return TargetProbeResult(
                target.host, target.label, target.group, false, false, "", dnsMs, 0, 0,
                FailureStage.NO_ADDRESSES, dnsErr.ifBlank { "DNS не ответил" }
            )
        }

        val ordered = ips.sortedBy { if (!isDirectOriginIp(target.host, it)) 0 else 1 }.take(2)
        var bestOutcome: IpHostProbeOutcome? = null
        var bestIp = ordered.first()

        for (ip in ordered) {
            val out = cachedProbe(target, ip)
            if (out.ok) {
                return TargetProbeResult(
                    target.host, target.label, target.group, true, !isDirectOriginIp(target.host, ip),
                    ip, dnsMs, out.rttMs, out.httpCode, null, out.detail
                )
            }
            if (bestOutcome == null || (out.stage?.ordinal ?: 0) >= (bestOutcome.stage?.ordinal ?: 0)) {
                bestOutcome = out
                bestIp = ip
            }
        }

        return TargetProbeResult(
            target.host, target.label, target.group, false, !isDirectOriginIp(target.host, bestIp),
            bestIp, dnsMs, bestOutcome?.rttMs ?: 0, bestOutcome?.httpCode ?: 0,
            bestOutcome?.stage ?: FailureStage.TCP, bestOutcome?.detail ?: "недоступен"
        )
    }

    fun classifyHttpResponse(
        statusCode: Int,
        location: String,
        headerPart: String,
        bodyPart: String,
        targetHost: String,
        hasBrowserPath: Boolean
    ): Triple<Boolean, FailureStage?, String> {
        val locLow = location.trim().lowercase()
        val hdrLow = headerPart.lowercase()
        val low = bodyPart.lowercase()
        val combined = "$hdrLow\n$low"
        val isCfChallenge = hdrLow.contains("cf-mitigated: challenge") ||
            hdrLow.contains("cf-chl-bypass") ||
            (hdrLow.contains("cloudflare") && statusCode == 403)

        if (statusCode == 429) {
            return Triple(false, FailureStage.REGION_BLOCK, "IP заблок. (429 лимит)")
        }
        if (statusCode == 451) {
            return Triple(false, FailureStage.REGION_BLOCK, "геоблок (HTTP 451)")
        }
        if (locLow.contains("/sorry") || locLow.contains("sorry.google") || locLow.contains("captcha")) {
            return Triple(false, FailureStage.REGION_BLOCK, "антибот Google /sorry/")
        }
        if (locLow.contains("/available-regions") || locLow.contains("/unavailable") ||
            locLow.contains("/unsupported") || locLow.contains("/not-available") ||
            locLow.contains("/blocked") || locLow.contains("blockpage") ||
            locLow.contains("support.google.com/gemini/answer") || locLow.contains("error?code=") ||
            locLow.contains("rkn") || locLow.contains("forbidden")
        ) {
            return Triple(false, FailureStage.REGION_BLOCK, "редирект ${locLow.substringBefore('?').take(40)}")
        }
        if (isCfChallenge) {
            return Triple(false, FailureStage.REGION_BLOCK, "IP заблок. (Cloudflare)")
        }
        if (combined.contains("подозрительный трафик") ||
            combined.contains("необычный трафик") ||
            combined.contains("подозрительные действия") ||
            combined.contains("подозрительная активность") ||
            combined.contains("подтвердите, что вы не робот") ||
            combined.contains("проверка браузера") ||
            combined.contains("доступ ограничен") ||
            combined.contains("unusual traffic from your computer network") ||
            combined.contains("our systems have detected unusual traffic") ||
            combined.contains("suspicious activity") ||
            combined.contains("unusual activity") ||
            combined.contains("automated requests") ||
            combined.contains("bot detected") ||
            combined.contains("your ip address has been blocked") ||
            combined.contains("access to this page has been denied") ||
            combined.contains("too many requests") ||
            combined.contains("rate limit exceeded") ||
            combined.contains("request blocked") ||
            combined.contains("verify you are human") ||
            combined.contains("checking your browser") ||
            combined.contains("enable javascript and cookies") ||
            combined.contains("why have i been blocked") ||
            combined.contains("just a moment...") ||
            combined.contains("attention required") ||
            combined.contains("challenges.cloudflare.com") ||
            combined.contains("cf-challenge") ||
            combined.contains("turnstile") ||
            combined.contains("hcaptcha") ||
            combined.contains("arkoselabs") ||
            combined.contains("error 1020") ||
            combined.contains("error 1015") ||
            combined.contains("/sorry/index") ||
            combined.contains("sorry.google.com") ||
            combined.contains("g-recaptcha") ||
            combined.contains("captcha-form")
        ) {
            return Triple(false, FailureStage.REGION_BLOCK, "IP заблок. (антибот/капча)")
        }
        if (low.contains("user location is not supported") ||
            low.contains("location is not supported") ||
            low.contains("user is ineligible") ||
            low.contains("unsupported_country") ||
            low.contains("not available in your country") ||
            low.contains("not available in your region") ||
            low.contains("service is not available in your region") ||
            low.contains("gemini isn't currently supported") ||
            low.contains("region is not supported") ||
            low.contains("access from your country is restricted") ||
            low.contains("недоступен в вашем регионе")
        ) {
            return Triple(false, FailureStage.REGION_BLOCK, "HTTP $statusCode (геоблок)")
        }
        if (statusCode >= 500) {
            return Triple(false, FailureStage.HTTP, "HTTP $statusCode")
        }

        val hLow = targetHost.trim().lowercase()
        val isApiEndpoint = hLow.startsWith("api.") ||
            hLow.contains("googleapis.com") ||
            hLow == "copilot.github.com"
        if (statusCode == 403) {
            if (isApiEndpoint) {
                if (combined.contains("country") || combined.contains("region") ||
                    combined.contains("unsupported") || combined.contains("access denied") ||
                    combined.contains("blocked") || combined.contains("cloudflare") || combined.contains("captcha")
                ) {
                    return Triple(false, FailureStage.REGION_BLOCK, "HTTP 403 (геоблок/бан)")
                }
                return Triple(true, null, "API ($statusCode)")
            }
            return Triple(false, FailureStage.REGION_BLOCK, "доступ закрыт (HTTP 403)")
        }

        val detail = if (isApiEndpoint && statusCode in 400..404) "API ($statusCode)" else "HTTP $statusCode"
        return Triple(true, null, detail)
    }

    fun probeHostIp(ip: String, target: ProbeTarget): IpHostProbeOutcome = probeSingleHostIp(ip, target)

    private fun probeSingleHostIp(ip: String, target: ProbeTarget): IpHostProbeOutcome {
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
            } catch (_: SSLPeerUnverifiedException) {
                return IpHostProbeOutcome(false, stage = FailureStage.CERTIFICATE, detail = "чужой сертификат")
            } catch (e: SSLHandshakeException) {
                val msg = (e.message ?: "").lowercase()
                val st = if (msg.contains("cert") || msg.contains("trust") || msg.contains("anchor")) FailureStage.CERTIFICATE else FailureStage.TLS
                return IpHostProbeOutcome(false, stage = st, detail = (e.message ?: "обрыв TLS").take(60))
            }

            val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!verifier.verify(target.host, sslSock.session)) {
                return IpHostProbeOutcome(false, stage = FailureStage.CERTIFICATE, detail = "hostname mismatch")
            }

            val path = target.browserPath ?: "/"
            val method = if (target.browserPath != null) "GET" else "HEAD"
            val reqBytes = (
                "$method $path HTTP/1.1\r\n" +
                "Host: ${target.host}\r\n" +
                "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36\r\n" +
                "Accept: text/html,application/json,*/*;q=0.8\r\n" +
                "Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7\r\n" +
                "Accept-Encoding: identity\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)

            sslSock.outputStream.write(reqBytes)
            sslSock.outputStream.flush()

            val respBytes = readHttpPreview(sslSock, maxBytes = 8192)
            val respStr = String(respBytes, Charsets.UTF_8)
            val headEnd = respStr.indexOf("\r\n\r\n")
            val headerPart = if (headEnd > 0) respStr.substring(0, headEnd) else respStr
            val bodyPart = if (headEnd > 0) respStr.substring(headEnd + 4) else ""
            val firstLine = headerPart.lineSequence().firstOrNull()?.trim() ?: ""
            val statusCode = parseHttpStatus(firstLine)
                ?: return IpHostProbeOutcome(false, stage = FailureStage.HTTP, detail = "пустой HTTP-ответ")

            val location = headerPart.lineSequence()
                .firstOrNull { it.startsWith("location:", ignoreCase = true) }
                ?.substringAfter(':')
                ?.trim()
                ?: ""

            val (okCls, stageCls, detailCls) = classifyHttpResponse(
                statusCode = statusCode,
                location = location,
                headerPart = headerPart,
                bodyPart = bodyPart,
                targetHost = target.host,
                hasBrowserPath = target.browserPath != null
            )
            if (!okCls) {
                return IpHostProbeOutcome(false, httpCode = statusCode, stage = stageCls, detail = detailCls)
            }

            val rttMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            return IpHostProbeOutcome(true, rttMs = rttMs, httpCode = statusCode, stage = null, detail = detailCls)
        } catch (exc: Exception) {
            return IpHostProbeOutcome(false, stage = FailureStage.TCP, detail = (exc.message ?: exc.javaClass.simpleName).take(60))
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { rawSock?.close() } catch (_: Exception) {}
        }
    }

    private fun readHttpPreview(sock: SSLSocket, maxBytes: Int): ByteArray {
        val inp = sock.inputStream
        val out = ByteArrayOutputStream()
        val buf = ByteArray(2048)
        var gotHeaders = false
        while (out.size() < maxBytes) {
            val n = try { inp.read(buf) } catch (_: Exception) { break }
            if (n <= 0) break
            out.write(buf, 0, n)
            val arr = out.toByteArray()
            if (!gotHeaders && containsHeaderEnd(arr)) {
                gotHeaders = true
                if (arr.size >= 1536) return arr
                try { sock.soTimeout = 350 } catch (_: Exception) {}
            }
        }
        return out.toByteArray()
    }

    private fun containsHeaderEnd(bytes: ByteArray): Boolean {
        for (i in 0 until bytes.size - 3) {
            if (bytes[i] == 13.toByte() && bytes[i + 1] == 10.toByte() &&
                bytes[i + 2] == 13.toByte() && bytes[i + 3] == 10.toByte()
            ) return true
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
