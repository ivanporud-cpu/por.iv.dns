package ru.muratoptimizer.smartdns

import android.content.Context
import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock

/**
 * Автомониторинг связи с нейронками (Gemini), проверка проброса трафика через локальный SmartDNS/резолвер,
 * автопереключение на рабочий SmartDNS и догрузка свежих списков из интернета с защитой от шторма.
 *
 * Исправления стабильности:
 * - Убран ложный вызов InetAddress.getAllByName() (само приложение исключено из VPN через
 *   addDisallowedApplication, поэтому системный DNS всегда отдавал прямой IP Google и вызывал
 *   бесконечные перезапуски туннеля / пересканы каждые 60 секунд).
 * - Добавлена проверка наличия физической сети перед переключением/догрузкой.
 * - Добавлен cooldown 15 мин на массовую догрузку с GitHub и полный перескан.
 */
class AiAutoWatchdog {

    companion object {
        private const val COOLDOWN_MS = 15L * 60_000L
        private const val REFETCH_COOLDOWN_MS = 15L * 60_000L
        private val GEMINI_TARGET = ProbeTarget(
            host = "gemini.google.com",
            label = "Gemini Web",
            group = "Google AI",
            browserPath = "/app",
            requireSubstituted = true
        )

        fun queryLocalDnsA(port: Int, host: String, timeoutMs: Int = 1800): String {
            var dg: DatagramSocket? = null
            return try {
                dg = DatagramSocket()
                dg.soTimeout = timeoutMs
                val q = DnsCodec.buildQueryPacket(host, DnsCodec.TYPE_A)
                val pkt = DatagramPacket(q, q.size, InetAddress.getByName("127.0.0.1"), port)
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

        fun resolveSystemIpv4(host: String): List<String> {
            return try {
                InetAddress.getAllByName(host)
                    .filterIsInstance<Inet4Address>()
                    .mapNotNull { it.hostAddress }
                    .filter { !SmartDnsResolver.isBogusSinkholeIp(it) }
                    .distinct()
            } catch (_: Exception) {
                emptyList()
            }
        }
    }

    private val opLock = ReentrantLock()
    private val cancelled = AtomicBoolean(false)
    private val cooldownUntil = ConcurrentHashMap<String, Long>()
    private val lastExhaustiveRefetchMs = AtomicLong(0L)

    fun cancel() {
        cancelled.set(true)
    }

    fun reset() {
        cancelled.set(false)
        cooldownUntil.clear()
        lastExhaustiveRefetchMs.set(0L)
    }

    private fun resolveViaLivePipeline(
        isDpiMode: Boolean,
        localDnsPort: Int,
        resolver: SmartDnsResolver?,
        settings: SettingsSnapshot?
    ): String {
        if (isDpiMode) {
            return queryLocalDnsA(localDnsPort, GEMINI_TARGET.host, 1800)
        }
        if (resolver != null && settings != null) {
            return try {
                val q = DnsCodec.buildQueryPacket(GEMINI_TARGET.host, DnsCodec.TYPE_A)
                val resp = resolver.resolvePacket(q, settings)
                val ips = DnsCodec.parseAnswerIpv4s(resp)
                ips.firstOrNull { !it.startsWith("0.") && !it.startsWith("127.") && !it.startsWith("10.") } ?: ""
            } catch (_: Exception) {
                ""
            }
        }
        return ""
    }

    fun checkTrafficInterception(
        isDpiMode: Boolean,
        healthCheck: () -> Pair<Boolean, String>,
        localDnsPort: Int = DpiProtocol.LOCAL_SMARTDNS_PORT,
        resolver: SmartDnsResolver? = null,
        settings: SettingsSnapshot? = null
    ): Triple<Boolean, String, String> {
        val (healthy, reason) = healthCheck()
        if (!healthy) {
            return Triple(false, "TUN_DOWN", reason)
        }

        if (isDpiMode) {
            val localIp = queryLocalDnsA(localDnsPort, GEMINI_TARGET.host, 1800)
            if (localIp.isEmpty()) {
                return Triple(false, "PORT_DOWN", "Локальный DNS-порт 127.0.0.1:$localDnsPort не отвечает")
            }
            if (SmartDnsResolver.isKnownDirectGeoBlockedIp(GEMINI_TARGET.host, localIp)) {
                return Triple(false, "LOCAL_GEOBLOCK", "SmartDNS вернул прямой IP $localIp (геоблок)")
            }
            return Triple(true, "OK", "Проброс :$localDnsPort OK ($localIp)")
        } else {
            // Само приложение исключено из VPN, поэтому проверяем живой SmartDnsResolver (тот же тракт, что и TUN UDP:53)
            val resolvedIp = resolveViaLivePipeline(false, localDnsPort, resolver, settings)
            if (resolvedIp.isEmpty()) {
                return Triple(false, "LOCAL_GEOBLOCK", "SmartDNS не вернул адрес для ${GEMINI_TARGET.host}")
            }
            if (SmartDnsResolver.isKnownDirectGeoBlockedIp(GEMINI_TARGET.host, resolvedIp)) {
                return Triple(false, "LOCAL_GEOBLOCK", "SmartDNS отдал прямой IP $resolvedIp (геоблок)")
            }
            return Triple(true, "OK", "Проброс TUN DNS OK ($resolvedIp)")
        }
    }

    fun checkRealGeminiConnectivity(
        isDpiMode: Boolean,
        localDnsPort: Int = DpiProtocol.LOCAL_SMARTDNS_PORT,
        resolver: SmartDnsResolver? = null,
        settings: SettingsSnapshot? = null
    ): Triple<Boolean, Int, String> {
        val ip = resolveViaLivePipeline(isDpiMode, localDnsPort, resolver, settings)
        if (ip.isEmpty()) {
            return Triple(false, 0, "DNS не ответил для ${GEMINI_TARGET.host}")
        }
        if (SmartDnsResolver.isKnownDirectGeoBlockedIp(GEMINI_TARGET.host, ip)) {
            return Triple(false, 0, "Прямой IP $ip (геоблок)")
        }
        val outcome = RouteRanker.probeHostIp(ip, GEMINI_TARGET)
        return if (outcome.ok) {
            Triple(true, outcome.rttMs, "${outcome.rttMs} мс")
        } else {
            Triple(false, 0, outcome.detail.ifBlank { outcome.stage?.label ?: "нет связи" })
        }
    }

    fun runPeriodicCheck(
        context: Context,
        resolver: SmartDnsResolver,
        isDpiMode: Boolean,
        healthCheck: () -> Pair<Boolean, String>,
        onRestartTunnel: () -> Unit,
        onStrategyApplied: (StrategyEvalResult, String) -> Unit,
        onNotify: (title: String, message: String) -> Unit,
        manual: Boolean = false,
        localDnsPort: Int = DpiProtocol.LOCAL_SMARTDNS_PORT
    ) {
        if (cancelled.get() || !VpnStateBus.isRunning()) return
        val cfg = AppSettings.load(context)
        if (!cfg.dnsEnabled || cfg.vlessEnabled) return
        if (!AutoStartHelper.hasActiveNetwork(context)) {
            if (manual) onNotify("Нет сети", "Отсутствует активное сетевое подключение")
            return
        }

        val acquired = if (manual) {
            opLock.lock()
            true
        } else {
            opLock.tryLock()
        }
        if (!acquired) return

        try {
            if (cancelled.get() || !VpnStateBus.isRunning()) return

            val (okInt, code, detail) = checkTrafficInterception(
                isDpiMode = isDpiMode,
                healthCheck = healthCheck,
                localDnsPort = localDnsPort,
                resolver = resolver,
                settings = cfg
            )
            if (!okInt) {
                AppSettings.logW("AI_WD", "Проверка проброса: $code — $detail")
                when (code) {
                    "TUN_DOWN", "PORT_DOWN" -> {
                        // Перепроверяем через 1.2 сек, чтобы не перезапускать на кратковременной загрузке
                        try { Thread.sleep(1200L) } catch (_: InterruptedException) { return }
                        if (cancelled.get() || !VpnStateBus.isRunning()) return
                        val (okRetry, _, detailRetry) = checkTrafficInterception(
                            isDpiMode = isDpiMode,
                            healthCheck = healthCheck,
                            localDnsPort = localDnsPort,
                            resolver = resolver,
                            settings = cfg
                        )
                        if (!okRetry) {
                            onNotify("Восстановление туннеля", "Локальный DNS/туннель не отвечает ($detailRetry) — перезапускаю…")
                            onRestartTunnel()
                        }
                        return
                    }
                    "LOCAL_GEOBLOCK" -> {
                        switchToNextWorkingDnsLocked(
                            context = context,
                            reason = "геоблок IP",
                            resolver = resolver,
                            onStrategyApplied = onStrategyApplied,
                            onNotify = onNotify,
                            autoRefetchIfExhausted = true,
                            manual = manual
                        )
                        return
                    }
                }
            }

            val (okAi, msAi, detAi) = checkRealGeminiConnectivity(isDpiMode, localDnsPort, resolver, cfg)
            if (okAi) {
                if (manual) {
                    onNotify("Связь с Gemini OK", "Проброс и доступ к Gemini работают ($msAi мс)")
                }
                return
            }

            // Повторная проверка через 2с, чтобы исключить кратковременный сбой
            try { Thread.sleep(2000L) } catch (_: InterruptedException) { return }
            if (cancelled.get() || !VpnStateBus.isRunning() || !AutoStartHelper.hasActiveNetwork(context)) return

            val (okAi2, msAi2, detAi2) = checkRealGeminiConnectivity(isDpiMode, localDnsPort, resolver, cfg)
            if (okAi2) {
                if (manual) {
                    onNotify("Связь с Gemini OK", "Проброс и доступ к Gemini работают ($msAi2 мс)")
                }
                return
            }

            AppSettings.logW("AI_WD", "Потеряна связь с Gemini ($detAi2) — автопереключение DNS")
            switchToNextWorkingDnsLocked(
                context = context,
                reason = detAi2,
                resolver = resolver,
                onStrategyApplied = onStrategyApplied,
                onNotify = onNotify,
                autoRefetchIfExhausted = true,
                manual = manual
            )
        } finally {
            opLock.unlock()
        }
    }

    fun switchToNextWorkingDns(
        context: Context,
        reason: String,
        resolver: SmartDnsResolver,
        onStrategyApplied: (StrategyEvalResult, String) -> Unit,
        onNotify: (title: String, message: String) -> Unit,
        autoRefetchIfExhausted: Boolean = true
    ): Boolean {
        opLock.lock()
        return try {
            switchToNextWorkingDnsLocked(
                context = context,
                reason = reason,
                resolver = resolver,
                onStrategyApplied = onStrategyApplied,
                onNotify = onNotify,
                autoRefetchIfExhausted = autoRefetchIfExhausted,
                manual = true
            )
        } finally {
            opLock.unlock()
        }
    }

    private fun switchToNextWorkingDnsLocked(
        context: Context,
        reason: String,
        resolver: SmartDnsResolver,
        onStrategyApplied: (StrategyEvalResult, String) -> Unit,
        onNotify: (title: String, message: String) -> Unit,
        autoRefetchIfExhausted: Boolean,
        manual: Boolean
    ): Boolean {
        if (cancelled.get()) return false
        val cfg = AppSettings.load(context)
        val curId = cfg.activeStrategyId
        if (curId.isNotBlank()) {
            cooldownUntil[curId] = System.currentTimeMillis() + COOLDOWN_MS
        }

        val cachedAi = AppSettings.loadScanResults(context, StrategyScope.AI)
        val now = System.currentTimeMillis()
        var cands = cachedAi
            .filter { ev ->
                ev.strategy.id.isNotBlank() &&
                    ev.strategy.id != curId &&
                    ev.strategy.transport != StrategyTransport.MULTI_AUTO &&
                    ev.passedCount > 0 &&
                    now >= (cooldownUntil[ev.strategy.id] ?: 0L)
            }
            .sortedWith(
                compareBy<StrategyEvalResult>(
                    { if (geminiPassed(it)) 0 else 1 },
                    { -it.passedCount },
                    { it.avgPingMs }
                )
            )

        if (cands.isEmpty() && cachedAi.isNotEmpty()) {
            cands = cachedAi
                .filter { ev ->
                    ev.strategy.id.isNotBlank() &&
                        ev.strategy.id != curId &&
                        ev.strategy.transport != StrategyTransport.MULTI_AUTO &&
                        ev.passedCount > 0
                }
                .sortedWith(
                    compareBy<StrategyEvalResult>(
                        { if (geminiPassed(it)) 0 else 1 },
                        { -it.passedCount },
                        { it.avgPingMs }
                    )
                )
        }

        for (ev in cands.take(10)) {
            if (cancelled.get()) return false
            val (ok, ms, _) = probeCandidateForGemini(resolver, ev.strategy)
            if (ok) {
                applyAndPersistStrategy(context, ev, resolver)
                onStrategyApplied(ev, reason)
                onNotify(
                    "SmartDNS переключён",
                    "Новый сервер: ${ev.strategy.name} (Gemini $ms мс · причина: $reason)"
                )
                AppSettings.logI("AI_WD", "Переключено на ${ev.strategy.name} (Gemini ${ms}мс)")
                return true
            }
            cooldownUntil[ev.strategy.id] = System.currentTimeMillis() + COOLDOWN_MS
        }

        if (!autoRefetchIfExhausted) {
            return false
        }

        // Защита от шторма: полный перескан и загрузка с GitHub в фоне не чаще раза в 15 минут
        val sinceLastRefetch = System.currentTimeMillis() - lastExhaustiveRefetchMs.get()
        if (!manual && sinceLastRefetch < REFETCH_COOLDOWN_MS) {
            AppSettings.logD("AI_WD", "Пропуск массовой догрузки DNS (cooldown ${(REFETCH_COOLDOWN_MS - sinceLastRefetch) / 1000}с)")
            return false
        }
        lastExhaustiveRefetchMs.set(System.currentTimeMillis())

        onNotify(
            "Поиск новых SmartDNS",
            "Серверы не открыли Gemini ($reason) — подтягиваю свежие списки с GitHub…"
        )

        val dnsSync = OnlineBotUpdater.downloadSmartDnsStrategies()
        val effectiveDns = if (dnsSync.strategies.size < 10 && !cancelled.get()) {
            val extra = OnlineBotUpdater.discoverNewDnsBotSources()
            (dnsSync.strategies + extra.strategies).distinctBy { it.id }
        } else {
            dnsSync.strategies
        }
        val domSync = OnlineBotUpdater.downloadAiDomains()

        if (effectiveDns.isNotEmpty()) {
            AppSettings.saveImportedDnsStrategies(
                context,
                effectiveDns,
                dnsSync.sourceLabel.ifBlank { "Автопоиск GitHub" },
                mergeWithExisting = true
            )
            resolver.setExtraFallbackProviders(effectiveDns)
        }
        if (domSync.domains.isNotEmpty()) {
            AppSettings.saveImportedAiDomains(
                context,
                domSync.domains,
                domSync.sourceLabel.ifBlank { "Автопоиск GitHub" },
                mergeWithExisting = true
            )
        }

        if (cancelled.get()) return false

        val freshCfg = AppSettings.load(context)
        val report = RouteRanker.runExhaustiveStrategyScan(
            scope = StrategyScope.AI,
            resolver = resolver,
            settings = freshCfg,
            cancelFlag = cancelled,
            onProgress = { _, _, _ -> }
        )
        AppSettings.saveScanResults(context, StrategyScope.AI, report.results)
        cooldownUntil.clear()

        val bestGemini = report.results.firstOrNull {
            it.strategy.transport != StrategyTransport.MULTI_AUTO && geminiPassed(it)
        } ?: report.results.firstOrNull {
            it.strategy.transport != StrategyTransport.MULTI_AUTO && it.passedCount > 0
        }

        if (bestGemini != null) {
            applyAndPersistStrategy(context, bestGemini, resolver)
            onStrategyApplied(bestGemini, "автообновление списков")
            val msB = if (bestGemini.bestPingMs < 9000) bestGemini.bestPingMs else bestGemini.avgPingMs
            onNotify(
                "Найден рабочий SmartDNS",
                "Подключён: ${bestGemini.strategy.name} (${bestGemini.passedCount}/${bestGemini.totalCount} ИИ${if (msB < 9000) ", $msB мс" else ""})"
            )
            AppSettings.logI("AI_WD", "После автопоиска подключён ${bestGemini.strategy.name}")
            return true
        }

        onNotify(
            "Рабочий DNS не найден",
            "Проверил все свежие списки — ни один сервер не открыл Gemini. Попробуйте сменить сеть или включить DPIOff."
        )
        return false
    }

    private fun probeCandidateForGemini(resolver: SmartDnsResolver, strategy: StrategyCandidate): Triple<Boolean, Int, String> {
        val (ips, _, err) = resolver.queryStrategyIpv4(strategy, GEMINI_TARGET.host, 2000)
        if (ips.isEmpty()) return Triple(false, 0, err.ifBlank { "нет DNS" })
        for (ip in ips.take(2)) {
            if (SmartDnsResolver.isKnownDirectGeoBlockedIp(GEMINI_TARGET.host, ip)) continue
            val out = RouteRanker.probeHostIp(ip, GEMINI_TARGET)
            if (out.ok) return Triple(true, out.rttMs, out.detail)
            return Triple(false, 0, out.detail.ifBlank { "HTTP ${out.httpCode}" })
        }
        return Triple(false, 0, "прямой IP (геоблок)")
    }

    private fun geminiPassed(ev: StrategyEvalResult): Boolean {
        return ev.targetResults.any { it.host == GEMINI_TARGET.host && it.ok }
    }

    private fun applyAndPersistStrategy(context: Context, ev: StrategyEvalResult, resolver: SmartDnsResolver) {
        val s = ev.strategy
        val prevPins = LinkedHashMap<String, RankedHost>(AppSettings.loadRankedRoutes(context))
        val passedHosts = ev.rankedHosts.map { it.host.lowercase() }.toSet()
        for (tr in ev.targetResults) {
            if (!tr.ok && !passedHosts.contains(tr.host.lowercase())) {
                prevPins.remove(tr.host.lowercase())
            }
        }
        for (rh in ev.rankedHosts) {
            prevPins[rh.host.lowercase()] = rh
        }
        val mergedPins = prevPins.values.toList()
        AppSettings.saveRankedRoutes(context, mergedPins)

        val curCfg = AppSettings.load(context)
        val nextCfg = curCfg.copy(
            dnsEnabled = true,
            activeStrategyId = s.id,
            activeStrategyName = s.name,
            activeStrategyTransport = s.transport.code,
            activeStrategyEndpoint = s.endpoint,
            activeStrategyHost = s.host,
            activeStrategyBootstrap = s.bootstrapIps,
            activeStrategyPingMs = if (ev.avgPingMs < 9000) ev.avgPingMs else 0
        )
        AppSettings.save(context, nextCfg)
        resolver.updatePinnedRoutes(AppSettings.loadRankedRoutes(context))
        resolver.resetConnections()
    }
}
