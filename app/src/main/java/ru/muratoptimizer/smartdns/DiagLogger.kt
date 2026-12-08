package ru.muratoptimizer.smartdns

import android.app.UiModeManager
import android.content.Context
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import ru.muratoptimizer.smartdns.dpi.DpiScanReport
import ru.muratoptimizer.smartdns.dpi.DpiStrategyResult
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

object DiagLogger {
    private const val MAX_LOG_LINES = 4000
    private const val UI_TAIL_LIMIT = 20

    private val lock = Any()
    private val lines = ArrayDeque<String>(256)
    private val listeners = CopyOnWriteArrayList<(List<String>, Int) -> Unit>()

    @Volatile
    private var lastAiScanReport: FullStrategyScanReport? = null

    @Volatile
    private var lastWebScanReport: FullStrategyScanReport? = null

    @Volatile
    private var lastDpiScanReport: DpiScanReport? = null

    fun storeScanReport(report: FullStrategyScanReport) {
        when (report.scope) {
            StrategyScope.AI -> lastAiScanReport = report
            StrategyScope.WEB -> lastWebScanReport = report
        }
    }

    fun storeDpiScanReport(report: DpiScanReport) {
        lastDpiScanReport = report
    }

    fun d(tag: String, msg: String) = append("D", tag, msg)
    fun i(tag: String, msg: String) = append("I", tag, msg)
    fun w(tag: String, msg: String) = append("W", tag, msg)
    fun e(tag: String, msg: String) = append("E", tag, msg)

    private fun append(level: String, tag: String, msg: String) {
        val ts = SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date())
        val clean = msg.replace('\r', ' ').replace('\n', ' ')
        val line = "$ts [$level/$tag] $clean"
        when (level) {
            "E" -> Log.e("SmartDNS-$tag", clean)
            "W" -> Log.w("SmartDNS-$tag", clean)
            "I" -> Log.i("SmartDNS-$tag", clean)
            else -> Log.d("SmartDNS-$tag", clean)
        }
        val (tail, total) = synchronized(lock) {
            lines.addLast(line)
            while (lines.size > MAX_LOG_LINES) lines.removeFirst()
            lines.takeLast(UI_TAIL_LIMIT) to lines.size
        }
        for (cb in listeners) {
            try { cb(tail, total) } catch (_: Exception) {}
        }
    }

    fun clear() {
        synchronized(lock) { lines.clear() }
        for (cb in listeners) {
            try { cb(emptyList(), 0) } catch (_: Exception) {}
        }
    }

    fun recentLines(limit: Int = UI_TAIL_LIMIT): Pair<List<String>, Int> {
        return synchronized(lock) { lines.takeLast(limit) to lines.size }
    }

    fun allLines(): List<String> = synchronized(lock) { lines.toList() }

    fun addListener(cb: (List<String>, Int) -> Unit) {
        listeners.add(cb)
        val (tail, total) = recentLines()
        cb(tail, total)
    }

    fun removeListener(cb: (List<String>, Int) -> Unit) {
        listeners.remove(cb)
    }

    fun logNetworkSnapshot(context: Context, reason: String) {
        i("NET", "=== Снимок сети ($reason) ===")
        for (ln in collectNetworkLines(context)) i("NET", ln)
    }

    private fun collectNetworkLines(context: Context): List<String> {
        val out = mutableListOf<String>()
        try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            if (cm == null) {
                out.add("ConnectivityManager = null")
                return out
            }
            val active = cm.activeNetwork
            val allNets = cm.allNetworks
            out.add("Активных сетей в системе: ${allNets.size}, activeNetwork=${active != null}")
            for ((idx, net) in allNets.withIndex()) {
                val caps = cm.getNetworkCapabilities(net)
                val lp = cm.getLinkProperties(net)
                val transports = mutableListOf<String>()
                if (caps != null) {
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) transports.add("WIFI")
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) transports.add("CELLULAR")
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) transports.add("ETHERNET")
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) transports.add("VPN")
                }
                val isAct = if (net == active) "*" else ""
                val iface = lp?.interfaceName ?: "?"
                val addrs = lp?.linkAddresses?.joinToString(", ") { it.toString() } ?: "none"
                val dns = lp?.dnsServers?.joinToString(", ") { it.hostAddress ?: "?" } ?: "none"
                val privDns = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && lp != null) {
                    "privateDnsActive=${lp.isPrivateDnsActive}, server=${lp.privateDnsServerName ?: "auto/none"}"
                } else {
                    "privateDns=n/a(API<28)"
                }
                out.add("Net[$idx]$isAct [${transports.joinToString("+")}] iface=$iface | DNS=[$dns] | $privDns | IP=[$addrs]")
            }
        } catch (exc: Exception) {
            out.add("Ошибка чтения сети: ${exc.javaClass.simpleName}: ${exc.message}")
        }
        return out
    }

    private fun buildHeader(context: Context, settings: SettingsSnapshot, reportTitle: String): String {
        val nowStr = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        val uiModeMgr = context.getSystemService(UiModeManager::class.java)
        val isTv = uiModeMgr?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
        val snap = VpnStateBus.snapshot()
        val pins = AppSettings.loadRankedRoutes(context)
        val activeStrat = settings.activeStrategyOrNull()

        val sb = StringBuilder()
        sb.append("========================================================================\n")
        sb.append("  $reportTitle\n")
        sb.append("========================================================================\n")
        sb.append("Время экспорта  : $nowStr\n")
        sb.append("Приложение      : SmartDNS + ByeDPI Bypass v${BuildConfig.VERSION_NAME} (Android/TV)\n")
        sb.append("Устройство      : ${Build.MANUFACTURER} ${Build.MODEL} | Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) | TV=$isTv\n")
        sb.append("Статус VPN      : ${if (snap.running) "АКТИВЕН (${snap.activeModeBanner})" else "ВЫКЛЮЧЕН"}\n")
        sb.append("Счётчики DNS    : SmartDNS=${snap.smartDnsHits}, Direct=${snap.directHits}, Cache=${snap.cacheHits}, Errors=${snap.errors}, AvgPing=${snap.avgDnsMs}ms, QPM=${snap.queriesPerMin}\n")
        sb.append("\n--- АКТИВНЫЕ ДВИЖКИ И НАСТРОЙКИ ---\n")
        sb.append("Движки          : DNS=${settings.dnsEnabled}, DPI=${settings.dpiEnabled} (${settings.activeEngineSummary()})\n")
        sb.append("DNS-стратегия   : ${if (activeStrat != null) "${activeStrat.name} [${activeStrat.transport.label} -> ${activeStrat.endpoint}] (${settings.activeStrategyPingMs}ms)" else "(ручной DoH)"}\n")
        sb.append("DPI-стратегия   : ${settings.dpiCommand} (SNI=${settings.dpiSni}, ping=${settings.dpiActivePingMs}ms)\n")
        sb.append("Белый список    : ${if (settings.useAppWhitelist) "ВКЛ (${settings.whitelistedApps.size} прил.: ${settings.whitelistedApps.take(10).joinToString(", ")})" else "ВЫКЛ (весь трафик устройства)"}\n")
        sb.append("Режим DNS       : ${settings.mode} (excludeGeminiInAll=${settings.excludeGeminiInAllMode})\n")
        sb.append("DoH-провайдеры  : ${settings.enabledProviderNames().joinToString(", ")} (geohide=${settings.useGeohide}, bezmezhau=${settings.useBezmezhau}, dnsai=${settings.useDnsAi})\n")
        sb.append("Свой DoH        : ${settings.customDohUrl.ifBlank { "(не задан)" }}\n")
        sb.append("Прямой DNS      : ${settings.directUpstreamDns}\n")
        sb.append("Блок IPv6/QUIC  : ${settings.blockIpv6OnSmartDns} | Автозапуск: ${settings.autoStartOnBoot}\n")
        sb.append("Наборы доменов  : googleAi=${settings.packGoogleAi}, openAi=${settings.packOpenAi}, claude=${settings.packClaude}, devAi=${settings.packDevAi}, geoWeb=${settings.packGeoWeb}\n")
        sb.append("GitHub Repo     : ${settings.githubRepo.ifBlank { "(не задан)" }}\n")

        sb.append("\n--- ЗАКРЕПЛЁННЫЕ МАРШРУТЫ (PIN: ${pins.size}) ---\n")
        if (pins.isEmpty()) {
            sb.append("(нет закреплённых маршрутов)\n")
        } else {
            for ((host, rh) in pins) {
                val ipsStr = rh.ips.joinToString(", ") { "${it.ip} (${it.rttMs}мс, ${it.provider})" }
                sb.append("  $host -> $ipsStr\n")
            }
        }

        sb.append("\n--- СЕТЕВЫЕ ИНТЕРФЕЙСЫ И СИСТЕМНЫЙ DNS ---\n")
        for (ln in collectNetworkLines(context)) sb.append("  $ln\n")
        return sb.toString()
    }

    private fun appendScanReportSection(sb: StringBuilder, title: String, report: FullStrategyScanReport?, cachedFallback: List<StrategyEvalResult>) {
        val list = report?.results ?: cachedFallback
        sb.append("\n========================================================================\n")
        sb.append("  $title\n")
        sb.append("========================================================================\n")
        if (list.isEmpty()) {
            sb.append("(автоподбор для этой вкладки ещё не запускался)\n")
            return
        }
        if (report != null) {
            val dt = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(report.timestampMs))
            sb.append("Время: $dt | Длительность: ${report.elapsedMs} мс | Стратегий: ${report.totalStrategiesTested} | Уник. IP: ${report.uniqueIpsProbed}\n")
        }
        val working = list.filter { it.passedCount > 0 }
        sb.append("Рабочих стратегий: ${working.size} из ${list.size}\n\n")
        for ((idx, ev) in list.withIndex()) {
            val pingS = if (ev.passedCount > 0 && ev.avgPingMs < 9000) "${ev.avgPingMs}ms" else "—"
            sb.append(
                String.format(
                    Locale.US,
                    "%2d | %2d/%-2d | %-6s | sub=%2d | %-8s | %-36s | %s\n",
                    idx + 1, ev.passedCount, ev.totalCount, pingS, ev.substitutedCount,
                    ev.strategy.transport.label, ev.strategy.name.take(36), ev.strategy.endpoint
                )
            )
        }
        for (ev in working.take(4)) {
            sb.append("\n>> ${ev.strategy.name} (${ev.passedCount}/${ev.totalCount}, avg=${ev.avgPingMs}ms):\n")
            for (tr in ev.targetResults) {
                val mark = if (tr.ok) "OK  " else "FAIL"
                sb.append("   [$mark] ${tr.label} (${tr.host}) ip=${tr.ip.ifEmpty { "-" }} dns=${tr.dnsMs}ms tls=${tr.tlsMs}ms | ${tr.detail}\n")
            }
        }
    }

    private fun appendDpiScanSection(sb: StringBuilder, report: DpiScanReport?, cachedFallback: List<DpiStrategyResult>) {
        val list = report?.results ?: cachedFallback
        sb.append("\n========================================================================\n")
        sb.append("  РЕЗУЛЬТАТЫ ПОДБОРА: BYEDPI (ОБХОД DPI)\n")
        sb.append("========================================================================\n")
        if (list.isEmpty()) {
            sb.append("(подбор DPI ещё не запускался)\n")
            return
        }
        if (report != null) {
            sb.append("Набор: ${report.packTitle} (${report.totalSites} сайтов) | SNI: ${report.sni} | Время: ${report.elapsedMs} мс\n")
        }
        val working = list.filter { it.passedCount > 0 }
        sb.append("Рабочих DPI-стратегий: ${working.size} из ${list.size}\n\n")
        for ((idx, ev) in list.withIndex()) {
            val pingS = if (ev.passedCount > 0 && ev.avgPingMs < 9000) "${ev.avgPingMs}ms" else "—"
            sb.append(String.format(Locale.US, "%2d | %2d/%-2d | %-6s | %s\n", idx + 1, ev.passedCount, ev.totalCount, pingS, ev.command))
        }
        for (ev in working.take(4)) {
            sb.append("\n>> DPI: ${ev.command} (${ev.passedCount}/${ev.totalCount}, avg=${ev.avgPingMs}ms):\n")
            for (sr in ev.siteResults) {
                val mark = if (sr.ok) "OK  " else "FAIL"
                sb.append("   [$mark] ${sr.host} ping=${sr.pingMs}ms | ${sr.detail}\n")
            }
        }
    }

    private fun appendDomainSummary(sb: StringBuilder, entries: List<DnsLogItem>) {
        sb.append("\n--- СВОДКА УНИКАЛЬНЫХ ДОМЕНОВ (всего записей: ${entries.size}) ---\n")
        if (entries.isEmpty()) {
            sb.append("(DNS-запросов пока не зафиксировано)\n")
            return
        }
        val grouped = LinkedHashMap<String, MutableList<DnsLogItem>>()
        for (e in entries) {
            grouped.computeIfAbsent("${e.host} | ${e.route}") { mutableListOf() }.add(e)
        }
        for ((key, list) in grouped.entries.sortedByDescending { it.value.size }) {
            val okCnt = list.count { it.ok }
            val errCnt = list.size - okCnt
            val ips = list.map { it.ip }.distinct().take(3).joinToString(",")
            val types = list.map { it.qType }.distinct().joinToString("/")
            sb.append(String.format(Locale.US, "  %4dx  %-48s [%s] ok=%d err=%d ip=%s\n", list.size, key, types, okCnt, errCnt, ips))
        }
    }

    fun buildJournalTxt(context: Context, settings: SettingsSnapshot): String {
        val entries = VpnStateBus.allJournalEntriesChronological()
        val sb = StringBuilder(maxOf(4096, entries.size * 96))
        sb.append(buildHeader(context, settings, "ПОЛНЫЙ DNS-ЖУРНАЛ SmartDNS + ByeDPI"))
        appendDomainSummary(sb, entries)
        sb.append("\n--- ПОЛНАЯ ХРОНОЛОГИЯ DNS-ЗАПРОСОВ (${entries.size}) ---\n")
        if (entries.isEmpty()) {
            sb.append("(записей нет)\n")
        } else {
            for (e in entries) {
                val mark = if (e.ok) "OK " else "ERR"
                val cacheTag = if (e.fromCache) " [CACHE]" else ""
                sb.append("${e.ts} | $mark | ${e.host} [${e.qType}] -> ${e.route} | ip=${e.ip} | ${e.ms}ms$cacheTag\n")
            }
        }
        return sb.toString()
    }

    fun buildDiagLogTxt(context: Context, settings: SettingsSnapshot): String {
        val logLines = allLines()
        val entries = VpnStateBus.allJournalEntriesChronological()
        val sb = StringBuilder(maxOf(16384, logLines.size * 110 + entries.size * 80))
        sb.append(buildHeader(context, settings, "ПОЛНЫЙ ДИАГНОСТИЧЕСКИЙ ЛОГ SmartDNS + ByeDPI v${BuildConfig.VERSION_NAME}"))

        appendScanReportSection(sb, "РЕЗУЛЬТАТЫ ПОДБОРА: НЕЙРОСЕТИ И GOOGLE AI", lastAiScanReport, AppSettings.loadScanResults(context, StrategyScope.AI))
        appendScanReportSection(sb, "РЕЗУЛЬТАТЫ ПОДБОРА: ВЕСЬ ИНТЕРНЕТ (РЕГ. ОГРАНИЧЕНИЯ РФ)", lastWebScanReport, AppSettings.loadScanResults(context, StrategyScope.WEB))
        appendDpiScanSection(sb, lastDpiScanReport, AppSettings.loadDpiScanResults(context))
        appendDomainSummary(sb, entries)

        sb.append("\n--- ПОДРОБНЫЙ СИСТЕМНЫЙ И СЕТЕВОЙ ЛОГ (${logLines.size} строк) ---\n")
        if (logLines.isEmpty()) sb.append("(лог пока пуст)\n") else for (ln in logLines) sb.append(ln).append('\n')

        sb.append("\n--- ПОСЛЕДНИЕ 200 ЗАПИСЕЙ DNS-ЖУРНАЛА ---\n")
        val tailEntries = entries.takeLast(200)
        if (tailEntries.isEmpty()) {
            sb.append("(записей нет)\n")
        } else {
            for (e in tailEntries) {
                val mark = if (e.ok) "OK " else "ERR"
                val cacheTag = if (e.fromCache) " [CACHE]" else ""
                sb.append("${e.ts} | $mark | ${e.host} [${e.qType}] -> ${e.route} | ip=${e.ip} | ${e.ms}ms$cacheTag\n")
            }
        }
        return sb.toString()
    }
}
