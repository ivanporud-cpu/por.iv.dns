package ru.muratoptimizer.smartdns

import android.app.UiModeManager
import android.content.Context
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

object DiagLogger {
    private const val MAX_LOG_LINES = 3000
    private const val UI_TAIL_LIMIT = 20

    private val lock = Any()
    private val lines = ArrayDeque<String>(256)
    private val listeners = CopyOnWriteArrayList<(List<String>, Int) -> Unit>()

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
            while (lines.size > MAX_LOG_LINES) {
                lines.removeFirst()
            }
            lines.takeLast(UI_TAIL_LIMIT) to lines.size
        }
        for (cb in listeners) {
            try {
                cb(tail, total)
            } catch (_: Exception) {
            }
        }
    }

    fun clear() {
        synchronized(lock) { lines.clear() }
        for (cb in listeners) {
            try {
                cb(emptyList(), 0)
            } catch (_: Exception) {
            }
        }
    }

    fun recentLines(limit: Int = UI_TAIL_LIMIT): Pair<List<String>, Int> {
        return synchronized(lock) {
            lines.takeLast(limit) to lines.size
        }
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
        for (ln in collectNetworkLines(context)) {
            i("NET", ln)
        }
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

        val sb = StringBuilder()
        sb.append("====================================================================\n")
        sb.append("  $reportTitle\n")
        sb.append("====================================================================\n")
        sb.append("Время экспорта : $nowStr\n")
        sb.append("Приложение     : SmartDNS Bypass v${BuildConfig.VERSION_NAME} (Android/TV)\n")
        sb.append("Устройство     : ${Build.MANUFACTURER} ${Build.MODEL} | Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) | TV=$isTv\n")
        sb.append("Статус VPN     : ${if (snap.running) "АКТИВЕН" else "ВЫКЛЮЧЕН"}\n")
        sb.append("Счётчики DNS   : SmartDNS=${snap.smartDnsHits}, Direct=${snap.directHits}, Cache=${snap.cacheHits}, Errors=${snap.errors}, Journal=${snap.totalJournalCount}\n")
        sb.append("\n--- НАСТРОЙКИ ---\n")
        sb.append("Режим          : ${settings.mode} (excludeGeminiInAll=${settings.excludeGeminiInAllMode})\n")
        sb.append("DoH-провайдеры : ${settings.enabledProviderNames().joinToString(", ")} (geohide=${settings.useGeohide}, dnsai=${settings.useDnsAi})\n")
        sb.append("Свой DoH       : ${settings.customDohUrl.ifBlank { "(не задан)" }}\n")
        sb.append("Прямой DNS     : ${settings.directUpstreamDns}\n")
        sb.append("Блок IPv6/QUIC : ${settings.blockIpv6OnSmartDns}\n")
        sb.append("Автозапуск     : ${settings.autoStartOnBoot}\n")
        sb.append("Наборы         : googleAi=${settings.packGoogleAi}, openAi=${settings.packOpenAi}, claude=${settings.packClaude}, devAi=${settings.packDevAi}\n")
        sb.append("Свои домены    : ${if (settings.customDomains.isEmpty()) "(нет)" else settings.customDomains.joinToString(", ")}\n")
        sb.append("GitHub Repo    : ${settings.githubRepo.ifBlank { "(не задан)" }}\n")

        sb.append("\n--- ЗАКРЕПЛЁННЫЕ МАРШРУТЫ (PIN) ---\n")
        if (pins.isEmpty()) {
            sb.append("(нет закреплённых маршрутов — Автоподбор не запускался)\n")
        } else {
            for ((host, rh) in pins) {
                val ipsStr = rh.ips.joinToString(", ") { "${it.ip} (${it.rttMs}мс, ${it.provider})" }
                sb.append("  $host -> $ipsStr\n")
            }
        }

        sb.append("\n--- СЕТЕВЫЕ ИНТЕРФЕЙСЫ И СИСТЕМНЫЙ DNS ---\n")
        for (ln in collectNetworkLines(context)) {
            sb.append("  $ln\n")
        }
        return sb.toString()
    }

    private fun appendDomainSummary(sb: StringBuilder, entries: List<DnsLogItem>) {
        sb.append("\n--- СВОДКА УНИКАЛЬНЫХ ДОМЕНОВ (всего записей: ${entries.size}) ---\n")
        if (entries.isEmpty()) {
            sb.append("(DNS-запросов пока не зафиксировано)\n")
            return
        }
        val grouped = LinkedHashMap<String, MutableList<DnsLogItem>>()
        for (e in entries) {
            val key = "${e.host} | ${e.route}"
            grouped.computeIfAbsent(key) { mutableListOf() }.add(e)
        }
        val sorted = grouped.entries.sortedByDescending { it.value.size }
        for ((key, list) in sorted) {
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
        sb.append(buildHeader(context, settings, "ПОЛНЫЙ DNS-ЖУРНАЛ SmartDNS Bypass"))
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
        val sb = StringBuilder(maxOf(8192, logLines.size * 110 + entries.size * 80))
        sb.append(buildHeader(context, settings, "ДИАГНОСТИЧЕСКИЙ ЛОГ SmartDNS Bypass (для анализа)"))
        appendDomainSummary(sb, entries)

        sb.append("\n--- ПОДРОБНЫЙ СИСТЕМНЫЙ И СЕТЕВОЙ ЛОГ (${logLines.size} строк) ---\n")
        if (logLines.isEmpty()) {
            sb.append("(лог пока пуст)\n")
        } else {
            for (ln in logLines) {
                sb.append(ln).append('\n')
            }
        }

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
