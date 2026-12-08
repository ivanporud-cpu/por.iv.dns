package ru.muratoptimizer.smartdns

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import ru.muratoptimizer.smartdns.dpi.DpiCatalog
import ru.muratoptimizer.smartdns.dpi.DpiSiteResult
import ru.muratoptimizer.smartdns.dpi.DpiStrategyResult
import java.net.URI

data class RankedIp(
    val ip: String,
    val rttMs: Int,
    val provider: String = "ranked"
)

data class RankedHost(
    val host: String,
    val ips: List<RankedIp>,
    val updatedAtMs: Long = System.currentTimeMillis()
)

data class SettingsSnapshot(
    val dnsEnabled: Boolean = true,
    val dpiEnabled: Boolean = true,
    val mode: String = AppSettings.MODE_SMART_LIST,
    val useGeohide: Boolean = true,
    val useBezmezhau: Boolean = true,
    val useDnsAi: Boolean = false,
    val customDohUrl: String = "",
    val directUpstreamDns: String = "77.88.8.8",
    val blockIpv6OnSmartDns: Boolean = true,
    val autoStartOnBoot: Boolean = false,
    val packGoogleAi: Boolean = true,
    val packOpenAi: Boolean = true,
    val packClaude: Boolean = true,
    val packDevAi: Boolean = true,
    val packGeoWeb: Boolean = true,
    val customDomains: Set<String> = emptySet(),
    val githubRepo: String = "",
    val excludeGeminiInAllMode: Boolean = true,
    val activeStrategyId: String = "",
    val activeStrategyName: String = "",
    val activeStrategyTransport: String = "",
    val activeStrategyEndpoint: String = "",
    val activeStrategyHost: String = "",
    val activeStrategyBootstrap: List<String> = emptyList(),
    val activeStrategyPingMs: Int = 0,
    val dpiCommand: String = DpiCatalog.DEFAULT_DPI_COMMAND,
    val dpiSni: String = DpiCatalog.DEFAULT_DPI_SNI,
    val dpiSitePackId: String = "all_dpi",
    val dpiActivePingMs: Int = 0,
    val useAppWhitelist: Boolean = false,
    val whitelistedApps: Set<String> = emptySet()
) {
    fun tunnelFingerprint(): String {
        val wl = if (useAppWhitelist) whitelistedApps.sorted().joinToString(",") else "ALL"
        return "dpi=$dpiEnabled|cmd=$dpiCommand|sni=$dpiSni|wl=$useAppWhitelist:$wl"
    }

    fun activeStrategyOrNull(): StrategyCandidate? {
        if (activeStrategyId.isBlank() || activeStrategyEndpoint.isBlank()) return null
        return StrategyCandidate(
            id = activeStrategyId,
            name = activeStrategyName.ifBlank { activeStrategyEndpoint },
            category = "Applied",
            transport = StrategyTransport.fromCode(activeStrategyTransport),
            endpoint = activeStrategyEndpoint,
            host = activeStrategyHost,
            bootstrapIps = activeStrategyBootstrap
        )
    }

    fun activeEngineSummary(): String {
        return when {
            dnsEnabled && dpiEnabled -> "SmartDNS + DPI"
            dnsEnabled -> "Только SmartDNS"
            dpiEnabled -> "Только DPI"
            else -> "Прямой DNS"
        }
    }

    fun enabledProviderNames(): List<String> {
        val active = activeStrategyOrNull()
        if (active != null) return listOf(active.name)
        val list = mutableListOf<String>()
        if (useGeohide) list.add("eu.geohide.ru")
        if (useBezmezhau) list.add("sync.bezmezhau.com")
        if (useDnsAi) list.add("dns-ai.ru")
        if (list.isEmpty() && customDohUrl.isBlank()) {
            list.add("eu.geohide.ru")
        }
        return list
    }

    fun shouldRouteViaSmartDns(rawHost: String): Boolean {
        if (!dnsEnabled) return false
        val h = normalizeDomain(rawHost)
        if (h.isEmpty()) return false

        if (!h.contains(".") ||
            h == "localhost" ||
            h.endsWith(".local") ||
            h.endsWith(".lan") ||
            h.endsWith(".arpa") ||
            h.endsWith(".internal") ||
            h == "gstatic.com" ||
            h.endsWith(".gstatic.com") ||
            h.endsWith(".geohide.ru") ||
            h.endsWith(".dns-ai.ru") ||
            h.endsWith(".bezmezhau.com") ||
            h.endsWith(".comss.one") ||
            h.endsWith(".malw.link") ||
            h.endsWith(".dagami.ru") ||
            DnsCatalog.ALL_DOH_BYPASS_HOSTS.contains(h)
        ) {
            return false
        }

        if (activeStrategyHost.isNotBlank()) {
            val ah = activeStrategyHost.lowercase()
            if (h == ah || h.endsWith(".$ah")) return false
        }
        if (customDohUrl.isNotBlank()) {
            val dohHost = extractDohHost(customDohUrl)
            if (dohHost.isNotEmpty() && (h == dohHost || h.endsWith(".$dohHost"))) {
                return false
            }
        }

        if (isGeminiExcludedInAllMode(h)) {
            return false
        }

        if (matchesEnabledPacks(h)) return true

        if (matchesAny(h, AppSettings.ANDROID_TELEMETRY_DIRECT)) {
            return false
        }

        if (mode == AppSettings.MODE_ALL_EXCEPT_RU) {
            if (h.endsWith(".ru") || h.endsWith(".su") || h.endsWith(".xn--p1ai") || h.endsWith(".by")) {
                return false
            }
            return true
        }
        return false
    }

    fun isGeminiExcludedInAllMode(rawHost: String): Boolean {
        if (mode != AppSettings.MODE_ALL_EXCEPT_RU || !excludeGeminiInAllMode) return false
        val h = normalizeDomain(rawHost)
        if (h.isEmpty()) return false
        return matchesAny(h, AppSettings.PACK_GOOGLE_AI)
    }

    private fun matchesEnabledPacks(host: String): Boolean {
        if (packGoogleAi && matchesAny(host, AppSettings.PACK_GOOGLE_AI)) return true
        if (packOpenAi && matchesAny(host, AppSettings.PACK_OPENAI)) return true
        if (packClaude && matchesAny(host, AppSettings.PACK_CLAUDE)) return true
        if (packDevAi && matchesAny(host, AppSettings.PACK_DEV_AI)) return true
        if (packGeoWeb && matchesAny(host, DnsCatalog.PACK_GEO_WEB_DOMAINS)) return true
        if (customDomains.isNotEmpty() && matchesAny(host, customDomains)) return true
        return false
    }

    companion object {
        fun normalizeDomain(raw: String?): String {
            var s = (raw ?: "").trim().lowercase()
            if (s.isEmpty()) return ""
            if (s.contains("://")) {
                s = try {
                    URI(s).host?.lowercase() ?: s
                } catch (_: Exception) {
                    s
                }
            }
            s = s.substringBefore('/').substringBefore(':').trimStart('*', '.').trimEnd('.')
            if (s.isEmpty() || s.any { it.isWhitespace() }) return ""
            return s
        }

        fun extractDohHost(rawDoh: String): String {
            val urlPart = rawDoh.substringBefore('|').trim()
            return try {
                URI(urlPart).host?.lowercase() ?: ""
            } catch (_: Exception) {
                ""
            }
        }

        fun matchesAny(host: String, domains: Collection<String>): Boolean {
            for (d in domains) {
                if (host == d || host.endsWith(".$d")) return true
            }
            return false
        }
    }
}

object AppSettings {
    private const val PREFS_NAME = "smartdns_tv_prefs"

    const val MODE_ALL_EXCEPT_RU = "all_except_ru"
    const val MODE_SMART_LIST = "smart_list"

    private const val KEY_DNS_ENABLED = "dns_enabled"
    private const val KEY_DPI_ENABLED = "dpi_enabled"
    private const val KEY_MODE = "mode"
    private const val KEY_USE_GEOHIDE = "use_geohide"
    private const val KEY_USE_BEZMEZHAU = "use_bezmezhau"
    private const val KEY_USE_DNSAI = "use_dnsai"
    private const val KEY_CUSTOM_DOH = "custom_doh"
    private const val KEY_DIRECT_DNS = "direct_dns"
    private const val KEY_BLOCK_IPV6 = "block_ipv6"
    private const val KEY_AUTO_BOOT = "auto_boot"
    private const val KEY_PACK_GOOGLE = "pack_google"
    private const val KEY_PACK_OPENAI = "pack_openai"
    private const val KEY_PACK_CLAUDE = "pack_claude"
    private const val KEY_PACK_DEV = "pack_dev"
    private const val KEY_PACK_GEO_WEB = "pack_geo_web"
    private const val KEY_CUSTOM_DOMAINS = "custom_domains"
    private const val KEY_RANKED_ROUTES = "ranked_routes_json"
    private const val KEY_GITHUB_REPO = "github_repo"
    private const val KEY_LAST_UPDATE_CHECK = "last_update_check_ms"
    private const val KEY_EXCLUDE_GEMINI_IN_ALL = "exclude_gemini_in_all"

    private const val KEY_ACTIVE_STRAT_ID = "active_strat_id"
    private const val KEY_ACTIVE_STRAT_NAME = "active_strat_name"
    private const val KEY_ACTIVE_STRAT_TRANSPORT = "active_strat_transport"
    private const val KEY_ACTIVE_STRAT_ENDPOINT = "active_strat_endpoint"
    private const val KEY_ACTIVE_STRAT_HOST = "active_strat_host"
    private const val KEY_ACTIVE_STRAT_BOOTSTRAP = "active_strat_bootstrap"
    private const val KEY_ACTIVE_STRAT_PING = "active_strat_ping"

    private const val KEY_DPI_COMMAND = "dpi_command"
    private const val KEY_DPI_SNI = "dpi_sni"
    private const val KEY_DPI_SITE_PACK = "dpi_site_pack"
    private const val KEY_DPI_PING = "dpi_ping"

    private const val KEY_USE_APP_WHITELIST = "use_app_whitelist"
    private const val KEY_WHITELISTED_APPS = "whitelisted_apps"

    private const val KEY_SCAN_CACHE_AI = "scan_cache_ai_v2"
    private const val KEY_SCAN_CACHE_WEB = "scan_cache_web_v2"
    private const val KEY_SCAN_CACHE_DPI = "scan_cache_dpi_v2"

    val ANDROID_TELEMETRY_DIRECT = listOf(
        "play.googleapis.com",
        "firebaselogging.googleapis.com",
        "firebaselogging-pa.googleapis.com",
        "firebaseinstallations.googleapis.com",
        "firebaseremoteconfig.googleapis.com",
        "app-measurement.com",
        "crashlytics.com",
        "crashlyticsreports-pa.googleapis.com",
        "mtalk.google.com",
        "android.clients.google.com",
        "update.googleapis.com",
        "safebrowsing.googleapis.com",
        "clientservices.googleapis.com",
        "optimizationguide-pa.googleapis.com",
        "time.android.com",
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com"
    )

    val PACK_GOOGLE_AI = listOf(
        "gemini.google.com",
        "gemini.google",
        "bard.google.com",
        "generativeai.google",
        "aistudio.google.com",
        "ai.studio",
        "ai.google.dev",
        "makersuite.google.com",
        "generativelanguage.googleapis.com",
        "alkalicore-pa.clients6.google.com",
        "alkalimakersuite-pa.clients6.google.com",
        "webchannel-alkalimakersuite-pa.clients6.google.com",
        "alkalimakersuite-pa.googleapis.com",
        "alkalimakersuiteapplets.pa.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "signaler-pa.googleapis.com",
        "subscriptionsfirstparty-pa.googleapis.com",
        "waa-pa.clients6.google.com",
        "signaler-pa.clients6.google.com",
        "proactivebackend-pa.googleapis.com",
        "jnn-pa.googleapis.com",
        "assistant-s3-pa.googleapis.com",
        "robin-pa.googleapis.com",
        "ogs.google.com",
        "notebooklm.google.com",
        "notebooklm.google",
        "notebooklm.googleapis.com",
        "notebooklm-pa.googleapis.com",
        "jules.google.com",
        "jules.google",
        "aisandbox-pa.googleapis.com",
        "deepmind.com",
        "deepmind.google",
        "aiplatform.googleapis.com",
        "s-aiplatform.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "aicode.googleapis.com"
    )

    val PACK_OPENAI = listOf(
        "chatgpt.com",
        "openai.com",
        "api.openai.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "sora.com"
    )

    val PACK_CLAUDE = listOf(
        "claude.ai",
        "anthropic.com",
        "claude.com"
    )

    val PACK_DEV_AI = listOf(
        "copilot.github.com",
        "api.githubcopilot.com",
        "cursor.com",
        "cursor.sh",
        "perplexity.ai",
        "grok.com",
        "x.ai",
        "elevenlabs.io",
        "midjourney.com",
        "canva.com",
        "notion.so",
        "spotify.com",
        "scdn.co"
    )

    fun load(context: Context): SettingsSnapshot {
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val rawCustom = p.getStringSet(KEY_CUSTOM_DOMAINS, emptySet()) ?: emptySet()
        val cleanCustom = rawCustom.mapNotNull {
            SettingsSnapshot.normalizeDomain(it).ifEmpty { null }
        }.toSet()

        val savedRepo = p.getString(KEY_GITHUB_REPO, null)
        val effectiveRepo = if (savedRepo != null) {
            GithubUpdater.normalizeRepo(savedRepo)
        } else {
            GithubUpdater.normalizeRepo(BuildConfig.DEFAULT_GITHUB_REPO)
        }

        val bsRaw = (p.getString(KEY_ACTIVE_STRAT_BOOTSTRAP, "") ?: "").trim()
        val bsList = if (bsRaw.isEmpty()) emptyList() else bsRaw.split(',').map { it.trim() }.filter { it.isNotEmpty() }

        val wlApps = (p.getStringSet(KEY_WHITELISTED_APPS, emptySet()) ?: emptySet())
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != context.packageName }
            .toSet()

        return SettingsSnapshot(
            dnsEnabled = p.getBoolean(KEY_DNS_ENABLED, true),
            dpiEnabled = p.getBoolean(KEY_DPI_ENABLED, true),
            mode = p.getString(KEY_MODE, MODE_SMART_LIST) ?: MODE_SMART_LIST,
            useGeohide = p.getBoolean(KEY_USE_GEOHIDE, true),
            useBezmezhau = p.getBoolean(KEY_USE_BEZMEZHAU, true),
            useDnsAi = p.getBoolean(KEY_USE_DNSAI, false),
            customDohUrl = (p.getString(KEY_CUSTOM_DOH, "") ?: "").trim(),
            directUpstreamDns = (p.getString(KEY_DIRECT_DNS, "77.88.8.8") ?: "77.88.8.8").trim(),
            blockIpv6OnSmartDns = p.getBoolean(KEY_BLOCK_IPV6, true),
            autoStartOnBoot = p.getBoolean(KEY_AUTO_BOOT, false),
            packGoogleAi = p.getBoolean(KEY_PACK_GOOGLE, true),
            packOpenAi = p.getBoolean(KEY_PACK_OPENAI, true),
            packClaude = p.getBoolean(KEY_PACK_CLAUDE, true),
            packDevAi = p.getBoolean(KEY_PACK_DEV, true),
            packGeoWeb = p.getBoolean(KEY_PACK_GEO_WEB, true),
            customDomains = cleanCustom,
            githubRepo = effectiveRepo,
            excludeGeminiInAllMode = p.getBoolean(KEY_EXCLUDE_GEMINI_IN_ALL, true),
            activeStrategyId = (p.getString(KEY_ACTIVE_STRAT_ID, "") ?: "").trim(),
            activeStrategyName = (p.getString(KEY_ACTIVE_STRAT_NAME, "") ?: "").trim(),
            activeStrategyTransport = (p.getString(KEY_ACTIVE_STRAT_TRANSPORT, "") ?: "").trim(),
            activeStrategyEndpoint = (p.getString(KEY_ACTIVE_STRAT_ENDPOINT, "") ?: "").trim(),
            activeStrategyHost = (p.getString(KEY_ACTIVE_STRAT_HOST, "") ?: "").trim(),
            activeStrategyBootstrap = bsList,
            activeStrategyPingMs = p.getInt(KEY_ACTIVE_STRAT_PING, 0),
            dpiCommand = (p.getString(KEY_DPI_COMMAND, DpiCatalog.DEFAULT_DPI_COMMAND) ?: DpiCatalog.DEFAULT_DPI_COMMAND).trim().ifEmpty { DpiCatalog.DEFAULT_DPI_COMMAND },
            dpiSni = (p.getString(KEY_DPI_SNI, DpiCatalog.DEFAULT_DPI_SNI) ?: DpiCatalog.DEFAULT_DPI_SNI).trim().ifEmpty { DpiCatalog.DEFAULT_DPI_SNI },
            dpiSitePackId = (p.getString(KEY_DPI_SITE_PACK, "all_dpi") ?: "all_dpi").trim(),
            dpiActivePingMs = p.getInt(KEY_DPI_PING, 0),
            useAppWhitelist = p.getBoolean(KEY_USE_APP_WHITELIST, false),
            whitelistedApps = wlApps
        )
    }

    fun save(context: Context, s: SettingsSnapshot) {
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        p.edit()
            .putBoolean(KEY_DNS_ENABLED, s.dnsEnabled)
            .putBoolean(KEY_DPI_ENABLED, s.dpiEnabled)
            .putString(KEY_MODE, s.mode)
            .putBoolean(KEY_USE_GEOHIDE, s.useGeohide)
            .putBoolean(KEY_USE_BEZMEZHAU, s.useBezmezhau)
            .putBoolean(KEY_USE_DNSAI, s.useDnsAi)
            .putString(KEY_CUSTOM_DOH, s.customDohUrl.trim())
            .putString(KEY_DIRECT_DNS, s.directUpstreamDns.trim().ifEmpty { "77.88.8.8" })
            .putBoolean(KEY_BLOCK_IPV6, s.blockIpv6OnSmartDns)
            .putBoolean(KEY_AUTO_BOOT, s.autoStartOnBoot)
            .putBoolean(KEY_PACK_GOOGLE, s.packGoogleAi)
            .putBoolean(KEY_PACK_OPENAI, s.packOpenAi)
            .putBoolean(KEY_PACK_CLAUDE, s.packClaude)
            .putBoolean(KEY_PACK_DEV, s.packDevAi)
            .putBoolean(KEY_PACK_GEO_WEB, s.packGeoWeb)
            .putStringSet(KEY_CUSTOM_DOMAINS, s.customDomains.toSet())
            .putString(KEY_GITHUB_REPO, GithubUpdater.normalizeRepo(s.githubRepo))
            .putBoolean(KEY_EXCLUDE_GEMINI_IN_ALL, s.excludeGeminiInAllMode)
            .putString(KEY_ACTIVE_STRAT_ID, s.activeStrategyId.trim())
            .putString(KEY_ACTIVE_STRAT_NAME, s.activeStrategyName.trim())
            .putString(KEY_ACTIVE_STRAT_TRANSPORT, s.activeStrategyTransport.trim())
            .putString(KEY_ACTIVE_STRAT_ENDPOINT, s.activeStrategyEndpoint.trim())
            .putString(KEY_ACTIVE_STRAT_HOST, s.activeStrategyHost.trim())
            .putString(KEY_ACTIVE_STRAT_BOOTSTRAP, s.activeStrategyBootstrap.joinToString(","))
            .putInt(KEY_ACTIVE_STRAT_PING, s.activeStrategyPingMs)
            .putString(KEY_DPI_COMMAND, s.dpiCommand.trim())
            .putString(KEY_DPI_SNI, s.dpiSni.trim().ifEmpty { DpiCatalog.DEFAULT_DPI_SNI })
            .putString(KEY_DPI_SITE_PACK, s.dpiSitePackId.trim())
            .putInt(KEY_DPI_PING, s.dpiActivePingMs)
            .putBoolean(KEY_USE_APP_WHITELIST, s.useAppWhitelist)
            .putStringSet(KEY_WHITELISTED_APPS, s.whitelistedApps.filter { it != context.packageName }.toSet())
            .apply()
    }

    fun getLastUpdateCheckMs(context: Context): Long {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getLong(KEY_LAST_UPDATE_CHECK, 0L)
    }

    fun setLastUpdateCheckMs(context: Context, tsMs: Long) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_LAST_UPDATE_CHECK, tsMs)
            .apply()
    }

    fun saveRankedRoutes(context: Context, routes: List<RankedHost>) {
        val arr = JSONArray()
        for (rh in routes) {
            if (rh.ips.isEmpty()) continue
            val obj = JSONObject()
            obj.put("host", rh.host.lowercase())
            obj.put("updatedAtMs", rh.updatedAtMs)
            val ipArr = JSONArray()
            for (item in rh.ips) {
                val ipObj = JSONObject()
                ipObj.put("ip", item.ip)
                ipObj.put("rttMs", item.rttMs)
                ipObj.put("provider", item.provider)
                ipArr.put(ipObj)
            }
            obj.put("ips", ipArr)
            arr.put(obj)
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_RANKED_ROUTES, arr.toString())
            .apply()
    }

    fun loadRankedRoutes(context: Context): Map<String, RankedHost> {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_RANKED_ROUTES, "") ?: ""
        if (raw.isBlank()) return emptyMap()
        val result = LinkedHashMap<String, RankedHost>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val host = obj.optString("host", "").trim().lowercase()
                if (host.isEmpty()) continue
                val updatedAt = obj.optLong("updatedAtMs", 0L)
                val ipArr = obj.optJSONArray("ips") ?: continue
                val ips = mutableListOf<RankedIp>()
                for (j in 0 until ipArr.length()) {
                    val ipObj = ipArr.optJSONObject(j) ?: continue
                    val ip = ipObj.optString("ip", "").trim()
                    val rtt = ipObj.optInt("rttMs", 0)
                    val prov = ipObj.optString("provider", "ranked")
                    if (ip.isNotEmpty()) {
                        if (SmartDnsResolver.isGoogleAiRelayHost(host) && SmartDnsResolver.looksGoogle(ip)) {
                            continue
                        }
                        ips.add(RankedIp(ip, rtt, prov))
                    }
                }
                if (ips.isNotEmpty()) {
                    result[host] = RankedHost(host, ips, updatedAt)
                }
            }
        } catch (_: Exception) {
        }
        return result
    }

    fun clearRankedRoutes(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_RANKED_ROUTES)
            .apply()
    }

    fun saveScanResults(context: Context, scope: StrategyScope, results: List<StrategyEvalResult>) {
        val key = if (scope == StrategyScope.AI) KEY_SCAN_CACHE_AI else KEY_SCAN_CACHE_WEB
        val arr = JSONArray()
        for (ev in results.take(80)) {
            val o = JSONObject()
            val s = ev.strategy
            o.put("id", s.id)
            o.put("name", s.name)
            o.put("category", s.category)
            o.put("transport", s.transport.code)
            o.put("endpoint", s.endpoint)
            o.put("host", s.host)
            o.put("bootstrap", s.bootstrapIps.joinToString(","))
            o.put("note", s.note)
            o.put("passed", ev.passedCount)
            o.put("total", ev.totalCount)
            o.put("sub", ev.substitutedCount)
            o.put("avgPing", ev.avgPingMs)
            o.put("bestPing", ev.bestPingMs)
            o.put("dnsOk", ev.dnsWorking)
            o.put("evalAt", ev.evaluatedAtMs)

            val tArr = JSONArray()
            for (tr in ev.targetResults) {
                val to = JSONObject()
                to.put("host", tr.host)
                to.put("label", tr.label)
                to.put("group", tr.group)
                to.put("ok", tr.ok)
                to.put("sub", tr.substituted)
                to.put("ip", tr.ip)
                to.put("dnsMs", tr.dnsMs)
                to.put("tlsMs", tr.tlsMs)
                to.put("http", tr.httpCode)
                to.put("stage", tr.stage?.name ?: "")
                to.put("detail", tr.detail)
                tArr.put(to)
            }
            o.put("targets", tArr)

            val rArr = JSONArray()
            for (rh in ev.rankedHosts) {
                val ro = JSONObject()
                ro.put("host", rh.host)
                val ipArr = JSONArray()
                for (ri in rh.ips) {
                    val io = JSONObject()
                    io.put("ip", ri.ip)
                    io.put("rtt", ri.rttMs)
                    io.put("prov", ri.provider)
                    ipArr.put(io)
                }
                ro.put("ips", ipArr)
                rArr.put(ro)
            }
            o.put("ranked", rArr)
            arr.put(o)
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(key, arr.toString())
            .apply()
    }

    fun loadScanResults(context: Context, scope: StrategyScope): List<StrategyEvalResult> {
        val key = if (scope == StrategyScope.AI) KEY_SCAN_CACHE_AI else KEY_SCAN_CACHE_WEB
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(key, "") ?: ""
        if (raw.isBlank()) return emptyList()
        val out = mutableListOf<StrategyEvalResult>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val bsRaw = o.optString("bootstrap", "")
                val bs = if (bsRaw.isBlank()) emptyList() else bsRaw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                val strat = StrategyCandidate(
                    id = o.optString("id", ""),
                    name = o.optString("name", ""),
                    category = o.optString("category", ""),
                    transport = StrategyTransport.fromCode(o.optString("transport", "doh")),
                    endpoint = o.optString("endpoint", ""),
                    host = o.optString("host", ""),
                    bootstrapIps = bs,
                    note = o.optString("note", "")
                )
                if (strat.id.isBlank()) continue
                val targets = mutableListOf<TargetProbeResult>()
                val tArr = o.optJSONArray("targets")
                if (tArr != null) {
                    for (j in 0 until tArr.length()) {
                        val to = tArr.optJSONObject(j) ?: continue
                        val stName = to.optString("stage", "")
                        val stage = if (stName.isNotEmpty()) {
                            try { FailureStage.valueOf(stName) } catch (_: Exception) { null }
                        } else null
                        targets.add(
                            TargetProbeResult(
                                host = to.optString("host", ""),
                                label = to.optString("label", ""),
                                group = to.optString("group", ""),
                                ok = to.optBoolean("ok", false),
                                substituted = to.optBoolean("sub", false),
                                ip = to.optString("ip", ""),
                                dnsMs = to.optInt("dnsMs", 0),
                                tlsMs = to.optInt("tlsMs", 0),
                                httpCode = to.optInt("http", 0),
                                stage = stage,
                                detail = to.optString("detail", "")
                            )
                        )
                    }
                }
                val ranked = mutableListOf<RankedHost>()
                val rArr = o.optJSONArray("ranked")
                if (rArr != null) {
                    for (j in 0 until rArr.length()) {
                        val ro = rArr.optJSONObject(j) ?: continue
                        val h = ro.optString("host", "")
                        val ipArr = ro.optJSONArray("ips") ?: continue
                        val ips = mutableListOf<RankedIp>()
                        for (k in 0 until ipArr.length()) {
                            val io = ipArr.optJSONObject(k) ?: continue
                            val ip = io.optString("ip", "")
                            if (ip.isNotEmpty()) {
                                ips.add(RankedIp(ip, io.optInt("rtt", 0), io.optString("prov", strat.name)))
                            }
                        }
                        if (h.isNotEmpty() && ips.isNotEmpty()) {
                            ranked.add(RankedHost(h, ips))
                        }
                    }
                }
                out.add(
                    StrategyEvalResult(
                        strategy = strat,
                        scope = scope,
                        passedCount = o.optInt("passed", 0),
                        totalCount = o.optInt("total", 0),
                        substitutedCount = o.optInt("sub", 0),
                        avgPingMs = o.optInt("avgPing", 9999),
                        bestPingMs = o.optInt("bestPing", 9999),
                        dnsWorking = o.optBoolean("dnsOk", false),
                        targetResults = targets,
                        rankedHosts = ranked,
                        evaluatedAtMs = o.optLong("evalAt", 0L)
                    )
                )
            }
        } catch (_: Exception) {
        }
        return out
    }

    fun saveDpiScanResults(context: Context, results: List<DpiStrategyResult>) {
        val arr = JSONArray()
        for (ev in results.take(80)) {
            val o = JSONObject()
            o.put("idx", ev.index)
            o.put("cmd", ev.command)
            o.put("passed", ev.passedCount)
            o.put("total", ev.totalCount)
            o.put("avgPing", ev.avgPingMs)
            o.put("bestPing", ev.bestPingMs)
            o.put("evalAt", ev.evaluatedAtMs)
            val sArr = JSONArray()
            for (sr in ev.siteResults) {
                val so = JSONObject()
                so.put("host", sr.host)
                so.put("ok", sr.ok)
                so.put("ping", sr.pingMs)
                so.put("http", sr.httpCode)
                so.put("detail", sr.detail)
                sArr.put(so)
            }
            o.put("sites", sArr)
            arr.put(o)
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_SCAN_CACHE_DPI, arr.toString())
            .apply()
    }

    fun loadDpiScanResults(context: Context): List<DpiStrategyResult> {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_SCAN_CACHE_DPI, "") ?: ""
        if (raw.isBlank()) return emptyList()
        val out = mutableListOf<DpiStrategyResult>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val cmd = o.optString("cmd", "")
                if (cmd.isBlank()) continue
                val sites = mutableListOf<DpiSiteResult>()
                val sArr = o.optJSONArray("sites")
                if (sArr != null) {
                    for (j in 0 until sArr.length()) {
                        val so = sArr.optJSONObject(j) ?: continue
                        sites.add(
                            DpiSiteResult(
                                host = so.optString("host", ""),
                                ok = so.optBoolean("ok", false),
                                pingMs = so.optInt("ping", 0),
                                httpCode = so.optInt("http", 0),
                                detail = so.optString("detail", "")
                            )
                        )
                    }
                }
                out.add(
                    DpiStrategyResult(
                        index = o.optInt("idx", i + 1),
                        command = cmd,
                        passedCount = o.optInt("passed", 0),
                        totalCount = o.optInt("total", 0),
                        avgPingMs = o.optInt("avgPing", 9999),
                        bestPingMs = o.optInt("bestPing", 9999),
                        siteResults = sites,
                        evaluatedAtMs = o.optLong("evalAt", 0L)
                    )
                )
            }
        } catch (_: Exception) {
        }
        return out
    }
}
