package ru.muratoptimizer.smartdns

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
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
    val mode: String,               // "smart_list" (по умолчанию) | "all_except_ru"
    val useGeohide: Boolean,        // true по умолчанию
    val useDnsAi: Boolean,          // false по умолчанию
    val customDohUrl: String,
    val directUpstreamDns: String,  // 77.88.8.8 (Яндекс DNS) для .ru / gstatic.com / телеметрии
    val blockIpv6OnSmartDns: Boolean,
    val autoStartOnBoot: Boolean,
    val packGoogleAi: Boolean,
    val packOpenAi: Boolean,
    val packClaude: Boolean,
    val packDevAi: Boolean,
    val customDomains: Set<String>,
    val githubRepo: String,         // "owner/repo" для автообновлений из GitHub Releases
    val excludeGeminiInAllMode: Boolean = true // в режиме «Все зарубежные» отправлять Gemini в обход SmartDNS (защита от бана)
) {
    fun enabledProviderNames(): List<String> {
        val list = mutableListOf<String>()
        if (useGeohide) list.add("eu.geohide.ru")
        if (useDnsAi) list.add("dns-ai.ru")
        if (list.isEmpty() && customDohUrl.isBlank()) {
            list.add("eu.geohide.ru")
        }
        return list
    }

    fun shouldRouteViaSmartDns(rawHost: String): Boolean {
        val h = normalizeDomain(rawHost)
        if (h.isEmpty()) return false

        // Всегда напрямую (без подмены и без релеев): локальная сеть, сами DoH-серверы и static CDN gstatic.com
        if (!h.contains(".") ||
            h == "localhost" ||
            h.endsWith(".local") ||
            h.endsWith(".lan") ||
            h.endsWith(".arpa") ||
            h.endsWith(".internal") ||
            h == "eu.geohide.ru" ||
            h.endsWith(".geohide.ru") ||
            h == "dns.dns-ai.ru" ||
            h.endsWith(".dns-ai.ru") ||
            h == "gstatic.com" ||
            h.endsWith(".gstatic.com")
        ) {
            return false
        }

        // Исключаем хост пользовательского DoH-сервера, чтобы избежать рекурсии
        if (customDohUrl.isNotBlank()) {
            val dohHost = extractDohHost(customDohUrl)
            if (dohHost.isNotEmpty() && (h == dohHost || h.endsWith(".$dohHost"))) {
                return false
            }
        }

        // Защита от 5-минутного бана eu.geohide.ru в режиме «Все зарубежные»:
        // если включён чекбокс исключения Gemini — все домены Gemini идут мимо SmartDNS (DIRECT)
        if (isGeminiExcludedInAllMode(h)) {
            return false
        }

        // Проверяем явное совпадение с выбранными наборами и пользовательскими доменами (высший приоритет)
        if (matchesEnabledPacks(h)) return true

        // Отсекаем шумную фоновую телеметрию Android / Google Play от DoH, чтобы избежать rate-limit на публичных серверах
        if (matchesAny(h, AppSettings.ANDROID_TELEMETRY_DIRECT)) {
            return false
        }

        // Режим «Все зарубежные»: всё, кроме .ru / .рф / .su / .by, идёт через SmartDNS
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

    private const val KEY_MODE = "mode"
    private const val KEY_USE_GEOHIDE = "use_geohide"
    private const val KEY_USE_DNSAI = "use_dnsai"
    private const val KEY_CUSTOM_DOH = "custom_doh"
    private const val KEY_DIRECT_DNS = "direct_dns"
    private const val KEY_BLOCK_IPV6 = "block_ipv6"
    private const val KEY_AUTO_BOOT = "auto_boot"
    private const val KEY_PACK_GOOGLE = "pack_google"
    private const val KEY_PACK_OPENAI = "pack_openai"
    private const val KEY_PACK_CLAUDE = "pack_claude"
    private const val KEY_PACK_DEV = "pack_dev"
    private const val KEY_CUSTOM_DOMAINS = "custom_domains"
    private const val KEY_RANKED_ROUTES = "ranked_routes_json"
    private const val KEY_GITHUB_REPO = "github_repo"
    private const val KEY_LAST_UPDATE_CHECK = "last_update_check_ms"
    private const val KEY_EXCLUDE_GEMINI_IN_ALL = "exclude_gemini_in_all"

    // Фоновая телеметрия Android / Google Play — всегда идёт DIRECT, чтобы не забивать лимит DoH при открытии приложений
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

        return SettingsSnapshot(
            mode = p.getString(KEY_MODE, MODE_SMART_LIST) ?: MODE_SMART_LIST,
            useGeohide = p.getBoolean(KEY_USE_GEOHIDE, true),
            useDnsAi = p.getBoolean(KEY_USE_DNSAI, false),
            customDohUrl = (p.getString(KEY_CUSTOM_DOH, "") ?: "").trim(),
            directUpstreamDns = (p.getString(KEY_DIRECT_DNS, "77.88.8.8") ?: "77.88.8.8").trim(),
            blockIpv6OnSmartDns = p.getBoolean(KEY_BLOCK_IPV6, true),
            autoStartOnBoot = p.getBoolean(KEY_AUTO_BOOT, false),
            packGoogleAi = p.getBoolean(KEY_PACK_GOOGLE, true),
            packOpenAi = p.getBoolean(KEY_PACK_OPENAI, true),
            packClaude = p.getBoolean(KEY_PACK_CLAUDE, true),
            packDevAi = p.getBoolean(KEY_PACK_DEV, false),
            customDomains = cleanCustom,
            githubRepo = effectiveRepo,
            excludeGeminiInAllMode = p.getBoolean(KEY_EXCLUDE_GEMINI_IN_ALL, true)
        )
    }

    fun save(context: Context, s: SettingsSnapshot) {
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        p.edit()
            .putString(KEY_MODE, s.mode)
            .putBoolean(KEY_USE_GEOHIDE, s.useGeohide)
            .putBoolean(KEY_USE_DNSAI, s.useDnsAi)
            .putString(KEY_CUSTOM_DOH, s.customDohUrl.trim())
            .putString(KEY_DIRECT_DNS, s.directUpstreamDns.trim().ifEmpty { "77.88.8.8" })
            .putBoolean(KEY_BLOCK_IPV6, s.blockIpv6OnSmartDns)
            .putBoolean(KEY_AUTO_BOOT, s.autoStartOnBoot)
            .putBoolean(KEY_PACK_GOOGLE, s.packGoogleAi)
            .putBoolean(KEY_PACK_OPENAI, s.packOpenAi)
            .putBoolean(KEY_PACK_CLAUDE, s.packClaude)
            .putBoolean(KEY_PACK_DEV, s.packDevAi)
            .putStringSet(KEY_CUSTOM_DOMAINS, s.customDomains.toSet())
            .putString(KEY_GITHUB_REPO, GithubUpdater.normalizeRepo(s.githubRepo))
            .putBoolean(KEY_EXCLUDE_GEMINI_IN_ALL, s.excludeGeminiInAllMode)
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
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        p.edit().putString(KEY_RANKED_ROUTES, arr.toString()).apply()
    }

    fun loadRankedRoutes(context: Context): Map<String, RankedHost> {
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val raw = p.getString(KEY_RANKED_ROUTES, "") ?: ""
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
                    if (ip.isNotEmpty() && !SmartDnsResolver.looksGoogle(ip)) {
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
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        p.edit().remove(KEY_RANKED_ROUTES).apply()
    }
}
