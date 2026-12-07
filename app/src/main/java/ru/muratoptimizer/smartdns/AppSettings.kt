package ru.muratoptimizer.smartdns

import android.content.Context
import java.net.URI

data class SettingsSnapshot(
    val mode: String,               // "all_except_ru" (по умолчанию) | "smart_list"
    val useGeohide: Boolean,        // true по умолчанию
    val useDnsAi: Boolean,          // false по умолчанию
    val customDohUrl: String,
    val directUpstreamDns: String,  // 77.88.8.8 (Яндекс DNS) для .ru / gstatic.com
    val blockIpv6OnSmartDns: Boolean,
    val autoStartOnBoot: Boolean,
    val packGoogleAi: Boolean,
    val packOpenAi: Boolean,
    val packClaude: Boolean,
    val packDevAi: Boolean,
    val customDomains: Set<String>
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

        // Проверяем совпадение с выбранными наборами и пользовательскими доменами
        if (matchesEnabledPacks(h)) return true

        // Режим «Все зарубежные» (по умолчанию): всё, кроме .ru / .рф / .su / .by, идёт через SmartDNS
        if (mode == AppSettings.MODE_ALL_EXCEPT_RU) {
            if (h.endsWith(".ru") || h.endsWith(".su") || h.endsWith(".xn--p1ai") || h.endsWith(".by")) {
                return false
            }
            return true
        }
        return false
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

        private fun matchesAny(host: String, domains: Collection<String>): Boolean {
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

        return SettingsSnapshot(
            mode = p.getString(KEY_MODE, MODE_ALL_EXCEPT_RU) ?: MODE_ALL_EXCEPT_RU,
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
            customDomains = cleanCustom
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
            .apply()
    }
}
