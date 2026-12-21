package ru.muratoptimizer.smartdns

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import ru.muratoptimizer.smartdns.dpi.DpiCatalog
import ru.muratoptimizer.smartdns.dpi.DpiSiteResult
import ru.muratoptimizer.smartdns.dpi.DpiStrategyResult
import ru.muratoptimizer.smartdns.telegram.TelegramBotKind
import ru.muratoptimizer.smartdns.telegram.TelegramBotSource
import ru.muratoptimizer.smartdns.telegram.TelegramMtprotoProxy
import ru.muratoptimizer.smartdns.telegram.TelegramProxyCatalog
import ru.muratoptimizer.smartdns.telegram.TelegramProxyMode
import ru.muratoptimizer.smartdns.telegram.TelegramSocksProxy
import ru.muratoptimizer.smartdns.vless.VlessCatalog
import ru.muratoptimizer.smartdns.vless.VlessNode
import ru.muratoptimizer.smartdns.vless.VlessSubSource
import java.io.File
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

data class ProviderProfile(
    val id: String,
    val name: String,
    val dnsEnabled: Boolean = true,
    val dpiEnabled: Boolean = true,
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
    val wifiSsids: Set<String> = emptySet(),
    val autoMatchMobile: Boolean = false
)

data class SettingsSnapshot(
    val activeProfileId: String = AppSettings.DEFAULT_PROFILE_HOME,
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
    val autoInstallUpdates: Boolean = true,
    val loggingEnabled: Boolean = false,
    val tgMediaGuardEnabled: Boolean = true,
    val autoCloseGuiOnMinimize: Boolean = true,
    val remoteServerVpnEnabled: Boolean = false,
    val activeRemoteServerId: String = "",
    val remoteApiEndpoints: String = RemoteVpnServerCatalog.DEFAULT_API_ENDPOINTS_CSV,
    val sessionMaxMinutes: Int = 59,
    val autoReconnectSameServer: Boolean = true,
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
    val whitelistedApps: Set<String> = emptySet(),
    val tgProxyMode: String = TelegramProxyMode.AUTO_VPN_TRANSPARENT.code,
    val vlessEnabled: Boolean = false,
    val vlessActiveNodeId: String = "",
    val vlessPreferMobileReality: Boolean = true,
    val vlessAutoFailover: Boolean = true,
    val vlessBypassRuDirect: Boolean = true,
    val vlessExcludeRuNodes: Boolean = false,
    val vlessAutoNetworkSwitch: Boolean = true,
    val vlessWifiHourlySync: Boolean = true,
    val vlessOperatorCode: String = "auto",
    // --- Дополнительные функции (Plus, все ВЫКЛ по умолчанию — не перебивают основные модули) ---
    val plusAiMalwDotEnabled: Boolean = false,
    val plusCustomAiDotEndpoint: String = "",
    val plusBypassRuApps: Boolean = false,
    val plusTgWsEnabled: Boolean = false,
    val plusTgWsCfEnabled: Boolean = true,
    val plusTgWsHttp80: Boolean = true,
    val plusTgWsFakeTlsDomain: String = "",
    val plusBlobsEnabled: Boolean = false,
    val plusHostAutolearnEnabled: Boolean = false,
    val vlessAutoDetectWhitelist: Boolean = true,
    val catafoteAnimEnabled: Boolean = true,
    val anonymizeLogs: Boolean = false,
    val mirageEnabled: Boolean = false,
    val mirageDiskToken: String = "",
    val mirageDiskUp2Token: String = "",
    val mirageDiskRxToken: String = "",
    val mirageDiskDlToken: String = "",
    val mirageSecret: String = "",
    val mirageBypassRu: Boolean = true,
    val mirageIsolatedTestMode: Boolean = true,
    val mirageBlockTrackers: Boolean = true
) {
    fun tgProxyModeEnum(): TelegramProxyMode = TelegramProxyMode.fromCode(tgProxyMode)

    fun tunnelFingerprint(): String {
        val wl = if (useAppWhitelist) whitelistedApps.sorted().joinToString(",") else "ALL"
        // vlessOperatorCode не влияет на активный туннель (только на загрузку/сортировку списков) — исключён, чтобы не рвать VPN
        return "vless=$vlessEnabled:$vlessBypassRuDirect:$vlessAutoFailover|mirage=$mirageEnabled:$mirageBypassRu:$mirageIsolatedTestMode:$mirageBlockTrackers:${mirageDiskToken.hashCode()}:${mirageDiskUp2Token.hashCode()}:${mirageDiskRxToken.hashCode()}:${mirageDiskDlToken.hashCode()}:${mirageSecret.hashCode()}|dpi=$dpiEnabled|cmd=$dpiCommand|sni=$dpiSni|quic=$blockIpv6OnSmartDns|tg=$tgProxyMode|wl=$useAppWhitelist:$wl|srv=$remoteServerVpnEnabled:$activeRemoteServerId:$sessionMaxMinutes:$autoReconnectSameServer|plus=$plusBypassRuApps:$plusBlobsEnabled:$plusHostAutolearnEnabled"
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
        if (vlessEnabled) return "VLESS (Обход БС)"
        return when {
            dnsEnabled && dpiEnabled -> "SmartDNS + DPIOff"
            dnsEnabled -> "Только SmartDNS"
            dpiEnabled -> "Только DPIOff"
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
            (h.endsWith(".gstatic.com") && h != "gemini.gstatic.com") ||
            matchesDomainSet(h, AppSettings.ALWAYS_BYPASS_SUFFIX_SET) ||
            DnsCatalog.ALL_DOH_BYPASS_HOSTS.contains(h) ||
            AppSettings.importedDohHostsCached.contains(h)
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

        if (dpiEnabled && matchesDomainSet(h, AppSettings.DPI_DIRECT_DNS_SET)) {
            return false
        }

        if (matchesEnabledPacks(h)) return true

        if (matchesDomainSet(h, AppSettings.ANDROID_TELEMETRY_DIRECT_SET)) {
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
        return matchesDomainSet(h, AppSettings.PACK_GOOGLE_AI_SET)
    }

    private fun matchesEnabledPacks(host: String): Boolean {
        if (packGoogleAi && matchesDomainSet(host, AppSettings.PACK_GOOGLE_AI_SET)) return true
        if (packOpenAi && matchesDomainSet(host, AppSettings.PACK_OPENAI_SET)) return true
        if (packClaude && matchesDomainSet(host, AppSettings.PACK_CLAUDE_SET)) return true
        if (packDevAi && matchesDomainSet(host, AppSettings.PACK_DEV_AI_SET)) return true
        if (packGeoWeb && matchesDomainSet(host, AppSettings.PACK_GEO_WEB_SET)) return true
        val imp = AppSettings.importedAiDomainsCached
        if (imp.isNotEmpty() && matchesDomainSet(host, imp)) return true
        if (customDomains.isNotEmpty() && matchesDomainSet(host, customDomains)) return true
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

        /**
         * O(количество уровней домена) проверка вхождения домена или любого его родителя в Set
         * (вместо линейного перебора ~300 строк с аллокацией ".$d" на каждый DNS-пакет).
         */
        fun matchesDomainSet(host: String, domainSet: Set<String>): Boolean {
            if (domainSet.isEmpty() || host.isEmpty()) return false
            if (domainSet.contains(host)) return true
            var dot = host.indexOf('.')
            while (dot > 0 && dot + 1 < host.length) {
                if (domainSet.contains(host.substring(dot + 1))) return true
                dot = host.indexOf('.', dot + 1)
            }
            return false
        }

        fun matchesAny(host: String, domains: Collection<String>): Boolean {
            if (domains is Set<String>) {
                return matchesDomainSet(host, domains)
            }
            for (d in domains) {
                if (host == d || host.endsWith(".$d")) return true
            }
            return false
        }
    }
}

/**
 * Хранилище настроек, профилей и кэшей с in-memory кэшированием.
 *
 * Оптимизации производительности (Пакет 4):
 * - load(context) отдаёт кэшированный SettingsSnapshot в памяти за O(1) без повторного
 *   чтения SharedPreferences и парсинга JSON-массивов на Main Thread.
 * - refreshBotCaches() выполняется 1 раз при инициализации и при сохранении/очистке баз ботов.
 * - syncSettingsToActiveProfile() в save() сериализует профили только если изменились поля профиля.
 * - Введены in-memory кэши для profiles, vlessPool, rankedRoutes и O(1) счётчик
 *   getVlessDownloadedCacheCount() — UI больше не парсит JSON из 3500 узлов на главном потоке.
 * - Проверка доменов в shouldRouteViaSmartDns() переведена на HashSet (O(levels) без аллокаций).
 */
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
    private const val KEY_AUTO_INSTALL_UPDATES = "auto_install_updates_v1"
    private const val KEY_LOGGING_ENABLED = "logging_enabled_v1"
    private const val KEY_TG_MEDIA_GUARD = "tg_media_guard_v1"
    private const val KEY_AUTO_CLOSE_GUI_MINIMIZE = "auto_close_gui_minimize_v1"
    private const val KEY_REMOTE_SERVER_VPN_ENABLED = "remote_server_vpn_enabled_v1"
    private const val KEY_ACTIVE_REMOTE_SERVER_ID = "active_remote_server_id_v1"
    private const val KEY_REMOTE_API_ENDPOINTS = "remote_api_endpoints_v1"
    private const val KEY_REMOTE_SERVERS_LIST = "remote_servers_list_v1"
    private const val KEY_SESSION_MAX_MINUTES = "session_max_minutes_v1"
    private const val KEY_AUTO_RECONNECT_SAME_SERVER = "auto_reconnect_same_server_v1"
    private const val KEY_VLESS_CACHE_COUNT = "vless_downloaded_cache_count_v1"

    private val cacheLock = Any()

    @Volatile
    private var cachedSnapshot: SettingsSnapshot? = null

    @Volatile
    private var cachedProfiles: List<ProviderProfile>? = null

    @Volatile
    private var botCachesLoaded: Boolean = false

    @Volatile
    private var cachedVlessPool: List<VlessNode>? = null

    @Volatile
    private var cachedVlessDownloadedCount: Int = -1

    @Volatile
    private var cachedRankedProfileId: String = ""

    @Volatile
    private var cachedRankedRoutes: Map<String, RankedHost>? = null

    @Volatile
    var isTgMediaGuardEnabled: Boolean = true

    @Volatile
    var isLoggingEnabled: Boolean = false

    fun logI(tag: String, msg: String) {
        DiagLogger.i(tag, msg)
    }

    fun logW(tag: String, msg: String) {
        DiagLogger.w(tag, msg)
    }

    fun logE(tag: String, msg: String) {
        DiagLogger.e(tag, msg)
    }

    fun logD(tag: String, msg: String) {
        if (isLoggingEnabled) DiagLogger.d(tag, msg)
    }

    fun logNet(context: Context, tag: String) {
        DiagLogger.logNetworkSnapshot(context, tag)
    }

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

    const val DEFAULT_PROFILE_HOME = "home"
    const val DEFAULT_PROFILE_WORK = "work"
    const val DEFAULT_PROFILE_MOBILE = "mobile"

    private const val KEY_ACTIVE_PROFILE_ID = "active_profile_id_v1"
    private const val KEY_PROFILES_JSON = "provider_profiles_v1"
    private const val KEY_INITIAL_AUTO_SETUP_DONE = "initial_auto_setup_done_v1"
    private const val KEY_PROMPTED_UNKNOWN_WIFI_SSIDS = "prompted_unknown_wifi_ssids_v1"
    private const val KEY_MANUAL_OVERRIDE_NET_KEY = "manual_override_net_key_v1"
    private const val KEY_IMPORTED_DPI_STRATEGIES = "imported_dpi_strategies_v1"
    private const val KEY_IMPORTED_DPI_REPLACE = "imported_dpi_replace_v1"
    private const val KEY_IMPORTED_DPI_SOURCE = "imported_dpi_source_v1"
    private const val KEY_IMPORTED_AI_DOMAINS = "imported_ai_domains_v1"
    private const val KEY_IMPORTED_AI_DOMAINS_SRC = "imported_ai_domains_src_v1"
    private const val KEY_IMPORTED_DNS_STRATS = "imported_dns_strats_v1"
    private const val KEY_IMPORTED_DNS_STRATS_SRC = "imported_dns_strats_src_v1"

    @Volatile
    var importedAiDomainsCached: Set<String> = emptySet()

    @Volatile
    var importedDnsStrategiesCached: List<StrategyCandidate> = emptyList()

    @Volatile
    var importedDohHostsCached: Set<String> = emptySet()

    internal val ALWAYS_BYPASS_SUFFIX_SET: Set<String> = hashSetOf(
        "geohide.ru",
        "dns-ai.ru",
        "bezmezhau.com",
        "comss.one",
        "malw.link",
        "dagami.ru",
        "pereval.top",
        "wlrus.cfd",
        "webshiftvpn.ru",
        "magicdns.ru",
        "lunemi.ru",
        "commonnet.work",
        "yo1nk.app",
        "keyoneday.ru",
        "gonestore.ru",
        "astracat.ru",
        "astracat.network",
        "zapret.moe",
        "mafioznik.xyz",
        "portbuddy.tech",
        "magicinfo.art",
        "403.online"
    )

    val DPI_DIRECT_DNS_DOMAINS = listOf(
        "perplexity.ai",
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "ggpht.com",
        "youtubei.googleapis.com",
        "jnn-pa.googleapis.com",
        "youtube.googleapis.com",
        "youtubeembeddedplayer.googleapis.com",
        "oauth2.googleapis.com",
        "googleusercontent.com",
        "accounts.google.com",
        "accounts.youtube.com",
        "clients1.google.com",
        "wide-youtube.l.google.com",
        "youtube-ui.l.google.com",
        "ytimg.l.google.com",
        "yt-video-upload.l.google.com",
        "youtube-nocookie.com",
        "youtubekids.com",
        "signaler-pa.youtube.com",
        "sponsor.ajay.app",
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discord.media",
        "instagram.com",
        "cdninstagram.com",
        "telegram.org",
        "t.me",
        "web.telegram.org",
        "api.telegram.org",
        "core.telegram.org",
        "cdn-telegram.org",
        "telesco.pe",
        "rutracker.org",
        "x.com",
        "twitter.com",
        "twimg.com",
        "facebook.com",
        "fbcdn.net"
    )

    private const val KEY_TG_PROXY_MODE = "tg_proxy_mode_v1"
    private const val KEY_TG_BOTS_JSON = "tg_bots_v1"
    private const val KEY_TG_SOCKS_POOL = "tg_socks_pool_v1"
    private const val KEY_TG_MTPROTO_POOL = "tg_mtproto_pool_v1"
    private const val KEY_VLESS_ENABLED = "vless_enabled_v1"
    private const val KEY_VLESS_ACTIVE_NODE_ID = "vless_active_node_id_v1"
    private const val KEY_VLESS_PREFER_REALITY = "vless_prefer_reality_v1"
    private const val KEY_VLESS_AUTO_FAILOVER = "vless_auto_failover_v1"
    private const val KEY_VLESS_BYPASS_RU = "vless_bypass_ru_v1"
    private const val KEY_VLESS_EXCLUDE_RU = "vless_exclude_ru_v1"
    private const val KEY_VLESS_SOURCES_JSON = "vless_sources_v1"
    private const val KEY_VLESS_AUTO_NET_SWITCH = "vless_auto_net_switch_v1"
    private const val KEY_VLESS_WIFI_HOURLY_SYNC = "vless_wifi_hourly_sync_v1"
    private const val KEY_VLESS_MANUAL_TRANSPORT = "vless_manual_transport_v1"
    private const val KEY_VLESS_LAST_SYNC_MS = "vless_last_sync_ms_v1"
    private const val KEY_VLESS_OPERATOR_CODE = "vless_operator_code_v1"
    private const val KEY_PLUS_AI_MALW_DOT = "plus_ai_malw_dot_v1"
    private const val KEY_PLUS_CUSTOM_AI_DOT = "plus_custom_ai_dot_v1"
    private const val KEY_PLUS_BYPASS_RU_APPS = "plus_bypass_ru_apps_v1"
    private const val KEY_PLUS_TG_WS_ENABLED = "plus_tg_ws_enabled_v1"
    private const val KEY_PLUS_TG_WS_CF = "plus_tg_ws_cf_v1"
    private const val KEY_PLUS_TG_WS_HTTP80 = "plus_tg_ws_http80_v1"
    private const val KEY_PLUS_TG_WS_FAKETLS = "plus_tg_ws_faketls_v1"
    private const val KEY_PLUS_BLOBS_ENABLED = "plus_blobs_enabled_v1"
    private const val KEY_PLUS_HOST_AUTOLEARN = "plus_host_autolearn_v1"
    private const val KEY_VLESS_AUTO_DETECT_WL = "vless_auto_detect_wl_v1"
    private const val KEY_CATAFOTE_ANIM = "catafote_anim_v1"
    private const val KEY_ANONYMIZE_LOGS = "anonymize_logs_v1"
    private const val KEY_MIRAGE_ENABLED = "mirage_enabled_v1"
    private const val KEY_MIRAGE_DISK_TOKEN = "mirage_disk_token_v1"
    private const val KEY_MIRAGE_DISK_UP2_TOKEN = "mirage_disk_up2_token_v1"
    private const val KEY_MIRAGE_DISK_RX_TOKEN = "mirage_disk_rx_token_v1"
    private const val KEY_MIRAGE_DISK_DL_TOKEN = "mirage_disk_dl_token_v1"
    private const val KEY_MIRAGE_SECRET = "mirage_secret_v1"
    private const val KEY_MIRAGE_BYPASS_RU = "mirage_bypass_ru_v3"
    private const val KEY_MIRAGE_ISOLATED_TEST = "mirage_isolated_test_v1"
    private const val KEY_MIRAGE_BLOCK_TRACKERS = "mirage_block_trackers_v1"

    val ANDROID_TELEMETRY_DIRECT = listOf(
        "play.googleapis.com",
        "firebaselogging.googleapis.com",
        "firebaselogging-pa.googleapis.com",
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
        "gemini.googleapis.com",
        "gemini.gstatic.com",
        "bard.google.com",
        "bard-pa.googleapis.com",
        "generativeai.google",
        "ai.google.com",
        "aistudio.google.com",
        "ai.studio",
        "ai.google.dev",
        "makersuite.google.com",
        "generativelanguage.googleapis.com",
        "geller-pa.googleapis.com",
        "speechs3proto2-pa.googleapis.com",
        "firebaseinstallations.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "robin-pa.googleapis.com",
        "assistant-s3-pa.googleapis.com",
        "mobileassistant-pa.googleapis.com",
        "scone-pa.clients6.google.com",
        "geminiweb-pa.clients6.google.com",
        "geminiweb-pa.clients.google.com",
        "aida.googleapis.com",
        "alkalicore-pa.clients6.google.com",
        "alkalimakersuite-pa.clients6.google.com",
        "webchannel-alkalimakersuite-pa.clients6.google.com",
        "alkalimakersuite-pa.googleapis.com",
        "alkalimakersuiteapplets.pa.googleapis.com",
        "signaler-pa.googleapis.com",
        "signaler-pa.clients6.google.com",
        "subscriptionsfirstparty-pa.googleapis.com",
        "waa-pa.clients6.google.com",
        "waa-pa.googleapis.com",
        "people-pa.googleapis.com",
        "proactivebackend-pa.googleapis.com",
        "jnn-pa.googleapis.com",
        "ogs.google.com",
        "www.googleapis.com",
        "android.googleapis.com",
        "appsgenaiserver-pa.googleapis.com",
        "appsgenaiserver-pa.clients6.google.com",
        "taskassist-pa.googleapis.com",
        "notebooklm.google.com",
        "notebooklm.google",
        "notebooklm.googleapis.com",
        "notebooklm-pa.googleapis.com",
        "jules.google.com",
        "jules.google",
        "jules.googleapis.com",
        "labs.google",
        "labs.google.com",
        "labstailwind.pa.googleapis.com",
        "flow.google",
        "flow.google.com",
        "opal.google",
        "opal.google.com",
        "opal.withgoogle.com",
        "notebook-pa.googleapis.com",
        "notebook.google",
        "notebook.google.com",
        "stitch.withgoogle.com",
        "aitestkitchen.withgoogle.com",
        "playground.google",
        "aisandbox-pa.googleapis.com",
        "deepmind.com",
        "deepmind.google",
        "deepmind.google.com",
        "aiplatform.googleapis.com",
        "s-aiplatform.googleapis.com",
        "antigravity.google",
        "antigravity-pa.googleapis.com",
        "antigravity.googleapis.com",
        "antigravity-unleash.goog",
        "cloudaicompanion.googleapis.com",
        "cloudaicompanion.sandbox.googleapis.com",
        "developerprofiles-pa.googleapis.com",
        "cloudresourcemanager.googleapis.com",
        "serviceusage.googleapis.com",
        "identitytoolkit.googleapis.com",
        "securetoken.googleapis.com",
        "iamcredentials.googleapis.com",
        "sts.googleapis.com",
        "appcatalyst.pa.googleapis.com",
        "people-pa.clients6.google.com",
        "daily-cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.sandbox.googleapis.com",
        "autopush-cloudcode-pa.googleapis.com",
        "autopush-cloudcode-pa.sandbox.googleapis.com",
        "staging-cloudcode-pa.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "aicode.googleapis.com",
        "aicode.clients.google.com",
        "aicode.clients6.google.com",
        "alkalicore-pa.clients.google.com",
        "alkalimakersuite-pa.clients.google.com",
        "webchannel-alkalimakersuite-pa.clients.google.com",
        "antigravity.google.com",
        "antigravity.static.usercontent.goog",
        "g.ai",
        "gemma.ai"
    )

    val PACK_OPENAI = listOf(
        "chatgpt.com",
        "chat.com",
        "chatgpt.site",
        "openai.com",
        "openai.org",
        "api.openai.com",
        "auth.openai.com",
        "auth0.openai.com",
        "platform.openai.com",
        "cdn.platform.openai.com",
        "developers.openai.com",
        "oaistatic.com",
        "oaistatsig.com",
        "oaiusercontent.com",
        "sora.com",
        "sora.chatgpt.com",
        "searchgpt.com",
        "crixet.com",
        "ab.chatgpt.com",
        "operator.chatgpt.com",
        "videos.openai.com",
        "webrtc.chatgpt.com",
        "chatgpt.livekit.cloud",
        "host.livekit.cloud",
        "turn.livekit.cloud",
        "openai.com.cdn.cloudflare.net",
        "openaiapi-site.azureedge.net",
        "openaiassets.blob.core.windows.net",
        "production-openaicom-storage.azureedge.net"
    )

    val PACK_CLAUDE = listOf(
        "claude.ai",
        "anthropic.com",
        "claude.com",
        "claude.site",
        "clau.de",
        "claude.app",
        "claude.dev",
        "claude.new",
        "claudeacademy.com",
        "claudemcpclient.com",
        "claudemcpcontent.com",
        "claudepages.dev",
        "claudestudio.com",
        "claudeusercontent.com",
        "anthropic.team",
        "ant.dev",
        "antspace.dev",
        "api.anthropic.com",
        "console.anthropic.com",
        "servd-anthropic-website.b-cdn.net"
    )

    val PACK_DEV_AI = listOf(
        "copilot.github.com",
        "api.githubcopilot.com",
        "githubcopilot.com",
        "api.individual.githubcopilot.com",
        "proxy.individual.githubcopilot.com",
        "copilot-proxy.githubusercontent.com",
        "copilot-workspace.githubnext.com",
        "copilot.microsoft.com",
        "copilot.com",
        "copilot.cloud.microsoft",
        "copilot-stg.com",
        "sydney.bing.com",
        "edgeservices.bing.com",
        "designer.microsoft.com",
        "cursor.com",
        "cursor.sh",
        "cursor-cdn.com",
        "cursorapi.com",
        "cursorvm.com",
        "api2.cursor.sh",
        "api3.cursor.sh",
        "api4.cursor.sh",
        "api5.cursor.sh",
        "authenticate.cursor.sh",
        "authenticator.cursor.sh",
        "windsurf.com",
        "windsurf.build",
        "codeium.com",
        "codeiumdata.com",
        "grok.com",
        "grok.x.com",
        "grokbot.com",
        "grokipedia.com",
        "assets.grok.com",
        "x.ai",
        "accounts.x.ai",
        "elevenlabs.io",
        "elevenlabs.com",
        "elevenlabsusercontent.com",
        "elevenreader.io",
        "api.elevenlabs.io",
        "api.us.elevenlabs.io",
        "deepseek.com",
        "deepseeksvc.com",
        "jetbrains.ai",
        "api.jetbrains.ai",
        "grazie.ai",
        "grazie.aws.intellij.net",
        "trae.ai",
        "devin.ai",
        "cline.bot",
        "opencode.ai",
        "openrouter.ai",
        "manus.im",
        "manuscdn.com",
        "groq.com",
        "api.groq.com",
        "mistral.ai",
        "chat.mistral.ai",
        "meta.ai",
        "midjourney.com",
        "character.ai",
        "poe.com",
        "huggingface.co",
        "replicate.com",
        "suno.com",
        "suno.ai",
        "udio.com",
        "runwayml.com",
        "pika.art",
        "klingai.com",
        "luma.ai",
        "lumalabs.ai",
        "ideogram.ai",
        "leonardo.ai",
        "v0.dev",
        "v0.app",
        "bolt.new",
        "lovable.dev",
        "replit.com",
        "canva.com",
        "notion.so",
        "spotify.com",
        "scdn.co"
    )

    internal val DPI_DIRECT_DNS_SET: Set<String> = DPI_DIRECT_DNS_DOMAINS.toHashSet()
    internal val ANDROID_TELEMETRY_DIRECT_SET: Set<String> = ANDROID_TELEMETRY_DIRECT.toHashSet()
    internal val PACK_GOOGLE_AI_SET: Set<String> = PACK_GOOGLE_AI.toHashSet()
    internal val PACK_OPENAI_SET: Set<String> = PACK_OPENAI.toHashSet()
    internal val PACK_CLAUDE_SET: Set<String> = PACK_CLAUDE.toHashSet()
    internal val PACK_DEV_AI_SET: Set<String> = PACK_DEV_AI.toHashSet()
    internal val PACK_GEO_WEB_SET: Set<String> by lazy { DnsCatalog.PACK_GEO_WEB_DOMAINS.toHashSet() }

    fun load(context: Context): SettingsSnapshot {
        cachedSnapshot?.let { return it }
        synchronized(cacheLock) {
            cachedSnapshot?.let { return it }
            val p = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (!botCachesLoaded) {
                refreshBotCachesLocked(p)
            }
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

            val activeProfId = (p.getString(KEY_ACTIVE_PROFILE_ID, DEFAULT_PROFILE_HOME) ?: DEFAULT_PROFILE_HOME)
                .trim()
                .ifEmpty { DEFAULT_PROFILE_HOME }

            val snap = SettingsSnapshot(
                activeProfileId = activeProfId,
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
                autoInstallUpdates = p.getBoolean(KEY_AUTO_INSTALL_UPDATES, true),
                loggingEnabled = p.getBoolean(KEY_LOGGING_ENABLED, false).also { isLoggingEnabled = it },
                tgMediaGuardEnabled = p.getBoolean(KEY_TG_MEDIA_GUARD, true).also { isTgMediaGuardEnabled = it },
                autoCloseGuiOnMinimize = p.getBoolean(KEY_AUTO_CLOSE_GUI_MINIMIZE, true),
                remoteServerVpnEnabled = p.getBoolean(KEY_REMOTE_SERVER_VPN_ENABLED, false),
                activeRemoteServerId = (p.getString(KEY_ACTIVE_REMOTE_SERVER_ID, "") ?: "").trim(),
                remoteApiEndpoints = (p.getString(KEY_REMOTE_API_ENDPOINTS, RemoteVpnServerCatalog.DEFAULT_API_ENDPOINTS_CSV)
                    ?: RemoteVpnServerCatalog.DEFAULT_API_ENDPOINTS_CSV).trim().ifEmpty { RemoteVpnServerCatalog.DEFAULT_API_ENDPOINTS_CSV },
                sessionMaxMinutes = p.getInt(KEY_SESSION_MAX_MINUTES, 59).coerceIn(1, 1440),
                autoReconnectSameServer = p.getBoolean(KEY_AUTO_RECONNECT_SAME_SERVER, true),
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
                whitelistedApps = wlApps,
                tgProxyMode = (p.getString(KEY_TG_PROXY_MODE, TelegramProxyMode.AUTO_VPN_TRANSPARENT.code)
                    ?: TelegramProxyMode.AUTO_VPN_TRANSPARENT.code).trim(),
                vlessEnabled = p.getBoolean(KEY_VLESS_ENABLED, false),
                vlessActiveNodeId = (p.getString(KEY_VLESS_ACTIVE_NODE_ID, "") ?: "").trim(),
                vlessPreferMobileReality = p.getBoolean(KEY_VLESS_PREFER_REALITY, true),
                vlessAutoFailover = p.getBoolean(KEY_VLESS_AUTO_FAILOVER, true),
                vlessBypassRuDirect = p.getBoolean(KEY_VLESS_BYPASS_RU, true),
                vlessExcludeRuNodes = p.getBoolean(KEY_VLESS_EXCLUDE_RU, false),
                vlessAutoNetworkSwitch = p.getBoolean(KEY_VLESS_AUTO_NET_SWITCH, true),
                vlessWifiHourlySync = p.getBoolean(KEY_VLESS_WIFI_HOURLY_SYNC, true),
                vlessOperatorCode = (p.getString(KEY_VLESS_OPERATOR_CODE, "auto") ?: "auto").trim().ifEmpty { "auto" },
                plusAiMalwDotEnabled = p.getBoolean(KEY_PLUS_AI_MALW_DOT, false),
                plusCustomAiDotEndpoint = (p.getString(KEY_PLUS_CUSTOM_AI_DOT, "") ?: "").trim(),
                plusBypassRuApps = p.getBoolean(KEY_PLUS_BYPASS_RU_APPS, false),
                plusTgWsEnabled = p.getBoolean(KEY_PLUS_TG_WS_ENABLED, false),
                plusTgWsCfEnabled = p.getBoolean(KEY_PLUS_TG_WS_CF, true),
                plusTgWsHttp80 = p.getBoolean(KEY_PLUS_TG_WS_HTTP80, true),
                plusTgWsFakeTlsDomain = (p.getString(KEY_PLUS_TG_WS_FAKETLS, "") ?: "").trim(),
                plusBlobsEnabled = p.getBoolean(KEY_PLUS_BLOBS_ENABLED, false),
                plusHostAutolearnEnabled = p.getBoolean(KEY_PLUS_HOST_AUTOLEARN, false),
                vlessAutoDetectWhitelist = p.getBoolean(KEY_VLESS_AUTO_DETECT_WL, true),
                catafoteAnimEnabled = p.getBoolean(KEY_CATAFOTE_ANIM, true),
                anonymizeLogs = p.getBoolean(KEY_ANONYMIZE_LOGS, false),
                mirageEnabled = p.getBoolean(KEY_MIRAGE_ENABLED, false),
                mirageDiskToken = (p.getString(KEY_MIRAGE_DISK_TOKEN, "") ?: "").trim(),
                mirageDiskUp2Token = (p.getString(KEY_MIRAGE_DISK_UP2_TOKEN, "") ?: "").trim(),
                mirageDiskRxToken = (p.getString(KEY_MIRAGE_DISK_RX_TOKEN, "") ?: "").trim(),
                mirageDiskDlToken = (p.getString(KEY_MIRAGE_DISK_DL_TOKEN, "") ?: "").trim(),
                mirageSecret = (p.getString(KEY_MIRAGE_SECRET, "") ?: "").trim(),
                mirageBypassRu = p.getBoolean(KEY_MIRAGE_BYPASS_RU, true),
                mirageIsolatedTestMode = p.getBoolean(KEY_MIRAGE_ISOLATED_TEST, true),
                mirageBlockTrackers = p.getBoolean(KEY_MIRAGE_BLOCK_TRACKERS, true)
            )
            cachedSnapshot = snap
            return snap
        }
    }

    fun save(context: Context, s: SettingsSnapshot) {
        val normalized = s.copy(
            activeProfileId = s.activeProfileId.trim().ifEmpty { DEFAULT_PROFILE_HOME },
            customDohUrl = s.customDohUrl.trim(),
            directUpstreamDns = s.directUpstreamDns.trim().ifEmpty { "77.88.8.8" },
            githubRepo = GithubUpdater.normalizeRepo(s.githubRepo),
            activeRemoteServerId = s.activeRemoteServerId.trim(),
            remoteApiEndpoints = s.remoteApiEndpoints.trim().ifEmpty { RemoteVpnServerCatalog.DEFAULT_API_ENDPOINTS_CSV },
            sessionMaxMinutes = s.sessionMaxMinutes.coerceIn(1, 1440),
            activeStrategyId = s.activeStrategyId.trim(),
            activeStrategyName = s.activeStrategyName.trim(),
            activeStrategyTransport = s.activeStrategyTransport.trim(),
            activeStrategyEndpoint = s.activeStrategyEndpoint.trim(),
            activeStrategyHost = s.activeStrategyHost.trim(),
            dpiCommand = s.dpiCommand.trim(),
            dpiSni = s.dpiSni.trim().ifEmpty { DpiCatalog.DEFAULT_DPI_SNI },
            dpiSitePackId = s.dpiSitePackId.trim(),
            whitelistedApps = s.whitelistedApps.filter { it != context.packageName }.toSet(),
            tgProxyMode = s.tgProxyMode.trim().ifEmpty { TelegramProxyMode.AUTO_VPN_TRANSPARENT.code },
            vlessOperatorCode = s.vlessOperatorCode.trim().ifEmpty { "auto" },
            plusCustomAiDotEndpoint = s.plusCustomAiDotEndpoint.trim(),
            plusTgWsFakeTlsDomain = s.plusTgWsFakeTlsDomain.trim()
        )
        isLoggingEnabled = normalized.loggingEnabled
        isTgMediaGuardEnabled = normalized.tgMediaGuardEnabled
        cachedSnapshot = normalized

        val p = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        p.edit()
            .putString(KEY_ACTIVE_PROFILE_ID, normalized.activeProfileId)
            .putBoolean(KEY_DNS_ENABLED, normalized.dnsEnabled)
            .putBoolean(KEY_DPI_ENABLED, normalized.dpiEnabled)
            .putString(KEY_MODE, normalized.mode)
            .putBoolean(KEY_USE_GEOHIDE, normalized.useGeohide)
            .putBoolean(KEY_USE_BEZMEZHAU, normalized.useBezmezhau)
            .putBoolean(KEY_USE_DNSAI, normalized.useDnsAi)
            .putString(KEY_CUSTOM_DOH, normalized.customDohUrl)
            .putString(KEY_DIRECT_DNS, normalized.directUpstreamDns)
            .putBoolean(KEY_BLOCK_IPV6, normalized.blockIpv6OnSmartDns)
            .putBoolean(KEY_AUTO_BOOT, normalized.autoStartOnBoot)
            .putBoolean(KEY_PACK_GOOGLE, normalized.packGoogleAi)
            .putBoolean(KEY_PACK_OPENAI, normalized.packOpenAi)
            .putBoolean(KEY_PACK_CLAUDE, normalized.packClaude)
            .putBoolean(KEY_PACK_DEV, normalized.packDevAi)
            .putBoolean(KEY_PACK_GEO_WEB, normalized.packGeoWeb)
            .putStringSet(KEY_CUSTOM_DOMAINS, normalized.customDomains.toSet())
            .putString(KEY_GITHUB_REPO, normalized.githubRepo)
            .putBoolean(KEY_AUTO_INSTALL_UPDATES, normalized.autoInstallUpdates)
            .putBoolean(KEY_LOGGING_ENABLED, normalized.loggingEnabled)
            .putBoolean(KEY_TG_MEDIA_GUARD, normalized.tgMediaGuardEnabled)
            .putBoolean(KEY_AUTO_CLOSE_GUI_MINIMIZE, normalized.autoCloseGuiOnMinimize)
            .putBoolean(KEY_REMOTE_SERVER_VPN_ENABLED, normalized.remoteServerVpnEnabled)
            .putString(KEY_ACTIVE_REMOTE_SERVER_ID, normalized.activeRemoteServerId)
            .putString(KEY_REMOTE_API_ENDPOINTS, normalized.remoteApiEndpoints)
            .putInt(KEY_SESSION_MAX_MINUTES, normalized.sessionMaxMinutes)
            .putBoolean(KEY_AUTO_RECONNECT_SAME_SERVER, normalized.autoReconnectSameServer)
            .putBoolean(KEY_EXCLUDE_GEMINI_IN_ALL, normalized.excludeGeminiInAllMode)
            .putString(KEY_ACTIVE_STRAT_ID, normalized.activeStrategyId)
            .putString(KEY_ACTIVE_STRAT_NAME, normalized.activeStrategyName)
            .putString(KEY_ACTIVE_STRAT_TRANSPORT, normalized.activeStrategyTransport)
            .putString(KEY_ACTIVE_STRAT_ENDPOINT, normalized.activeStrategyEndpoint)
            .putString(KEY_ACTIVE_STRAT_HOST, normalized.activeStrategyHost)
            .putString(KEY_ACTIVE_STRAT_BOOTSTRAP, normalized.activeStrategyBootstrap.joinToString(","))
            .putInt(KEY_ACTIVE_STRAT_PING, normalized.activeStrategyPingMs)
            .putString(KEY_DPI_COMMAND, normalized.dpiCommand)
            .putString(KEY_DPI_SNI, normalized.dpiSni)
            .putString(KEY_DPI_SITE_PACK, normalized.dpiSitePackId)
            .putInt(KEY_DPI_PING, normalized.dpiActivePingMs)
            .putBoolean(KEY_USE_APP_WHITELIST, normalized.useAppWhitelist)
            .putStringSet(KEY_WHITELISTED_APPS, normalized.whitelistedApps)
            .putString(KEY_TG_PROXY_MODE, normalized.tgProxyMode)
            .putBoolean(KEY_VLESS_ENABLED, normalized.vlessEnabled)
            .putString(KEY_VLESS_ACTIVE_NODE_ID, normalized.vlessActiveNodeId)
            .putBoolean(KEY_VLESS_PREFER_REALITY, normalized.vlessPreferMobileReality)
            .putBoolean(KEY_VLESS_AUTO_FAILOVER, normalized.vlessAutoFailover)
            .putBoolean(KEY_VLESS_BYPASS_RU, normalized.vlessBypassRuDirect)
            .putBoolean(KEY_VLESS_EXCLUDE_RU, normalized.vlessExcludeRuNodes)
            .putBoolean(KEY_VLESS_AUTO_NET_SWITCH, normalized.vlessAutoNetworkSwitch)
            .putBoolean(KEY_VLESS_WIFI_HOURLY_SYNC, normalized.vlessWifiHourlySync)
            .putString(KEY_VLESS_OPERATOR_CODE, normalized.vlessOperatorCode)
            .putBoolean(KEY_PLUS_AI_MALW_DOT, normalized.plusAiMalwDotEnabled)
            .putString(KEY_PLUS_CUSTOM_AI_DOT, normalized.plusCustomAiDotEndpoint)
            .putBoolean(KEY_PLUS_BYPASS_RU_APPS, normalized.plusBypassRuApps)
            .putBoolean(KEY_PLUS_TG_WS_ENABLED, normalized.plusTgWsEnabled)
            .putBoolean(KEY_PLUS_TG_WS_CF, normalized.plusTgWsCfEnabled)
            .putBoolean(KEY_PLUS_TG_WS_HTTP80, normalized.plusTgWsHttp80)
            .putString(KEY_PLUS_TG_WS_FAKETLS, normalized.plusTgWsFakeTlsDomain)
            .putBoolean(KEY_PLUS_BLOBS_ENABLED, normalized.plusBlobsEnabled)
            .putBoolean(KEY_PLUS_HOST_AUTOLEARN, normalized.plusHostAutolearnEnabled)
            .putBoolean(KEY_VLESS_AUTO_DETECT_WL, normalized.vlessAutoDetectWhitelist)
            .putBoolean(KEY_CATAFOTE_ANIM, normalized.catafoteAnimEnabled)
            .putBoolean(KEY_ANONYMIZE_LOGS, normalized.anonymizeLogs)
            .putBoolean(KEY_MIRAGE_ENABLED, normalized.mirageEnabled)
            .putString(KEY_MIRAGE_DISK_TOKEN, normalized.mirageDiskToken)
            .putString(KEY_MIRAGE_DISK_UP2_TOKEN, normalized.mirageDiskUp2Token)
            .putString(KEY_MIRAGE_DISK_RX_TOKEN, normalized.mirageDiskRxToken)
            .putString(KEY_MIRAGE_DISK_DL_TOKEN, normalized.mirageDiskDlToken)
            .putString(KEY_MIRAGE_SECRET, normalized.mirageSecret)
            .putBoolean(KEY_MIRAGE_BYPASS_RU, normalized.mirageBypassRu)
            .putBoolean(KEY_MIRAGE_ISOLATED_TEST, normalized.mirageIsolatedTestMode)
            .putBoolean(KEY_MIRAGE_BLOCK_TRACKERS, normalized.mirageBlockTrackers)
            .apply()
        syncSettingsToActiveProfileIfChanged(context, normalized)
    }

    fun getActiveProfileId(context: Context): String {
        cachedSnapshot?.let { return it.activeProfileId }
        return (context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_ACTIVE_PROFILE_ID, DEFAULT_PROFILE_HOME) ?: DEFAULT_PROFILE_HOME)
            .trim()
            .ifEmpty { DEFAULT_PROFILE_HOME }
    }

    fun loadProfiles(context: Context): List<ProviderProfile> {
        cachedProfiles?.let { return it }
        synchronized(cacheLock) {
            cachedProfiles?.let { return it }
            val p = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val raw = p.getString(KEY_PROFILES_JSON, "") ?: ""
            val parsed = mutableListOf<ProviderProfile>()
            if (raw.isNotBlank()) {
                try {
                    val arr = JSONArray(raw)
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val id = o.optString("id", "").trim()
                        val name = o.optString("name", "").trim()
                        if (id.isEmpty() || name.isEmpty()) continue
                        val bsRaw = o.optString("bootstrap", "")
                        val bs = if (bsRaw.isBlank()) emptyList() else bsRaw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                        parsed.add(
                            ProviderProfile(
                                id = id,
                                name = name,
                                dnsEnabled = o.optBoolean("dnsEnabled", true),
                                dpiEnabled = o.optBoolean("dpiEnabled", true),
                                activeStrategyId = o.optString("stratId", ""),
                                activeStrategyName = o.optString("stratName", ""),
                                activeStrategyTransport = o.optString("stratTransport", ""),
                                activeStrategyEndpoint = o.optString("stratEndpoint", ""),
                                activeStrategyHost = o.optString("stratHost", ""),
                                activeStrategyBootstrap = bs,
                                activeStrategyPingMs = o.optInt("stratPing", 0),
                                dpiCommand = o.optString("dpiCmd", DpiCatalog.DEFAULT_DPI_COMMAND).ifBlank { DpiCatalog.DEFAULT_DPI_COMMAND },
                                dpiSni = o.optString("dpiSni", DpiCatalog.DEFAULT_DPI_SNI).ifBlank { DpiCatalog.DEFAULT_DPI_SNI },
                                dpiSitePackId = o.optString("dpiPack", "all_dpi").ifBlank { "all_dpi" },
                                dpiActivePingMs = o.optInt("dpiPing", 0),
                                wifiSsids = run {
                                    val set = LinkedHashSet<String>()
                                    val wArr = o.optJSONArray("wifiSsids")
                                    if (wArr != null) {
                                        for (k in 0 until wArr.length()) {
                                            val s = normalizeSsid(wArr.optString(k, ""))
                                            if (s.isNotEmpty()) set.add(s)
                                        }
                                    }
                                    set
                                },
                                autoMatchMobile = o.optBoolean("autoMatchMobile", id == DEFAULT_PROFILE_MOBILE)
                            )
                        )
                    }
                } catch (_: Exception) {
                }
            }
            if (parsed.isNotEmpty()) {
                val res = parsed.toList()
                cachedProfiles = res
                return res
            }

            val cur = load(context)
            val defaults = listOf(
                ProviderProfile(
                    id = DEFAULT_PROFILE_HOME,
                    name = "🏠 Дом",
                    dnsEnabled = cur.dnsEnabled,
                    dpiEnabled = cur.dpiEnabled,
                    activeStrategyId = cur.activeStrategyId,
                    activeStrategyName = cur.activeStrategyName,
                    activeStrategyTransport = cur.activeStrategyTransport,
                    activeStrategyEndpoint = cur.activeStrategyEndpoint,
                    activeStrategyHost = cur.activeStrategyHost,
                    activeStrategyBootstrap = cur.activeStrategyBootstrap,
                    activeStrategyPingMs = cur.activeStrategyPingMs,
                    dpiCommand = cur.dpiCommand,
                    dpiSni = cur.dpiSni,
                    dpiSitePackId = cur.dpiSitePackId,
                    dpiActivePingMs = cur.dpiActivePingMs
                ),
                ProviderProfile(
                    id = DEFAULT_PROFILE_WORK,
                    name = "🏢 Работа"
                ),
                ProviderProfile(
                    id = DEFAULT_PROFILE_MOBILE,
                    name = "📱 Мобильная сеть",
                    autoMatchMobile = true
                )
            )
            saveProfiles(context, defaults)
            return defaults
        }
    }

    fun saveProfiles(context: Context, profiles: List<ProviderProfile>) {
        val copy = profiles.toList()
        cachedProfiles = copy
        val arr = JSONArray()
        for (pr in copy) {
            val o = JSONObject()
            o.put("id", pr.id)
            o.put("name", pr.name)
            o.put("dnsEnabled", pr.dnsEnabled)
            o.put("dpiEnabled", pr.dpiEnabled)
            o.put("stratId", pr.activeStrategyId)
            o.put("stratName", pr.activeStrategyName)
            o.put("stratTransport", pr.activeStrategyTransport)
            o.put("stratEndpoint", pr.activeStrategyEndpoint)
            o.put("stratHost", pr.activeStrategyHost)
            o.put("bootstrap", pr.activeStrategyBootstrap.joinToString(","))
            o.put("stratPing", pr.activeStrategyPingMs)
            o.put("dpiCmd", pr.dpiCommand)
            o.put("dpiSni", pr.dpiSni)
            o.put("dpiPack", pr.dpiSitePackId)
            o.put("dpiPing", pr.dpiActivePingMs)
            val wArr = JSONArray()
            for (ssid in pr.wifiSsids) {
                val clean = normalizeSsid(ssid)
                if (clean.isNotEmpty()) wArr.put(clean)
            }
            o.put("wifiSsids", wArr)
            o.put("autoMatchMobile", pr.autoMatchMobile)
            arr.put(o)
        }
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PROFILES_JSON, arr.toString())
            .apply()
    }

    private fun syncSettingsToActiveProfileIfChanged(context: Context, s: SettingsSnapshot) {
        val profiles = loadProfiles(context)
        val idx = profiles.indexOfFirst { it.id == s.activeProfileId }
        if (idx < 0) return
        val cur = profiles[idx]
        val updated = cur.copy(
            dnsEnabled = s.dnsEnabled,
            dpiEnabled = s.dpiEnabled,
            activeStrategyId = s.activeStrategyId,
            activeStrategyName = s.activeStrategyName,
            activeStrategyTransport = s.activeStrategyTransport,
            activeStrategyEndpoint = s.activeStrategyEndpoint,
            activeStrategyHost = s.activeStrategyHost,
            activeStrategyBootstrap = s.activeStrategyBootstrap,
            activeStrategyPingMs = s.activeStrategyPingMs,
            dpiCommand = s.dpiCommand,
            dpiSni = s.dpiSni,
            dpiSitePackId = s.dpiSitePackId,
            dpiActivePingMs = s.dpiActivePingMs
        )
        if (updated == cur) return
        val nextList = profiles.toMutableList()
        nextList[idx] = updated
        saveProfiles(context, nextList)
    }

    fun switchProfile(context: Context, targetProfileId: String): SettingsSnapshot {
        val current = load(context)
        syncSettingsToActiveProfileIfChanged(context, current)

        val profiles = loadProfiles(context)
        val target = profiles.firstOrNull { it.id == targetProfileId } ?: profiles.first()
        cachedRankedRoutes = null
        cachedRankedProfileId = ""
        val next = current.copy(
            activeProfileId = target.id,
            dnsEnabled = target.dnsEnabled,
            dpiEnabled = target.dpiEnabled,
            activeStrategyId = target.activeStrategyId,
            activeStrategyName = target.activeStrategyName,
            activeStrategyTransport = target.activeStrategyTransport,
            activeStrategyEndpoint = target.activeStrategyEndpoint,
            activeStrategyHost = target.activeStrategyHost,
            activeStrategyBootstrap = target.activeStrategyBootstrap,
            activeStrategyPingMs = target.activeStrategyPingMs,
            dpiCommand = target.dpiCommand,
            dpiSni = target.dpiSni,
            dpiSitePackId = target.dpiSitePackId,
            dpiActivePingMs = target.dpiActivePingMs
        )
        save(context, next)
        return next
    }

    fun normalizeSsid(raw: String?): String {
        val s = (raw ?: "").trim().trim('"').trim()
        if (s.isEmpty() || s.equals("<unknown ssid>", ignoreCase = true) || s == "0x") return ""
        return s
    }

    fun isInitialAutoSetupDone(context: Context): Boolean {
        return context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_INITIAL_AUTO_SETUP_DONE, false)
    }

    fun setInitialAutoSetupDone(context: Context, done: Boolean) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_INITIAL_AUTO_SETUP_DONE, done)
            .apply()
    }

    fun hasPromptedUnknownWifi(context: Context, ssid: String): Boolean {
        val key = normalizeSsid(ssid).lowercase()
        if (key.isEmpty()) return true
        val set = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getStringSet(KEY_PROMPTED_UNKNOWN_WIFI_SSIDS, emptySet()) ?: emptySet()
        return set.contains(key)
    }

    fun markUnknownWifiPrompted(context: Context, ssid: String) {
        val key = normalizeSsid(ssid).lowercase()
        if (key.isEmpty()) return
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val updated = HashSet<String>(prefs.getStringSet(KEY_PROMPTED_UNKNOWN_WIFI_SSIDS, emptySet()) ?: emptySet())
        if (updated.add(key)) {
            prefs.edit().putStringSet(KEY_PROMPTED_UNKNOWN_WIFI_SSIDS, updated).apply()
        }
    }

    fun getManualOverrideNetworkKey(context: Context): String {
        return (context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MANUAL_OVERRIDE_NET_KEY, "") ?: "").trim()
    }

    fun setManualOverrideNetworkKey(context: Context, netKey: String) {
        val clean = netKey.trim()
        if (clean.isEmpty()) return
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_MANUAL_OVERRIDE_NET_KEY, clean)
            .apply()
    }

    fun clearManualOverride(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_MANUAL_OVERRIDE_NET_KEY)
            .apply()
    }

    fun loadImportedDpiStrategies(context: Context): List<String> {
        val raw = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_IMPORTED_DPI_STRATEGIES, "") ?: ""
        if (raw.isBlank()) return emptyList()
        return raw.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }.distinct()
    }

    fun isImportedDpiReplaceMode(context: Context): Boolean {
        return context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_IMPORTED_DPI_REPLACE, false)
    }

    fun getImportedDpiSourceLabel(context: Context): String {
        return (context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_IMPORTED_DPI_SOURCE, "") ?: "").trim()
    }

    fun saveImportedDpiStrategies(
        context: Context,
        strategies: List<String>,
        replaceBuiltin: Boolean,
        sourceLabel: String
    ) {
        val cleaned = strategies.map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }.distinct()
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_IMPORTED_DPI_STRATEGIES, cleaned.joinToString("\n"))
            .putBoolean(KEY_IMPORTED_DPI_REPLACE, replaceBuiltin)
            .putString(KEY_IMPORTED_DPI_SOURCE, sourceLabel.trim())
            .apply()
    }

    fun clearImportedDpiStrategies(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_IMPORTED_DPI_STRATEGIES)
            .remove(KEY_IMPORTED_DPI_REPLACE)
            .remove(KEY_IMPORTED_DPI_SOURCE)
            .apply()
    }

    fun loadRemoteServers(context: Context): List<RemoteVpnServer> {
        val raw = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_REMOTE_SERVERS_LIST, "") ?: ""
        if (raw.isBlank()) return RemoteVpnServerCatalog.BUILTIN_SAMPLE_SERVERS
        return try {
            val arr = JSONArray(raw)
            val list = mutableListOf<RemoteVpnServer>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val host = o.optString("host", "").trim()
                val port = o.optInt("port", 0)
                if (host.isEmpty() || port !in 1..65535) continue
                list.add(
                    RemoteVpnServer(
                        id = o.optString("id", "srv_$i"),
                        name = o.optString("name", "$host:$port"),
                        country = o.optString("country", ""),
                        countryCode = o.optString("cc", "UN"),
                        host = host,
                        port = port,
                        transport = RemoteServerTransport.fromWire(o.optString("tr", "http")),
                        username = o.optString("user", ""),
                        password = o.optString("pass", ""),
                        premium = o.optBoolean("pro", false),
                        pingMs = o.optInt("ping", -1),
                        isCustom = o.optBoolean("custom", false)
                    )
                )
            }
            list.ifEmpty { RemoteVpnServerCatalog.BUILTIN_SAMPLE_SERVERS }
        } catch (_: Exception) {
            RemoteVpnServerCatalog.BUILTIN_SAMPLE_SERVERS
        }
    }

    fun saveRemoteServers(context: Context, servers: List<RemoteVpnServer>) {
        val arr = JSONArray()
        for (s in servers.take(120)) {
            val o = JSONObject()
            o.put("id", s.id)
            o.put("name", s.name)
            o.put("country", s.country)
            o.put("cc", s.countryCode)
            o.put("host", s.host)
            o.put("port", s.port)
            o.put("tr", s.transport.wireName)
            o.put("user", s.username)
            o.put("pass", s.password)
            o.put("pro", s.premium)
            o.put("ping", s.pingMs)
            o.put("custom", s.isCustom)
            arr.put(o)
        }
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_REMOTE_SERVERS_LIST, arr.toString())
            .apply()
    }

    fun isAutoSwitchBlockedForNetwork(context: Context, netKey: String): Boolean {
        val clean = netKey.trim()
        if (clean.isEmpty()) return true
        val overrideKey = getManualOverrideNetworkKey(context)
        if (overrideKey.isEmpty()) return false
        if (overrideKey == clean) return true
        clearManualOverride(context)
        return false
    }

    fun addProfile(context: Context, name: String, initialWifiSsid: String = ""): ProviderProfile {
        val cleanName = name.trim().ifEmpty { "Профиль" }
        val cleanSsid = normalizeSsid(initialWifiSsid)
        val profiles = loadProfiles(context).map { pr ->
            if (cleanSsid.isNotEmpty()) {
                pr.copy(wifiSsids = pr.wifiSsids.filterNot { it.equals(cleanSsid, ignoreCase = true) }.toSet())
            } else pr
        }.toMutableList()
        val id = "prof_${System.currentTimeMillis()}"
        val created = ProviderProfile(
            id = id,
            name = cleanName,
            wifiSsids = if (cleanSsid.isNotEmpty()) setOf(cleanSsid) else emptySet()
        )
        profiles.add(created)
        saveProfiles(context, profiles)
        return created
    }

    fun bindWifiToProfile(context: Context, profileId: String, ssid: String) {
        val clean = normalizeSsid(ssid)
        if (clean.isEmpty()) return
        val profiles = loadProfiles(context).map { pr ->
            val stripped = pr.wifiSsids.filterNot { it.equals(clean, ignoreCase = true) }.toSet()
            if (pr.id == profileId) pr.copy(wifiSsids = stripped + clean) else pr.copy(wifiSsids = stripped)
        }
        saveProfiles(context, profiles)
    }

    fun unbindWifiFromProfile(context: Context, profileId: String, ssid: String) {
        val clean = normalizeSsid(ssid)
        if (clean.isEmpty()) return
        val profiles = loadProfiles(context).map { pr ->
            if (pr.id == profileId) {
                pr.copy(wifiSsids = pr.wifiSsids.filterNot { it.equals(clean, ignoreCase = true) }.toSet())
            } else pr
        }
        saveProfiles(context, profiles)
    }

    fun findProfileForWifi(context: Context, ssid: String): ProviderProfile? {
        val clean = normalizeSsid(ssid)
        if (clean.isEmpty()) return null
        return loadProfiles(context).firstOrNull { pr ->
            pr.wifiSsids.any { it.equals(clean, ignoreCase = true) }
        }
    }

    fun findMobileProfile(context: Context): ProviderProfile? {
        return loadProfiles(context).firstOrNull { it.autoMatchMobile }
    }

    fun findDefaultWifiProfile(context: Context): ProviderProfile? {
        val all = loadProfiles(context)
        return all.firstOrNull { it.id == "home" } ?: all.firstOrNull { !it.autoMatchMobile }
    }

    fun renameProfile(context: Context, profileId: String, newName: String) {
        val clean = newName.trim()
        if (clean.isEmpty()) return
        val profiles = loadProfiles(context).toMutableList()
        val idx = profiles.indexOfFirst { it.id == profileId }
        if (idx >= 0) {
            profiles[idx] = profiles[idx].copy(name = clean)
            saveProfiles(context, profiles)
        }
    }

    fun deleteProfile(context: Context, profileId: String): SettingsSnapshot {
        val profiles = loadProfiles(context).toMutableList()
        if (profiles.size <= 1) return load(context)
        profiles.removeAll { it.id == profileId }
        saveProfiles(context, profiles)

        val p = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        p.edit()
            .remove(profileKey(KEY_RANKED_ROUTES, profileId))
            .remove(profileKey(KEY_SCAN_CACHE_AI, profileId))
            .remove(profileKey(KEY_SCAN_CACHE_WEB, profileId))
            .remove(profileKey(KEY_SCAN_CACHE_DPI, profileId))
            .apply()

        if (cachedRankedProfileId == profileId) {
            cachedRankedRoutes = null
            cachedRankedProfileId = ""
        }

        val cur = load(context)
        return if (cur.activeProfileId == profileId) {
            switchProfile(context, profiles.first().id)
        } else {
            cur
        }
    }

    private fun profileKey(baseKey: String, profileId: String): String {
        val pid = profileId.trim().ifEmpty { DEFAULT_PROFILE_HOME }
        return "${baseKey}_$pid"
    }

    fun getLastUpdateCheckMs(context: Context): Long {
        return context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getLong(KEY_LAST_UPDATE_CHECK, 0L)
    }

    fun setLastUpdateCheckMs(context: Context, tsMs: Long) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_LAST_UPDATE_CHECK, tsMs)
            .apply()
    }

    fun saveRankedRoutes(context: Context, routes: List<RankedHost>) {
        val arr = JSONArray()
        val map = LinkedHashMap<String, RankedHost>()
        for (rh in routes) {
            if (rh.ips.isEmpty()) continue
            val hostLow = rh.host.lowercase()
            map[hostLow] = rh.copy(host = hostLow)
            val obj = JSONObject()
            obj.put("host", hostLow)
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
        val pid = getActiveProfileId(context)
        cachedRankedProfileId = pid
        cachedRankedRoutes = map
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(profileKey(KEY_RANKED_ROUTES, pid), arr.toString())
            .apply()
    }

    fun loadRankedRoutes(context: Context): Map<String, RankedHost> {
        val pid = getActiveProfileId(context)
        val cached = cachedRankedRoutes
        if (cached != null && cachedRankedProfileId == pid) {
            return cached
        }
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        var raw = prefs.getString(profileKey(KEY_RANKED_ROUTES, pid), "") ?: ""
        if (raw.isBlank() && pid == DEFAULT_PROFILE_HOME) {
            raw = prefs.getString(KEY_RANKED_ROUTES, "") ?: ""
        }
        if (raw.isBlank()) {
            cachedRankedProfileId = pid
            cachedRankedRoutes = emptyMap()
            return emptyMap()
        }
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
                        if (SmartDnsResolver.isKnownDirectGeoBlockedIp(host, ip)) {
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
        cachedRankedProfileId = pid
        cachedRankedRoutes = result
        return result
    }

    fun clearRankedRoutes(context: Context) {
        val pid = getActiveProfileId(context)
        cachedRankedProfileId = pid
        cachedRankedRoutes = emptyMap()
        val ed = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(profileKey(KEY_RANKED_ROUTES, pid))
        if (pid == DEFAULT_PROFILE_HOME) ed.remove(KEY_RANKED_ROUTES)
        ed.apply()
    }

    fun saveScanResults(context: Context, scope: StrategyScope, results: List<StrategyEvalResult>) {
        val baseKey = if (scope == StrategyScope.AI) KEY_SCAN_CACHE_AI else KEY_SCAN_CACHE_WEB
        val key = profileKey(baseKey, getActiveProfileId(context))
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
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(key, arr.toString())
            .apply()
    }

    fun loadScanResults(context: Context, scope: StrategyScope): List<StrategyEvalResult> {
        val baseKey = if (scope == StrategyScope.AI) KEY_SCAN_CACHE_AI else KEY_SCAN_CACHE_WEB
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val pid = getActiveProfileId(context)
        var raw = prefs.getString(profileKey(baseKey, pid), "") ?: ""
        if (raw.isBlank() && pid == DEFAULT_PROFILE_HOME) {
            raw = prefs.getString(baseKey, "") ?: ""
        }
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
            o.put("ytVidSt", ev.ytVideoStatus)
            o.put("ytVidSpd", ev.ytVideoSpeedKbps)
            o.put("ytVidDet", ev.ytVideoDetail)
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
        val pid = getActiveProfileId(context)
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(profileKey(KEY_SCAN_CACHE_DPI, pid), arr.toString())
            .apply()
    }

    fun loadDpiScanResults(context: Context): List<DpiStrategyResult> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val pid = getActiveProfileId(context)
        var raw = prefs.getString(profileKey(KEY_SCAN_CACHE_DPI, pid), "") ?: ""
        if (raw.isBlank() && pid == DEFAULT_PROFILE_HOME) {
            raw = prefs.getString(KEY_SCAN_CACHE_DPI, "") ?: ""
        }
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
                        evaluatedAtMs = o.optLong("evalAt", 0L),
                        ytVideoStatus = o.optInt("ytVidSt", 0),
                        ytVideoSpeedKbps = o.optInt("ytVidSpd", 0),
                        ytVideoDetail = o.optString("ytVidDet", "")
                    )
                )
            }
        } catch (_: Exception) {
        }
        return out
    }

    // ==================== TELEGRAM BOTS & PROXY POOLS ====================

    fun loadTelegramBots(context: Context): List<TelegramBotSource> {
        val raw = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_TG_BOTS_JSON, "") ?: ""
        if (raw.isBlank()) return TelegramProxyCatalog.DEFAULT_BOT_SOURCES
        val out = mutableListOf<TelegramBotSource>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("id", "").trim()
                val name = o.optString("name", "").trim()
                val url = o.optString("url", "").trim()
                if (id.isEmpty() || url.isEmpty()) continue
                out.add(
                    TelegramBotSource(
                        id = id,
                        name = name.ifEmpty { id },
                        url = url,
                        kind = TelegramBotKind.fromCode(o.optString("kind", "socks5")),
                        enabled = o.optBoolean("enabled", true),
                        isCustom = o.optBoolean("custom", false)
                    )
                )
            }
        } catch (_: Exception) {
        }
        return if (out.isEmpty()) TelegramProxyCatalog.DEFAULT_BOT_SOURCES else out
    }

    fun saveTelegramBots(context: Context, bots: List<TelegramBotSource>) {
        val arr = JSONArray()
        for (b in bots) {
            val o = JSONObject()
            o.put("id", b.id)
            o.put("name", b.name)
            o.put("url", b.url)
            o.put("kind", b.kind.code)
            o.put("enabled", b.enabled)
            o.put("custom", b.isCustom)
            arr.put(o)
        }
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_TG_BOTS_JSON, arr.toString())
            .apply()
    }

    fun saveTelegramSocksPool(context: Context, list: List<TelegramSocksProxy>) {
        val arr = JSONArray()
        for (p in list.take(25)) {
            val o = JSONObject()
            o.put("host", p.host)
            o.put("port", p.port)
            o.put("ping", p.pingMs)
            o.put("src", p.source)
            o.put("ts", p.lastCheckedMs)
            arr.put(o)
        }
        val pid = getActiveProfileId(context)
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(profileKey(KEY_TG_SOCKS_POOL, pid), arr.toString())
            .apply()
    }

    fun loadTelegramSocksPool(context: Context): List<TelegramSocksProxy> {
        val pid = getActiveProfileId(context)
        val raw = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(profileKey(KEY_TG_SOCKS_POOL, pid), "") ?: ""
        if (raw.isBlank()) return emptyList()
        val out = mutableListOf<TelegramSocksProxy>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val h = o.optString("host", "").trim()
                val pt = o.optInt("port", 0)
                if (h.isNotEmpty() && pt in 1..65535) {
                    out.add(
                        TelegramSocksProxy(
                            host = h,
                            port = pt,
                            pingMs = o.optInt("ping", 9999),
                            source = o.optString("src", ""),
                            lastCheckedMs = o.optLong("ts", 0L),
                            ok = true
                        )
                    )
                }
            }
        } catch (_: Exception) {
        }
        return out
    }

    fun saveTelegramMtprotoPool(context: Context, list: List<TelegramMtprotoProxy>) {
        val arr = JSONArray()
        for (p in list.take(25)) {
            val o = JSONObject()
            o.put("server", p.server)
            o.put("port", p.port)
            o.put("secret", p.secret)
            o.put("ping", p.pingMs)
            o.put("src", p.source)
            arr.put(o)
        }
        val pid = getActiveProfileId(context)
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(profileKey(KEY_TG_MTPROTO_POOL, pid), arr.toString())
            .apply()
    }

    fun loadTelegramMtprotoPool(context: Context): List<TelegramMtprotoProxy> {
        val pid = getActiveProfileId(context)
        val raw = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(profileKey(KEY_TG_MTPROTO_POOL, pid), "") ?: ""
        if (raw.isBlank()) return emptyList()
        val out = mutableListOf<TelegramMtprotoProxy>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val srv = o.optString("server", "").trim()
                val pt = o.optInt("port", 0)
                val sec = o.optString("secret", "").trim()
                if (srv.isNotEmpty() && pt in 1..65535 && sec.isNotEmpty()) {
                    out.add(
                        TelegramMtprotoProxy(
                            server = srv,
                            port = pt,
                            secret = sec,
                            pingMs = o.optInt("ping", 9999),
                            source = o.optString("src", ""),
                            ok = true
                        )
                    )
                }
            }
        } catch (_: Exception) {
        }
        return out
    }

    private fun refreshBotCachesLocked(p: android.content.SharedPreferences) {
        val rawDoms = p.getStringSet(KEY_IMPORTED_AI_DOMAINS, emptySet()) ?: emptySet()
        importedAiDomainsCached = rawDoms.mapNotNull { SettingsSnapshot.normalizeDomain(it).ifEmpty { null } }.toHashSet()

        val rawStrats = p.getString(KEY_IMPORTED_DNS_STRATS, "") ?: ""
        val parsed = mutableListOf<StrategyCandidate>()
        val dohHosts = LinkedHashSet<String>()
        if (rawStrats.isNotBlank()) {
            try {
                val arr = JSONArray(rawStrats)
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val id = o.optString("id", "").trim()
                    val ep = o.optString("ep", "").trim()
                    if (id.isEmpty() || ep.isEmpty()) continue
                    val host = o.optString("host", "").trim().lowercase()
                    val bsArr = o.optJSONArray("bs")
                    val bs = mutableListOf<String>()
                    if (bsArr != null) {
                        for (j in 0 until bsArr.length()) {
                            val ip = bsArr.optString(j, "").trim()
                            if (ip.isNotEmpty()) bs.add(ip)
                        }
                    }
                    if (host.isNotEmpty()) dohHosts.add(host)
                    parsed.add(
                        StrategyCandidate(
                            id = id,
                            name = o.optString("name", id),
                            category = o.optString("cat", "Bot-SmartDNS"),
                            transport = StrategyTransport.fromCode(o.optString("tr", "doh")),
                            endpoint = ep,
                            host = host,
                            bootstrapIps = bs,
                            note = o.optString("note", "Из ботов")
                        )
                    )
                }
            } catch (_: Exception) {
            }
        }
        importedDnsStrategiesCached = parsed
        importedDohHostsCached = dohHosts
        botCachesLoaded = true
    }

    fun loadImportedAiDomains(context: Context): Set<String> {
        if (!botCachesLoaded) {
            synchronized(cacheLock) {
                if (!botCachesLoaded) {
                    refreshBotCachesLocked(context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE))
                }
            }
        }
        return importedAiDomainsCached
    }

    fun getImportedAiDomainsSource(context: Context): String {
        return (context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_IMPORTED_AI_DOMAINS_SRC, "") ?: "").trim()
    }

    fun saveImportedAiDomains(context: Context, domains: Set<String>, sourceLabel: String, mergeWithExisting: Boolean = true) {
        val p = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val merged = LinkedHashSet<String>()
        if (mergeWithExisting) {
            merged.addAll(loadImportedAiDomains(context))
        }
        for (d in domains) {
            val norm = SettingsSnapshot.normalizeDomain(d)
            if (norm.isNotEmpty()) merged.add(norm)
        }
        p.edit()
            .putStringSet(KEY_IMPORTED_AI_DOMAINS, merged)
            .putString(KEY_IMPORTED_AI_DOMAINS_SRC, sourceLabel.trim())
            .apply()
        importedAiDomainsCached = merged.toHashSet()
        botCachesLoaded = true
    }

    fun clearImportedAiDomains(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_IMPORTED_AI_DOMAINS)
            .remove(KEY_IMPORTED_AI_DOMAINS_SRC)
            .apply()
        importedAiDomainsCached = emptySet()
    }

    fun loadImportedDnsStrategies(context: Context): List<StrategyCandidate> {
        if (!botCachesLoaded) {
            synchronized(cacheLock) {
                if (!botCachesLoaded) {
                    refreshBotCachesLocked(context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE))
                }
            }
        }
        return importedDnsStrategiesCached
    }

    fun getImportedDnsStrategiesSource(context: Context): String {
        return (context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_IMPORTED_DNS_STRATS_SRC, "") ?: "").trim()
    }

    fun saveImportedDnsStrategies(context: Context, list: List<StrategyCandidate>, sourceLabel: String, mergeWithExisting: Boolean = true) {
        val p = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val map = LinkedHashMap<String, StrategyCandidate>()
        if (mergeWithExisting) {
            for (item in loadImportedDnsStrategies(context)) {
                map[item.id] = item
            }
        }
        for (item in list) {
            if (item.id.isNotBlank() && item.endpoint.isNotBlank()) {
                map[item.id] = item
            }
        }
        val clean = map.values
            .sortedBy { if (it.category == "Bot-SmartDNS" || it.category == "Bot-Relay") 0 else 1 }
            .take(120)
        val arr = JSONArray()
        for (s in clean) {
            val o = JSONObject()
            o.put("id", s.id)
            o.put("name", s.name)
            o.put("cat", s.category)
            o.put("tr", s.transport.code)
            o.put("ep", s.endpoint)
            o.put("host", s.host)
            o.put("note", s.note)
            val bs = JSONArray()
            for (ip in s.bootstrapIps) bs.put(ip)
            o.put("bs", bs)
            arr.put(o)
        }
        p.edit()
            .putString(KEY_IMPORTED_DNS_STRATS, arr.toString())
            .putString(KEY_IMPORTED_DNS_STRATS_SRC, sourceLabel.trim())
            .apply()
        synchronized(cacheLock) {
            refreshBotCachesLocked(p)
        }
    }

    fun clearImportedDnsStrategies(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_IMPORTED_DNS_STRATS)
            .remove(KEY_IMPORTED_DNS_STRATS_SRC)
            .apply()
        importedDnsStrategiesCached = emptyList()
        importedDohHostsCached = emptySet()
    }

    // ==================== VLESS / ОБХОД БЕЛЫХ СПИСКОВ (ИСТОЧНИКИ И ПОЛНЫЙ РЕЗЕРВ) ====================

    fun loadVlessSources(context: Context): List<VlessSubSource> {
        val raw = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_VLESS_SOURCES_JSON, "") ?: ""
        if (raw.isBlank()) return VlessCatalog.DEFAULT_SUB_SOURCES

        val saved = mutableListOf<VlessSubSource>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                VlessSubSource.fromJson(o)?.let { saved.add(it) }
            }
        } catch (_: Exception) {
        }
        if (saved.isEmpty()) return VlessCatalog.DEFAULT_SUB_SOURCES

        val pruned = saved.filterNot { !it.isCustom && it.id in VlessCatalog.DEPRECATED_SOURCE_IDS }.toMutableList()
        if (pruned.isEmpty()) return VlessCatalog.DEFAULT_SUB_SOURCES

        val knownIds = pruned.map { it.id }.toHashSet()
        val knownUrls = pruned.map { it.url.trim().lowercase() }.toHashSet()
        for (def in VlessCatalog.DEFAULT_SUB_SOURCES) {
            if (def.id !in knownIds && def.url.trim().lowercase() !in knownUrls) {
                pruned.add(def)
            }
        }
        return pruned
    }

    fun saveVlessSources(context: Context, list: List<VlessSubSource>) {
        val arr = JSONArray()
        for (s in list) arr.put(s.toJson())
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_VLESS_SOURCES_JSON, arr.toString())
            .apply()
    }

    fun resetVlessSources(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_VLESS_SOURCES_JSON)
            .apply()
    }

    fun getVlessLastSyncMs(context: Context): Long {
        return context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getLong(KEY_VLESS_LAST_SYNC_MS, 0L)
    }

    fun setVlessLastSyncMs(context: Context, tsMs: Long = System.currentTimeMillis()) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_VLESS_LAST_SYNC_MS, tsMs)
            .apply()
    }

    fun setVlessManualOverrideForTransport(context: Context, transportKey: String) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_VLESS_MANUAL_TRANSPORT, transportKey.trim().uppercase())
            .apply()
    }

    fun getVlessManualOverrideTransport(context: Context): String {
        return (context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_VLESS_MANUAL_TRANSPORT, "") ?: "").trim().uppercase()
    }

    fun clearVlessManualOverride(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_VLESS_MANUAL_TRANSPORT)
            .apply()
    }

    fun resolveEffectiveVlessForNetwork(context: Context, s: SettingsSnapshot, netKind: ActiveNetKind): Boolean {
        if (!s.vlessAutoNetworkSwitch) return s.vlessEnabled
        val tKey = when (netKind) {
            ActiveNetKind.WIFI, ActiveNetKind.ETHERNET -> "WIFI"
            ActiveNetKind.MOBILE -> "MOBILE"
            ActiveNetKind.NONE -> return s.vlessEnabled
        }
        val manualT = getVlessManualOverrideTransport(context)
        if (manualT.isNotEmpty()) {
            if (manualT == tKey) {
                return s.vlessEnabled
            } else {
                clearVlessManualOverride(context)
            }
        }
        return netKind == ActiveNetKind.MOBILE
    }

    fun saveVlessPool(context: Context, nodes: List<VlessNode>) {
        val limited = nodes.take(1000)
        cachedVlessPool = limited
        try {
            val arr = JSONArray()
            for (n in limited) {
                arr.put(n.toJson())
            }
            val file = File(context.applicationContext.filesDir, "vless_pool_global.json")
            file.writeText(arr.toString())
        } catch (e: Exception) {
            logW("VLESS", "Ошибка сохранения пула VLESS: ${e.message}")
        }
    }

    fun loadVlessPool(context: Context): List<VlessNode> {
        cachedVlessPool?.let { return it }
        synchronized(cacheLock) {
            cachedVlessPool?.let { return it }
            val appFiles = context.applicationContext.filesDir
            val globalFile = File(appFiles, "vless_pool_global.json")
            if (globalFile.isFile) {
                val res = readVlessNodeListFile(globalFile)
                cachedVlessPool = res
                return res
            }
            val merged = LinkedHashMap<String, VlessNode>()
            try {
                appFiles.listFiles { f -> f.isFile && f.name.startsWith("vless_pool_") && f.name.endsWith(".json") }
                    ?.forEach { f ->
                        for (n in readVlessNodeListFile(f)) {
                            merged.putIfAbsent(n.id, n)
                        }
                    }
            } catch (_: Exception) {
            }
            val list = merged.values.toList()
            if (list.isNotEmpty()) {
                saveVlessPool(context, list)
            } else {
                cachedVlessPool = emptyList()
            }
            return list
        }
    }

    fun saveVlessDownloadedCache(context: Context, nodes: List<VlessNode>) {
        val limited = nodes.take(3500)
        cachedVlessDownloadedCount = limited.size
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putInt(KEY_VLESS_CACHE_COUNT, limited.size)
            .apply()
        try {
            val arr = JSONArray()
            for (n in limited) {
                arr.put(n.toJson())
            }
            val file = File(context.applicationContext.filesDir, "vless_downloaded_cache.json")
            file.writeText(arr.toString())
        } catch (e: Exception) {
            logW("VLESS", "Ошибка сохранения офлайн-кэша VLESS: ${e.message}")
        }
    }

    /**
     * Мгновенное O(1) получение размера офлайн-кэша VLESS без чтения и парсинга JSON с диска.
     * Безопасно вызывать с UI-потока в renderVlessTab / renderHomeVlessWidget.
     */
    fun getVlessDownloadedCacheCount(context: Context): Int {
        val mem = cachedVlessDownloadedCount
        if (mem >= 0) return mem
        val p = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = p.getInt(KEY_VLESS_CACHE_COUNT, -1)
        if (saved >= 0) {
            cachedVlessDownloadedCount = saved
            return saved
        }
        val file = File(context.applicationContext.filesDir, "vless_downloaded_cache.json")
        if (!file.isFile || file.length() <= 2L) {
            cachedVlessDownloadedCount = 0
            return 0
        }
        // Если счётчик ещё не был сохранён старой версией — возвращаем быструю оценку без парсинга,
        // а точное значение обновится при первом фоновом loadVlessDownloadedCache()
        return (file.length() / 420L).toInt().coerceAtLeast(1)
    }

    fun loadVlessDownloadedCache(context: Context): List<VlessNode> {
        val file = File(context.applicationContext.filesDir, "vless_downloaded_cache.json")
        if (!file.isFile) {
            cachedVlessDownloadedCount = 0
            return emptyList()
        }
        val list = readVlessNodeListFile(file)
        cachedVlessDownloadedCount = list.size
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putInt(KEY_VLESS_CACHE_COUNT, list.size)
            .apply()
        return list
    }

    fun clearVlessCacheAndPool(context: Context) {
        val appCtx = context.applicationContext
        synchronized(cacheLock) {
            cachedVlessPool = emptyList()
            cachedVlessDownloadedCount = 0
        }
        try {
            val filesDir = appCtx.filesDir
            File(filesDir, "vless_downloaded_cache.json").delete()
            File(filesDir, "vless_pool_global.json").delete()
            File(filesDir, "hxehex_cidrwhitelist.txt").delete()
            File(filesDir, "hxehex_sniwhitelist.txt").delete()
            filesDir.listFiles { f ->
                f.isFile && f.name.startsWith("vless_pool_") && f.name.endsWith(".json")
            }?.forEach { runCatching { it.delete() } }
        } catch (e: Exception) {
            logW("VLESS", "Ошибка удаления файлов кэша VLESS: ${e.message}")
        }
        try {
            val cacheDir = appCtx.cacheDir
            File(cacheDir, "xray_active.json").delete()
            File(cacheDir, "xray_batch_test.json").delete()
            File(cacheDir, "xray_quick_pick.json").delete()
        } catch (_: Exception) {
        }
        ru.muratoptimizer.smartdns.vless.WhitelistCidrCache.clearInMemory()
        appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putInt(KEY_VLESS_CACHE_COUNT, 0)
            .putLong(KEY_VLESS_LAST_SYNC_MS, 0L)
            .apply()
        logI("VLESS", "Принудительно очищены офлайн-кэш, резерв VLESS, база CIDR/SNI и временные конфиги Xray")
    }

    fun mergeDownloadedIntoCacheAndReserve(
        context: Context,
        downloaded: List<VlessNode>,
        preferMobileReality: Boolean,
        operator: ru.muratoptimizer.smartdns.vless.MobileOperatorProfile = ru.muratoptimizer.smartdns.vless.MobileOperatorProfile.ALL
    ): Pair<Int, List<VlessNode>> {
        val scoringOp = ru.muratoptimizer.smartdns.vless.MobileOperatorProfile.resolveScoringProfile(context, operator.code)
        val existingCache = loadVlessDownloadedCache(context).filter { VlessCatalog.isValidForXray26(it) }
        val validDownloaded = downloaded.filter { VlessCatalog.isValidForXray26(it) }

        val cacheMap = LinkedHashMap<String, VlessNode>()
        for (n in existingCache) {
            if (n.isRealVerified()) cacheMap.putIfAbsent(n.id, n)
        }
        for (n in validDownloaded) cacheMap.putIfAbsent(n.id, n)
        for (n in existingCache) cacheMap.putIfAbsent(n.id, n)

        val sortedCache = cacheMap.values
            .map { it.copy(score = VlessCatalog.computeScore(it, preferMobileReality, scoringOp)) }
            .sortedWith(
                compareByDescending<VlessNode> { it.isRealVerified() }
                    .thenByDescending { it.isCuratedWhitelistSource() }
                    .thenByDescending { ru.muratoptimizer.smartdns.vless.WhitelistCidrCache.isWhitelistedIp(it.host) }
                    .thenByDescending {
                        val sni = it.sni.ifBlank { it.hostHeader }
                        ru.muratoptimizer.smartdns.vless.MobileOperatorProfile.matchesOperatorSni(sni, scoringOp) ||
                            ru.muratoptimizer.smartdns.vless.WhitelistCidrCache.isWhitelistedSni(sni)
                    }
                    .thenByDescending { it.score }
            )

        val cachePerEp = HashMap<String, Int>()
        val mergedCache = ArrayList<VlessNode>(minOf(sortedCache.size, 3500))
        val cacheOverflow = ArrayList<VlessNode>()
        for (n in sortedCache) {
            val ep = "${n.host}:${n.port}"
            val c = cachePerEp[ep] ?: 0
            if (c < 3) {
                cachePerEp[ep] = c + 1
                mergedCache.add(n)
                if (mergedCache.size >= 3500) break
            } else {
                cacheOverflow.add(n)
            }
        }
        if (mergedCache.size < 3500 && cacheOverflow.isNotEmpty()) {
            mergedCache.addAll(cacheOverflow.take(3500 - mergedCache.size))
        }
        saveVlessDownloadedCache(context, mergedCache)

        // Сохраняем в резерве ТОЛЬКО реально проверенные узлы; остальные слоты до 500 заполняем с разнообразием (1 на host:port -> 2 -> остаток)
        val existingReserve = loadVlessPool(context)
        val verifiedExisting = existingReserve.filter { it.isRealVerified() && VlessCatalog.isValidForXray26(it) }
        val reserveMap = LinkedHashMap<String, VlessNode>()
        for (n in verifiedExisting) {
            reserveMap[n.id] = n.copy(score = VlessCatalog.computeScore(n, preferMobileReality, scoringOp))
        }

        val perEp = HashMap<String, Int>()
        for (n in reserveMap.values) {
            val ep = "${n.host}:${n.port}"
            perEp[ep] = (perEp[ep] ?: 0) + 1
        }
        val reservePass2 = ArrayList<VlessNode>()
        for (n in mergedCache) {
            if (reserveMap.size >= 500) break
            if (reserveMap.containsKey(n.id)) continue
            val ep = "${n.host}:${n.port}"
            val c = perEp[ep] ?: 0
            if (c < 1) {
                perEp[ep] = c + 1
                reserveMap[n.id] = n
            } else {
                reservePass2.add(n)
            }
        }
        val reserveOverflow = ArrayList<VlessNode>()
        if (reserveMap.size < 500 && reservePass2.isNotEmpty()) {
            for (n in reservePass2) {
                if (reserveMap.size >= 500) break
                if (reserveMap.containsKey(n.id)) continue
                val ep = "${n.host}:${n.port}"
                val c = perEp[ep] ?: 0
                if (c < 2) {
                    perEp[ep] = c + 1
                    reserveMap[n.id] = n
                } else {
                    reserveOverflow.add(n)
                }
            }
        }
        if (reserveMap.size < 500 && reserveOverflow.isNotEmpty()) {
            for (n in reserveOverflow) {
                if (reserveMap.size >= 500) break
                reserveMap.putIfAbsent(n.id, n)
            }
        }
        val updatedReserve = reserveMap.values.toList()
        saveVlessPool(context, updatedReserve)
        setVlessLastSyncMs(context, System.currentTimeMillis())
        return mergedCache.size to updatedReserve
    }

    private fun readVlessNodeListFile(file: File): List<VlessNode> {
        val out = mutableListOf<VlessNode>()
        try {
            val raw = file.readText()
            if (raw.isBlank()) return emptyList()
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                VlessNode.fromJson(o)?.let { out.add(it) }
            }
        } catch (_: Exception) {
        }
        return out
    }
}
