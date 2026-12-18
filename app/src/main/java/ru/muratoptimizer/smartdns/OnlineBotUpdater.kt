package ru.muratoptimizer.smartdns

import android.util.Base64
import okhttp3.ConnectionPool
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import ru.muratoptimizer.smartdns.dpi.DpiCatalog
import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import ru.muratoptimizer.smartdns.dpi.YoutubeVideoProber
import ru.muratoptimizer.smartdns.vless.VlessCatalog
import ru.muratoptimizer.smartdns.vless.VlessStateBus
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.net.URLEncoder
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

data class BotFeedSource(
    val id: String,
    val title: String,
    val urls: List<String>,
    val description: String
)

data class DomainBotSyncResult(
    val ok: Boolean,
    val domains: Set<String>,
    val sourceLabel: String,
    val succeededFeeds: Int = 0,
    val error: String = ""
)

data class DnsBotSyncResult(
    val ok: Boolean,
    val strategies: List<StrategyCandidate>,
    val sourceLabel: String,
    val succeededFeeds: Int = 0,
    val error: String = ""
)

data class FullBotSyncResult(
    val domainsResult: DomainBotSyncResult,
    val dnsResult: DnsBotSyncResult,
    val dpiStrategies: List<String>,
    val dpiSourceLabel: String,
    val dpiError: String = ""
)

/**
 * Параллельный онлайн-загрузчик актуальных доменов (Gemini, Antigravity, OpenAI, Claude)
 * и свежих SmartDNS / DoH / DPIOff стратегий с GitHub.
 *
 * Исправления производительности:
 * - Параллельная загрузка всех источников (6–8 потоков, общий лимит 15–18с вместо 2–5 минут).
 * - Автоматический фолбэк через активный локальный SOCKS5 (VLESS :1095 / DPIOff :1080)
 *   при замедлении/блокировке GitHub провайдером, с переиспользованием общего OkHttp Dispatcher.
 */
object OnlineBotUpdater {

    val DOMAIN_BOT_SOURCES: List<BotFeedSource> = listOf(
        BotFeedSource(
            id = "v2fly_google_deepmind",
            title = "v2fly: Google Gemini / DeepMind (Android + Web)",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/google-deepmind"),
            description = "Актуальные домены Gemini, Antigravity, NotebookLM, AI Studio"
        ),
        BotFeedSource(
            id = "itdog_google_ai",
            title = "itdoginfo: Google AI (под РФ + Android Gemini)",
            urls = listOf("https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/google_ai.lst"),
            description = "Проверенный РФ-список для приложения Gemini на Android (вкл. geller-pa, speechs3proto2)"
        ),
        BotFeedSource(
            id = "vezlin1_antigravity",
            title = "vezlin1: Antigravity / Cloud Code (под РФ)",
            urls = listOf("https://raw.githubusercontent.com/vezlin1/antigravity-bypass-russia/main/configs/xray_routing_rules.json"),
            description = "Актуальные домены Antigravity IDE, Cloud Code и новых эндпоинтов Google AI"
        ),
        BotFeedSource(
            id = "geohide_google_ai",
            title = "GeoHideDNS: Google AI / Gemini / Antigravity",
            urls = listOf("https://raw.githubusercontent.com/Internet-Helper/GeoHideDNS/main/lists/domains-google.txt"),
            description = "Ежедневно обновляемый список доменов Google AI / Gemini / Antigravity"
        ),
        BotFeedSource(
            id = "v2fly_openai",
            title = "v2fly: OpenAI / ChatGPT / LiveKit",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/openai"),
            description = "Домены ChatGPT, OpenAI API, Sora и голосового режима"
        ),
        BotFeedSource(
            id = "v2fly_anthropic",
            title = "v2fly: Anthropic / Claude",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/anthropic"),
            description = "Актуальные домены Claude AI и Anthropic"
        ),
        BotFeedSource(
            id = "v2fly_xai",
            title = "v2fly: xAI / Grok",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/xai"),
            description = "Домены Grok и xAI"
        ),
        BotFeedSource(
            id = "v2fly_cursor",
            title = "v2fly: Cursor AI",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/cursor"),
            description = "Домены Cursor IDE"
        ),
        BotFeedSource(
            id = "v2fly_copilot",
            title = "v2fly: GitHub Copilot",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/github-copilot"),
            description = "Домены GitHub Copilot"
        ),
        BotFeedSource(
            id = "v2fly_windsurf",
            title = "v2fly: Windsurf / Codeium",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/windsurf"),
            description = "Домены Windsurf IDE"
        ),
        BotFeedSource(
            id = "v2fly_elevenlabs",
            title = "v2fly: ElevenLabs",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/elevenlabs"),
            description = "Домены ElevenLabs Audio AI"
        ),
        BotFeedSource(
            id = "v2fly_jetbrains_ai",
            title = "v2fly: JetBrains AI",
            urls = listOf("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/jetbrains-ai"),
            description = "Домены JetBrains AI / Grazie"
        )
    )

    val SMARTDNS_BOT_SOURCES: List<BotFeedSource> = listOf(
        BotFeedSource(
            id = "antigravity_gemini_dns",
            title = "Antigravity & Gemini DNS (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/narechiyaprincess/Antigravity-Gemini-DNS/main/src/app/profiles.json"),
            description = "Специальный список SmartDNS для Google Gemini и Antigravity"
        ),
        BotFeedSource(
            id = "mahiron_ai_dns",
            title = "Mahiron AI-DNS (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/Mahiron-hq/ai-dns/main/catalog/providers.json"),
            description = "Актуальные провайдеры для ChatGPT, Claude и Gemini"
        ),
        BotFeedSource(
            id = "chai_catalog",
            title = "Chai SmartDNS & Relays (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/XopoIII/chai/main/catalog.txt"),
            description = "Проверенные релеи и SmartDNS для Gemini, Antigravity, Claude"
        ),
        BotFeedSource(
            id = "ai_hosts_health",
            title = "AI-Hosts Live Relays (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/ISa1m0n/ai-hosts/main/health.txt"),
            description = "Ежедневно проверяемые SNI-релеи GeoHide для Gemini"
        ),
        BotFeedSource(
            id = "kodvsego_providers",
            title = "KodVsego SmartDNS AI (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/Kam300/KodVsego-SmartDNS/main/config/providers.json"),
            description = "Каталог SmartDNS для нейросетей"
        ),
        BotFeedSource(
            id = "russia_fancy_providers",
            title = "RussiaFancyLists SmartDNS (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/src/russiafancylists/config/providers.json"),
            description = "Автообновляемый каждые 3ч список SmartDNS-провайдеров"
        ),
        BotFeedSource(
            id = "chimerion_servers",
            title = "Chimerion SmartDNS (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/under2ker/chimerion/main/catalog/servers.json"),
            description = "Каталог DoH/IPv4 SmartDNS-серверов"
        ),
        BotFeedSource(
            id = "dnsswitch_presets",
            title = "DnsSwitch Presets (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/WhIteGh0s1/DnsSwitch/main/presets.txt"),
            description = "Пресеты SmartDNS для ChatGPT, Gemini, Claude"
        ),
        BotFeedSource(
            id = "dnschanger_ai_db",
            title = "DnsChanger AI DB (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/DnsChanger/dnsChanger-desktop/store/servers_DB.json"),
            description = "Антисанкционные DNS с тегом AI"
        ),
        BotFeedSource(
            id = "akadns_txt",
            title = "akaDns AI Config (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/mirbehnam/akaDns/main/dnsConf.txt"),
            description = "Антисанкционные IPv4 для ИИ и разработки"
        ),
        BotFeedSource(
            id = "quickdns_profiles",
            title = "QuickDNS SmartDNS Profiles (GitHub JSON)",
            urls = listOf(
                "https://raw.githubusercontent.com/szanko02/QuickDNS/main/res/default_profiles.json",
                "https://raw.githubusercontent.com/szanko02/QuickDNS/main/README.md"
            ),
            description = "Актуальный каталог SmartDNS (Перевал, WL DNS, WebShift, GeoHide, Bezmezhau)"
        ),
        BotFeedSource(
            id = "hb_ai_xbox",
            title = "HB AI / Xbox SmartDNS (GitHub)",
            urls = listOf("https://raw.githubusercontent.com/neiroseti-ai/hb-ai-xbox-dns/main/README.md"),
            description = "Свежие SmartDNS IP и DoH для Gemini, ChatGPT, Claude, Antigravity"
        )
    )

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(7, TimeUnit.SECONDS)
            .writeTimeout(5, TimeUnit.SECONDS)
            .followRedirects(true)
            .connectionPool(ConnectionPool(8, 25, TimeUnit.SECONDS))
            .build()
    }

    private val dpiFallbackClient: OkHttpClient by lazy {
        client.newBuilder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress(DpiProtocol.VPN_PROXY_HOST, DpiProtocol.VPN_PROXY_PORT)))
            .build()
    }

    private val vlessFallbackClient: OkHttpClient by lazy {
        client.newBuilder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", VlessCatalog.LOCAL_VLESS_SOCKS_PORT)))
            .build()
    }

    private val domainTokenRegex = Regex("""^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$""")
    private val dohUrlRegex = Regex(
        """https://[a-zA-Z0-9.-]+(?::\d{2,5})?/(?:dns-query|p0|p1|p2|doh/[a-zA-Z0-9/_-]+)(?:\?[a-zA-Z0-9=&._%-]*)?""",
        RegexOption.IGNORE_CASE
    )
    private val ipv4Regex = Regex("""^\d{1,3}(?:\.\d{1,3}){3}$""")

    private val skippedHosts = setOf(
        "github.com",
        "raw.githubusercontent.com",
        "gist.githubusercontent.com",
        "example.com",
        "example.org",
        "localhost",
        "your-domain.com",
        "shields.io",
        "img.shields.io"
    )

    private fun fetchUrlText(rawUrl: String): String? {
        val url = DpiCatalog.normalizeGithubRawUrl(rawUrl)
        if (!url.startsWith("http://", ignoreCase = true) && !url.startsWith("https://", ignoreCase = true)) {
            return null
        }
        val req = Request.Builder()
            .url(url)
            .header("User-Agent", "PorivNet/2.10")
            .header("Accept", "text/plain, text/markdown, application/json, */*")
            .get()
            .build()

        val clients = buildList {
            add(client)
            if (VlessStateBus.snapshot.running) add(vlessFallbackClient)
            if (VpnStateBus.isRunning()) add(dpiFallbackClient)
        }
        for (cli in clients) {
            try {
                cli.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val txt = resp.body?.string().orEmpty()
                    if (txt.isNotBlank() && !txt.trimStart().startsWith("<!DOCTYPE", ignoreCase = true)) {
                        return txt
                    }
                }
            } catch (_: Exception) {
            }
        }
        return null
    }

    fun parseDomainsText(raw: String): Set<String> {
        val out = LinkedHashSet<String>()
        for (rawLine in raw.lines()) {
            var line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";")) continue
            if (line.startsWith("include:", ignoreCase = true) || line.startsWith("regexp:", ignoreCase = true) || line.startsWith("keyword:", ignoreCase = true)) {
                continue
            }
            line = line.substringBefore('#').substringBefore(" @").trim()
            line = line.trim('[', ']', '{', '}', ',', '"', '\'', ' ')
            if (line.isEmpty()) continue

            if (line.contains(',')) {
                val parts = line.split(',')
                if (parts.size >= 2 && parts[0].trim().startsWith("DOMAIN", ignoreCase = true)) {
                    line = parts[1].trim()
                }
            }
            if (line.startsWith("full:", ignoreCase = true)) line = line.substring(5).trim()
            if (line.startsWith("domain:", ignoreCase = true)) line = line.substring(7).trim()
            if (line.startsWith("||")) line = line.substring(2).substringBefore('^').trim()
            if (line.startsWith("address=/", ignoreCase = true)) {
                line = line.substring(9).substringBefore('/').trim()
            } else if (line.contains(' ') || line.contains('\t')) {
                val toks = line.split(Regex("\\s+")).filter { it.isNotBlank() }
                if (toks.size >= 2 && ipv4Regex.matches(toks[0])) {
                    line = toks[1]
                } else {
                    line = toks.firstOrNull() ?: ""
                }
            }

            val norm = SettingsSnapshot.normalizeDomain(line)
            if (norm.length in 4..120 && domainTokenRegex.matches(norm) && norm !in skippedHosts) {
                if (norm in setOf(
                        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
                        "clients.google.com", "clients6.google.com", "withgoogle.com",
                        "github.com", "githubusercontent.com", "githubassets.com",
                        "microsoft.com", "bing.com", "live.com",
                        "cloudflare.com", "cloudflare.net", "amazonaws.com", "s3.amazonaws.com",
                        "azureedge.net", "windows.net", "b-cdn.net", "livekit.cloud", "cloudinary.com",
                        "youtube.com", "youtu.be", "perplexity.ai", "perplexity.com",
                        "accounts.google.com", "accounts.gstatic.com", "signin.google.com", "oauth2.googleapis.com"
                    )
                ) {
                    continue
                }
                out.add(norm)
            }
        }
        return out
    }

    private val bareHostRegex = Regex("""^(?=.{4,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$""")
    private val sdnsStampRegex = Regex("""sdns://[A-Za-z0-9_-]+""")
    private val inlineIpv4Regex = Regex("""\b((?:\d{1,3}\.){3}\d{1,3})\b""")

    private fun isPublicDnsIpv4(rawIp: String): Boolean {
        val s = rawIp.trim()
        if (!ipv4Regex.matches(s)) return false
        return try {
            val addr = InetAddress.getByName(s) as? Inet4Address ?: return false
            if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
                addr.isMulticastAddress || addr.isSiteLocalAddress
            ) return false
            val b = addr.address
            val first = b[0].toInt() and 0xFF
            if (first == 0 || first >= 224) return false
            if (first == 100 && (b[1].toInt() and 0xC0) == 64) return false
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun decodeSdnsDoh(stamp: String): Triple<String, String, List<String>>? {
        return try {
            val b64 = stamp.substringAfter("sdns://").trim()
            val raw = Base64.decode(b64, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
            if (raw.size < 12 || raw[0].toInt() != 0x02) return null
            var pos = 9

            fun readLp(): String {
                if (pos >= raw.size) return ""
                val ln = raw[pos].toInt() and 0xFF
                pos++
                val end = minOf(raw.size, pos + ln)
                val str = String(raw, pos, end - pos, Charsets.UTF_8)
                pos = end
                return str
            }

            val addrStr = readLp()
            val bsIp = addrStr.substringBefore(':').trim('[', ']', ' ')
            val bootstrap = if (isPublicDnsIpv4(bsIp)) listOf(bsIp) else emptyList()

            while (pos < raw.size) {
                val ln = raw[pos].toInt() and 0xFF
                val hasNext = (ln and 0x80) != 0
                val sz = ln and 0x7F
                pos += 1 + sz
                if (!hasNext) break
            }

            val hostStr = readLp()
            val pathStr = readLp()
            val host = hostStr.substringBefore(':').trim().lowercase()
            if (host.isEmpty() || !host.contains('.')) return null
            val path = when {
                pathStr.startsWith("/") -> pathStr
                pathStr.isNotEmpty() -> "/$pathStr"
                else -> "/dns-query"
            }
            if (path.contains("{dns}")) return null
            Triple(host, "https://${hostStr.trim()}$path", bootstrap)
        } catch (_: Exception) {
            null
        }
    }

    fun parseSmartDnsStrategiesText(
        raw: String,
        sourceTag: String = "Bot",
        maxGeneric: Int = 25
    ): List<StrategyCandidate> {
        val out = LinkedHashMap<String, StrategyCandidate>()
        val existingDohUrls = DnsCatalog.ALL_PROVIDERS.mapNotNull { it.dohUrl.lowercase().ifEmpty { null } }.toHashSet()
        val trimmed = raw.trimStart()

        fun addProviderEntry(
            name: String,
            dohUrls: List<String>,
            ips: List<String>,
            note: String,
            cat: String = "Bot-SmartDNS"
        ) {
            val cleanIps = ips.map { it.trim() }.filter { isPublicDnsIpv4(it) }.distinct()
            for (doh in dohUrls) {
                val d = doh.trim()
                if (!d.startsWith("https://", ignoreCase = true)) continue
                val host = try { URI(d).host?.lowercase() ?: "" } catch (_: Exception) { "" }
                if (host.isEmpty() || host in skippedHosts) continue
                val id = "bot:doh:$host"
                out.putIfAbsent(
                    id,
                    StrategyCandidate(
                        id = id,
                        name = "🤖 $name (DoH)",
                        category = cat,
                        transport = StrategyTransport.DOH,
                        endpoint = d,
                        host = host,
                        bootstrapIps = cleanIps.take(3),
                        note = note.take(90)
                    )
                )
            }
            cleanIps.take(2).forEachIndexed { idx, ip ->
                val suf = if (cleanIps.size > 1) " #${idx + 1}" else ""
                val id = "bot:udp:$ip"
                out.putIfAbsent(
                    id,
                    StrategyCandidate(
                        id = id,
                        name = "🤖 $name$suf (UDP $ip)",
                        category = cat,
                        transport = StrategyTransport.UDP53,
                        endpoint = ip,
                        note = note.take(90)
                    )
                )
            }
        }

        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            try {
                val arr: JSONArray = if (trimmed.startsWith("[")) {
                    JSONArray(trimmed)
                } else {
                    val root = JSONObject(trimmed)
                    when {
                        root.has("profiles") && root.optJSONArray("profiles") != null -> root.getJSONArray("profiles")
                        root.has("profiles") && root.optJSONObject("profiles") != null -> {
                            val obj = root.getJSONObject("profiles")
                            JSONArray().also { a -> obj.keys().forEach { k -> obj.optJSONObject(k)?.let { a.put(it) } } }
                        }
                        root.has("providers") && root.optJSONArray("providers") != null -> root.getJSONArray("providers")
                        root.has("providers") && root.optJSONObject("providers") != null -> {
                            val obj = root.getJSONObject("providers")
                            JSONArray().also { a -> obj.keys().forEach { k -> obj.optJSONObject(k)?.let { a.put(it) } } }
                        }
                        root.has("servers") && root.optJSONArray("servers") != null -> root.getJSONArray("servers")
                        else -> JSONArray()
                    }
                }
                for (i in 0 until arr.length()) {
                    val p = arr.optJSONObject(i) ?: continue
                    if (p.optBoolean("is_dhcp", false)) continue
                    if (p.has("enabled") && !p.optBoolean("enabled", true)) continue
                    if (sourceTag == "dnschanger_ai_db") {
                        val tagsArr = p.optJSONArray("tags") ?: JSONArray()
                        val hasAi = (0 until tagsArr.length()).any { tagsArr.optString(it).equals("ai", ignoreCase = true) }
                        if (!hasAi) continue
                    }
                    val name = p.optString("name")
                        .ifBlank { p.optString("title") }
                        .ifBlank { p.optString("key") }
                        .ifBlank { p.optString("id", "SmartDNS") }
                        .trim()
                    val isSmart = p.optBoolean("is_smart_dns", true)
                    val cat = if (isSmart) "Bot-SmartDNS" else "Bot-DNS"
                    val note = p.optString("unblocked_summary")
                        .ifBlank { p.optString("description") }
                        .ifBlank { p.optString("site") }
                        .ifBlank { "Загружено из $sourceTag" }

                    val ips = mutableListOf<String>()
                    for (fk in listOf("ip_pool", "ipv4", "ips", "servers", "hosts", "windowsDohServers", "legacyIpv4")) {
                        val arrV = p.optJSONArray(fk)
                        if (arrV != null) {
                            for (j in 0 until arrV.length()) {
                                val s = arrV.optString(j).trim()
                                if (isPublicDnsIpv4(s)) ips.add(s)
                            }
                        } else {
                            val strV = p.optString(fk, "").trim()
                            if (strV.isNotEmpty()) {
                                strV.replace(';', ',').split(',').map { it.trim() }.filter { isPublicDnsIpv4(it) }.forEach { ips.add(it) }
                            }
                        }
                    }
                    for (fk in listOf("primary_ipv4", "secondary_ipv4", "primary", "secondary")) {
                        val ip = p.optString(fk, "").trim()
                        if (isPublicDnsIpv4(ip)) ips.add(ip)
                    }

                    val dohs = mutableListOf<String>()
                    for (fk in listOf("doh_template", "doh", "doh_url", "url")) {
                        val arrD = p.optJSONArray(fk)
                        if (arrD != null) {
                            for (j in 0 until arrD.length()) {
                                val u = arrD.optString(j).trim()
                                if (u.startsWith("https://", ignoreCase = true)) dohs.add(u)
                            }
                        } else {
                            val strD = p.optString(fk, "").trim()
                            if (strD.startsWith("https://", ignoreCase = true)) dohs.add(strD)
                        }
                    }
                    p.optJSONObject("doh_endpoints")?.let { epObj ->
                        epObj.keys().forEach { epKey ->
                            val epUrl = epObj.optString(epKey, "").trim()
                            if (epUrl.startsWith("https://", ignoreCase = true)) {
                                addProviderEntry("$name ($epKey)", listOf(epUrl), ips, note, cat)
                            }
                        }
                    }
                    if (dohs.isNotEmpty() || ips.isNotEmpty()) {
                        addProviderEntry(name, dohs, ips, note, cat)
                    }
                }
                if (out.isNotEmpty()) return out.values.toList()
            } catch (_: Exception) {
            }
        }

        if (sourceTag == "chai_catalog") {
            for (rawLine in raw.lines()) {
                val ln = rawLine.substringBefore('#').trim()
                if (!ln.contains('=')) continue
                val k = ln.substringBefore('=').trim().lowercase()
                val v = ln.substringAfter('=').trim()
                if (k == "deny") continue
                val ip = inlineIpv4Regex.find(v)?.groupValues?.getOrNull(1).orEmpty()
                if (!isPublicDnsIpv4(ip)) continue
                if (k == "relay") {
                    val id = "bot:relay:$ip"
                    out.putIfAbsent(id, StrategyCandidate(id, "🤖 Chai Relay $ip", "Bot-Relay", StrategyTransport.DIRECT_RELAY, ip, note = "Chai AI Relay"))
                } else if (k == "provider") {
                    val id = "bot:udp:$ip"
                    out.putIfAbsent(id, StrategyCandidate(id, "🤖 Chai SmartDNS (UDP $ip)", "Bot-SmartDNS", StrategyTransport.UDP53, ip, note = "Chai AI Provider"))
                }
            }
            if (out.isNotEmpty()) return out.values.toList()
        }
        if (sourceTag == "ai_hosts_health") {
            for (rawLine in raw.lines()) {
                val parts = rawLine.substringBefore('#').trim().split(Regex("\\s+")).filter { it.isNotBlank() }
                if (parts.size >= 2) {
                    val role = parts[0].uppercase()
                    val ip = parts[1]
                    if ((role == "MAIN" || role == "GEMINI" || role == "ALT") && isPublicDnsIpv4(ip)) {
                        val id = "bot:relay:$ip"
                        out.putIfAbsent(id, StrategyCandidate(id, "🤖 GeoHide Live $role ($ip)", "Bot-Relay", StrategyTransport.DIRECT_RELAY, ip, note = "AI-Hosts $role"))
                    }
                }
            }
            if (out.isNotEmpty()) return out.values.toList()
        }
        if (raw.take(2000).contains("|") && raw.take(2000).contains("https://")) {
            for (rawLine in raw.lines()) {
                val ln = rawLine.trim()
                if (ln.isEmpty() || ln.startsWith("#") || !ln.contains("|")) continue
                val cols = ln.split('|').map { it.trim() }
                if (cols.size < 4) continue
                val name = cols[1].ifBlank { cols[0] }.ifBlank { "SmartDNS" }
                val note = cols.getOrNull(2).orEmpty().ifBlank { sourceTag }
                val ips = cols[3].replace(';', ',').split(',').map { it.trim() }.filter { isPublicDnsIpv4(it) }
                val doh = cols.getOrNull(4)?.trim().orEmpty()
                addProviderEntry(name, if (doh.startsWith("https://")) listOf(doh) else emptyList(), ips, note, "Bot-SmartDNS")
            }
            if (out.isNotEmpty()) return out.values.toList()
        }

        if (raw.take(4000).contains("sdns://")) {
            var count = 0
            for (m in sdnsStampRegex.findAll(raw)) {
                val decoded = decodeSdnsDoh(m.value) ?: continue
                val (host, url, bs) = decoded
                if (host in skippedHosts || existingDohUrls.contains(url.lowercase())) continue
                val id = "bot:doh:$host"
                if (out.putIfAbsent(
                        id,
                        StrategyCandidate(
                            id = id,
                            name = "🤖 $host (DoH · DNSCrypt)",
                            category = "Bot-DNS",
                            transport = StrategyTransport.DOH,
                            endpoint = url,
                            host = host,
                            bootstrapIps = bs,
                            note = "Загружено из $sourceTag"
                        )
                    ) == null
                ) {
                    count++
                    if (count >= maxGeneric) break
                }
            }
            if (out.isNotEmpty()) return out.values.toList()
        }

        var genericCount = 0
        for (rawLine in raw.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";")) continue

            if (line.startsWith("https://", ignoreCase = true) && line.contains("|")) {
                val parsed = SmartDnsResolver.parseCustomDoh(line)
                if (parsed != null && parsed.host !in skippedHosts) {
                    val id = "bot:doh:${parsed.host}"
                    out.putIfAbsent(
                        id,
                        StrategyCandidate(
                            id = id,
                            name = "🤖 ${parsed.host} (DoH)",
                            category = "Bot-SmartDNS",
                            transport = StrategyTransport.DOH,
                            endpoint = parsed.url,
                            host = parsed.host,
                            bootstrapIps = parsed.bootstrapIps,
                            note = "Загружено из $sourceTag"
                        )
                    )
                }
                continue
            }

            if (line.startsWith("udp://", ignoreCase = true)) {
                val ip = line.substring(6).substringBefore(':').substringBefore('/').trim()
                if (isPublicDnsIpv4(ip)) {
                    val id = "bot:udp:$ip"
                    out.putIfAbsent(
                        id,
                        StrategyCandidate(
                            id = id,
                            name = "🤖 Bot DNS (UDP $ip)",
                            category = "Bot-SmartDNS",
                            transport = StrategyTransport.UDP53,
                            endpoint = ip,
                            note = "Загружено из $sourceTag"
                        )
                    )
                }
                continue
            }

            if (line.startsWith("relay://", ignoreCase = true)) {
                val ip = line.substring(8).substringBefore(':').substringBefore('/').trim()
                if (isPublicDnsIpv4(ip)) {
                    val id = "bot:relay:$ip"
                    out.putIfAbsent(
                        id,
                        StrategyCandidate(
                            id = id,
                            name = "🤖 Relay $ip",
                            category = "Bot-Relay",
                            transport = StrategyTransport.DIRECT_RELAY,
                            endpoint = ip,
                            note = "Загружено из $sourceTag"
                        )
                    )
                }
                continue
            }

            val toks = line.split(Regex("\\s+")).filter { it.isNotBlank() }
            var candToken = toks.firstOrNull().orEmpty()
            if ((candToken == "0.0.0.0" || candToken == "127.0.0.1") && toks.size >= 2) {
                candToken = toks[1]
            }
            if (toks.size <= 2 && bareHostRegex.matches(candToken) && genericCount < maxGeneric) {
                val host = candToken.lowercase()
                val url = "https://$host/dns-query"
                if (host !in skippedHosts && !existingDohUrls.contains(url)) {
                    val id = "bot:doh:$host"
                    if (out.putIfAbsent(
                            id,
                            StrategyCandidate(
                                id = id,
                                name = "🤖 $host (DoH)",
                                category = "Bot-DNS",
                                transport = StrategyTransport.DOH,
                                endpoint = url,
                                host = host,
                                note = "Загружено из $sourceTag"
                            )
                        ) == null
                    ) {
                        genericCount++
                    }
                }
            }
        }

        for (m in dohUrlRegex.findAll(raw)) {
            val cleanUrl = m.value.trim().trimEnd('.', ',', ';', ')', ']', '`', '"', '\'')
            val host = try { URI(cleanUrl).host?.lowercase() ?: "" } catch (_: Exception) { "" }
            if (host.isEmpty() || !host.contains('.') || host in skippedHosts) continue
            if (existingDohUrls.contains(cleanUrl.lowercase())) continue
            val id = "bot:doh:$host"
            out.putIfAbsent(
                id,
                StrategyCandidate(
                    id = id,
                    name = "🤖 $host (DoH)",
                    category = "Bot-SmartDNS",
                    transport = StrategyTransport.DOH,
                    endpoint = cleanUrl,
                    host = host,
                    note = "Загружено из $sourceTag"
                )
            )
        }
        if (sourceTag.contains("xbox", ignoreCase = true) ||
            sourceTag.contains("smartdns", ignoreCase = true) ||
            sourceTag.contains("aka", ignoreCase = true) ||
            sourceTag.contains("ai", ignoreCase = true)
        ) {
            for (m in inlineIpv4Regex.findAll(raw)) {
                val ip = m.groupValues[1]
                if (!isPublicDnsIpv4(ip)) continue
                val id = "bot:udp:$ip"
                out.putIfAbsent(
                    id,
                    StrategyCandidate(
                        id = id,
                        name = "🤖 SmartDNS $ip (UDP)",
                        category = "Bot-SmartDNS",
                        transport = StrategyTransport.UDP53,
                        endpoint = ip,
                        note = "Загружено из $sourceTag"
                    )
                )
            }
        }
        return out.values.toList()
    }

    fun downloadAiDomains(
        sources: List<BotFeedSource> = DOMAIN_BOT_SOURCES,
        customUrl: String? = null
    ): DomainBotSyncResult {
        if (!customUrl.isNullOrBlank()) {
            val txt = fetchUrlText(customUrl)
                ?: return DomainBotSyncResult(false, emptySet(), customUrl, 0, "Не удалось скачать список доменов по ссылке")
            val parsed = parseDomainsText(txt)
            if (parsed.isEmpty()) {
                return DomainBotSyncResult(false, emptySet(), customUrl, 0, "По ссылке не найдено валидных доменов")
            }
            return DomainBotSyncResult(true, parsed, "URL (${parsed.size} дом.)", 1)
        }

        val merged = Collections.synchronizedSet(LinkedHashSet<String>())
        val okCount = AtomicInteger(0)
        val pool = Executors.newFixedThreadPool(minOf(6, maxOf(1, sources.size)))
        try {
            val tasks = sources.map { src ->
                Callable {
                    for (u in src.urls) {
                        val txt = fetchUrlText(u) ?: continue
                        val parsed = parseDomainsText(txt)
                        if (parsed.isNotEmpty()) {
                            merged.addAll(parsed)
                            okCount.incrementAndGet()
                            AppSettings.logI("BOT_SYNC", "Домены [${src.id}]: загружено ${parsed.size}")
                            break
                        }
                    }
                }
            }
            pool.invokeAll(tasks, 14, TimeUnit.SECONDS)
        } finally {
            pool.shutdownNow()
        }

        val snapshot = LinkedHashSet(merged)
        return if (snapshot.isNotEmpty()) {
            DomainBotSyncResult(true, snapshot, "Боты ИИ (${okCount.get()} ист. · ${snapshot.size} дом.)", okCount.get())
        } else {
            DomainBotSyncResult(false, emptySet(), "", 0, "Не удалось загрузить домены с GitHub (проверьте интернет)")
        }
    }

    fun downloadSmartDnsStrategies(
        sources: List<BotFeedSource> = SMARTDNS_BOT_SOURCES,
        customUrl: String? = null
    ): DnsBotSyncResult {
        if (!customUrl.isNullOrBlank()) {
            val txt = fetchUrlText(customUrl)
                ?: return DnsBotSyncResult(false, emptyList(), customUrl, 0, "Не удалось скачать DNS-стратегии по ссылке")
            val parsed = parseSmartDnsStrategiesText(txt, "URL")
            if (parsed.isEmpty()) {
                return DnsBotSyncResult(false, emptyList(), customUrl, 0, "По ссылке не найдено DoH/UDP/Relay стратегий")
            }
            return DnsBotSyncResult(true, parsed, "URL (${parsed.size} DNS)", 1)
        }

        val merged = ConcurrentHashMap<String, StrategyCandidate>()
        val okCount = AtomicInteger(0)
        val pool = Executors.newFixedThreadPool(minOf(6, maxOf(1, sources.size)))
        try {
            val tasks = sources.map { src ->
                Callable {
                    for (u in src.urls) {
                        val txt = fetchUrlText(u) ?: continue
                        val parsed = parseSmartDnsStrategiesText(txt, src.id)
                        if (parsed.isNotEmpty()) {
                            for (cand in parsed) merged.putIfAbsent(cand.id, cand)
                            okCount.incrementAndGet()
                            AppSettings.logI("BOT_SYNC", "SmartDNS [${src.id}]: найдено ${parsed.size} новых DoH")
                            break
                        }
                    }
                }
            }
            pool.invokeAll(tasks, 15, TimeUnit.SECONDS)
        } finally {
            pool.shutdownNow()
        }

        val list = merged.values.toList()
        return if (list.isNotEmpty()) {
            DnsBotSyncResult(true, list, "Боты DNS (${okCount.get()} ист. · +${list.size} DoH)", okCount.get())
        } else {
            DnsBotSyncResult(false, emptyList(), "", 0, "Новых SmartDNS-стратегий не найдено или GitHub недоступен")
        }
    }

    fun discoverNewDnsBotSources(): DnsBotSyncResult {
        val merged = ConcurrentHashMap<String, StrategyCandidate>()
        val reposChecked = AtomicInteger(0)
        val queries = listOf("smartdns doh list", "public-doh-servers", "xbox-dns smartdns")
        val candidateFiles = listOf("res/default_profiles.json", "default_profiles.json", "dns.list", "list.txt", "doh.txt")

        val pool = Executors.newFixedThreadPool(6)
        try {
            val repoPairs = Collections.synchronizedList(mutableListOf<Pair<String, String>>())
            val searchTasks = queries.map { q ->
                Callable {
                    try {
                        val enc = URLEncoder.encode(q, "UTF-8")
                        val apiUrl = "https://api.github.com/search/repositories?q=$enc&sort=updated&per_page=4"
                        val jsonTxt = fetchUrlText(apiUrl) ?: return@Callable
                        val items = JSONObject(jsonTxt).optJSONArray("items") ?: return@Callable
                        for (i in 0 until items.length()) {
                            val item = items.optJSONObject(i) ?: continue
                            val fullName = item.optString("full_name").trim()
                            val branch = item.optString("default_branch").ifBlank { "main" }
                            if (fullName.isNotEmpty()) repoPairs.add(fullName to branch)
                        }
                    } catch (_: Exception) {
                    }
                }
            }
            pool.invokeAll(searchTasks, 8, TimeUnit.SECONDS)

            val uniqueRepos = repoPairs.distinctBy { it.first.lowercase() }.take(10)
            val fetchTasks = uniqueRepos.map { (fullName, branch) ->
                Callable {
                    for (fn in candidateFiles) {
                        val rawUrl = "https://raw.githubusercontent.com/$fullName/$branch/$fn"
                        val txt = fetchUrlText(rawUrl) ?: continue
                        val parsed = parseSmartDnsStrategiesText(txt, fullName.substringAfter('/'), maxGeneric = 15)
                        if (parsed.isNotEmpty()) {
                            reposChecked.incrementAndGet()
                            for (cand in parsed) merged.putIfAbsent(cand.id, cand)
                            break
                        }
                    }
                }
            }
            if (fetchTasks.isNotEmpty()) {
                pool.invokeAll(fetchTasks, 12, TimeUnit.SECONDS)
            }
        } finally {
            pool.shutdownNow()
        }

        val list = merged.values.toList()
        return if (list.isNotEmpty()) {
            DnsBotSyncResult(true, list, "GitHub поиск (${reposChecked.get()} реп. · +${list.size} DNS)", reposChecked.get())
        } else {
            DnsBotSyncResult(false, emptyList(), "", 0, "Новых DNS-репозиториев на GitHub не найдено")
        }
    }

    fun downloadAllFromBots(): FullBotSyncResult {
        val pool = Executors.newFixedThreadPool(3)
        return try {
            val fDom = pool.submit(Callable { downloadAiDomains(DOMAIN_BOT_SOURCES, null) })
            val fDns = pool.submit(Callable { downloadSmartDnsStrategies(SMARTDNS_BOT_SOURCES, null) })
            val fDpi = pool.submit(Callable { YoutubeVideoProber.downloadStrategiesFromGithub(DpiCatalog.GITHUB_STRATEGY_SOURCES, null) })

            val domRes = try { fDom.get(18, TimeUnit.SECONDS) } catch (_: Exception) { DomainBotSyncResult(false, emptySet(), "", 0, "таймаут") }
            val dnsRes = try { fDns.get(18, TimeUnit.SECONDS) } catch (_: Exception) { DnsBotSyncResult(false, emptyList(), "", 0, "таймаут") }
            val dpiRes = try { fDpi.get(18, TimeUnit.SECONDS) } catch (_: Exception) {
                ru.muratoptimizer.smartdns.dpi.GithubStrategiesDownloadResult(false, emptyList(), 0, "", "таймаут")
            }

            FullBotSyncResult(
                domainsResult = domRes,
                dnsResult = dnsRes,
                dpiStrategies = if (dpiRes.ok) dpiRes.strategies else emptyList(),
                dpiSourceLabel = dpiRes.sourceLabel,
                dpiError = if (dpiRes.ok) "" else dpiRes.error
            )
        } finally {
            pool.shutdownNow()
        }
    }
}
