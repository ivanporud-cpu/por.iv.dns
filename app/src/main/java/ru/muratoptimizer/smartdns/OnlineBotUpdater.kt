package ru.muratoptimizer.smartdns

import android.content.Context
import android.util.Base64
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import ru.muratoptimizer.smartdns.dpi.DpiCatalog
import ru.muratoptimizer.smartdns.dpi.YoutubeVideoProber
import java.net.Inet4Address
import java.net.InetAddress
import java.net.URI
import java.net.URLEncoder
import java.util.concurrent.TimeUnit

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
 * Онлайн-загрузчик актуальных доменов (Gemini Android/Web, Antigravity, OpenAI, Claude)
 * и свежих SmartDNS / DoH / ByeDPI стратегий с поддерживаемых GitHub-репозиториев и пользовательских URL.
 */
object OnlineBotUpdater {

    val DOMAIN_BOT_SOURCES: List<BotFeedSource> = listOf(
        BotFeedSource(
            id = "v2fly_google_deepmind",
            title = "v2fly: Google Gemini / DeepMind (Android + Web)",
            urls = listOf(
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/google-deepmind"
            ),
            description = "Актуальные домены Gemini, Antigravity, NotebookLM, AI Studio"
        ),
        BotFeedSource(
            id = "itdog_google_ai",
            title = "itdoginfo: Google AI (под РФ + Android Gemini)",
            urls = listOf(
                "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/google_ai.lst"
            ),
            description = "Проверенный РФ-список для приложения Gemini на Android (вкл. geller-pa, speechs3proto2)"
        ),
        BotFeedSource(
            id = "vezlin1_antigravity",
            title = "vezlin1: Antigravity / Cloud Code (под РФ)",
            urls = listOf(
                "https://raw.githubusercontent.com/vezlin1/antigravity-bypass-russia/main/configs/xray_routing_rules.json"
            ),
            description = "Актуальные домены Antigravity IDE, Cloud Code и новых эндпоинтов Google AI"
        ),
        BotFeedSource(
            id = "geohide_google_ai",
            title = "GeoHideDNS: Google AI / Gemini / Antigravity",
            urls = listOf(
                "https://raw.githubusercontent.com/Internet-Helper/GeoHideDNS/main/lists/domains-google.txt"
            ),
            description = "Ежедневно обновляемый список доменов Google AI / Gemini / Antigravity"
        ),
        BotFeedSource(
            id = "v2fly_openai",
            title = "v2fly: OpenAI / ChatGPT / LiveKit",
            urls = listOf(
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/openai"
            ),
            description = "Домены ChatGPT, OpenAI API, Sora и голосового режима"
        ),
        BotFeedSource(
            id = "v2fly_anthropic",
            title = "v2fly: Anthropic / Claude",
            urls = listOf(
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/anthropic"
            ),
            description = "Актуальные домены Claude AI и Anthropic"
        )
    )

    val SMARTDNS_BOT_SOURCES: List<BotFeedSource> = listOf(
        BotFeedSource(
            id = "quickdns_profiles",
            title = "QuickDNS SmartDNS Profiles (GitHub JSON)",
            urls = listOf(
                "https://raw.githubusercontent.com/szanko02/QuickDNS/main/res/default_profiles.json",
                "https://raw.githubusercontent.com/szanko02/QuickDNS/main/README.md"
            ),
            description = "Актуальный каталог SmartDNS (Перевал, WL DNS, WebShift, GeoHide, Comss, Malw, Xbox)"
        ),
        BotFeedSource(
            id = "hb_ai_xbox",
            title = "HB AI / Xbox SmartDNS (GitHub)",
            urls = listOf(
                "https://raw.githubusercontent.com/neiroseti-ai/hb-ai-xbox-dns/main/README.md"
            ),
            description = "Свежие SmartDNS IP и DoH для Gemini, ChatGPT, Claude, Antigravity"
        ),
        BotFeedSource(
            id = "russia_fancy_lists",
            title = "Noktomezo/RussiaFancyLists (SmartDNS DoH)",
            urls = listOf(
                "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/README.ru.md",
                "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/master/README.ru.md"
            ),
            description = "Подборка рабочих SmartDNS/DoH под РФ (вкл. Cloudflare Gateway)"
        ),
        BotFeedSource(
            id = "oneoffdallas_doh",
            title = "oneoffdallas DoH List (GitHub)",
            urls = listOf(
                "https://raw.githubusercontent.com/oneoffdallas/dohservers/master/list.txt"
            ),
            description = "Ежедневно обновляемый список публичных DoH-резолверов"
        ),
        BotFeedSource(
            id = "crypt0rr_doh",
            title = "crypt0rr Public DoH (GitHub)",
            urls = listOf(
                "https://raw.githubusercontent.com/crypt0rr/public-doh-servers/main/dns.list"
            ),
            description = "Актуальный список публичных DoH-серверов"
        ),
        BotFeedSource(
            id = "dnscrypt_v3",
            title = "DNSCrypt Public Resolvers v3 (GitHub)",
            urls = listOf(
                "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md"
            ),
            description = "Международный каталог DoH-резолверов (sdns://)"
        )
    )

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(7, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .writeTimeout(6, TimeUnit.SECONDS)
            .followRedirects(true)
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
        return try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "PorivNet/2.4")
                .header("Accept", "text/plain, text/markdown, */*")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val txt = resp.body?.string().orEmpty()
                if (txt.isBlank() || txt.trimStart().startsWith("<!DOCTYPE", ignoreCase = true)) null else txt
            }
        } catch (e: Exception) {
            AppSettings.logW("BOT_SYNC", "Ошибка загрузки $url: ${e.message}")
            null
        }
    }

    /**
     * Парсит домены из списков v2fly (full:/domain:/regexp:), Clash (DOMAIN-SUFFIX,),
     * AdGuard (||domain^) и обычных .lst/.txt списков.
     */
    fun parseDomainsText(raw: String): Set<String> {
        val out = LinkedHashSet<String>()
        for (rawLine in raw.lines()) {
            var line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";")) continue
            if (line.startsWith("include:", ignoreCase = true) || line.startsWith("regexp:", ignoreCase = true) || line.startsWith("keyword:", ignoreCase = true)) {
                continue
            }
            // Убираем inline-комментарии и v2fly-атрибуты (@cn, @ads), а также JSON-обёртки ("domain:...")
            line = line.substringBefore('#').substringBefore(" @").trim()
            line = line.trim('[', ']', '{', '}', ',', '"', '\'', ' ')
            if (line.isEmpty()) continue

            // Clash / Surge формат: DOMAIN-SUFFIX,gemini.google.com
            if (line.contains(',')) {
                val parts = line.split(',')
                if (parts.size >= 2 && parts[0].trim().startsWith("DOMAIN", ignoreCase = true)) {
                    line = parts[1].trim()
                }
            }
            // v2fly / xray префиксы: full: / domain:
            if (line.startsWith("full:", ignoreCase = true)) line = line.substring(5).trim()
            if (line.startsWith("domain:", ignoreCase = true)) line = line.substring(7).trim()
            // AdGuard формат: ||example.com^
            if (line.startsWith("||")) line = line.substring(2).substringBefore('^').trim()
            // DNSmasq / hosts формат: address=/example.com/... или 0.0.0.0 example.com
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
                // Не включаем чрезмерно широкие корневые домены и auth-эндпоинты Google (чтобы не ловить лишние /sorry/ на общих релеях)
                if (norm in setOf(
                        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
                        "youtube.com", "youtu.be",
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
            var pos = 9 // 1 proto + 8 props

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

    /**
     * Извлекает рабочие DoH / UDP:53 / Relay IP стратегии из JSON-профилей (QuickDNS),
     * DNSCrypt (sdns://), списков хостов/hosts, README и пользовательских URL.
     */
    fun parseSmartDnsStrategiesText(
        raw: String,
        sourceTag: String = "Bot",
        maxGeneric: Int = 25
    ): List<StrategyCandidate> {
        val out = LinkedHashMap<String, StrategyCandidate>()
        val existingDohUrls = DnsCatalog.ALL_PROVIDERS.mapNotNull { it.dohUrl.lowercase().ifEmpty { null } }.toHashSet()
        val trimmed = raw.trimStart()

        // 0. JSON формат (например QuickDNS default_profiles.json)
        if (trimmed.startsWith("{") && trimmed.take(2500).contains("\"profiles\"")) {
            try {
                val root = JSONObject(trimmed)
                val profiles = root.optJSONArray("profiles") ?: JSONArray()
                for (i in 0 until profiles.length()) {
                    val p = profiles.optJSONObject(i) ?: continue
                    if (p.optBoolean("is_dhcp", false)) continue
                    val name = p.optString("name").ifBlank { p.optString("id", "SmartDNS") }.trim()
                    val isSmart = p.optBoolean("is_smart_dns", true)
                    val cat = if (isSmart) "Bot-SmartDNS" else "Bot-DNS"
                    val note = p.optString("unblocked_summary")
                        .ifBlank { p.optString("description") }
                        .ifBlank { "Загружено из $sourceTag" }
                        .take(90)

                    val pool = mutableListOf<String>()
                    val arr = p.optJSONArray("ip_pool")
                    if (arr != null) {
                        for (j in 0 until arr.length()) {
                            val ip = arr.optString(j).trim()
                            if (isPublicDnsIpv4(ip) && !pool.contains(ip)) pool.add(ip)
                        }
                    }
                    for (k in listOf("primary_ipv4", "secondary_ipv4")) {
                        val ip = p.optString(k).trim()
                        if (isPublicDnsIpv4(ip) && !pool.contains(ip)) pool.add(ip)
                    }

                    val doh = p.optString("doh_template").trim()
                    if (doh.startsWith("https://", ignoreCase = true)) {
                        val host = try { URI(doh).host?.lowercase() ?: "" } catch (_: Exception) { "" }
                        if (host.isNotEmpty() && host !in skippedHosts && !existingDohUrls.contains(doh.lowercase())) {
                            val id = "bot:doh:$host"
                            out.putIfAbsent(
                                id,
                                StrategyCandidate(
                                    id = id,
                                    name = "🤖 $name (DoH)",
                                    category = cat,
                                    transport = StrategyTransport.DOH,
                                    endpoint = doh,
                                    host = host,
                                    bootstrapIps = pool.take(3),
                                    note = note
                                )
                            )
                        }
                    }
                    pool.take(2).forEachIndexed { idx, ip ->
                        val suf = if (pool.size > 1) " #${idx + 1}" else ""
                        val id = "bot:udp:$ip"
                        out.putIfAbsent(
                            id,
                            StrategyCandidate(
                                id = id,
                                name = "🤖 $name$suf (UDP $ip)",
                                category = cat,
                                transport = StrategyTransport.UDP53,
                                endpoint = ip,
                                note = note
                            )
                        )
                    }
                }
                if (out.isNotEmpty()) return out.values.toList()
            } catch (_: Exception) {
            }
        }

        // 0b. DNSCrypt v3 stamps (sdns://)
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

        // 1. Построчный разбор: https://...|bootstrap, udp://ip, relay://ip, 0.0.0.0 host, bare host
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

            // Hosts-формат (oneoffdallas: "0.0.0.0 dns.host") или голый домен DoH (crypt0rr: "dns.host")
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

        // 2. Автоизвлечение DoH URL и публичных SmartDNS IPv4 из markdown / README (например hb-ai-xbox-dns)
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
        if (sourceTag.contains("xbox", ignoreCase = true) || sourceTag.contains("smartdns", ignoreCase = true)) {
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
        val merged = LinkedHashSet<String>()
        var okCount = 0

        if (!customUrl.isNullOrBlank()) {
            val txt = fetchUrlText(customUrl)
                ?: return DomainBotSyncResult(false, emptySet(), customUrl, 0, "Не удалось скачать список доменов по ссылке")
            val parsed = parseDomainsText(txt)
            if (parsed.isEmpty()) {
                return DomainBotSyncResult(false, emptySet(), customUrl, 0, "По ссылке не найдено валидных доменов")
            }
            return DomainBotSyncResult(true, parsed, "URL (${parsed.size} дом.)", 1)
        }

        for (src in sources) {
            for (u in src.urls) {
                val txt = fetchUrlText(u) ?: continue
                val parsed = parseDomainsText(txt)
                if (parsed.isNotEmpty()) {
                    merged.addAll(parsed)
                    okCount++
                    AppSettings.logI("BOT_SYNC", "Домены [${src.id}]: загружено ${parsed.size}")
                    break
                }
            }
        }

        return if (merged.isNotEmpty()) {
            DomainBotSyncResult(true, merged, "Боты ИИ ($okCount ист. · ${merged.size} дом.)", okCount)
        } else {
            DomainBotSyncResult(false, emptySet(), "", 0, "Не удалось загрузить домены с GitHub (проверьте интернет)")
        }
    }

    fun downloadSmartDnsStrategies(
        sources: List<BotFeedSource> = SMARTDNS_BOT_SOURCES,
        customUrl: String? = null
    ): DnsBotSyncResult {
        val merged = LinkedHashMap<String, StrategyCandidate>()
        var okCount = 0

        if (!customUrl.isNullOrBlank()) {
            val txt = fetchUrlText(customUrl)
                ?: return DnsBotSyncResult(false, emptyList(), customUrl, 0, "Не удалось скачать DNS-стратегии по ссылке")
            val parsed = parseSmartDnsStrategiesText(txt, "URL")
            if (parsed.isEmpty()) {
                return DnsBotSyncResult(false, emptyList(), customUrl, 0, "По ссылке не найдено DoH/UDP/Relay стратегий")
            }
            return DnsBotSyncResult(true, parsed, "URL (${parsed.size} DNS)", 1)
        }

        for (src in sources) {
            for (u in src.urls) {
                val txt = fetchUrlText(u) ?: continue
                val parsed = parseSmartDnsStrategiesText(txt, src.id)
                if (parsed.isNotEmpty()) {
                    for (cand in parsed) merged.putIfAbsent(cand.id, cand)
                    okCount++
                    AppSettings.logI("BOT_SYNC", "SmartDNS [${src.id}]: найдено ${parsed.size} новых DoH")
                    break
                }
            }
        }

        return if (merged.isNotEmpty()) {
            DnsBotSyncResult(true, merged.values.toList(), "Боты DNS ($okCount ист. · +${merged.size} DoH)", okCount)
        } else {
            DnsBotSyncResult(false, emptyList(), "", 0, "Новых SmartDNS-стратегий не найдено или GitHub недоступен")
        }
    }

    fun discoverNewDnsBotSources(): DnsBotSyncResult {
        val merged = LinkedHashMap<String, StrategyCandidate>()
        var reposChecked = 0
        val queries = listOf("smartdns doh list", "public-doh-servers", "xbox-dns smartdns")
        val candidateFiles = listOf("res/default_profiles.json", "default_profiles.json", "dns.list", "list.txt", "doh.txt")

        for (q in queries) {
            try {
                val enc = URLEncoder.encode(q, "UTF-8")
                val apiUrl = "https://api.github.com/search/repositories?q=$enc&sort=updated&per_page=4"
                val jsonTxt = fetchUrlText(apiUrl) ?: continue
                val items = JSONObject(jsonTxt).optJSONArray("items") ?: continue
                for (i in 0 until items.length()) {
                    val item = items.optJSONObject(i) ?: continue
                    val fullName = item.optString("full_name").trim()
                    val branch = item.optString("default_branch").ifBlank { "main" }
                    if (fullName.isEmpty()) continue
                    for (fn in candidateFiles) {
                        val rawUrl = "https://raw.githubusercontent.com/$fullName/$branch/$fn"
                        val txt = fetchUrlText(rawUrl) ?: continue
                        val parsed = parseSmartDnsStrategiesText(txt, fullName.substringAfter('/'), maxGeneric = 15)
                        if (parsed.isNotEmpty()) {
                            reposChecked++
                            for (cand in parsed) merged.putIfAbsent(cand.id, cand)
                            break
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }
        return if (merged.isNotEmpty()) {
            DnsBotSyncResult(true, merged.values.toList(), "GitHub поиск ($reposChecked реп. · +${merged.size} DNS)", reposChecked)
        } else {
            DnsBotSyncResult(false, emptyList(), "", 0, "Новых DNS-репозиториев на GitHub не найдено")
        }
    }

    fun downloadAllFromBots(): FullBotSyncResult {
        val domRes = downloadAiDomains(DOMAIN_BOT_SOURCES, null)
        val dnsRes = downloadSmartDnsStrategies(SMARTDNS_BOT_SOURCES, null)
        val dpiRes = YoutubeVideoProber.downloadStrategiesFromGithub(DpiCatalog.GITHUB_STRATEGY_SOURCES, null)
        return FullBotSyncResult(
            domainsResult = domRes,
            dnsResult = dnsRes,
            dpiStrategies = if (dpiRes.ok) dpiRes.strategies else emptyList(),
            dpiSourceLabel = dpiRes.sourceLabel,
            dpiError = if (dpiRes.ok) "" else dpiRes.error
        )
    }
}
