package ru.muratoptimizer.smartdns

import android.content.Context
import okhttp3.OkHttpClient
import okhttp3.Request
import ru.muratoptimizer.smartdns.dpi.DpiCatalog
import ru.muratoptimizer.smartdns.dpi.YoutubeVideoProber
import java.net.URI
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
            id = "v2fly_openai",
            title = "v2fly: OpenAI / ChatGPT / LiveKit",
            urls = listOf(
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/openai"
            ),
            description = "Домены ChatGPT, OpenAI API, Sora и голосового режима"
        ),
        BotFeedSource(
            id = "itdog_openai",
            title = "itdoginfo: OpenAI (под РФ)",
            urls = listOf(
                "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/openai.lst"
            ),
            description = "РФ-список доменов OpenAI / ChatGPT"
        ),
        BotFeedSource(
            id = "v2fly_anthropic",
            title = "v2fly: Anthropic / Claude",
            urls = listOf(
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/anthropic"
            ),
            description = "Актуальные домены Claude AI и Anthropic"
        ),
        BotFeedSource(
            id = "itdog_anthropic",
            title = "itdoginfo: Claude (под РФ)",
            urls = listOf(
                "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/anthropic.lst"
            ),
            description = "РФ-список доменов Anthropic / Claude"
        )
    )

    val SMARTDNS_BOT_SOURCES: List<BotFeedSource> = listOf(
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
            id = "quickdns_ru",
            title = "szanko02/QuickDNS (GeoHide / Comss / Malw / Xbox)",
            urls = listOf(
                "https://raw.githubusercontent.com/szanko02/QuickDNS/main/README.md",
                "https://raw.githubusercontent.com/szanko02/QuickDNS/master/README.md"
            ),
            description = "Регулярно обновляемый каталог DoH и SmartDNS для обхода геоблока"
        ),
        BotFeedSource(
            id = "win_doh_switcher",
            title = "hiez1337/win-doh-dns-switcher (DoH каталог)",
            urls = listOf(
                "https://raw.githubusercontent.com/hiez1337/win-doh-dns-switcher/main/README.md",
                "https://raw.githubusercontent.com/hiez1337/win-doh-dns-switcher/master/README.md"
            ),
            description = "Актуальные публичные и антисанкционные DoH-серверы"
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
                .header("User-Agent", "SmartDNS-ByeDPI-Android/2.4")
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
            // Убираем inline-комментарии и v2fly-атрибуты (@cn, @ads)
            line = line.substringBefore('#').substringBefore(" @").trim()
            if (line.isEmpty()) continue

            // Clash / Surge формат: DOMAIN-SUFFIX,gemini.google.com
            if (line.contains(',')) {
                val parts = line.split(',')
                if (parts.size >= 2 && parts[0].trim().startsWith("DOMAIN", ignoreCase = true)) {
                    line = parts[1].trim()
                }
            }
            // v2fly префиксы: full: / domain:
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
                // Не включаем чрезмерно широкие корневые домены Google/Microsoft, чтобы не сломать обычную сеть
                if (norm in setOf("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "youtu.be")) {
                    continue
                }
                out.add(norm)
            }
        }
        return out
    }

    /**
     * Извлекает рабочие DoH / UDP:53 / Relay IP стратегии из README, списков и пользовательских файлов.
     */
    fun parseSmartDnsStrategiesText(raw: String, sourceTag: String = "Bot"): List<StrategyCandidate> {
        val out = LinkedHashMap<String, StrategyCandidate>()
        val existingDohUrls = DnsCatalog.ALL_PROVIDERS.mapNotNull { it.dohUrl.lowercase().ifEmpty { null } }.toHashSet()

        // 1. Построчный разбор явных записей: https://...|bootstrap_ip, udp://ip, relay://ip
        for (rawLine in raw.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue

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
                if (ipv4Regex.matches(ip) && !ip.startsWith("127.") && !ip.startsWith("0.") && !ip.startsWith("192.168.")) {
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
                if (ipv4Regex.matches(ip) && !ip.startsWith("127.") && !ip.startsWith("0.") && !ip.startsWith("192.168.")) {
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
        }

        // 2. Автоизвлечение всех DoH URL из markdown / txt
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
