package ru.muratoptimizer.smartdns.dpi

import android.content.Context
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.plus.PlusBlobAndFlowsealManager

data class DpiSitePack(
    val id: String,
    val title: String,
    val assetFiles: List<String>,
    val extraDomains: List<String> = emptyList()
)

data class DpiSiteResult(
    val host: String,
    val ok: Boolean,
    val pingMs: Int,
    val httpCode: Int,
    val detail: String
)

data class DpiStrategyResult(
    val index: Int,
    val command: String,
    val passedCount: Int,
    val totalCount: Int,
    val avgPingMs: Int,
    val bestPingMs: Int,
    val siteResults: List<DpiSiteResult>,
    val evaluatedAtMs: Long = System.currentTimeMillis(),
    val ytVideoStatus: Int = 0, // 0 = не проверялось, 1 = видео грузится OK, -1 = видео не грузится
    val ytVideoSpeedKbps: Int = 0,
    val ytVideoDetail: String = ""
) {
    fun hasTelegramAccess(): Boolean {
        return siteResults.any {
            it.ok && (it.host.contains("telegram.org") || it.host.contains("t.me") || it.host.contains("telegram.me"))
        }
    }

    fun hasYoutubeAccess(): Boolean {
        return ytVideoStatus == 1 || siteResults.any {
            it.ok && (it.host.contains("youtube.com") || it.host.contains("youtu.be") ||
                it.host.contains("googlevideo.com") || it.host.contains("ytimg.com"))
        }
    }

    fun shortSpinnerLabel(rankNumber: Int = 0): String {
        val rankPrefix = if (rankNumber > 0) "$rankNumber. " else ""
        if (totalCount == 0) {
            val vidTag = when (ytVideoStatus) {
                1 -> if (ytVideoSpeedKbps > 0) "🎬${ytVideoSpeedKbps}КБ/с · " else "🎬OK · "
                -1 -> "✖ВИДЕО · "
                else -> ""
            }
            val cmdShort = if (command.length > 34) command.take(33) + "…" else command
            return "$rankPrefix$vidTag$cmdShort"
        }
        val pct = if (totalCount > 0) (passedCount * 100 / totalCount) else 0
        val icon = when {
            ytVideoStatus == 1 -> "🎬"
            passedCount == 0 -> "✖"
            pct >= 75 -> "★"
            else -> "●"
        }
        val pingStr = if (passedCount > 0 && avgPingMs < 9000) "${avgPingMs} мс" else "—"
        val badges = buildString {
            when (ytVideoStatus) {
                1 -> append(if (ytVideoSpeedKbps > 0) " ${ytVideoSpeedKbps}КБ/с" else " ВИДЕО✓")
                -1 -> append(" ✖ВИДЕО")
                else -> if (hasYoutubeAccess()) append(" YT✓")
            }
            if (hasTelegramAccess()) append(" TG✓")
        }
        val cmdShort = if (command.length > 28) command.take(27) + "…" else command
        return "$rankPrefix$icon $passedCount/$totalCount$badges · $pingStr · $cmdShort"
    }
}

data class DpiScanReport(
    val packId: String,
    val packTitle: String,
    val sni: String,
    val results: List<DpiStrategyResult>,
    val totalStrategies: Int,
    val totalSites: Int,
    val elapsedMs: Int,
    val cancelled: Boolean,
    val timestampMs: Long = System.currentTimeMillis()
)

object DpiCatalog {
    const val DEFAULT_DPI_SNI = "google.com"
    const val DEFAULT_DPI_COMMAND = "-T1.5:16384 -W0.8:2:16384 -d1 -d3:5:3+s -r1+s -a1 -At,r,s,c -o1 -r1+s -a1"

    val SITE_PACKS: List<DpiSitePack> = listOf(
        DpiSitePack(
            id = "all_dpi",
            title = "Все сервисы DPIOff (YouTube + Discord + TG + Соцсети + CF)",
            assetFiles = listOf(
                "proxytest_youtube.sites",
                "proxytest_discord.sites",
                "proxytest_social.sites",
                "proxytest_cloudflare.sites",
                "proxytest_general.sites"
            ),
            extraDomains = listOf("telegram.org", "web.telegram.org", "api.telegram.org")
        ),
        DpiSitePack(
            id = "youtube",
            title = "YouTube + GoogleVideo",
            assetFiles = listOf("proxytest_youtube.sites", "proxytest_googlevideo.sites")
        ),
        DpiSitePack(
            id = "discord",
            title = "Discord",
            assetFiles = listOf("proxytest_discord.sites")
        ),
        DpiSitePack(
            id = "social",
            title = "Соцсети (Instagram, X, Facebook, SoundCloud, LinkedIn)",
            assetFiles = listOf("proxytest_social.sites")
        ),
        DpiSitePack(
            id = "telegram",
            title = "Telegram",
            assetFiles = listOf("proxytest_telegram.sites")
        ),
        DpiSitePack(
            id = "cloudflare_general",
            title = "Cloudflare + Торренты / Speedtest",
            assetFiles = listOf("proxytest_cloudflare.sites", "proxytest_general.sites")
        ),
        DpiSitePack(
            id = "flowseal_google",
            title = "Plus: Flowseal Google / YouTube",
            assetFiles = listOf("proxytest_flowseal_google.sites")
        ),
        DpiSitePack(
            id = "flowseal_general",
            title = "Plus: Flowseal General (РФ)",
            assetFiles = listOf("proxytest_flowseal_general.sites")
        )
    )

    fun sortDpiResults(results: List<DpiStrategyResult>, byPing: Boolean): List<DpiStrategyResult> {
        val hasVideoVerified = results.any { it.ytVideoStatus != 0 }
        return if (byPing) {
            results.sortedWith(
                compareBy<DpiStrategyResult>(
                    { ev ->
                        if (!hasVideoVerified) 0
                        else when (ev.ytVideoStatus) {
                            1 -> 0
                            0 -> 1
                            else -> 2
                        }
                    },
                    { ev -> if (ev.passedCount > 0 || ev.ytVideoStatus == 1) 0 else 1 },
                    { ev -> if (ev.avgPingMs in 1..8999) ev.avgPingMs else 9999 },
                    { ev -> -ev.ytVideoSpeedKbps },
                    { ev -> -ev.passedCount },
                    { ev -> ev.index }
                )
            )
        } else {
            results.sortedWith(
                compareBy<DpiStrategyResult>(
                    { ev ->
                        if (!hasVideoVerified) 0
                        else when (ev.ytVideoStatus) {
                            1 -> 0
                            0 -> 1
                            else -> 2
                        }
                    },
                    { ev -> -ev.passedCount },
                    { ev -> -ev.ytVideoSpeedKbps },
                    { ev -> if (ev.avgPingMs in 1..8999) ev.avgPingMs else 9999 },
                    { ev -> ev.index }
                )
            )
        }
    }

    data class GithubStrategySource(
        val id: String,
        val title: String,
        val urls: List<String>,
        val description: String
    )

    /**
     * Регулярно обновляемые GitHub-источники стратегий ByeDPI / ByeByeDPI (приоритет YouTube / РФ).
     */
    val GITHUB_STRATEGY_SOURCES: List<GithubStrategySource> = listOf(
        GithubStrategySource(
            id = "byebyedpi_official",
            title = "romanvht/ByeByeDPI (официальный каталог)",
            urls = listOf(
                "https://raw.githubusercontent.com/romanvht/ByeByeDPI/master/app/src/main/assets/proxytest_strategies.list"
            ),
            description = "Основной регулярно обновляемый список стратегий ByeByeDPI (YouTube / GoogleVideo / РФ)"
        ),
        GithubStrategySource(
            id = "byebyedpi_xtg",
            title = "EwenLoy/ByeByeDPI-x-tg (свежие РФ/YouTube)",
            urls = listOf(
                "https://raw.githubusercontent.com/EwenLoy/ByeByeDPI-x-tg/main/app/src/main/assets/proxytest_strategies.list",
                "https://raw.githubusercontent.com/EwenLoy/ByeByeDPI-x-tg/master/app/src/main/assets/proxytest_strategies.list"
            ),
            description = "Активно обновляемый форк ByeByeDPI со свежими пресетами под ТСПУ"
        ),
        GithubStrategySource(
            id = "blockchecks_byedpi",
            title = "zhoel-sherk/blockcheckS (подборка ТСПУ)",
            urls = listOf(
                "https://raw.githubusercontent.com/zhoel-sherk/blockcheckS/master/presets/byedpi/proxytest_strategies.list",
                "https://raw.githubusercontent.com/zhoel-sherk/blockcheckS/main/presets/byedpi/proxytest_strategies.list"
            ),
            description = "Проверенные однострочники ByeDPI из проекта blockcheckS для обхода ТСПУ"
        )
    )

    /**
     * Свежие YouTube-приоритетные стратегии ByeDPI 2026 (мульти-фрагментация, fake/OOB, TLS-rec).
     */
    val YOUTUBE_CURATED_EXTRA_STRATEGIES: List<String> = listOf(
        "-s3:5:2+sm -f-200 -Qr -a1 -At,r,s,c -d1 -s4+sm -s8+sm -d10:3:4+sm -a1",
        "-o1 -r-5+se -a1",
        "-o1 -r-5+se -a1 -At,r,s,c -d1 -n {sni} -Qr -f-1 -a1",
        "-d1 -d3+s -s6+s -d9+s -s20+s -d25+s -s30+s -a1",
        "-d1 -d3:5:3+s -r1+s -a1",
        "-o2 -f-30 -At,r,s,c -Mh -r6+s -s2:7:2+sm -s16:6:3+sm -f-250 -a1",
        "-d1 -s1+s -d3+s -s6+s -d9+s -s15+s -d25+s -a1",
        "-s1+s -o1 -r1+s -a1"
    )

    fun normalizeGithubRawUrl(rawInput: String): String {
        val s = rawInput.trim()
        if (s.isEmpty()) return ""
        if (s.startsWith("https://raw.githubusercontent.com/", ignoreCase = true)) return s
        val blobRegex = Regex("""^https?://github\.com/([^/]+)/([^/]+)/blob/(.+)$""", RegexOption.IGNORE_CASE)
        val m = blobRegex.matchEntire(s)
        if (m != null) {
            return "https://raw.githubusercontent.com/${m.groupValues[1]}/${m.groupValues[2]}/${m.groupValues[3]}"
        }
        val rawPathRegex = Regex("""^https?://github\.com/([^/]+)/([^/]+)/raw/(.+)$""", RegexOption.IGNORE_CASE)
        val m2 = rawPathRegex.matchEntire(s)
        if (m2 != null) {
            return "https://raw.githubusercontent.com/${m2.groupValues[1]}/${m2.groupValues[2]}/${m2.groupValues[3]}"
        }
        return s
    }

    /**
     * Парсит стратегии ByeDPI из текстового файла или GitHub (1 стратегия на строку).
     * Отбрасывает комментарии, HTML-страницы и несовместимые строки zapret (--wf-tcp / --dpi-desync).
     */
    fun parseStrategiesText(raw: String): List<String> {
        val out = LinkedHashSet<String>()
        val validFlagRe = Regex("""(?:^|\s)-(?:[dsroOfqtSnMAQKTWVLuaybEgpl]|-?(?:split|disorder|oob|fake|tlsrec|auto|mod-http|hosts|ipset|autottl|tls-pad|drop-quic|disorder-ttl|quic-rand|quic-upgrade|host-cache|udp-pad|udp-ttl|rst))""")
        for (rawLine in raw.lines()) {
            var line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";")) continue
            if (line.startsWith("<") || line.contains("<!DOCTYPE", ignoreCase = true)) continue
            // Убираем маркеры списков / нумерацию / префикс ciadpi
            line = line.replace(Regex("""^(?:\d+[.)]\s*|[-*•]\s+(?=-)|`+)"""), "").trim().trimEnd('`')
            if (line.startsWith("ciadpi ", ignoreCase = true)) line = line.substring(7).trim()
            if (line.startsWith("byedpi ", ignoreCase = true)) line = line.substring(7).trim()
            if (!line.startsWith("-")) continue
            // Пропускаем несовместимые команды от zapret/goodbyedpi
            if (line.contains("--dpi-desync") || line.contains("--wf-tcp") || line.contains("--wf-udp") || line.contains("winws")) continue
            if (line.length < 3 || line.length > 900) continue
            if (!validFlagRe.containsMatchIn(line)) continue
            out.add(line)
        }
        return out.toList()
    }

    /**
     * Сортирует загруженные стратегии с приоритетом на обход YouTube / googlevideo.com в РФ:
     * выше ставятся мульти-этапные стратегии (-At,r,s,c), TLS-record/SNI-split (+s/+sm/+se), OOB (-o) и fake (-f).
     */
    fun prioritizeForYoutube(strategies: List<String>): List<String> {
        fun ytScore(cmd: String): Int {
            var score = 0
            if (cmd.contains("+sm") || cmd.contains("+se") || cmd.contains("+s")) score += 35
            if (cmd.contains("-At,r,s,c") || cmd.contains("-A")) score += 25
            if (cmd.contains("-o1") || cmd.contains("-o2") || cmd.contains("-o")) score += 20
            if (cmd.contains("-r-") || cmd.contains("-r1") || cmd.contains("-r")) score += 18
            if (cmd.contains("-d1") || cmd.contains("-d3") || cmd.contains("-d")) score += 16
            if (cmd.contains("-f-") || cmd.contains("-Qr") || cmd.contains("{sni}")) score += 15
            if (cmd.contains("-s1") || cmd.contains("-s2") || cmd.contains("-s3")) score += 12
            if (cmd.contains("-a1")) score += 8
            if (cmd.contains("-T1.5:16384") || cmd.contains("-W0.8:2:16384")) score += 22
            if (cmd.contains("--drop-quic")) score += 14
            if (cmd.contains("--autottl") || cmd.contains("--tls-pad") || cmd.contains("--disorder-ttl")) score += 15
            return score
        }
        return strategies.distinct().sortedByDescending { ytScore(it) }
    }

    fun loadBuiltinStrategiesRaw(context: Context): List<String> {
        val raw = try {
            context.assets.open("proxytest_strategies.list").bufferedReader().use { it.readText() }
        } catch (_: Exception) {
            DEFAULT_DPI_COMMAND
        }
        return parseStrategiesText(raw).ifEmpty { listOf(DEFAULT_DPI_COMMAND) }
    }

    fun loadAllStrategies(context: Context, sni: String = DEFAULT_DPI_SNI): List<String> {
        val cleanSni = sni.trim().ifEmpty { DEFAULT_DPI_SNI }
        val imported = AppSettings.loadImportedDpiStrategies(context)
        val replaceMode = AppSettings.isImportedDpiReplaceMode(context)
        val out = LinkedHashSet<String>()

        // Импортированные (GitHub / Файл) идут ПЕРВЫМИ (приоритет YouTube)
        for (line in imported) {
            out.add(line.replace("{sni}", cleanSni))
        }
        if (imported.isEmpty() || !replaceMode) {
            for (line in loadBuiltinStrategiesRaw(context)) {
                out.add(line.replace("{sni}", cleanSni))
            }
        }
        if (AppSettings.load(context).plusBlobsEnabled) {
            PlusBlobAndFlowsealManager.ensureBlobsExtracted(context)
            for (line in PlusBlobAndFlowsealManager.PLUS_BLOB_STRATEGIES) {
                out.add(line.replace("{sni}", cleanSni))
            }
        }
        if (out.isEmpty()) {
            out.add(DEFAULT_DPI_COMMAND.replace("{sni}", cleanSni))
        }
        return out.toList()
    }

    fun loadSitesForPack(context: Context, packId: String, maxSites: Int = 18): List<String> {
        val pack = SITE_PACKS.firstOrNull { it.id == packId } ?: SITE_PACKS.first()
        val set = LinkedHashSet<String>()

        if (pack.id == "all_dpi") {
            val balanced = listOf(
                "youtube.com",
                "youtu.be",
                "i.ytimg.com",
                "youtubei.googleapis.com",
                "jnn-pa.googleapis.com",
                "yt4.ggpht.com",
                "redirector.googlevideo.com",
                "rr1---sn-ug5onuxaxjvh-n8v6.googlevideo.com",
                "discord.com",
                "discord.gg",
                "discordapp.com",
                "instagram.com",
                "x.com",
                "facebook.com",
                "soundcloud.com",
                "telegram.org",
                "web.telegram.org",
                "api.telegram.org",
                "cloudflare.com",
                "cloudflare-ech.com",
                "rutracker.org",
                "speedtest.net",
                "medium.com"
            )
            set.addAll(balanced)
            return set.toList()
        }
        if (pack.id == "flowseal_google") {
            val loaded = PlusBlobAndFlowsealManager.loadFlowsealDomains(context, "google", maxSites)
            if (loaded.isNotEmpty()) return loaded
        }
        if (pack.id == "flowseal_general") {
            val loaded = PlusBlobAndFlowsealManager.loadFlowsealDomains(context, "general", maxSites)
            if (loaded.isNotEmpty()) return loaded
        }

        for (file in pack.assetFiles) {
            try {
                context.assets.open(file).bufferedReader().useLines { seq ->
                    for (ln in seq) {
                        val s = ln.trim().lowercase()
                        if (s.isNotEmpty() && !s.startsWith("#") && s.contains(".")) {
                            set.add(s)
                            if (set.size >= maxSites) return@useLines
                        }
                    }
                }
            } catch (_: Exception) {
            }
            if (set.size >= maxSites) break
        }
        for (d in pack.extraDomains) {
            if (set.size >= maxSites) break
            set.add(d)
        }
        // Гарантируем проверку Telegram и YouTube в любом наборе стратегий
        if (set.none { it.contains("telegram.org") || it.contains("t.me") }) {
            set.add("telegram.org")
            set.add("web.telegram.org")
        }
        if (set.none { it.contains("youtube.com") || it.contains("youtu.be") }) {
            set.add("youtube.com")
        }
        return set.toList()
    }

    val TELEGRAM_BYPASS_CIDRS: List<String> = listOf(
        "149.154.160.0/20",
        "91.108.4.0/22",
        "91.108.8.0/22",
        "91.108.12.0/22",
        "91.108.16.0/22",
        "91.108.20.0/22",
        "91.108.56.0/22",
        "95.161.64.0/20",
        "185.76.151.0/24"
    )

    fun buildByeDpiArgv(
        command: String,
        host: String,
        port: Int,
        sni: String = DEFAULT_DPI_SNI,
        skipDesyncIpsetPath: String? = null,
        context: Context? = null,
        hostCacheFilePath: String? = null
    ): Array<String> {
        val cleanSni = sni.trim().ifEmpty { DEFAULT_DPI_SNI }
        var expanded = command.trim().replace("{sni}", cleanSni)
        if (context != null && expanded.contains("{blob:", ignoreCase = true)) {
            expanded = PlusBlobAndFlowsealManager.expandBlobPlaceholders(context, expanded)
        }
        val blacklist = setOf("--help", "--version", "-h", "-v", "-D", "--daemon")
        val tokens = shellSplit(expanded)
            .dropWhile { !it.startsWith("-") }
            .filter { it !in blacklist }

        var hasIp = false
        var hasPort = false
        for (t in tokens) {
            if (t == "-i" || t == "--ip" || t.startsWith("-i") || t.startsWith("--ip=")) hasIp = true
            if (t == "-p" || t == "--port" || t.startsWith("-p") || t.startsWith("--port=")) hasPort = true
        }

        val out = mutableListOf("ciadpi")
        if (!hasIp) {
            out.add("--ip")
            out.add(host)
        }
        if (!hasPort) {
            out.add("--port")
            out.add(port.toString())
        }
        val hcPath = hostCacheFilePath?.trim().orEmpty()
        if (hcPath.isNotEmpty() && tokens.none { it == "--host-cache-file" || it.startsWith("--host-cache-file=") }) {
            out.add("--host-cache-file")
            out.add(hcPath)
        }
        val ipsetPath = skipDesyncIpsetPath?.trim().orEmpty()
        if (ipsetPath.isNotEmpty()) {
            // Группа 0: подсети Telegram идут без desync (фейки -f и OOB -o не портят MTProto-поток на 127.0.0.1:1083)
            out.add("--ipset")
            out.add(ipsetPath)
            out.add("--auto=none")
        }
        out.addAll(tokens)
        return out.toTypedArray()
    }

    fun shellSplit(string: CharSequence): List<String> {
        val tokens = ArrayList<String>()
        var quoteChar = ' '
        var escaping = false
        var quoting = false
        var lastCloseQuoteIndex = Int.MIN_VALUE
        var current = StringBuilder()

        for (i in string.indices) {
            val c = string[i]
            if (escaping) {
                current.append(c)
                escaping = false
            } else if (c == '\\' && quoting) {
                if (i + 1 < string.length && string[i + 1] == quoteChar) {
                    escaping = true
                } else {
                    current.append(c)
                }
            } else if (quoting && c == quoteChar) {
                quoting = false
                lastCloseQuoteIndex = i
            } else if (!quoting && (c == '\'' || c == '"')) {
                quoting = true
                quoteChar = c
            } else if (!quoting && Character.isWhitespace(c)) {
                if (current.isNotEmpty() || lastCloseQuoteIndex == i - 1) {
                    tokens.add(current.toString())
                    current = StringBuilder()
                }
            } else {
                current.append(c)
            }
        }
        if (current.isNotEmpty() || lastCloseQuoteIndex == string.length - 1) {
            tokens.add(current.toString())
        }
        return tokens
    }
}
