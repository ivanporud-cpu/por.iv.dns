package ru.muratoptimizer.smartdns.dpi

import android.content.Context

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
    const val DEFAULT_DPI_COMMAND = "-d1 -d3:5:3+s -r1+s -a1"

    val SITE_PACKS: List<DpiSitePack> = listOf(
        DpiSitePack(
            id = "all_dpi",
            title = "Все DPI-сервисы (YouTube + Discord + TG + Соцсети + CF)",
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

    fun loadAllStrategies(context: Context, sni: String = DEFAULT_DPI_SNI): List<String> {
        val cleanSni = sni.trim().ifEmpty { DEFAULT_DPI_SNI }
        val raw = try {
            context.assets.open("proxytest_strategies.list").bufferedReader().use { it.readText() }
        } catch (_: Exception) {
            DEFAULT_DPI_COMMAND
        }
        val out = LinkedHashSet<String>()
        for (line in raw.lines()) {
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("#")) continue
            out.add(t.replace("{sni}", cleanSni))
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
        skipDesyncIpsetPath: String? = null
    ): Array<String> {
        val cleanSni = sni.trim().ifEmpty { DEFAULT_DPI_SNI }
        val expanded = command.trim().replace("{sni}", cleanSni)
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
