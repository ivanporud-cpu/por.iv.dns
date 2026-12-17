package ru.muratoptimizer.smartdns

enum class StrategyScope(val key: String, val title: String) {
    AI("ai", "Нейросети и Google AI"),
    WEB("web", "Весь интернет (рег. ограничения)")
}

enum class StrategyTransport(val code: String, val label: String) {
    DOH("doh", "DoH"),
    UDP53("udp53", "UDP:53"),
    DIRECT_RELAY("relay", "Relay IP"),
    MULTI_AUTO("combo", "Авто-комбо");

    companion object {
        fun fromCode(raw: String?): StrategyTransport {
            val s = (raw ?: "").trim().lowercase()
            return values().firstOrNull { it.code == s } ?: DOH
        }
    }
}

enum class StrategySortMode {
    BY_PING,
    BY_COVERAGE
}

data class StrategyCandidate(
    val id: String,
    val name: String,
    val category: String,
    val transport: StrategyTransport,
    val endpoint: String,
    val host: String = "",
    val bootstrapIps: List<String> = emptyList(),
    val note: String = ""
)

data class ProbeTarget(
    val host: String,
    val label: String,
    val group: String,
    val browserPath: String? = null,
    val requireSubstituted: Boolean = false
)

data class TargetProbeResult(
    val host: String,
    val label: String,
    val group: String,
    val ok: Boolean,
    val substituted: Boolean,
    val ip: String,
    val dnsMs: Int,
    val tlsMs: Int,
    val httpCode: Int,
    val stage: FailureStage?,
    val detail: String
)

data class StrategyEvalResult(
    val strategy: StrategyCandidate,
    val scope: StrategyScope,
    val passedCount: Int,
    val totalCount: Int,
    val substitutedCount: Int,
    val avgPingMs: Int,
    val bestPingMs: Int,
    val dnsWorking: Boolean,
    val targetResults: List<TargetProbeResult>,
    val rankedHosts: List<RankedHost>,
    val evaluatedAtMs: Long = System.currentTimeMillis()
) {
    fun shortSpinnerLabel(): String {
        val icon = when {
            passedCount == 0 -> "✖"
            passedCount * 100 / maxOf(1, totalCount) >= 75 -> "★"
            else -> "●"
        }
        val pingStr = if (passedCount > 0 && avgPingMs < 9000) "${avgPingMs} мс" else "—"
        return "$icon $passedCount/$totalCount · $pingStr · ${strategy.name}"
    }
}

data class FullStrategyScanReport(
    val scope: StrategyScope,
    val results: List<StrategyEvalResult>,
    val totalStrategiesTested: Int,
    val totalTargets: Int,
    val uniqueIpsProbed: Int,
    val elapsedMs: Int,
    val cancelled: Boolean,
    val timestampMs: Long = System.currentTimeMillis()
)

object DnsCatalog {

    data class ProviderSeed(
        val key: String,
        val displayName: String,
        val category: String,
        val dohUrl: String = "",
        val dohHost: String = "",
        val udpIps: List<String> = emptyList(),
        val bootstrapIps: List<String> = emptyList(),
        val note: String = ""
    )

    val ALL_PROVIDERS: List<ProviderSeed> = listOf(
        ProviderSeed(
            key = "eu.geohide.ru",
            displayName = "GeoHide EU",
            category = "SmartDNS-AI",
            dohUrl = "https://eu.geohide.ru/dns-query",
            dohHost = "eu.geohide.ru",
            udpIps = listOf("37.221.93.128", "45.131.64.204", "217.60.245.219", "217.60.245.233", "45.13.237.213", "5.175.161.3"),
            bootstrapIps = listOf("37.221.93.128", "45.131.64.204", "217.60.245.219"),
            note = "Европейский SmartDNS GeoHide"
        ),
        ProviderSeed(
            key = "dns.geohide.ru",
            displayName = "GeoHide Main",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.geohide.ru/dns-query",
            dohHost = "dns.geohide.ru",
            udpIps = listOf("143.20.64.192", "37.221.93.128", "193.233.112.88", "37.230.192.51", "37.221.93.141", "45.131.64.204"),
            bootstrapIps = listOf("143.20.64.192", "37.221.93.128", "193.233.112.88"),
            note = "Основной мост GeoHide"
        ),
        ProviderSeed(
            key = "ru.geohide.ru",
            displayName = "GeoHide RU Bridge",
            category = "SmartDNS-AI",
            dohUrl = "https://ru.geohide.ru/dns-query",
            dohHost = "ru.geohide.ru",
            note = "Российский мост GeoHide"
        ),
        ProviderSeed(
            key = "us.geohide.ru",
            displayName = "GeoHide US",
            category = "SmartDNS-AI",
            dohUrl = "https://us.geohide.ru/dns-query",
            dohHost = "us.geohide.ru",
            udpIps = listOf("192.255.159.240", "107.175.76.134", "192.255.159.241", "192.3.233.253"),
            bootstrapIps = listOf("192.255.159.240", "107.175.76.134"),
            note = "Американский узел GeoHide"
        ),
        ProviderSeed(
            key = "sync.bezmezhau.com",
            displayName = "Bezmezhau RU Sync",
            category = "SmartDNS-AI",
            dohUrl = "https://sync.bezmezhau.com/dns-query",
            dohHost = "sync.bezmezhau.com",
            udpIps = listOf("178.18.158.197", "185.236.10.189", "31.58.216.201"),
            bootstrapIps = listOf("178.18.158.197", "185.236.10.189"),
            note = "Без межаў (РФ-узел)"
        ),
        ProviderSeed(
            key = "dns.bezmezhau.com",
            displayName = "Bezmezhau Global",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.bezmezhau.com/dns-query",
            dohHost = "dns.bezmezhau.com",
            udpIps = listOf("143.20.64.55", "31.58.216.201", "181.215.40.49"),
            bootstrapIps = listOf("143.20.64.55", "31.58.216.201"),
            note = "Без межаў (основной)"
        ),
        ProviderSeed(
            key = "cf.dns-ai.ru",
            displayName = "DNS-AI (CF)",
            category = "SmartDNS-AI",
            dohUrl = "https://cf.dns-ai.ru/dns-query",
            dohHost = "cf.dns-ai.ru",
            note = "DNS-AI через Cloudflare"
        ),
        ProviderSeed(
            key = "dns-ai.ru",
            displayName = "DNS-AI (Main)",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.dns-ai.ru/dns-query",
            dohHost = "dns.dns-ai.ru",
            udpIps = listOf("45.151.102.219", "194.87.196.13"),
            bootstrapIps = listOf("45.151.102.219", "194.87.196.13"),
            note = "Основной DoH dns-ai.ru"
        ),
        ProviderSeed(
            key = "dns.dagami.ru",
            displayName = "Dagami DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.dagami.ru/dns-query",
            dohHost = "dns.dagami.ru",
            udpIps = listOf("48.102.213.179"),
            note = "Dagami SmartDNS"
        ),
        ProviderSeed(
            key = "luma.dagami.ru",
            displayName = "Dagami Luma",
            category = "SmartDNS-AI",
            dohUrl = "https://luma.dagami.ru/dns-query",
            dohHost = "luma.dagami.ru",
            udpIps = listOf("91.218.247.249"),
            bootstrapIps = listOf("91.218.247.249"),
            note = "Dagami резервный DoH"
        ),
        ProviderSeed(
            key = "doh.dagami.ru",
            displayName = "Dagami DoH",
            category = "SmartDNS-AI",
            dohUrl = "https://doh.dagami.ru/dns-query",
            dohHost = "doh.dagami.ru",
            udpIps = listOf("31.76.52.235"),
            bootstrapIps = listOf("31.76.52.235"),
            note = "Dagami DoH (31.76.52.235)"
        ),
        ProviderSeed(
            key = "pereval.portbuddy.tech",
            displayName = "Перевал PortBuddy",
            category = "SmartDNS-AI",
            dohUrl = "https://pereval.portbuddy.tech/dns-query",
            dohHost = "pereval.portbuddy.tech",
            udpIps = listOf("153.80.200.170"),
            bootstrapIps = listOf("153.80.200.170"),
            note = "Перевал альтернативный DoH"
        ),
        ProviderSeed(
            key = "api.magicinfo.art",
            displayName = "MagicDNS Alt",
            category = "SmartDNS-AI",
            dohUrl = "https://api.magicinfo.art/dns-query",
            dohHost = "api.magicinfo.art",
            udpIps = listOf("109.120.187.249", "217.144.190.216"),
            bootstrapIps = listOf("109.120.187.249", "217.144.190.216"),
            note = "MagicDNS резервный DoH"
        ),
        ProviderSeed(
            key = "dns.magicdns.ru",
            displayName = "MagicDNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.magicdns.ru/dns-query",
            dohHost = "dns.magicdns.ru",
            udpIps = listOf("109.120.187.249", "217.144.190.216"),
            bootstrapIps = listOf("109.120.187.249", "217.144.190.216"),
            note = "MagicDNS (DoH)"
        ),
        ProviderSeed(
            key = "dns.commonnet.work",
            displayName = "Astracat CommonNet",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.commonnet.work/dns-query",
            dohHost = "dns.commonnet.work",
            note = "Astracat DoH (CommonNet)"
        ),
        ProviderSeed(
            key = "dns.yo1nk.app",
            displayName = "XyZ SmartDNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.yo1nk.app/dns-query",
            dohHost = "dns.yo1nk.app",
            udpIps = listOf("109.120.137.190"),
            bootstrapIps = listOf("109.120.137.190"),
            note = "XyZ SmartDNS"
        ),
        ProviderSeed(
            key = "lunemi.ru",
            displayName = "Lunemi DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://lunemi.ru/dns-query",
            dohHost = "lunemi.ru",
            udpIps = listOf("2.26.229.27"),
            bootstrapIps = listOf("2.26.229.27"),
            note = "Lunemi SmartDNS (DoH)"
        ),
        ProviderSeed(
            key = "dns.keyoneday.ru",
            displayName = "KeyOneDay DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.keyoneday.ru/dns-query",
            dohHost = "dns.keyoneday.ru",
            udpIps = listOf("212.67.13.51"),
            bootstrapIps = listOf("212.67.13.51"),
            note = "KeyOneDay SmartDNS"
        ),
        ProviderSeed(
            key = "dns.gonestore.ru",
            displayName = "GoneStore DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.gonestore.ru/dns-query",
            dohHost = "dns.gonestore.ru",
            note = "GoneStore SmartDNS (DoH)"
        ),
        ProviderSeed(
            key = "xbox-dns.ru",
            displayName = "Xbox DNS (2026)",
            category = "SmartDNS-AI",
            dohUrl = "https://xbox-dns.ru/dns-query",
            dohHost = "xbox-dns.ru",
            udpIps = listOf("111.88.96.54", "111.88.96.55", "31.192.108.180"),
            bootstrapIps = listOf("111.88.96.54", "111.88.96.55"),
            note = "Новые адреса Xbox DNS"
        ),
        ProviderSeed(
            key = "dns.malw.link",
            displayName = "Malw.link DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.malw.link/dns-query",
            dohHost = "dns.malw.link",
            udpIps = listOf("179.254.166.171", "164.5.224.81"),
            bootstrapIps = listOf("164.5.224.81", "179.254.166.171", "172.64.33.141"),
            note = "SmartDNS + SNI Proxy"
        ),
        ProviderSeed(
            key = "dns.comss.one",
            displayName = "Comss.one DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.comss.one/dns-query",
            dohHost = "dns.comss.one",
            udpIps = listOf("109.73.193.146", "212.109.195.93", "212.109.221.20", "83.220.169.155"),
            bootstrapIps = listOf("212.109.221.20", "45.8.146.110", "91.107.124.176", "109.73.193.146", "212.109.195.93"),
            note = "Comss.one SmartDNS"
        ),
        ProviderSeed(
            key = "router.comss.one",
            displayName = "Comss Router",
            category = "SmartDNS-AI",
            dohUrl = "https://router.comss.one/dns-query",
            dohHost = "router.comss.one",
            bootstrapIps = listOf("195.133.25.16"),
            note = "Comss.one роутерный DoH"
        ),
        ProviderSeed(
            key = "dns.astracat.ru",
            displayName = "Astracat RU",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.astracat.ru/dns-query",
            dohHost = "dns.astracat.ru",
            udpIps = listOf("135.106.217.200", "185.139.69.24", "87.120.165.90", "108.165.164.224"),
            bootstrapIps = listOf("135.106.217.200", "185.139.69.24"),
            note = "Astracat SmartDNS"
        ),
        ProviderSeed(
            key = "dns.astracat.network",
            displayName = "Astracat Network",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.astracat.network/dns-query",
            dohHost = "dns.astracat.network",
            udpIps = listOf("108.165.164.201"),
            note = "Astracat альтернативный"
        ),
        ProviderSeed(
            key = "dns.zapret.moe",
            displayName = "Zapret DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.zapret.moe/dns-query",
            dohHost = "dns.zapret.moe",
            udpIps = listOf("83.217.211.149"),
            bootstrapIps = listOf("83.217.211.149"),
            note = "Zapret SmartDNS"
        ),
        ProviderSeed(
            key = "dns.mafioznik.xyz",
            displayName = "Mafioznik DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.mafioznik.xyz/dns-query",
            dohHost = "dns.mafioznik.xyz",
            udpIps = listOf("103.27.157.38", "103.27.157.100"),
            bootstrapIps = listOf("103.27.157.38", "103.27.157.100"),
            note = "Mafioznik SmartDNS"
        ),
        ProviderSeed(
            key = "d.webshiftvpn.ru",
            displayName = "WebShift DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.webshiftvpn.ru/dns-query",
            dohHost = "dns.webshiftvpn.ru",
            udpIps = listOf("31.31.207.68"),
            bootstrapIps = listOf("31.31.207.68"),
            note = "WebShift SmartDNS (NL)"
        ),
        ProviderSeed(
            key = "free.pereval.top",
            displayName = "Перевал DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://free.pereval.top/dns-query",
            dohHost = "free.pereval.top",
            udpIps = listOf("153.80.200.170"),
            bootstrapIps = listOf("153.80.200.170"),
            note = "Перевал SmartDNS (DE)"
        ),
        ProviderSeed(
            key = "dns.wlrus.cfd",
            displayName = "WL DNS (WLRus)",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.wlrus.cfd/dns-query",
            dohHost = "dns.wlrus.cfd",
            udpIps = listOf("95.85.240.254", "138.124.254.134"),
            bootstrapIps = listOf("95.85.240.254", "138.124.254.134"),
            note = "WLRus SmartDNS (NL)"
        ),
        ProviderSeed(
            key = "dns.akile.ai",
            displayName = "Akile DNS",
            category = "SmartDNS-AI",
            dohUrl = "https://dns.akile.ai/dns-query",
            dohHost = "dns.akile.ai",
            udpIps = listOf("66.66.66.66", "108.160.138.51"),
            note = "Akile AI SmartDNS"
        ),
        ProviderSeed(
            key = "freedns.controld.com",
            displayName = "Control D (p0)",
            category = "SmartDNS-AI",
            dohUrl = "https://freedns.controld.com/p0",
            dohHost = "freedns.controld.com",
            udpIps = listOf("76.76.2.0", "76.76.10.0"),
            note = "Windscribe Control D"
        ),
        ProviderSeed(
            key = "ys39tfku2v.cloudflare-gateway.com",
            displayName = "CF Gateway SmartDNS (2026)",
            category = "SmartDNS-AI",
            dohUrl = "https://ys39tfku2v.cloudflare-gateway.com/dns-query",
            dohHost = "ys39tfku2v.cloudflare-gateway.com",
            note = "SmartDNS DoH из RussiaFancyLists"
        ),
        ProviderSeed(
            key = "free.shecan.ir",
            displayName = "Shecan DNS",
            category = "AntiSanction",
            dohUrl = "https://free.shecan.ir/dns-query",
            dohHost = "free.shecan.ir",
            udpIps = listOf("178.22.122.100", "185.51.200.2"),
            bootstrapIps = listOf("178.22.122.100", "185.51.200.2"),
            note = "Антисанкционный SmartDNS Shecan"
        ),
        ProviderSeed(
            key = "dns.403.online",
            displayName = "403.online DNS",
            category = "AntiSanction",
            dohUrl = "https://dns.403.online/dns-query",
            dohHost = "dns.403.online",
            note = "Антисанкционный DoH 403.online"
        ),
        ProviderSeed(
            key = "zeus",
            displayName = "Zeus AI DNS",
            category = "AntiSanction",
            udpIps = listOf("37.32.5.60", "37.32.5.61"),
            note = "Антисанкционный AI DNS Zeus"
        ),
        ProviderSeed(
            key = "shelter",
            displayName = "Shelter DNS",
            category = "AntiSanction",
            udpIps = listOf("94.103.125.157", "94.103.125.158"),
            note = "Антисанкционный DNS Shelter"
        ),
        ProviderSeed(
            key = "beshkan",
            displayName = "Beshkan DNS",
            category = "AntiSanction",
            udpIps = listOf("181.41.194.177", "181.41.194.186"),
            note = "Антисанкционный DNS Beshkan"
        ),
        ProviderSeed(
            key = "electro",
            displayName = "Electro DNS",
            category = "AntiSanction",
            udpIps = listOf("78.157.42.100", "78.157.42.101", "78.157.108.21", "78.157.108.22"),
            note = "Антисанкционный DNS Electro"
        ),
        ProviderSeed(
            key = "begzar",
            displayName = "Begzar DNS",
            category = "AntiSanction",
            udpIps = listOf("185.55.226.26", "185.55.225.25"),
            note = "Антисанкционный DNS Begzar"
        ),
        ProviderSeed(
            key = "cloudflare",
            displayName = "Cloudflare DNS",
            category = "Public-DNS",
            dohUrl = "https://cloudflare-dns.com/dns-query",
            dohHost = "cloudflare-dns.com",
            udpIps = listOf("1.1.1.1", "1.0.0.1"),
            bootstrapIps = listOf("1.1.1.1", "1.0.0.1"),
            note = "Cloudflare 1.1.1.1"
        ),
        ProviderSeed(
            key = "google",
            displayName = "Google Public DNS",
            category = "Public-DNS",
            dohUrl = "https://dns.google/dns-query",
            dohHost = "dns.google",
            udpIps = listOf("8.8.8.8", "8.8.4.4"),
            bootstrapIps = listOf("8.8.8.8", "8.8.4.4"),
            note = "Google 8.8.8.8"
        ),
        ProviderSeed(
            key = "quad9",
            displayName = "Quad9 DNS",
            category = "Public-DNS",
            dohUrl = "https://dns.quad9.net/dns-query",
            dohHost = "dns.quad9.net",
            udpIps = listOf("9.9.9.9", "149.112.112.112"),
            bootstrapIps = listOf("9.9.9.9", "149.112.112.112"),
            note = "Quad9 9.9.9.9"
        ),
        ProviderSeed(
            key = "adguard",
            displayName = "AdGuard DNS",
            category = "Public-DNS",
            dohUrl = "https://dns.adguard-dns.com/dns-query",
            dohHost = "dns.adguard-dns.com",
            udpIps = listOf("94.140.14.14", "94.140.15.15"),
            bootstrapIps = listOf("94.140.14.14", "94.140.15.15"),
            note = "AdGuard DNS"
        ),
        ProviderSeed(
            key = "mullvad",
            displayName = "Mullvad DNS",
            category = "Public-DNS",
            dohUrl = "https://dns.mullvad.net/dns-query",
            dohHost = "dns.mullvad.net",
            udpIps = listOf("194.242.2.2"),
            bootstrapIps = listOf("194.242.2.2"),
            note = "Mullvad DoH"
        ),
        ProviderSeed(
            key = "dns.sb",
            displayName = "DNS.SB",
            category = "Public-DNS",
            dohUrl = "https://doh.dns.sb/dns-query",
            dohHost = "doh.dns.sb",
            udpIps = listOf("185.222.222.222", "45.11.45.11"),
            bootstrapIps = listOf("185.222.222.222", "45.11.45.11"),
            note = "DNS.SB Европа"
        ),
        ProviderSeed(
            key = "nextdns",
            displayName = "NextDNS",
            category = "Public-DNS",
            dohUrl = "https://dns.nextdns.io/dns-query",
            dohHost = "dns.nextdns.io",
            udpIps = listOf("45.90.28.0", "45.90.30.0"),
            note = "NextDNS"
        ),
        ProviderSeed(
            key = "opendns",
            displayName = "OpenDNS (Cisco)",
            category = "Public-DNS",
            dohUrl = "https://doh.opendns.com/dns-query",
            dohHost = "doh.opendns.com",
            udpIps = listOf("208.67.222.222", "208.67.220.220"),
            note = "Cisco OpenDNS"
        ),
        ProviderSeed(
            key = "cleanbrowsing",
            displayName = "CleanBrowsing",
            category = "Public-DNS",
            dohUrl = "https://doh.cleanbrowsing.org/doh/security-filter/",
            dohHost = "doh.cleanbrowsing.org",
            udpIps = listOf("185.228.168.9", "185.228.169.9"),
            note = "CleanBrowsing"
        ),
        ProviderSeed(
            key = "comodo",
            displayName = "Comodo DNS",
            category = "Public-DNS",
            udpIps = listOf("8.26.56.26", "8.20.247.20"),
            note = "Comodo UDP"
        )
    )

    val DIRECT_RELAY_SEEDS: List<Pair<String, String>> = listOf(
        "45.131.64.204" to "Relay 45.131.64.204 (GeoHide/AG)",
        "185.236.10.57" to "Relay 185.236.10.57 (Bezmezhau RU)",
        "193.233.112.68" to "Relay 193.233.112.68 (GeoHide #1)",
        "193.233.112.88" to "Relay 193.233.112.88 (GeoHide #2)",
        "193.233.112.67" to "Relay 193.233.112.67 (GeoHide #3)",
        "5.175.161.40" to "Relay 5.175.161.40 (GeoHide EU)",
        "5.175.161.3" to "Relay 5.175.161.3 (GeoHide EU)",
        "45.13.237.213" to "Relay 45.13.237.213 (GeoHide EU)",
        "159.194.200.33" to "Relay 159.194.200.33 (GeoHide)",
        "37.221.93.141" to "Relay 37.221.93.141 (GeoHide)",
        "143.20.64.192" to "Relay 143.20.64.192 (GeoHide)",
        "37.221.93.128" to "Relay 37.221.93.128 (GeoHide)",
        "192.255.159.241" to "Relay 192.255.159.241 (GeoHide US)",
        "192.3.233.253" to "Relay 192.3.233.253 (GeoHide US)",
        "48.102.233.174" to "Relay 48.102.233.174 (Malw.link)",
        "45.91.138.24" to "Relay 45.91.138.24 (Pereval US AI)",
        "91.218.247.249" to "Relay 91.218.247.249 (Dagami Luma)",
        "147.45.157.50" to "Relay 147.45.157.50 (GeoHide Live)"
    )

    val ALL_DOH_BYPASS_HOSTS: Set<String> = ALL_PROVIDERS
        .mapNotNull { it.dohHost.trim().lowercase().ifEmpty { null } }
        .toSet()

    val AI_TARGETS: List<ProbeTarget> = listOf(
        ProbeTarget("gemini.google.com", "Gemini Web", "Google AI", browserPath = "/app", requireSubstituted = true),
        ProbeTarget("generativelanguage.googleapis.com", "Gemini API / Live", "Google AI", browserPath = "/v1beta/models", requireSubstituted = true),
        ProbeTarget("aistudio.google.com", "Google AI Studio", "Google AI", browserPath = "/welcome", requireSubstituted = true),
        ProbeTarget("notebooklm.google.com", "NotebookLM", "Google AI", browserPath = "/", requireSubstituted = true),
        ProbeTarget("alkalicore-pa.clients6.google.com", "Gemini Backend", "Google AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("robinfrontend-pa.googleapis.com", "Gemini Mobile App", "Google AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("geller-pa.googleapis.com", "Gemini Android Profile", "Google AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("speechs3proto2-pa.googleapis.com", "Gemini Android Live/Voice", "Google AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("signaler-pa.googleapis.com", "Gemini Stream", "Google AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("antigravity.google", "Antigravity Web", "Google AI", browserPath = "/", requireSubstituted = true),
        ProbeTarget("cloudcode-pa.googleapis.com", "Antigravity API", "Google AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("antigravity-pa.googleapis.com", "Antigravity PA", "Google AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("daily-cloudcode-pa.googleapis.com", "Antigravity Daily", "Google AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("chatgpt.com", "ChatGPT", "OpenAI", browserPath = "/", requireSubstituted = true),
        ProbeTarget("api.openai.com", "OpenAI API", "OpenAI", browserPath = null, requireSubstituted = true),
        ProbeTarget("claude.ai", "Claude AI", "Anthropic", browserPath = "/", requireSubstituted = true),
        ProbeTarget("perplexity.ai", "Perplexity AI", "AI Search", browserPath = "/", requireSubstituted = false),
        ProbeTarget("grok.com", "Grok (xAI)", "xAI", browserPath = "/", requireSubstituted = true),
        ProbeTarget("copilot.github.com", "GitHub Copilot", "Dev AI", browserPath = null, requireSubstituted = true),
        ProbeTarget("cursor.com", "Cursor AI", "Dev AI", browserPath = "/", requireSubstituted = true),
        ProbeTarget("elevenlabs.io", "ElevenLabs", "Audio AI", browserPath = "/", requireSubstituted = true)
    )

    val AI_CANARY_HOSTS: List<ProbeTarget> = listOf(AI_TARGETS[0], AI_TARGETS[1], AI_TARGETS[8])

    val WEB_GEO_TARGETS: List<ProbeTarget> = listOf(
        ProbeTarget("canva.com", "Canva", "Дизайн и работа", browserPath = "/"),
        ProbeTarget("notion.so", "Notion", "Дизайн и работа", browserPath = "/"),
        ProbeTarget("figma.com", "Figma", "Дизайн и работа", browserPath = "/"),
        ProbeTarget("trello.com", "Trello", "Дизайн и работа", browserPath = "/"),
        ProbeTarget("miro.com", "Miro", "Дизайн и работа", browserPath = "/"),
        ProbeTarget("linkedin.com", "LinkedIn", "Дизайн и работа", browserPath = "/"),
        ProbeTarget("jetbrains.com", "JetBrains", "IT и софт", browserPath = "/"),
        ProbeTarget("intel.com", "Intel", "IT и софт", browserPath = "/"),
        ProbeTarget("nvidia.com", "NVIDIA", "IT и софт", browserPath = "/"),
        ProbeTarget("hub.docker.com", "Docker Hub", "IT и софт", browserPath = "/"),
        ProbeTarget("adobe.com", "Adobe", "IT и софт", browserPath = "/"),
        ProbeTarget("spotify.com", "Spotify", "Медиа и музыка", browserPath = "/"),
        ProbeTarget("soundcloud.com", "SoundCloud", "Медиа и музыка", browserPath = "/"),
        ProbeTarget("netflix.com", "Netflix", "Медиа и музыка", browserPath = "/"),
        ProbeTarget("youtube.com", "YouTube", "Медиа и музыка", browserPath = "/"),
        ProbeTarget("twitch.tv", "Twitch", "Медиа и музыка", browserPath = "/"),
        ProbeTarget("telegram.org", "Telegram", "Общение и соцсети", browserPath = "/"),
        ProbeTarget("web.telegram.org", "Telegram Web", "Общение и соцсети", browserPath = "/"),
        ProbeTarget("discord.com", "Discord", "Общение и соцсети", browserPath = "/"),
        ProbeTarget("x.com", "X (Twitter)", "Общение и соцсети", browserPath = "/"),
        ProbeTarget("instagram.com", "Instagram", "Общение и соцсети", browserPath = "/"),
        ProbeTarget("facebook.com", "Facebook", "Общение и соцсети", browserPath = "/"),
        ProbeTarget("xbox.com", "Xbox Live", "Игры и сервисы", browserPath = "/"),
        ProbeTarget("roblox.com", "Roblox", "Игры и сервисы", browserPath = "/"),
        ProbeTarget("deepl.com", "DeepL", "Игры и сервисы", browserPath = "/"),
        ProbeTarget("coursera.org", "Coursera", "Игры и сервисы", browserPath = "/")
    )

    val WEB_CANARY_HOSTS: List<ProbeTarget> = listOf(WEB_GEO_TARGETS[0], WEB_GEO_TARGETS[11], WEB_GEO_TARGETS[16])

    val PACK_GEO_WEB_DOMAINS: List<String> = listOf(
        "canva.com", "notion.so", "notion.site", "figma.com", "trello.com", "miro.com",
        "linkedin.com", "jetbrains.com", "intel.com", "nvidia.com", "docker.com", "docker.io",
        "adobe.com", "spotify.com", "scdn.co", "soundcloud.com", "netflix.com", "nflxvideo.net",
        "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "twitch.tv",
        "telegram.org", "t.me", "web.telegram.org", "api.telegram.org", "core.telegram.org", "cdn-telegram.org", "telesco.pe",
        "discord.com", "discord.gg", "discordapp.com", "x.com", "twitter.com", "twimg.com",
        "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "tiktok.com",
        "xbox.com", "xboxlive.com", "roblox.com", "rbxcdn.com", "deepl.com", "coursera.org",
        "ebay.com", "upwork.com", "deezer.com", "supercell.com", "epicgames.com"
    )

    fun buildAllStrategies(settings: SettingsSnapshot): List<StrategyCandidate> {
        val list = mutableListOf<StrategyCandidate>()
        val seenIds = HashSet<String>()
        val seenEndpoints = HashSet<String>()

        fun addCandidate(c: StrategyCandidate) {
            val epKey = "${c.transport.code}|${c.endpoint.trim().lowercase()}"
            if (seenIds.contains(c.id) || seenEndpoints.contains(epKey)) return
            seenIds.add(c.id)
            seenEndpoints.add(epKey)
            list.add(c)
        }

        val custom = SmartDnsResolver.parseCustomDoh(settings.customDohUrl)
        if (custom != null) {
            addCandidate(
                StrategyCandidate(
                    id = "doh:custom:${custom.host}",
                    name = "Свой DoH (${custom.host})",
                    category = "Custom",
                    transport = StrategyTransport.DOH,
                    endpoint = custom.url,
                    host = custom.host,
                    bootstrapIps = custom.bootstrapIps,
                    note = "Пользовательский DoH"
                )
            )
        }

        for (p in ALL_PROVIDERS) {
            if (p.dohUrl.isNotEmpty()) {
                addCandidate(
                    StrategyCandidate(
                        id = "doh:${p.key}",
                        name = "${p.displayName} (DoH)",
                        category = p.category,
                        transport = StrategyTransport.DOH,
                        endpoint = p.dohUrl,
                        host = p.dohHost,
                        bootstrapIps = p.bootstrapIps,
                        note = p.note
                    )
                )
            }
        }

        for (botStrat in AppSettings.importedDnsStrategiesCached) {
            if (botStrat.id.isNotBlank() && botStrat.endpoint.isNotBlank() && botStrat.category == "Bot-SmartDNS") {
                addCandidate(botStrat)
            }
        }

        val seenUdp = HashSet<String>()
        for (p in ALL_PROVIDERS) {
            val ips = p.udpIps.take(2)
            for ((idx, ip) in ips.withIndex()) {
                if (!seenUdp.add(ip)) continue
                val suffix = if (ips.size > 1) " #${idx + 1}" else ""
                addCandidate(
                    StrategyCandidate(
                        id = "udp:$ip",
                        name = "${p.displayName}$suffix (UDP $ip)",
                        category = p.category,
                        transport = StrategyTransport.UDP53,
                        endpoint = ip,
                        note = p.note
                    )
                )
            }
        }

        for (botStrat in AppSettings.importedDnsStrategiesCached) {
            if (botStrat.id.isNotBlank() && botStrat.endpoint.isNotBlank()) {
                addCandidate(botStrat)
            }
        }

        for ((ip, label) in DIRECT_RELAY_SEEDS) {
            addCandidate(
                StrategyCandidate(
                    id = "relay:$ip",
                    name = label,
                    category = "DirectRelay",
                    transport = StrategyTransport.DIRECT_RELAY,
                    endpoint = ip,
                    note = "Прямой TLS/SNI релей"
                )
            )
        }
        return list
    }

    fun targetsFor(scope: StrategyScope): List<ProbeTarget> = when (scope) {
        StrategyScope.AI -> AI_TARGETS
        StrategyScope.WEB -> WEB_GEO_TARGETS
    }

    fun canaryTargetsFor(scope: StrategyScope): List<ProbeTarget> = when (scope) {
        StrategyScope.AI -> AI_CANARY_HOSTS
        StrategyScope.WEB -> WEB_CANARY_HOSTS
    }
}
