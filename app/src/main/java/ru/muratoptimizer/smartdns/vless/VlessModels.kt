package ru.muratoptimizer.smartdns.vless

import org.json.JSONObject
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Приоритет протокола/транспорта для российских мобильных сетей (2026):
 * 1. VLESS + Reality + xtls-rprx-vision — лучший обход мобильных БС и ТСПУ.
 * 2. VLESS + Reality (другие транспорты/flow).
 * 3. VLESS + XHTTP / SplitHTTP — отлично проходит в LTE.
 * 4. VLESS + WS / gRPC / HTTPUpgrade.
 * 5. Trojan / Shadowsocks / VMess.
 * 6. «Голый» VLESS + TLS на порту 443 (tcp/raw) — часто блокируется на рукопожатии в мобильных сетях.
 */
enum class VlessTier(
    val rank: Int,
    val badge: String,
    val scoreBonus: Int,
    val isNakedTls443: Boolean = false
) {
    REALITY_VISION(1, "★ Reality+Vision", 500, false),
    REALITY_OTHER(2, "★ Reality", 380, false),
    XHTTP_LTE(3, "⚡ XHTTP LTE", 340, false),
    WS_GRPC_TLS(4, "WS/gRPC", 180, false),
    TROJAN_OTHER(5, "Trojan/SS", 120, false),
    NAKED_TLS_443(6, "⚠ Голый TLS:443", -220, true);

    companion object {
        fun fromRank(r: Int): VlessTier = values().firstOrNull { it.rank == r } ?: TROJAN_OTHER
    }
}

enum class VlessSortMode(val code: String) {
    BY_COVERAGE("coverage"), // Многоуровневая: Gemini✓ → 24КБ✓ → Охват (5/5..1/5) → Пинг → Рейтинг
    BY_RATING("rating"),     // Многоуровневая: Gemini✓ → 24КБ✓ → Рейтинг → Пинг
    BY_PING("ping");         // Многоуровневая: 24КБ✓ → Пинг → Gemini✓ → Охват

    companion object {
        fun fromCode(c: String?): VlessSortMode = values().firstOrNull { it.code == c } ?: BY_COVERAGE
    }
}

data class VlessSubSource(
    val id: String,
    val name: String,
    val url: String,
    val category: String = "Whitelist",
    val enabled: Boolean = true,
    val isCustom: Boolean = false,
    val operators: Set<String> = emptySet()
) {
    fun matchesOperator(op: MobileOperatorProfile): Boolean {
        if (isCustom || op == MobileOperatorProfile.ALL || op == MobileOperatorProfile.AUTO || operators.isEmpty()) {
            return true
        }
        return op.code in operators
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("url", url)
        put("cat", category)
        put("en", enabled)
        put("cust", isCustom)
        put("ops", operators.joinToString(","))
    }

    companion object {
        fun fromJson(o: JSONObject): VlessSubSource? {
            val id = o.optString("id", "").trim()
            val url = o.optString("url", "").trim()
            if (id.isEmpty() || url.isEmpty()) return null
            val opsRaw = o.optString("ops", "").trim()
            val ops = if (opsRaw.isEmpty()) emptySet() else opsRaw.split(',').map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
            return VlessSubSource(
                id = id,
                name = o.optString("name", id).ifBlank { id },
                url = url,
                category = o.optString("cat", "Whitelist"),
                enabled = o.optBoolean("en", true),
                isCustom = o.optBoolean("cust", false),
                operators = ops
            )
        }
    }
}

data class VlessNode(
    val id: String,
    val rawUri: String,
    val protocol: String,
    val name: String,
    val host: String,
    val port: Int,
    val credential: String,
    val encryption: String = "none",
    val flow: String = "",
    val security: String = "none",
    val network: String = "raw",
    val sni: String = "",
    val fingerprint: String = "",
    val publicKey: String = "",
    val shortId: String = "",
    val spiderX: String = "",
    val alpn: String = "",
    val path: String = "",
    val hostHeader: String = "",
    val mode: String = "",
    val extraJson: String = "",
    val ssMethod: String = "",
    val sourceName: String = "",
    val tier: VlessTier = VlessTier.TROJAN_OTHER,
    val tcpPingMs: Int = 9999,
    val realPingMs: Int = 9999,
    val passedTargets: Int = 0,
    val totalTargets: Int = 0,
    val targetDetails: String = "",
    val score: Int = 0,
    val ok: Boolean = false,
    val lastCheckedMs: Long = 0L,
    val geminiOk: Boolean = false,
    val dataVerified: Boolean = false,
    val exitCountry: String = "",
    val verifiedNet: String = "",
    val pinnedCertSha256: String = ""
) {
    fun effectivePingMs(): Int = if (realPingMs in 1..8999) realPingMs else tcpPingMs

    fun isRealVerified(): Boolean = ok && realPingMs in 1..8999 && passedTargets > 0

    fun isVerifiedForMobile(): Boolean = isRealVerified() && verifiedNet.equals("MOBILE", ignoreCase = true)

    fun isRussianExitCountry(): Boolean = exitCountry.trim().uppercase().let { it == "RU" || it == "BY" }

    fun hasGeminiAccess(): Boolean = geminiOk || targetDetails.contains("Gemini✓")

    fun hasRealData(): Boolean = dataVerified || targetDetails.contains("24КБ✓") || targetDetails.contains("Данные✓")

    fun isCuratedWhitelistSource(): Boolean {
        val low = sourceName.lowercase()
        if (low.contains("white_list_proxy_collection")) return false
        return low.contains("igareck") ||
            low.contains("zieng2") ||
            low.contains("wlunlocker") ||
            low.contains("rjsxrd") ||
            low.contains("hardvpn") ||
            low.contains("white-cidr") ||
            low.contains("cidr рф") ||
            low.contains("list_lite") ||
            low.contains("vless_lite") ||
            low.contains("whitelist_cidr") ||
            low.contains("bypass-all") ||
            low.contains("whitelist-all") ||
            low.contains("бс зеркало") ||
            low.contains("рф зеркало") ||
            low.contains("pulseproxy") ||
            low.contains("aviamasters") ||
            low.contains("aetris") ||
            low.contains("sabkivpn")
    }

    fun isLikelyRussianServer(): Boolean {
        val cc = exitCountry.trim().uppercase()
        if (cc.length == 2) return cc == "RU" || cc == "BY"
        if (isCuratedWhitelistSource() || WhitelistCidrCache.isWhitelistedIp(host)) {
            return false
        }
        val low = name.lowercase()
        val foreignOrRelayMarkers = listOf(
            "🇺🇸", "🇩🇪", "🇳🇱", "🇫🇮", "🇫🇷", "🇬🇧", "🇸🇪", "🇨🇭", "🇵🇱", "🇱🇹",
            "🇱🇻", "🇪🇪", "🇨🇿", "🇦🇹", "🇰🇿", "🇹🇷", "🇸🇬", "🇯🇵", "🇨🇦", "🇧🇷",
            "🇪🇺", "🇺🇦", "🇳🇴", "🇩🇰", "->", "→", "relay", "каскад", "мост",
            "wl", "whitelist", "бс", "bypass", "cidr", "sni"
        )
        if (foreignOrRelayMarkers.any { name.contains(it) || low.contains(it) }) {
            return false
        }
        return name.contains("🇷🇺") ||
            low.contains("russia") ||
            low.contains("moscow") ||
            low.contains("москва") ||
            low.contains("россия") ||
            Regex("""(^|[\s\[\(\-_])ru($|[\s\]\)\-_])""").containsMatchIn(low)
    }

    fun shortSpinnerLabel(rankNumber: Int = 0): String {
        val prefix = if (rankNumber > 0) "#$rankNumber " else ""
        val pMs = effectivePingMs()
        val pStr = if (pMs in 1..8999) "${pMs}мс" else "—"
        val covStr = if (totalTargets > 0) " · $passedTargets/$totalTargets" else ""
        val gemStr = if (hasGeminiAccess()) " · Gem✓" else ""
        val ccStr = if (exitCountry.isNotBlank()) " [${exitCountry.uppercase()}]" else ""
        val sniShort = sni.ifBlank { host }.take(20)
        val cleanName = name.ifBlank { "$host:$port" }.take(22)
        return "$prefix${tier.badge} · $pStr$covStr$gemStr$ccStr · $cleanName ($sniShort)"
    }

    fun detailBlock(): String = buildString {
        val ccTag = if (exitCountry.isNotBlank()) "  [Выход: ${exitCountry.uppercase()}]" else ""
        appendLine("Узел: ${name.ifBlank { "$host:$port" }}$ccTag")
        appendLine("Тип: ${tier.badge}  (${protocol.uppercase()} / $network / $security)")
        appendLine("Адрес: $host:$port" + if (flow.isNotEmpty()) "  ·  flow=$flow" else "")
        if (sni.isNotEmpty()) appendLine("SNI маскировка: $sni" + if (fingerprint.isNotEmpty()) "  ·  fp=$fingerprint" else "")
        if (path.isNotEmpty() || mode.isNotEmpty()) {
            appendLine("Транспорт: path=${path.ifBlank { "/" }}" + if (mode.isNotEmpty()) " · mode=$mode" else "")
        }
        val rPing = if (realPingMs in 1..8999) "${realPingMs} мс" else "—"
        val tPing = if (tcpPingMs in 1..8999) "${tcpPingMs} мс" else "—"
        val flags = buildList {
            if (hasGeminiAccess()) add("Gemini✓")
            if (hasRealData()) add("24КБ✓")
            if (verifiedNet.equals("MOBILE", ignoreCase = true)) {
                add("LTE✓")
            } else if (verifiedNet.equals("WIFI", ignoreCase = true)) {
                add("Wi-Fi")
            }
            if (pinnedCertSha256.isNotEmpty()) add("Pin✓")
        }.joinToString(" · ")
        appendLine("Пинг: реальный $rPing · TCP $tPing · Рейтинг: $score" + if (flags.isNotEmpty()) " · $flags" else "")
        if (targetDetails.isNotEmpty()) {
            appendLine("Тесты ($passedTargets/$totalTargets): $targetDetails")
        }
        if (sourceName.isNotEmpty()) {
            appendLine("Источник: $sourceName")
        }
    }.trim()

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("raw", rawUri)
        put("proto", protocol)
        put("name", name)
        put("host", host)
        put("port", port)
        put("cred", credential)
        put("enc", encryption)
        put("flow", flow)
        put("sec", security)
        put("net", network)
        put("sni", sni)
        put("fp", fingerprint)
        put("pbk", publicKey)
        put("sid", shortId)
        put("spx", spiderX)
        put("alpn", alpn)
        put("path", path)
        put("hh", hostHeader)
        put("mode", mode)
        put("extra", extraJson)
        put("ssm", ssMethod)
        put("src", sourceName)
        put("tier", tier.rank)
        put("tcp", tcpPingMs)
        put("ping", realPingMs)
        put("pass", passedTargets)
        put("tot", totalTargets)
        put("det", targetDetails)
        put("sc", score)
        put("ok", ok)
        put("ts", lastCheckedMs)
        put("gem", geminiOk)
        put("data", dataVerified)
        put("cc", exitCountry)
        put("vnet", verifiedNet)
        put("pcs", pinnedCertSha256)
    }

    companion object {
        fun fromJson(o: JSONObject): VlessNode? {
            val id = o.optString("id", "").trim()
            val host = o.optString("host", "").trim()
            val port = o.optInt("port", 0)
            if (id.isEmpty() || host.isEmpty() || port !in 1..65535) return null
            val det = o.optString("det", "")
            return VlessNode(
                id = id,
                rawUri = o.optString("raw", ""),
                protocol = o.optString("proto", "vless"),
                name = o.optString("name", "$host:$port"),
                host = host,
                port = port,
                credential = o.optString("cred", ""),
                encryption = o.optString("enc", "none"),
                flow = o.optString("flow", ""),
                security = o.optString("sec", "none"),
                network = o.optString("net", "raw"),
                sni = o.optString("sni", ""),
                fingerprint = o.optString("fp", ""),
                publicKey = o.optString("pbk", ""),
                shortId = o.optString("sid", ""),
                spiderX = o.optString("spx", ""),
                alpn = o.optString("alpn", ""),
                path = o.optString("path", ""),
                hostHeader = o.optString("hh", ""),
                mode = o.optString("mode", ""),
                extraJson = o.optString("extra", ""),
                ssMethod = o.optString("ssm", ""),
                sourceName = o.optString("src", ""),
                tier = VlessTier.fromRank(o.optInt("tier", 5)),
                tcpPingMs = o.optInt("tcp", 9999),
                realPingMs = o.optInt("ping", 9999),
                passedTargets = o.optInt("pass", 0),
                totalTargets = o.optInt("tot", 0),
                targetDetails = det,
                score = o.optInt("sc", 0),
                ok = o.optBoolean("ok", false),
                lastCheckedMs = o.optLong("ts", 0L),
                geminiOk = o.optBoolean("gem", det.contains("Gemini✓")),
                dataVerified = o.optBoolean("data", det.contains("24КБ✓")),
                exitCountry = o.optString("cc", "").trim().uppercase(),
                verifiedNet = o.optString("vnet", "").trim().uppercase(),
                pinnedCertSha256 = o.optString("pcs", "").trim().lowercase()
            )
        }
    }
}

data class VlessRuntimeSnapshot(
    val running: Boolean = false,
    val activeNode: VlessNode? = null,
    val activeIndex: Int = -1,
    val reserveCount: Int = 0,
    val lastPingMs: Int = -1,
    val failovers: Int = 0,
    val xrayBinaryPresent: Boolean = true,
    val statusText: String = "Выключен",
    val geminiOk: Boolean = false,
    val dataOk: Boolean = false,
    val exitCountry: String = ""
)

object VlessStateBus {
    @Volatile
    var snapshot: VlessRuntimeSnapshot = VlessRuntimeSnapshot()
        private set

    private val listeners = CopyOnWriteArrayList<(VlessRuntimeSnapshot) -> Unit>()

    fun update(next: VlessRuntimeSnapshot) {
        snapshot = next
        for (l in listeners) {
            try {
                l(next)
            } catch (_: Exception) {
            }
        }
    }

    fun addListener(l: (VlessRuntimeSnapshot) -> Unit) {
        listeners.addIfAbsent(l)
    }

    fun removeListener(l: (VlessRuntimeSnapshot) -> Unit) {
        listeners.remove(l)
    }
}
