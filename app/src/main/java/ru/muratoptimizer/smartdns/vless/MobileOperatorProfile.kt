package ru.muratoptimizer.smartdns.vless

import android.content.Context
import android.telephony.TelephonyManager
import java.io.File
import java.util.Locale

/**
 * Профили российских мобильных операторов для обхода белых списков (БС) 2026:
 * Каждый оператор (МТС, МегаФон, Билайн, Т2/Tele2, Yota) имеет разную модель фильтрации
 * (IP+SNI vs SNI, жёсткость белых CIDR-подсетей, отношение к XHTTP/WS/Reality).
 */
enum class MobileOperatorProfile(
    val code: String,
    val title: String,
    val shortHint: String,
    val preferredSnis: Set<String>,
    val preferRussianCidr: Boolean,
    val xhttpBonusDelta: Int,
    val wsBonusDelta: Int,
    val realityVisionBonusDelta: Int
) {
    AUTO(
        code = "auto",
        title = "Авто (по SIM-карте)",
        shortHint = "Автоопределение оператора с SIM (МТС/МегаФон/Билайн/Т2/Yota) и подбор его правил БС",
        preferredSnis = emptySet(),
        preferRussianCidr = true,
        xhttpBonusDelta = 0,
        wsBonusDelta = 0,
        realityVisionBonusDelta = 0
    ),
    MTS(
        code = "mts",
        title = "МТС (250-01)",
        shortHint = "МТС: строгий IP+SNI. Приоритет: Reality+Vision, XHTTP и белые РФ-подсети (VK/Yandex/МТС/Госуслуги).",
        preferredSnis = setOf(
            "mts.ru", "vk.com", "eh.vk.com", "vk-cdn.net", "userapi.com", "mycdn.me",
            "passport.yandex.ru", "ya.ru", "yandex.ru", "yandex.net", "yastatic.net",
            "gosuslugi.ru", "sberbank.ru", "ozon.ru", "wb.ru", "wildberries.ru",
            "max.ru", "dzen.ru", "rutube.ru", "ok.ru", "mail.ru", "sferum.ru", "mos.ru",
            "avito.ru", "x5.ru", "5post-gate.x5.ru"
        ),
        preferRussianCidr = true,
        xhttpBonusDelta = 80,
        wsBonusDelta = -40,
        realityVisionBonusDelta = 120
    ),
    MEGAFON(
        code = "megafon",
        title = "МегаФон (250-02)",
        shortHint = "МегаФон: IP+SNI и DPI. Приоритет: Reality+Vision, XHTTP packet-up, белые CIDR и SNI VK/Яндекс/МегаФон/Ozon.",
        preferredSnis = setOf(
            "megafon.ru", "vk.com", "eh.vk.com", "vk-cdn.net", "userapi.com", "mycdn.me",
            "passport.yandex.ru", "ya.ru", "yandex.ru", "yandex.net", "yastatic.net",
            "mail.ru", "ok.ru", "ozon.ru", "wb.ru", "wildberries.ru", "avito.ru", "x5.ru", "5post-gate.x5.ru",
            "max.ru", "dzen.ru", "gosuslugi.ru", "sberbank.ru", "rutube.ru", "mos.ru", "bakarova-top.ru"
        ),
        preferRussianCidr = true,
        xhttpBonusDelta = 110,
        wsBonusDelta = -20,
        realityVisionBonusDelta = 110
    ),
    BEELINE(
        code = "beeline",
        title = "Билайн (250-99)",
        shortHint = "Билайн: чаще SNI-фильтр. Приоритет: Reality+Vision, XHTTP и WS с .ru/белыми SNI и EU/RU узлами.",
        preferredSnis = setOf(
            "beeline.ru", "passport.yandex.ru", "yandex.ru", "ya.ru", "yandex.net", "yastatic.net",
            "dzen.ru", "vk.com", "eh.vk.com", "vk-cdn.net", "userapi.com", "mycdn.me",
            "gosuslugi.ru", "sberbank.ru", "ozon.ru", "wb.ru", "wildberries.ru", "mail.ru",
            "avito.ru", "x5.ru", "5post-gate.x5.ru", "rutube.ru", "mos.ru", "d.nehtar.ru", "bakarova-top.ru",
            "dl.google.com", "max.ru"
        ),
        preferRussianCidr = false,
        xhttpBonusDelta = 90,
        wsBonusDelta = 60,
        realityVisionBonusDelta = 100
    ),
    TELE2(
        code = "tele2",
        title = "Т2 / Tele2 (250-20)",
        shortHint = "Т2 (Tele2): режет UDP и не-белые IP. Приоритет: Reality+Vision (TCP), XHTTP и РФ CIDR (VK/Яндекс/Т2/РТК).",
        preferredSnis = setOf(
            "t2.ru", "tele2.ru", "rt.ru", "vk.com", "eh.vk.com", "vk-cdn.net", "userapi.com", "mycdn.me",
            "passport.yandex.ru", "yandex.ru", "ya.ru", "yandex.net", "yastatic.net",
            "dzen.ru", "gosuslugi.ru", "sberbank.ru", "max.ru", "rutube.ru", "sferum.ru",
            "ozon.ru", "wb.ru", "wildberries.ru", "mail.ru", "avito.ru", "x5.ru", "5post-gate.x5.ru", "mos.ru"
        ),
        preferRussianCidr = true,
        xhttpBonusDelta = 95,
        wsBonusDelta = -60,
        realityVisionBonusDelta = 150
    ),
    YOTA(
        code = "yota",
        title = "Yota (строгий БС)",
        shortHint = "Yota: самые жёсткие белые списки (строже МегаФона). Макс. приоритет: белые РФ CIDR + Reality+Vision + XHTTP.",
        preferredSnis = setOf(
            "yota.ru", "megafon.ru", "vk.com", "eh.vk.com", "vk-cdn.net", "userapi.com", "mycdn.me",
            "passport.yandex.ru", "yandex.ru", "ya.ru", "yandex.net", "yastatic.net",
            "dzen.ru", "gosuslugi.ru", "sberbank.ru", "max.ru", "ozon.ru", "wb.ru", "wildberries.ru",
            "mail.ru", "avito.ru", "x5.ru", "5post-gate.x5.ru", "rutube.ru", "mos.ru"
        ),
        preferRussianCidr = true,
        xhttpBonusDelta = 120,
        wsBonusDelta = -80,
        realityVisionBonusDelta = 160
    ),
    ALL(
        code = "all",
        title = "Все операторы (Универсальный)",
        shortHint = "Все источники обхода БС и мобильного интернета без привязки к одному оператору.",
        preferredSnis = setOf(
            "dzen.ru", "yandex.ru", "ya.ru", "yandex.net", "yastatic.net", "passport.yandex.ru",
            "vk.com", "eh.vk.com", "vk-cdn.net", "userapi.com", "mycdn.me",
            "gosuslugi.ru", "mail.ru", "avito.ru", "x5.ru", "5post-gate.x5.ru", "sberbank.ru",
            "ozon.ru", "wb.ru", "wildberries.ru", "max.ru", "rutube.ru", "mos.ru"
        ),
        preferRussianCidr = true,
        xhttpBonusDelta = 100,
        wsBonusDelta = 0,
        realityVisionBonusDelta = 130
    );

    companion object {
        fun fromCode(code: String?): MobileOperatorProfile {
            val c = (code ?: "").trim().lowercase(Locale.ROOT)
            return values().firstOrNull { it.code == c } ?: AUTO
        }

        /**
         * Определяет текущего мобильного оператора по SIM / сети без запроса опасных разрешений.
         */
        fun detectSimOperator(context: Context): Pair<MobileOperatorProfile, String> {
            return try {
                val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
                    ?: return ALL to ""
                val netName = (tm.networkOperatorName ?: "").trim()
                val simName = (tm.simOperatorName ?: "").trim()
                val displayName = netName.ifBlank { simName }
                val lowName = "$netName $simName".lowercase(Locale.ROOT)
                val mccMnc = (tm.networkOperator ?: "").trim().ifBlank { (tm.simOperator ?: "").trim() }

                val prof = when {
                    lowName.contains("yota") || lowName.contains("йота") || mccMnc == "25011" -> YOTA
                    lowName.contains("mts") || lowName.contains("мтс") || mccMnc == "25001" -> MTS
                    lowName.contains("megafon") || lowName.contains("мегафон") || mccMnc == "25002" -> MEGAFON
                    lowName.contains("beeline") || lowName.contains("билайн") || lowName.contains("vimpel") || mccMnc == "25099" -> BEELINE
                    lowName.contains("tele2") || lowName.contains("теле2") || lowName == "t2" ||
                        lowName.startsWith("t2 ") || lowName.endsWith(" t2") || lowName.contains("ростелеком") ||
                        lowName.contains("rostelecom") || mccMnc == "25020" -> TELE2
                    else -> ALL
                }
                prof to displayName
            } catch (_: Exception) {
                ALL to ""
            }
        }

        fun resolveEffective(context: Context, selectedCode: String?): MobileOperatorProfile {
            val chosen = fromCode(selectedCode)
            if (chosen != AUTO) return chosen
            return detectSimOperator(context).first
        }

        fun resolveScoringProfile(context: Context, selectedCode: String?): MobileOperatorProfile {
            val chosen = fromCode(selectedCode)
            if (chosen == AUTO || chosen == ALL) {
                val detected = detectSimOperator(context).first
                if (detected != ALL) return detected
            }
            return chosen
        }

        fun matchesOperatorSni(sni: String, profile: MobileOperatorProfile): Boolean {
            val clean = sni.trim().lowercase(Locale.ROOT).trimEnd('.')
            if (clean.isEmpty()) return false
            for (dom in profile.preferredSnis) {
                if (clean == dom || clean.endsWith(".$dom")) return true
            }
            return false
        }
    }
}

/**
 * Локальный кэш актуальных белых CIDR-подсетей РФ (из hxehex/russia-mobile-internet-whitelist/cidrwhitelist.txt)
 * и белых SNI (whitelist.txt) — позволяет мгновенно определять узлы, чьи IP реально находятся в белых списках!
 */
object WhitelistCidrCache {
    const val HXEHEX_CIDR_URL = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/cidrwhitelist.txt"
    const val HXEHEX_SNI_URL = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt"

    @Volatile
    private var cidrs: List<Pair<Long, Long>> = emptyList()
    @Volatile
    private var whiteSnis: Set<String> = emptySet()
    @Volatile
    private var loadedFromDisk: Boolean = false

    fun getCidrCount(): Int = cidrs.size
    fun getSniCount(): Int = whiteSnis.size

    fun clearInMemory() {
        cidrs = emptyList()
        whiteSnis = emptySet()
        loadedFromDisk = false
    }

    fun ensureLoaded(context: Context) {
        if (loadedFromDisk) return
        loadedFromDisk = true
        try {
            val fCidr = File(context.filesDir, "hxehex_cidrwhitelist.txt")
            if (fCidr.isFile) cidrs = parseCidrs(fCidr.readText())
            val fSni = File(context.filesDir, "hxehex_sniwhitelist.txt")
            if (fSni.isFile) whiteSnis = parseSnis(fSni.readText())
        } catch (_: Exception) {
        }
    }

    fun updateFromRaw(context: Context, cidrRaw: String?, sniRaw: String?) {
        try {
            if (!cidrRaw.isNullOrBlank()) {
                val parsed = parseCidrs(cidrRaw)
                if (parsed.isNotEmpty()) {
                    cidrs = parsed
                    File(context.filesDir, "hxehex_cidrwhitelist.txt").writeText(cidrRaw)
                }
            }
            if (!sniRaw.isNullOrBlank()) {
                val parsed = parseSnis(sniRaw)
                if (parsed.isNotEmpty()) {
                    whiteSnis = parsed
                    File(context.filesDir, "hxehex_sniwhitelist.txt").writeText(sniRaw)
                }
            }
            loadedFromDisk = true
        } catch (_: Exception) {
        }
    }

    fun isWhitelistedIp(ip: String): Boolean {
        val list = cidrs
        if (list.isEmpty()) return false
        val v = ipv4ToLong(ip)
        if (v == 0L) return false
        for ((net, mask) in list) {
            if ((v and mask) == net) return true
        }
        return false
    }

    fun isWhitelistedSni(sni: String): Boolean {
        val set = whiteSnis
        if (set.isEmpty()) return false
        val clean = sni.trim().lowercase(Locale.ROOT).trimEnd('.')
        if (clean.isEmpty()) return false
        if (clean in set) return true
        var dot = clean.indexOf('.')
        while (dot > 0 && dot + 1 < clean.length) {
            if (clean.substring(dot + 1) in set) return true
            dot = clean.indexOf('.', dot + 1)
        }
        return false
    }

    private fun parseCidrs(raw: String): List<Pair<Long, Long>> {
        val out = ArrayList<Pair<Long, Long>>()
        for (ln in raw.lineSequence()) {
            val s = ln.substringBefore('#').trim()
            if (s.isEmpty() || !s.contains('.')) continue
            val parts = s.split('/')
            val ip = parts[0].trim()
            val prefix = parts.getOrNull(1)?.trim()?.toIntOrNull() ?: 32
            if (prefix !in 8..32) continue
            val v = ipv4ToLong(ip)
            if (v == 0L) continue
            val mask = (-1L shl (32 - prefix)) and 0xFFFFFFFFL
            out.add((v and mask) to mask)
        }
        return out
    }

    private fun parseSnis(raw: String): Set<String> {
        val out = HashSet<String>()
        for (ln in raw.lineSequence()) {
            val s = ln.substringBefore('#').trim().trimStart('.').lowercase(Locale.ROOT)
            if (s.length >= 4 && s.contains('.') && !s.contains(' ') && !s.contains('/')) {
                out.add(s)
            }
        }
        return out
    }

    private fun ipv4ToLong(ip: String): Long {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return 0L
        val a = parts[0].toLongOrNull() ?: return 0L
        val b = parts[1].toLongOrNull() ?: return 0L
        val c = parts[2].toLongOrNull() ?: return 0L
        val d = parts[3].toLongOrNull() ?: return 0L
        if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return 0L
        return (a shl 24) or (b shl 16) or (c shl 8) or d
    }
}
