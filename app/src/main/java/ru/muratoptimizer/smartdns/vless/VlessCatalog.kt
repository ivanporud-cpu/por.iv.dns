package ru.muratoptimizer.smartdns.vless

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import ru.muratoptimizer.smartdns.SmartDnsLocalDnsServer
import java.net.URLDecoder

object VlessCatalog {

    const val LOCAL_VLESS_SOCKS_PORT = 1095
    const val BATCH_TEST_BASE_PORT = 11100

    val DEPRECATED_SOURCE_IDS: Set<String> = setOf(
        "zieng2_hub_mos",
        "zieng2_codeberg",
        "zieng2_gitlab",
        "zieng2_lite",
        "zieng2_gitverse_lite",
        "igareck_white_sni",
        "igareck_wl_cidr_yandex",
        "igareck_wl_mobile_yandex",
        "byewhitelists2",
        "hardvpn_wl_all"
    )

    val DEFAULT_SUB_SOURCES: List<VlessSubSource> = listOf(
        VlessSubSource(
            id = "zieng2_gitverse",
            name = "zieng2/wl — Mirror gitverse.ru (РФ, все операторы)",
            url = "https://gitverse.ru/api/repos/zieng2/wl/raw/branch/master/list_universal.txt",
            category = "Белые списки (РФ зеркало)",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "zieng2_github",
            name = "zieng2/wl — vless_universal (GitHub)",
            url = "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
            category = "Белые списки",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "igareck_wl_cidr_checked",
            name = "igareck — WHITE-CIDR-RU-checked (VK/Яндекс/CDNvideo/Билайн)",
            url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
            category = "CIDR РФ (проверено)",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "igareck_wl_cidr_all",
            name = "igareck — WHITE-CIDR-RU-all (все РФ CIDR)",
            url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
            category = "CIDR РФ",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "igareck_wl_reality_mobile",
            name = "igareck — VLESS Reality White-Lists Mobile РФ",
            url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
            category = "Reality БС Mobile",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "igareck_wl_reality_gitlab",
            name = "igareck — Reality Mobile РФ (GitLab зеркало)",
            url = "https://gitlab.com/igareck/vpn-configs-for-russia/-/raw/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
            category = "Reality БС зеркало",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "igareck_black_mobile",
            name = "igareck — BLACK_VLESS_RUS_mobile",
            url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
            category = "Мобильный обход",
            enabled = true,
            operators = setOf("beeline", "megafon")
        ),
        VlessSubSource(
            id = "rjsxrd_bypass_all",
            name = "whoahaow/rjsxrd — bypass-all (Xray-проверено)",
            url = "https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-all.txt",
            category = "Белые списки (Xray OK)",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "wlunlocker_wl_all",
            name = "wlunlocker — Whitelist ALL (CIDR+SNI)",
            url = "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_all.txt",
            category = "Белые списки",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "wlunlocker_cidr1",
            name = "wlunlocker — Whitelist CIDR 1 RU (МТС/МегаФон/Т2/Yota)",
            url = "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr1_ru.txt",
            category = "CIDR РФ",
            enabled = true,
            operators = setOf("mts", "megafon", "tele2", "yota")
        ),
        VlessSubSource(
            id = "wlunlocker_cidr2",
            name = "wlunlocker — Whitelist CIDR 2 RU (строгий БС Т2/Yota/МТС)",
            url = "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr2_ru.txt",
            category = "CIDR РФ",
            enabled = true,
            operators = setOf("mts", "tele2", "yota")
        ),
        VlessSubSource(
            id = "wlunlocker_cidr3_eu",
            name = "wlunlocker — Whitelist CIDR 3 EU (Билайн/МегаФон)",
            url = "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr3_eu.txt",
            category = "CIDR EU",
            enabled = true,
            operators = setOf("beeline", "megafon", "mts")
        ),
        VlessSubSource(
            id = "wlunlocker_bl_mobile",
            name = "wlunlocker — Blacklist VPN #1 (Билайн/МегаФон/ТСПУ)",
            url = "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/blacklist_vpn1.txt",
            category = "Мобильный обход",
            enabled = true,
            operators = setOf("beeline", "megafon")
        ),
        VlessSubSource(
            id = "subzio_wl_collection",
            name = "Subzio — WHITE_LIST_PROXY_COLLECTION (72ч, без РФ, AI)",
            url = "https://raw.githubusercontent.com/Subzio/subzio/main/WHITE_LIST_PROXY_COLLECTION.txt",
            category = "Белые списки / LTE",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "subzio_xhttp",
            name = "Subzio — XHTTP (оптимизировано для LTE МТС/МегаФон/Т2/Yota)",
            url = "https://raw.githubusercontent.com/Subzio/subzio/main/XHTTP.txt",
            category = "LTE XHTTP",
            enabled = true,
            operators = setOf("mts", "megafon", "tele2", "yota", "beeline")
        ),
        VlessSubSource(
            id = "hardvpn_wl_lte",
            name = "HardVPN — vpn-lte WHITELIST-ALL (VLESS Reality/LTE)",
            url = "https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/main/vpn-lte/WHITELIST-ALL.txt",
            category = "Reality БС / LTE",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "hardvpn_wl_best",
            name = "HardVPN — vpn-lte best_keys (Топ БС/LTE)",
            url = "https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/main/vpn-lte/best_keys.txt",
            category = "Reality БС / LTE",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "pulseproxy_30",
            name = "PulseProxy — 30.txt (БС РФ / GCore XHTTP + pcs)",
            url = "https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/30.txt",
            category = "Белые списки / XHTTP",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "aviamasters_ru",
            name = "aviamastersgh — ru_configs (РФ БС)",
            url = "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/ru_configs.txt",
            category = "Белые списки РФ",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "aetris_wl_lite",
            name = "AetrisVPN — white-list-lite (почасовое БС)",
            url = "https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/main/AetrisVPN.txt",
            category = "Белые списки",
            enabled = true,
            operators = emptySet()
        ),
        VlessSubSource(
            id = "sabkivpn_sub",
            name = "Sabkivpnfree — агрегатор БС РФ (LTE)",
            url = "https://raw.githubusercontent.com/kilib1k/Sabkivpnfree/main/subscription.txt",
            category = "Белые списки / LTE",
            enabled = true,
            operators = emptySet()
        )
    )

    fun sourcesForOperator(allSources: List<VlessSubSource>, operator: MobileOperatorProfile): List<VlessSubSource> {
        val enabled = allSources.filter { it.enabled && it.url.isNotBlank() }
        if (operator == MobileOperatorProfile.ALL || operator == MobileOperatorProfile.AUTO) return enabled
        val matched = enabled.filter { it.matchesOperator(operator) }
        return if (matched.isNotEmpty()) matched else enabled
    }

    fun normalizeSubscriptionUrl(raw: String): String {
        val s = raw.trim()
        if (s.contains("github.com/") && s.contains("/blob/")) {
            return s.replace("https://github.com/", "https://raw.githubusercontent.com/")
                .replace("/blob/", "/")
        }
        return s
    }

    fun parseSubscriptionText(rawText: String, sourceName: String): List<VlessNode> {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return emptyList()

        val decodedText = if (!trimmed.contains("://")) {
            tryDecodeBase64(trimmed) ?: trimmed
        } else {
            trimmed
        }

        val out = LinkedHashMap<String, VlessNode>()
        for (rawLine in decodedText.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
            val node = parseSingleUri(line, sourceName) ?: continue
            out.putIfAbsent(node.id, node)
        }
        return out.values.toList()
    }

    fun parseSingleUri(rawLine: String, sourceName: String = ""): VlessNode? {
        val line = rawLine.trim()
        return when {
            line.startsWith("vless://", ignoreCase = true) -> parseVlessOrTrojan(line, "vless", sourceName)
            line.startsWith("trojan://", ignoreCase = true) -> parseVlessOrTrojan(line, "trojan", sourceName)
            line.startsWith("ss://", ignoreCase = true) -> parseShadowsocks(line, sourceName)
            line.startsWith("vmess://", ignoreCase = true) -> parseVmess(line, sourceName)
            else -> null
        }
    }

    private val VALID_REALITY_PBK = Regex("^[A-Za-z0-9_+/=-]{42,45}$")
    private val VALID_HEX = Regex("^[0-9a-fA-F]+$")
    private val VALID_SHA256_HEX = Regex("^[0-9a-fA-F]{64}$")
    private val VALID_UUID = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    private val VALID_INT_OR_RANGE = Regex("^\\d+(-\\d+)?$")
    private val VALID_RANGE_ONLY = Regex("^\\d+-\\d+$")
    private val ALLOWED_FINGERPRINTS = setOf("chrome", "firefox", "safari", "ios", "edge", "android", "random")
    private val ALLOWED_NETWORKS = setOf("raw", "tcp", "xhttp", "splithttp", "ws", "grpc", "httpupgrade")
    private val ALLOWED_SS_METHODS = setOf(
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-poly1305",
        "chacha20-ietf-poly1305",
        "xchacha20-poly1305",
        "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "none",
        "plain"
    )

    private fun isPlaceholderOrLoopbackHost(host: String): Boolean {
        val h = host.trim().lowercase()
        return h.isEmpty() ||
            h == "0.0.0.0" ||
            h == "127.0.0.1" ||
            h == "localhost" ||
            h == "::" ||
            h == "::1" ||
            h.startsWith("0.") ||
            h.startsWith("127.")
    }

    private fun isValidVlessOrVmessId(cred: String): Boolean {
        val c = cred.trim()
        if (VALID_UUID.matches(c)) return true
        return c.length in 1..30 && c.none { it.isWhitespace() || it.code < 32 }
    }

    private fun isValidSs2022Key(method: String, credential: String): Boolean {
        val reqLen = when (method) {
            "2022-blake3-aes-128-gcm" -> 16
            "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305" -> 32
            else -> return true
        }
        return try {
            val parts = credential.trim().split(':')
            parts.isNotEmpty() && parts.all { p ->
                val decoded = Base64.decode(p.trim(), Base64.DEFAULT)
                decoded.size == reqLen
            }
        } catch (_: Exception) {
            false
        }
    }

    fun normalizeShortId(raw: String): String? {
        val clean = raw.trim()
        if (clean.isEmpty()) return ""
        if (clean.length > 16 || !VALID_HEX.matches(clean)) return null
        val padded = if (clean.length % 2 == 1) "${clean}0" else clean
        return padded.lowercase()
    }

    fun normalizePinnedSha256Csv(raw: String): String {
        if (raw.isBlank()) return ""
        return raw.split(',')
            .map { it.trim().replace(":", "").lowercase() }
            .filter { VALID_SHA256_HEX.matches(it) }
            .distinct()
            .joinToString(",")
    }

    fun isVlessEncryptionValue(enc: String): Boolean {
        val e = enc.trim()
        if (e.isEmpty() || e.equals("none", ignoreCase = true)) return false
        // Xray 25/26 VLESS Encryption: mlkem768x25519plus.<mode>.<rtt>.<key>...
        return e.startsWith("mlkem768x25519plus.", ignoreCase = true) && e.length >= 24 && e.none { it.isWhitespace() }
    }

    fun normalizeFlow(raw: String, network: String, security: String, encryption: String = "none"): String {
        val hasVlessEnc = isVlessEncryptionValue(encryption)
        val allowFlow = ((network == "raw" || network == "tcp") &&
            (security == "reality" || security == "tls" || hasVlessEnc)) ||
            ((network == "xhttp" || network == "splithttp") && hasVlessEnc)
        if (!allowFlow) return ""
        val clean = raw.trim().lowercase()
        return when (clean) {
            "xtls-rprx-vision", "xtls-rprx-vision-udp443" -> clean
            else -> ""
        }
    }

    fun normalizeFingerprint(raw: String): String {
        val clean = raw.trim().lowercase()
        if (clean.isEmpty() || clean == "randomized" || clean == "auto") return "chrome"
        return if (clean in ALLOWED_FINGERPRINTS) clean else "chrome"
    }

    fun isValidForXray26(node: VlessNode): Boolean {
        if (isPlaceholderOrLoopbackHost(node.host) || node.credential.isBlank() || node.port !in 1..65535) return false
        val netLow = node.network.trim().lowercase()
        if (netLow !in ALLOWED_NETWORKS) return false
        when (node.protocol.lowercase()) {
            "vless" -> {
                val enc = node.encryption.trim()
                val hasVlessEnc = isVlessEncryptionValue(enc)
                if (enc.isNotEmpty() && !enc.equals("none", ignoreCase = true) && !hasVlessEnc) return false
                if (node.security == "none" && !hasVlessEnc) return false
                if (!isValidVlessOrVmessId(node.credential)) return false
            }
            "vmess" -> {
                if (!isValidVlessOrVmessId(node.credential)) return false
            }
            "shadowsocks" -> {
                val m = node.ssMethod.trim().lowercase()
                if (m !in ALLOWED_SS_METHODS) return false
                if (m.startsWith("2022-blake3-") && !isValidSs2022Key(m, node.credential)) return false
            }
        }
        if (node.security == "reality") {
            if (!VALID_REALITY_PBK.matches(node.publicKey.trim())) return false
            if (normalizeShortId(node.shortId) == null) return false
        }
        return true
    }

    private fun parseVlessOrTrojan(uri: String, proto: String, sourceName: String): VlessNode? {
        try {
            val body = uri.substringAfter("://")
            val hashIdx = body.indexOf('#')
            val mainAndQuery = if (hashIdx >= 0) body.substring(0, hashIdx) else body
            val rawName = if (hashIdx >= 0) body.substring(hashIdx + 1) else ""
            val name = urlDecodeSafe(rawName).trim()

            val qIdx = mainAndQuery.indexOf('?')
            val authority = if (qIdx >= 0) mainAndQuery.substring(0, qIdx) else mainAndQuery
            val queryStr = if (qIdx >= 0) mainAndQuery.substring(qIdx + 1) else ""

            val atIdx = authority.lastIndexOf('@')
            if (atIdx <= 0) return null
            val cred = urlDecodeSafe(authority.substring(0, atIdx)).trim()
            val hostPort = authority.substring(atIdx + 1).substringBefore('/').trim()
            val (host, port) = splitHostPort(hostPort) ?: return null
            if (cred.isEmpty() || isPlaceholderOrLoopbackHost(host) || port !in 1..65535) return null
            if (proto == "vless" && !isValidVlessOrVmessId(cred)) return null

            val params = parseQueryParams(queryStr)
            val rawNet = (params["type"] ?: params["net"] ?: "raw").lowercase()
            val network = when (rawNet) {
                "tcp", "raw", "" -> "raw"
                "xhttp", "splithttp" -> "xhttp"
                "ws", "websocket" -> "ws"
                "grpc" -> "grpc"
                "httpupgrade" -> "httpupgrade"
                else -> rawNet
            }
            if (network !in ALLOWED_NETWORKS) return null
            val rawSec = (params["security"] ?: if (proto == "trojan") "tls" else "none").lowercase()
            val security = when (rawSec) {
                "reality" -> "reality"
                "tls", "xtls" -> "tls"
                else -> "none"
            }
            val rawEncryption = (params["encryption"] ?: "none").trim().ifEmpty { "none" }
            val hasVlessEnc = proto == "vless" && isVlessEncryptionValue(rawEncryption)
            if (proto == "vless" && security == "none" && !hasVlessEnc) return null
            if (proto == "vless" && !rawEncryption.equals("none", ignoreCase = true) && !hasVlessEnc) return null
            val encryption = if (proto == "vless") {
                if (hasVlessEnc) rawEncryption else "none"
            } else rawEncryption
            val flow = normalizeFlow(params["flow"] ?: "", network, security, encryption)
            val sni = (params["sni"] ?: params["peer"] ?: "").trim()
            val fp = normalizeFingerprint(params["fp"] ?: params["fingerprint"] ?: "")
            val pbk = (params["pbk"] ?: params["publicKey"] ?: "").trim()
            val rawSid = (params["sid"] ?: params["shortId"] ?: "").trim()
            val sid = if (security == "reality") (normalizeShortId(rawSid) ?: return null) else rawSid
            val decodedSpx = urlDecodeMulti(params["spx"] ?: params["spiderX"] ?: "")
            val spx = if (decodedSpx.isBlank() || decodedSpx.contains("%25") || !decodedSpx.startsWith("/")) "/" else decodedSpx
            val alpn = urlDecodeMulti(params["alpn"] ?: "").trim()
            val rawPath = urlDecodeMulti(params["path"] ?: params["serviceName"] ?: "")
            val path = if (rawPath.isNotEmpty() && network in setOf("xhttp", "ws", "httpupgrade") && !rawPath.startsWith("/")) {
                "/$rawPath"
            } else {
                rawPath
            }
            val hostHeader = (params["host"] ?: "").trim()
            val mode = (params["mode"] ?: "").trim()
            val rawExtra = urlDecodeMulti(params["extra"] ?: "").trim()
            val extraJson = if (!rawExtra.equals("null", ignoreCase = true) && rawExtra.startsWith("{") && rawExtra.endsWith("}")) rawExtra else ""
            val pcs = normalizePinnedSha256Csv(params["pcs"] ?: params["pinnedPeerCertSha256"] ?: params["pinSHA256"] ?: "")

            if (security == "reality" && !VALID_REALITY_PBK.matches(pbk)) return null

            val tier = classifyTier(proto, network, security, flow, port)
            val dedupKey = "$proto|$host|$port|$cred|$network|$security|$sni|$path|$pbk|$sid|$flow|$mode|$alpn|$fp"

            return VlessNode(
                id = dedupKey,
                rawUri = uri,
                protocol = proto,
                name = name.ifEmpty { "$host:$port" },
                host = host,
                port = port,
                credential = cred,
                encryption = encryption,
                flow = flow,
                security = security,
                network = network,
                sni = sni.ifEmpty { hostHeader },
                fingerprint = fp,
                publicKey = pbk,
                shortId = sid,
                spiderX = spx,
                alpn = alpn,
                path = path,
                hostHeader = hostHeader,
                mode = mode,
                extraJson = extraJson,
                sourceName = sourceName,
                tier = tier,
                score = tier.scoreBonus,
                pinnedCertSha256 = pcs
            )
        } catch (_: Exception) {
            return null
        }
    }

    private fun parseShadowsocks(uri: String, sourceName: String): VlessNode? {
        try {
            val body = uri.substringAfter("://")
            val hashIdx = body.indexOf('#')
            val main = (if (hashIdx >= 0) body.substring(0, hashIdx) else body).substringBefore('?')
            val name = if (hashIdx >= 0) urlDecodeSafe(body.substring(hashIdx + 1)).trim() else ""

            val method: String
            val password: String
            val host: String
            val port: Int

            if (main.contains('@')) {
                val userInfoRaw = main.substringBefore('@')
                val hostPort = main.substringAfter('@').substringBefore('/')
                val hp = splitHostPort(hostPort) ?: return null
                host = hp.first
                port = hp.second
                val decoded = if (userInfoRaw.contains(':')) urlDecodeSafe(userInfoRaw)
                else (tryDecodeBase64(userInfoRaw) ?: return null)
                val colon = decoded.indexOf(':')
                if (colon <= 0) return null
                method = decoded.substring(0, colon).trim()
                password = decoded.substring(colon + 1)
            } else {
                val decoded = tryDecodeBase64(main) ?: return null
                val at = decoded.lastIndexOf('@')
                if (at <= 0) return null
                val mp = decoded.substring(0, at)
                val hp = splitHostPort(decoded.substring(at + 1)) ?: return null
                val colon = mp.indexOf(':')
                if (colon <= 0) return null
                method = mp.substring(0, colon).trim()
                password = mp.substring(colon + 1)
                host = hp.first
                port = hp.second
            }

            if (method.isEmpty() || password.isEmpty() || isPlaceholderOrLoopbackHost(host) || port !in 1..65535) return null
            val normMethod = method.lowercase()
            if (normMethod !in ALLOWED_SS_METHODS) return null
            if (normMethod.startsWith("2022-blake3-") && !isValidSs2022Key(normMethod, password)) return null
            val key = "ss|$host|$port|$method|$password"
            return VlessNode(
                id = key,
                rawUri = uri,
                protocol = "shadowsocks",
                name = name.ifEmpty { "SS $host:$port" },
                host = host,
                port = port,
                credential = password,
                security = "none",
                network = "raw",
                ssMethod = method,
                sourceName = sourceName,
                tier = VlessTier.TROJAN_OTHER,
                score = VlessTier.TROJAN_OTHER.scoreBonus
            )
        } catch (_: Exception) {
            return null
        }
    }

    private fun parseVmess(uri: String, sourceName: String): VlessNode? {
        try {
            val b64 = uri.substringAfter("://").substringBefore('#').trim()
            val jsonStr = tryDecodeBase64(b64) ?: return null
            val o = JSONObject(jsonStr)
            val host = o.optString("add", "").trim()
            val port = o.optInt("port", o.optString("port", "0").toIntOrNull() ?: 0)
            val uuid = o.optString("id", "").trim()
            if (isPlaceholderOrLoopbackHost(host) || port !in 1..65535 || !isValidVlessOrVmessId(uuid)) return null
            val name = o.optString("ps", "").trim().ifEmpty { "VMess $host:$port" }
            val net = when (o.optString("net", "tcp").lowercase()) {
                "tcp", "" -> "raw"
                "splithttp" -> "xhttp"
                "websocket" -> "ws"
                else -> o.optString("net", "tcp").lowercase()
            }
            if (net !in ALLOWED_NETWORKS) return null
            val sec = o.optString("tls", "").lowercase().let { if (it == "tls") "tls" else "none" }
            val sni = o.optString("sni", o.optString("host", "")).trim()
            val path = o.optString("path", "").trim()
            val hostHdr = o.optString("host", "").trim()
            val fp = o.optString("fp", "").trim()
            val alpn = o.optString("alpn", "").trim()
            val key = "vmess|$host|$port|$uuid|$net|$sec|$sni|$path"
            return VlessNode(
                id = key,
                rawUri = uri,
                protocol = "vmess",
                name = name,
                host = host,
                port = port,
                credential = uuid,
                security = sec,
                network = net,
                sni = sni,
                fingerprint = fp,
                alpn = alpn,
                path = path,
                hostHeader = hostHdr,
                sourceName = sourceName,
                tier = VlessTier.TROJAN_OTHER,
                score = VlessTier.TROJAN_OTHER.scoreBonus
            )
        } catch (_: Exception) {
            return null
        }
    }

    fun classifyTier(proto: String, network: String, security: String, flow: String, port: Int): VlessTier {
        if (proto == "vless") {
            if (security == "reality") {
                return if (flow.contains("xtls-rprx-vision", ignoreCase = true)) {
                    VlessTier.REALITY_VISION
                } else {
                    VlessTier.REALITY_OTHER
                }
            }
            if (network == "xhttp" || network == "splithttp") {
                return VlessTier.XHTTP_LTE
            }
            if (network == "ws" || network == "grpc" || network == "httpupgrade") {
                return VlessTier.WS_GRPC_TLS
            }
            if (security == "tls" && (network == "raw" || network == "tcp") && port == 443) {
                return VlessTier.NAKED_TLS_443
            }
        }
        if (proto == "trojan" && (network == "ws" || network == "grpc" || network == "xhttp")) {
            return VlessTier.WS_GRPC_TLS
        }
        return VlessTier.TROJAN_OTHER
    }

    fun computeScore(
        node: VlessNode,
        preferMobileReality: Boolean,
        operator: MobileOperatorProfile = MobileOperatorProfile.ALL
    ): Int {
        val ping = node.effectivePingMs().coerceIn(10, 5000)
        val pingPoints = if (node.isRealVerified()) {
            ((3500 - ping).coerceAtLeast(0)) / 4
        } else if (node.tcpPingMs in 1..2500) {
            ((2500 - node.tcpPingMs) / 40).coerceIn(1, 60)
        } else {
            0
        }
        val coveragePoints = node.passedTargets * 320
        val geminiBonus = if (node.hasGeminiAccess()) 750 else 0
        val dataBonus = if (node.hasRealData()) 500 else 0
        val ruExitPenalty = if (node.exitCountry.equals("RU", true) || node.exitCountry.equals("BY", true)) -450 else 0
        val baseTier = if (preferMobileReality) node.tier.scoreBonus else (if (node.tier.isNakedTls443) -40 else 100)
        val opTierDelta = when (node.tier) {
            VlessTier.REALITY_VISION -> operator.realityVisionBonusDelta
            VlessTier.XHTTP_LTE -> operator.xhttpBonusDelta
            VlessTier.WS_GRPC_TLS -> operator.wsBonusDelta
            else -> 0
        }
        val effSni = node.sni.ifBlank { node.hostHeader }
        val sniBonus = when {
            MobileOperatorProfile.matchesOperatorSni(effSni, operator) -> 220
            WhitelistCidrCache.isWhitelistedSni(effSni) -> 140
            effSni.endsWith(".ru", ignoreCase = true) -> 70
            else -> 0
        }
        val cidrBonus = if (WhitelistCidrCache.isWhitelistedIp(node.host)) {
            if (operator.preferRussianCidr) 360 else 200
        } else 0
        val curatedBonus = if (node.isCuratedWhitelistSource()) 280 else 0
        val staleGhostPenalty = if (!node.isRealVerified() && node.lastCheckedMs > 0L && node.targetDetails.contains("fallback", ignoreCase = true)) -400 else 0
        val realVerifiedBonus = if (node.isRealVerified()) 600 else 0
        val grpcPenalty = if (node.network == "grpc") -90 else 0
        val emptySidPenalty = if (node.security == "reality" && node.shortId.isEmpty()) -60 else 0
        val xhttpRealityBonus = when {
            (node.network == "xhttp" || node.network == "splithttp") && node.security == "reality" -> 160
            (node.network == "xhttp" || node.network == "splithttp") && node.security == "tls" -> 110
            isVlessEncryptionValue(node.encryption) -> 140
            else -> 0
        }
        return realVerifiedBonus + geminiBonus + dataBonus + ruExitPenalty + coveragePoints +
            baseTier + opTierDelta + sniBonus + cidrBonus + curatedBonus + staleGhostPenalty +
            pingPoints + grpcPenalty + emptySidPenalty + xhttpRealityBonus
    }

    fun sortPool(
        nodes: List<VlessNode>,
        sortMode: VlessSortMode,
        preferMobileReality: Boolean,
        operator: MobileOperatorProfile = MobileOperatorProfile.ALL
    ): List<VlessNode> {
        val rescored = nodes.map { it.copy(score = computeScore(it, preferMobileReality, operator)) }
        return when (sortMode) {
            VlessSortMode.BY_COVERAGE -> rescored.sortedWith(
                compareByDescending<VlessNode> { it.isRealVerified() }
                    .thenByDescending { it.hasGeminiAccess() }
                    .thenByDescending { it.hasRealData() }
                    .thenByDescending { it.passedTargets }
                    .thenBy { it.effectivePingMs() }
                    .thenByDescending { it.score }
            )
            VlessSortMode.BY_RATING -> rescored.sortedWith(
                compareByDescending<VlessNode> { it.isRealVerified() }
                    .thenByDescending { it.hasGeminiAccess() }
                    .thenByDescending { it.hasRealData() }
                    .thenByDescending { it.score }
                    .thenBy { it.effectivePingMs() }
            )
            VlessSortMode.BY_PING -> rescored.sortedWith(
                compareByDescending<VlessNode> { it.isRealVerified() }
                    .thenByDescending { it.hasRealData() }
                    .thenBy { it.effectivePingMs() }
                    .thenByDescending { it.hasGeminiAccess() }
                    .thenByDescending { it.passedTargets }
                    .thenByDescending { it.score }
            )
        }
    }

    fun isIpv4(s: String): Boolean {
        val parts = s.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
    }

    private val RU_WHITELIST_DOMAIN_PATTERNS: List<String> = listOf(
        "regexp:^.+\\.(ru|su|xn--p1ai)$",
        "domain:vk.com",
        "domain:vk.me",
        "domain:userapi.com",
        "domain:vkuser.net",
        "domain:vk-cdn.net",
        "domain:yandex.net",
        "domain:yandex.com",
        "domain:yastatic.net",
        "domain:ok.ru",
        "domain:mail.ru",
        "domain:sberbank.ru",
        "domain:gosuslugi.ru",
        "domain:ozon.ru",
        "domain:wildberries.ru",
        "domain:wb.ru",
        "domain:wbbasket.ru",
        "domain:avito.ru",
        "domain:max.ru",
        "domain:rutube.ru",
        "domain:2gis.ru",
        "domain:mos.ru",
        "domain:mts.ru",
        "domain:megafon.ru",
        "domain:beeline.ru",
        "domain:t2.ru",
        "domain:tele2.ru",
        "domain:yota.ru",
        "domain:dzen.ru",
        "domain:tbank.ru",
        "domain:alfabank.ru",
        "domain:vtb.ru",
        "domain:nalog.gov.ru"
    )

    fun buildSingleRunConfigJson(
        node: VlessNode,
        socksPort: Int = LOCAL_VLESS_SOCKS_PORT,
        bypassRuDirect: Boolean = true,
        systemDnsIps: List<String> = emptyList(),
        localNativeDnsPort: Int = SmartDnsLocalDnsServer.activeBoundPort,
        preResolvedHostIp: String = "",
        backupNodes: List<VlessNode> = emptyList(),
        preResolvedMap: Map<String, String> = emptyMap(),
        enableObservatory: Boolean = false
    ): String {
        val root = JSONObject()
        // warning вместо info: убирает лишний поток stdout от Xray на каждый сокет и экономит CPU/RAM
        root.put("log", JSONObject().put("loglevel", "warning"))

        val cleanDirectDns = systemDnsIps
            .map { it.trim() }
            .filter { isIpv4(it) && !it.startsWith("127.") && it != "10.215.0.2" && it != "10.215.0.3" }
            .distinct()

        val effectiveLocalDnsPort = if (localNativeDnsPort in 1..65535) localNativeDnsPort else 1053
        val dnsServers = JSONArray()

        val allProxyNodes = buildList {
            add(node)
            if (enableObservatory) {
                val seen = HashSet<String>().apply { add(node.id) }
                for (bn in backupNodes) {
                    if (size >= 3) break
                    if (seen.add(bn.id)) add(bn)
                }
            }
        }
        val useHotStandby = enableObservatory && allProxyNodes.size >= 2

        val directDomainsArr = JSONArray()
        for (pn in allProxyNodes) {
            if (!isIpv4(pn.host) && !pn.host.contains(':')) {
                directDomainsArr.put("full:${pn.host}")
            }
        }
        if (bypassRuDirect) {
            for (pat in RU_WHITELIST_DOMAIN_PATTERNS) {
                directDomainsArr.put(pat)
            }
        }
        if (directDomainsArr.length() > 0) {
            dnsServers.put(
                JSONObject().apply {
                    put("address", "127.0.0.1")
                    put("port", effectiveLocalDnsPort)
                    put("domains", directDomainsArr)
                    put("skipFallback", true)
                }
            )
            for (dIp in cleanDirectDns.take(1)) {
                dnsServers.put(
                    JSONObject().apply {
                        put("address", dIp)
                        put("port", 53)
                        put("domains", directDomainsArr)
                        put("skipFallback", true)
                    }
                )
            }
        }

        // Все зарубежные домены — DNS-over-TCP через VLESS-туннель (короткий timeoutMs 3500мс)
        dnsServers.put(
            JSONObject().apply {
                put("address", "tcp://1.1.1.1")
                put("timeoutMs", 3500)
            }
        )
        dnsServers.put(
            JSONObject().apply {
                put("address", "tcp://8.8.8.8")
                put("timeoutMs", 3500)
            }
        )

        // Запасной локальный резолвер (нативный DNS оператора через локальный порт)
        dnsServers.put(
            JSONObject().apply {
                put("address", "127.0.0.1")
                put("port", effectiveLocalDnsPort)
            }
        )

        val dnsObj = JSONObject().apply {
            put("tag", "dns-module")
            put("servers", dnsServers)
            put("queryStrategy", "UseIPv4")
        }
        val hostsObj = JSONObject()
        if (!isIpv4(node.host) && !node.host.contains(':') && isIpv4(preResolvedHostIp)) {
            hostsObj.put(node.host, preResolvedHostIp)
        }
        for ((hName, hIp) in preResolvedMap) {
            if (!isIpv4(hName) && !hName.contains(':') && isIpv4(hIp)) {
                hostsObj.put(hName, hIp)
            }
        }
        if (hostsObj.length() > 0) {
            dnsObj.put("hosts", hostsObj)
        }
        root.put("dns", dnsObj)

        val inbounds = JSONArray()
        inbounds.put(
            JSONObject().apply {
                put("tag", "socks-in")
                put("listen", "127.0.0.1")
                put("port", socksPort)
                put("protocol", "socks")
                put(
                    "settings",
                    JSONObject().apply {
                        put("auth", "noauth")
                        put("udp", true)
                        put("ip", "127.0.0.1")
                    }
                )
                put(
                    "sniffing",
                    JSONObject().apply {
                        put("enabled", true)
                        put("destOverride", JSONArray().put("http").put("tls").put("quic"))
                        put("routeOnly", false)
                    }
                )
            }
        )
        root.put("inbounds", inbounds)

        val outbounds = JSONArray()
        if (useHotStandby) {
            allProxyNodes.forEachIndexed { idx, pn ->
                outbounds.put(buildOutboundJson(pn, "proxy-$idx"))
            }
        } else {
            outbounds.put(buildOutboundJson(node, "proxy"))
        }
        val dnsOutRules = JSONArray()
            .put(JSONObject().put("action", "hijack").put("qType", "1,28"))
            .put(JSONObject().put("action", "return").put("rCode", 5))
        outbounds.put(
            JSONObject().apply {
                put("tag", "dns-out")
                put("protocol", "dns")
                put("settings", JSONObject().put("rules", dnsOutRules))
            }
        )
        outbounds.put(
            JSONObject().apply {
                put("tag", "direct")
                put("protocol", "freedom")
                put("settings", JSONObject())
                put("streamSettings", JSONObject().put("sockopt", JSONObject().put("domainStrategy", "UseIPv4")))
            }
        )
        outbounds.put(
            JSONObject().apply {
                put("tag", "block")
                put("protocol", "blackhole")
                put("settings", JSONObject().put("response", JSONObject().put("type", "none")))
            }
        )
        root.put("outbounds", outbounds)

        val rules = JSONArray()
        // 1. Перехват виртуальных DNS Android TUN (10.215.0.2 / 10.215.0.3:53) в Xray dns-out
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray().put("10.215.0.2/32").put("10.215.0.3/32"))
                put("port", "53")
                put("outboundTag", "dns-out")
            }
        )
        // 2. Блокируем QUIC (UDP:443), чтобы Chrome/YouTube мгновенно переходили на TCP:443
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("network", "udp")
                put("port", "443")
                put("outboundTag", "block")
            }
        )
        // 3. Явный маршрут для внутреннего dns-module к зарубежным TCP DNS через proxy
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("dns-module"))
                put("ip", JSONArray().put("1.1.1.1/32").put("8.8.8.8/32"))
                if (useHotStandby) put("balancerTag", "proxy-balancer") else put("outboundTag", "proxy")
            }
        )
        // 4. Прямой доступ к локальному DNS-мосту и DNS оператора
        val directDnsCidrs = JSONArray().put("127.0.0.1/32")
        for (dIp in (cleanDirectDns + listOf("77.88.8.8", "77.88.8.1")).distinct()) {
            directDnsCidrs.put("$dIp/32")
        }
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("ip", directDnsCidrs)
                put("port", "53,$effectiveLocalDnsPort")
                put("outboundTag", "direct")
            }
        )
        // 5. Локальные подсети напрямую
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put(
                    "ip",
                    JSONArray()
                        .put("127.0.0.0/8")
                        .put("10.0.0.0/8")
                        .put("172.16.0.0/12")
                        .put("192.168.0.0/16")
                )
                put("outboundTag", "direct")
            }
        )
        // 6. Российские и белосписочные домены напрямую
        if (bypassRuDirect) {
            val ruDomainArr = JSONArray()
            for (pat in RU_WHITELIST_DOMAIN_PATTERNS) ruDomainArr.put(pat)
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put("domain", ruDomainArr)
                    put("outboundTag", "direct")
                }
            )
        }
        if (useHotStandby) {
            root.put(
                "observatory",
                JSONObject().apply {
                    put("subjectSelector", JSONArray().put("proxy-"))
                    put("probeURL", "https://www.gstatic.com/generate_204")
                    put("probeInterval", "60s")
                    put("enableConcurrency", true)
                }
            )
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put("network", "tcp,udp")
                    put("balancerTag", "proxy-balancer")
                }
            )
        }
        val routingObj = JSONObject().apply {
            put("domainStrategy", "AsIs")
            put("rules", rules)
            if (useHotStandby) {
                put(
                    "balancers",
                    JSONArray().put(
                        JSONObject().apply {
                            put("tag", "proxy-balancer")
                            put("selector", JSONArray().put("proxy-"))
                            put("strategy", JSONObject().put("type", "leastPing"))
                            put("fallbackTag", "proxy-0")
                        }
                    )
                )
            }
        }
        root.put("routing", routingObj)
        return root.toString()
    }

    fun buildBatchTestConfigJson(
        nodes: List<VlessNode>,
        basePort: Int = BATCH_TEST_BASE_PORT,
        systemDnsIps: List<String> = emptyList(),
        preResolvedHosts: Map<String, String> = emptyMap(),
        localNativeDnsPort: Int = SmartDnsLocalDnsServer.activeBoundPort,
        logLevel: String = "warning"
    ): String {
        val root = JSONObject()
        root.put("log", JSONObject().put("loglevel", logLevel))
        val dnsArr = JSONArray()
        if (localNativeDnsPort in 1..65535) {
            dnsArr.put(JSONObject().put("address", "127.0.0.1").put("port", localNativeDnsPort))
        }
        for (ip in systemDnsIps.filter { isIpv4(it) && !it.startsWith("127.") }.distinct().take(2)) {
            dnsArr.put(ip)
        }
        dnsArr.put("77.88.8.8")
        val dnsObj = JSONObject().apply {
            put("servers", dnsArr)
            put("queryStrategy", "UseIPv4")
        }
        if (preResolvedHosts.isNotEmpty()) {
            val hostsObj = JSONObject()
            for ((hName, hIp) in preResolvedHosts) {
                if (!isIpv4(hName) && !hName.contains(':') && isIpv4(hIp)) {
                    hostsObj.put(hName, hIp)
                }
            }
            if (hostsObj.length() > 0) {
                dnsObj.put("hosts", hostsObj)
            }
        }
        root.put("dns", dnsObj)

        val inbounds = JSONArray()
        val outbounds = JSONArray()
        val rules = JSONArray()

        for (i in nodes.indices) {
            val inTag = "in_$i"
            val outTag = "out_$i"
            inbounds.put(
                JSONObject().apply {
                    put("tag", inTag)
                    put("listen", "127.0.0.1")
                    put("port", basePort + i)
                    put("protocol", "socks")
                    put("settings", JSONObject().put("auth", "noauth").put("udp", false))
                }
            )
            val cand = nodes[i]
            if (isValidForXray26(cand)) {
                outbounds.put(buildOutboundJson(cand, outTag))
            } else {
                outbounds.put(
                    JSONObject().apply {
                        put("tag", outTag)
                        put("protocol", "blackhole")
                        put("settings", JSONObject().put("response", JSONObject().put("type", "none")))
                    }
                )
            }
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put(inTag))
                    put("outboundTag", outTag)
                }
            )
        }

        root.put("inbounds", inbounds)
        root.put("outbounds", outbounds)
        root.put(
            "routing",
            JSONObject().apply {
                put("domainStrategy", "AsIs")
                put("rules", rules)
            }
        )
        return root.toString()
    }

    fun buildOutboundJson(node: VlessNode, tag: String): JSONObject {
        val out = JSONObject()
        out.put("tag", tag)

        when (node.protocol) {
            "vless" -> {
                out.put("protocol", "vless")
                val effEnc = if (isVlessEncryptionValue(node.encryption)) node.encryption.trim() else "none"
                val user = JSONObject().apply {
                    put("id", node.credential)
                    put("encryption", effEnc)
                    val validFlow = normalizeFlow(node.flow, node.network, node.security, effEnc)
                    if (validFlow.isNotEmpty()) {
                        put("flow", validFlow)
                    }
                }
                val vnext = JSONObject().apply {
                    put("address", node.host)
                    put("port", node.port)
                    put("users", JSONArray().put(user))
                }
                out.put("settings", JSONObject().put("vnext", JSONArray().put(vnext)))
                out.put("streamSettings", buildStreamSettings(node))
            }
            "trojan" -> {
                out.put("protocol", "trojan")
                val srv = JSONObject().apply {
                    put("address", node.host)
                    put("port", node.port)
                    put("password", node.credential)
                }
                out.put("settings", JSONObject().put("servers", JSONArray().put(srv)))
                out.put("streamSettings", buildStreamSettings(node))
            }
            "shadowsocks" -> {
                out.put("protocol", "shadowsocks")
                val srv = JSONObject().apply {
                    put("address", node.host)
                    put("port", node.port)
                    put("method", node.ssMethod.ifBlank { "aes-256-gcm" })
                    put("password", node.credential)
                }
                out.put("settings", JSONObject().put("servers", JSONArray().put(srv)))
            }
            "vmess" -> {
                out.put("protocol", "vmess")
                val user = JSONObject().apply {
                    put("id", node.credential)
                    put("security", "auto")
                }
                val vnext = JSONObject().apply {
                    put("address", node.host)
                    put("port", node.port)
                    put("users", JSONArray().put(user))
                }
                out.put("settings", JSONObject().put("vnext", JSONArray().put(vnext)))
                out.put("streamSettings", buildStreamSettings(node))
            }
            else -> out.put("protocol", "freedom")
        }
        return out
    }

    private fun buildStreamSettings(node: VlessNode): JSONObject {
        val ss = JSONObject()
        val net = when (node.network) {
            "tcp", "" -> "raw"
            "splithttp" -> "xhttp"
            else -> node.network
        }
        ss.put("network", net)
        ss.put("security", node.security.ifBlank { "none" })

        val effectiveSni = node.sni.ifBlank { node.hostHeader.ifBlank { node.host } }
        val effectiveFp = normalizeFingerprint(node.fingerprint)

        val rawQueryParams = extractRawUriParams(node.rawUri)

        if (node.security == "reality") {
            val decodedSpx = urlDecodeMulti(node.spiderX)
            val safeSpx = if (decodedSpx.isBlank() || decodedSpx.contains("%25") || !decodedSpx.startsWith("/")) "/" else decodedSpx
            val pqv = (rawQueryParams["pqv"] ?: rawQueryParams["mldsa65Verify"] ?: "").trim()
            ss.put(
                "realitySettings",
                JSONObject().apply {
                    put("serverName", effectiveSni)
                    put("fingerprint", effectiveFp)
                    put("publicKey", node.publicKey.trim())
                    put("shortId", normalizeShortId(node.shortId) ?: "")
                    put("spiderX", safeSpx)
                    if (pqv.isNotEmpty()) put("mldsa65Verify", pqv)
                }
            )
        } else if (node.security == "tls") {
            // В Xray-core 26.2.6+ флаг allowInsecure жёстко удалён (с 2026-06-01 вызывает фатальную ошибку загрузки конфига).
            // Вместо него используем поддерживаемые Xray 26 поля pinnedPeerCertSha256 (pcs) и verifyPeerCertByName (vcn).
            val pcs = normalizePinnedSha256Csv(
                (rawQueryParams["pcs"] ?: rawQueryParams["pinnedPeerCertSha256"] ?: rawQueryParams["pinSHA256"] ?: "")
                    .ifBlank { node.pinnedCertSha256 }
            )
            val vcn = (rawQueryParams["vcn"] ?: rawQueryParams["verifyPeerCertByName"] ?: "").trim()
            val tls = JSONObject().apply {
                put("serverName", effectiveSni)
                put("fingerprint", effectiveFp)
                if (pcs.isNotEmpty()) put("pinnedPeerCertSha256", pcs)
                if (vcn.isNotEmpty()) put("verifyPeerCertByName", vcn)
            }
            if (node.alpn.isNotEmpty()) {
                val arr = JSONArray()
                for (a in node.alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }) {
                    arr.put(a)
                }
                if (arr.length() > 0) tls.put("alpn", arr)
            }
            ss.put("tlsSettings", tls)
        }

        when (net) {
            "xhttp" -> {
                val safePath = urlDecodeMulti(node.path).ifBlank { "/" }.let { if (it.startsWith("/")) it else "/$it" }
                val xh = JSONObject().apply {
                    if (node.hostHeader.isNotEmpty()) put("host", node.hostHeader)
                    put("path", safePath)
                    val cleanMode = node.mode.trim().lowercase()
                    put(
                        "mode",
                        when (cleanMode) {
                            "auto", "packet-up", "stream-up", "stream-one" -> cleanMode
                            else -> "auto"
                        }
                    )
                }
                val extraObj = sanitizeXhttpExtra(node.extraJson) ?: JSONObject()
                if (!extraObj.has("xmux")) {
                    extraObj.put(
                        "xmux",
                        JSONObject().apply {
                            put("maxConcurrency", "16-32")
                            put("cMaxReuseTimes", "64-128")
                        }
                    )
                }
                xh.put("extra", extraObj)
                ss.put("xhttpSettings", xh)
            }
            "ws" -> {
                val ws = JSONObject().apply {
                    put("path", node.path.ifBlank { "/" })
                    val h = node.hostHeader.ifBlank { node.sni }
                    if (h.isNotEmpty()) put("host", h)
                }
                ss.put("wsSettings", ws)
            }
            "grpc" -> {
                val grpc = JSONObject().apply {
                    put("serviceName", node.path.trimStart('/'))
                    if (node.mode.equals("multi", ignoreCase = true)) {
                        put("multiMode", true)
                    }
                }
                ss.put("grpcSettings", grpc)
            }
            "httpupgrade" -> {
                val hu = JSONObject().apply {
                    put("path", node.path.ifBlank { "/" })
                    val h = node.hostHeader.ifBlank { node.sni }
                    if (h.isNotEmpty()) put("host", h)
                }
                ss.put("httpupgradeSettings", hu)
            }
        }
        return ss
    }

    private fun extractRawUriParams(rawUri: String): Map<String, String> {
        val u = rawUri.trim()
        val qIdx = u.indexOf('?')
        if (qIdx < 0) return emptyMap()
        val hashIdx = u.indexOf('#', qIdx + 1)
        val q = if (hashIdx > qIdx) u.substring(qIdx + 1, hashIdx) else u.substring(qIdx + 1)
        return parseQueryParams(q)
    }

    private fun parseQueryParams(query: String): Map<String, String> {
        if (query.isEmpty()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val k = if (eq >= 0) urlDecodeSafe(pair.substring(0, eq)).trim() else urlDecodeSafe(pair).trim()
            val v = if (eq >= 0) urlDecodeSafe(pair.substring(eq + 1)).trim() else ""
            if (k.isNotEmpty()) map[k] = v
        }
        return map
    }

    private fun splitHostPort(hp: String): Pair<String, Int>? {
        val s = hp.trim()
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            if (end <= 1) return null
            val host = s.substring(1, end)
            val port = s.substring(end + 1).removePrefix(":").toIntOrNull() ?: return null
            return host to port
        }
        val colon = s.lastIndexOf(':')
        if (colon <= 0) return null
        val host = s.substring(0, colon).trim()
        val port = s.substring(colon + 1).trim().toIntOrNull() ?: return null
        return host to port
    }

    private fun parsePositiveLongOrRange(raw: Any?): Any? {
        return when (raw) {
            is Number -> {
                val v = raw.toLong()
                if (v > 0L) v else null
            }
            is String -> {
                val s = raw.trim()
                when {
                    VALID_RANGE_ONLY.matches(s) -> s
                    s.matches(Regex("^\\d+$")) -> s.toLongOrNull()?.takeIf { it > 0L }
                    else -> null
                }
            }
            else -> null
        }
    }

    private fun parsePositiveLongOnly(raw: Any?): Long? {
        return when (raw) {
            is Number -> raw.toLong().takeIf { it > 0L }
            is String -> raw.trim().toLongOrNull()?.takeIf { it > 0L }
            else -> null
        }
    }

    private fun sanitizeXhttpExtra(raw: String): JSONObject? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.equals("null", ignoreCase = true) || !trimmed.startsWith("{")) return null
        val src = try {
            JSONObject(trimmed)
        } catch (_: Exception) {
            return null
        }
        val clean = JSONObject()

        val pad = src.opt("xPaddingBytes")
        if (pad is Number && pad.toLong() > 0L) {
            clean.put("xPaddingBytes", pad.toLong())
        } else if (pad is String) {
            val s = pad.trim()
            if (VALID_INT_OR_RANGE.matches(s) && s != "0") clean.put("xPaddingBytes", s)
        }

        val noGrpc = src.opt("noGRPCHeader")
        if (noGrpc is Boolean) clean.put("noGRPCHeader", noGrpc)

        val noSse = src.opt("noSSEHeader")
        if (noSse is Boolean) clean.put("noSSEHeader", noSse)

        parsePositiveLongOrRange(src.opt("scMaxEachPostBytes"))?.let { clean.put("scMaxEachPostBytes", it) }
        parsePositiveLongOrRange(src.opt("scMinPostsIntervalMs"))?.let { clean.put("scMinPostsIntervalMs", it) }
        parsePositiveLongOnly(src.opt("scMaxBufferedPosts"))?.toInt()?.takeIf { it > 0 }?.let {
            clean.put("scMaxBufferedPosts", it)
        }

        parsePositiveLongOrRange(src.opt("scStreamUpServerSecs"))?.let { clean.put("scStreamUpServerSecs", it) }

        val headersSrc = src.optJSONObject("headers")
        if (headersSrc != null && headersSrc.length() > 0) {
            val hClean = JSONObject()
            val it = headersSrc.keys()
            while (it.hasNext()) {
                val hk = it.next()
                val hv = headersSrc.optString(hk, "").trim()
                if (hk.isNotBlank() && hv.isNotEmpty()) hClean.put(hk, hv)
            }
            if (hClean.length() > 0) clean.put("headers", hClean)
        }

        val xmuxSrc = src.optJSONObject("xmux")
        if (xmuxSrc != null) {
            val xmuxOut = JSONObject()
            for (k in listOf("maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs")) {
                parsePositiveLongOrRange(xmuxSrc.opt(k))?.let { xmuxOut.put(k, it) }
            }
            parsePositiveLongOnly(xmuxSrc.opt("hKeepAlivePeriod"))?.let {
                xmuxOut.put("hKeepAlivePeriod", it)
            }
            if (xmuxOut.length() > 0) clean.put("xmux", xmuxOut)
        }

        // Сохраняем downloadSettings (split upstream/downstream XHTTP для CDN и БС), вычищая удалённое поле TLS
        val dlSrc = src.optJSONObject("downloadSettings")
        if (dlSrc != null && dlSrc.length() > 0) {
            val dlCopy = JSONObject(dlSrc.toString())
            dlCopy.optJSONObject("tlsSettings")?.remove("allowInsecure")
            clean.put("downloadSettings", dlCopy)
        }

        return if (clean.length() > 0) clean else null
    }

    private fun urlDecodeMulti(s: String, maxPasses: Int = 16): String {
        var cur = s
        for (i in 0 until maxPasses) {
            if (!cur.contains('%')) break
            val next = urlDecodeSafe(cur)
            if (next == cur) break
            cur = next
        }
        return cur
    }

    private fun urlDecodeSafe(s: String): String {
        if (s.isEmpty()) return ""
        return try {
            URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
        } catch (_: Exception) {
            s
        }
    }

    private fun tryDecodeBase64(raw: String): String? {
        val clean = raw.replace("\r", "").replace("\n", "").trim()
        if (clean.length < 8) return null
        val padded = when (clean.length % 4) {
            2 -> "$clean=="
            3 -> "$clean="
            else -> clean
        }
        return try {
            val bytes = Base64.decode(padded, Base64.DEFAULT)
            val txt = String(bytes, Charsets.UTF_8)
            if (txt.contains("://") || txt.trimStart().startsWith("{")) txt else null
        } catch (_: Exception) {
            try {
                val bytes = Base64.decode(padded, Base64.URL_SAFE)
                val txt = String(bytes, Charsets.UTF_8)
                if (txt.contains("://") || txt.trimStart().startsWith("{")) txt else null
            } catch (_: Exception) {
                null
            }
        }
    }
}
