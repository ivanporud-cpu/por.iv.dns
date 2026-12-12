package ru.muratoptimizer.smartdns

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.GZIPInputStream
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

data class ExtensionSession(
    val connected: Boolean,
    val sessionId: String,
    val sessionSecret: String,
    val proxy: RemoteVpnServer,
    val expiresAt: String,
    val remainingSeconds: Int = 0,
    val premium: Boolean = false,
    val serverId: String = "",
    val authorizationAdded: Boolean = false
)

object ExtensionProtocolClient {

    const val PRIMARY_API_BASE = "https://api.plantago.online/api"
    val DEFAULT_FALLBACK_BASES = listOf(
        "https://boost-verta.b-cdn.net/api",
        "https://boost-orco.b-cdn.net/api",
        "https://huan-li.b-cdn.net/api",
        "https://gigi-indi.b-cdn.net/api",
        "https://bup-cx.b-cdn.net/api",
        "https://yuli-ref.b-cdn.net/api"
    )
    const val DEFAULT_PUBKEY_B64 =
        "BCaO/aJmyYkUjPQ70uWfhmk1uh0rvpExaQkUqd9xzXKA0u74bl3nD8vKphq/MlwkkzfYZJxY2ufCHZddSZ3kL7I="
    private const val POSTHOG_HOST = "https://eu.i.posthog.com"
    private const val POSTHOG_TOKEN = "phc_pgZFSxu4daUwK8AZNsjjyvnDQBXdoakGq8P59hk4pcct"
    private const val POSTHOG_FLAG_KEY = "res-olo"

    private const val PAYLOAD_VERSION: Byte = 2
    private const val CTR_IV_LEN = 16
    private const val GCM_IV_LEN = 12
    private const val GCM_TAG_BITS = 128
    private const val MAX_PAD_LEN = 64
    private const val MIRROR_COOLDOWN_MS = 5L * 60L * 1000L
    private const val FALLBACK_TTL_MS = 60L * 60L * 1000L

    private val rng = SecureRandom()
    private val cachedFallbacks = ConcurrentHashMap<String, Pair<Long, List<String>>>()

    @Volatile
    private var preferredMirrorUrl: String? = null

    @Volatile
    private var preferredMirrorUntilMs: Long = 0L

    private fun isSepChar(ch: Char): Boolean = ch == ',' || ch == ';' || ch == ' ' || ch.code == 10 || ch.code == 13

    fun candidateBases(endpointsCsv: String, cacheKey: String = "default"): List<String> {
        val custom = endpointsCsv.split(*CharArray(5) { idx ->
            when (idx) {
                0 -> ','
                1 -> ';'
                2 -> ' '
                3 -> 10.toChar()
                else -> 13.toChar()
            }
        }).map { it.trim().trimEnd('/') }
            .filter { it.startsWith("https://") || it.startsWith("http://") }
            .distinct()

        val now = System.currentTimeMillis()
        val dynamicList = cachedFallbacks[cacheKey]?.takeIf { (now - it.first) < FALLBACK_TTL_MS }?.second.orEmpty()

        val ordered = LinkedHashSet<String>()
        if (custom.isNotEmpty()) {
            ordered.addAll(custom)
        } else {
            ordered.add(PRIMARY_API_BASE)
            ordered.addAll(DEFAULT_FALLBACK_BASES)
        }
        ordered.addAll(dynamicList)

        val pref = preferredMirrorUrl
        if (!pref.isNullOrBlank() && now < preferredMirrorUntilMs) {
            val rest = ordered.filter { it != pref }
            return listOf(pref) + rest
        }
        return ordered.toList()
    }

    private fun markMirrorUsed(baseUrl: String) {
        if (baseUrl == PRIMARY_API_BASE) {
            preferredMirrorUrl = null
            preferredMirrorUntilMs = 0L
        } else {
            preferredMirrorUrl = baseUrl
            preferredMirrorUntilMs = System.currentTimeMillis() + MIRROR_COOLDOWN_MS
        }
    }

    fun refreshFallbackMirrorsFromPostHog(cacheKey: String = "default") {
        val now = System.currentTimeMillis()
        val existing = cachedFallbacks[cacheKey]
        if (existing != null && (now - existing.first) < FALLBACK_TTL_MS) return

        try {
            val payload = JSONObject().apply {
                put("token", POSTHOG_TOKEN)
                put("distinct_id", "api-fallbacks")
                put("flag_keys", JSONArray().put(POSTHOG_FLAG_KEY))
            }.toString()
            val conn = (URL("$POSTHOG_HOST/flags/?v=2").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 6000
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("User-Agent", "SmartDNS-ByeDPI/2.3")
            }
            val bodyStr = try {
                conn.outputStream.use { it.write(payload.toByteArray(StandardCharsets.UTF_8)) }
                if (conn.responseCode !in 200..299) return
                readAllText(conn)
            } finally {
                conn.disconnect()
            }
            val root = JSONObject(bodyStr)
            val urlsObj = root.optJSONObject("featureFlagPayloads")?.opt(POSTHOG_FLAG_KEY)
                ?: root.optJSONObject("flags")?.optJSONObject(POSTHOG_FLAG_KEY)?.optJSONObject("metadata")?.opt("payload")
            val urls = extractUrls(urlsObj)
            if (urls.isNotEmpty()) {
                cachedFallbacks[cacheKey] = now to urls
            }
        } catch (_: Exception) {
        }
    }

    private fun extractUrls(raw: Any?): List<String> {
        val list = LinkedHashSet<String>()
        when (raw) {
            is JSONArray -> {
                for (i in 0 until raw.length()) {
                    val u = raw.optString(i, "").trim().trimEnd('/')
                    if (u.startsWith("https://") || u.startsWith("http://")) list.add(u)
                }
            }
            is JSONObject -> {
                raw.optJSONArray("urls")?.let { list.addAll(extractUrls(it)) }
            }
            is String -> {
                val t = raw.trim()
                if (t.startsWith("[") || t.startsWith("{")) {
                    try {
                        if (t.startsWith("[")) list.addAll(extractUrls(JSONArray(t)))
                        else list.addAll(extractUrls(JSONObject(t)))
                    } catch (_: Exception) {
                    }
                }
                for (tok in t.split(*CharArray(5) { idx ->
                    when (idx) {
                        0 -> ','
                        1 -> ';'
                        2 -> ' '
                        3 -> 10.toChar()
                        else -> 13.toChar()
                    }
                })) {
                    val u = tok.trim().trimEnd('/')
                    if (u.startsWith("https://") || u.startsWith("http://")) list.add(u)
                }
            }
        }
        return list.take(10)
    }

    fun fetchServersFromExtensionApi(endpointsCsv: String): RemoteServerFetchOutcome {
        refreshFallbackMirrorsFromPostHog()
        val bases = candidateBases(endpointsCsv)
        val collected = LinkedHashMap<String, RemoteVpnServer>()
        var okBase: String? = null
        var lastErr = "Нет ответа от API"

        for (base in bases) {
            try {
                val txt = requestJson(base = base, path = "proxy/servers", method = "GET", jsonBody = null)
                if (txt != null) {
                    val parsed = RemoteVpnServerCatalog.parseServersJson(txt)
                    if (parsed.isNotEmpty()) {
                        for (s in parsed) collected[s.id] = s
                        okBase = base
                        markMirrorUsed(base)
                        break
                    } else {
                        lastErr = "Пустой список серверов в ответе $base/proxy/servers"
                    }
                }
            } catch (e: Exception) {
                lastErr = "${e.javaClass.simpleName}: ${e.message?.take(45)}"
            }
        }

        return if (collected.isNotEmpty()) {
            RemoteServerFetchOutcome(
                ok = true,
                servers = collected.values.toList(),
                sourceUsed = okBase ?: bases.first()
            )
        } else {
            RemoteServerFetchOutcome(
                ok = false,
                servers = emptyList(),
                sourceUsed = bases.first(),
                error = lastErr
            )
        }
    }

    fun connectSession(
        endpointsCsv: String,
        server: RemoteVpnServer?,
        existingSessionSecret: String? = null,
        pubKeyB64: String = DEFAULT_PUBKEY_B64
    ): Result<ExtensionSession> {
        refreshFallbackMirrorsFromPostHog()
        val bases = candidateBases(endpointsCsv)
        val reqObj = JSONObject().apply {
            if (server != null && server.countryCode.isNotBlank() && server.countryCode != "UN") {
                put("countryCode", server.countryCode)
            }
            if (server != null && server.id.isNotBlank() && !server.isCustom && !server.id.startsWith("sample_")) {
                put("serverId", server.id)
            }
            if (!existingSessionSecret.isNullOrBlank()) {
                put("sessionSecret", existingSessionSecret)
            }
            put("ts", System.currentTimeMillis())
        }

        var lastErr: Throwable = IllegalStateException("Не удалось установить сессию с сервером")
        for (base in bases) {
            try {
                val env = sealEncryptedRequest(pubKeyB64, reqObj)
                val rawResp = requestBinary(
                    base = base,
                    path = "proxy/secure/connect",
                    bodyBytes = env.body,
                    sessionSecret = null
                )
                val decryptedJson = env.open(rawResp)
                val sess = parseSessionResponse(decryptedJson, fallbackServer = server)
                if (sess != null) {
                    markMirrorUsed(base)
                    return Result.success(sess)
                }
            } catch (e: Exception) {
                lastErr = e
            }

            try {
                val plainResp = requestJson(
                    base = base,
                    path = "proxy/connect",
                    method = "POST",
                    jsonBody = reqObj.toString(),
                    sessionSecret = existingSessionSecret
                )
                if (plainResp != null) {
                    val sess = parseSessionResponse(JSONObject(plainResp), fallbackServer = server)
                    if (sess != null) {
                        markMirrorUsed(base)
                        return Result.success(sess)
                    }
                }
            } catch (e: Exception) {
                lastErr = e
            }
        }
        return Result.failure(lastErr)
    }

    fun heartbeatSession(
        endpointsCsv: String,
        sessionId: String,
        sessionSecret: String,
        fallbackServer: RemoteVpnServer?,
        pubKeyB64: String = DEFAULT_PUBKEY_B64
    ): Result<ExtensionSession> {
        val bases = candidateBases(endpointsCsv)
        val reqObj = JSONObject().apply {
            put("sessionId", sessionId)
            put("sessionSecret", sessionSecret)
            put("ts", System.currentTimeMillis())
        }
        var lastErr: Throwable = IllegalStateException("Heartbeat failed")
        for (base in bases) {
            try {
                val env = sealEncryptedRequest(pubKeyB64, reqObj)
                val rawResp = requestBinary(base, "proxy/secure/heartbeat", env.body, sessionSecret)
                val json = env.open(rawResp)
                if (!json.optBoolean("connected", true)) {
                    return Result.failure(IllegalStateException("Session revoked by server"))
                }
                val parsed = parseSessionResponse(json, fallbackServer = fallbackServer, prevSecret = sessionSecret)
                if (parsed != null) return Result.success(parsed)
            } catch (e: Exception) {
                lastErr = e
            }
            try {
                val plain = requestJson(base, "proxy/heartbeat", "POST", reqObj.toString(), sessionSecret)
                if (plain != null) {
                    val json = JSONObject(plain)
                    if (!json.optBoolean("connected", true)) {
                        return Result.failure(IllegalStateException("Session revoked by server"))
                    }
                    val parsed = parseSessionResponse(json, fallbackServer = fallbackServer, prevSecret = sessionSecret)
                    if (parsed != null) return Result.success(parsed)
                }
            } catch (e: Exception) {
                lastErr = e
            }
        }
        return Result.failure(lastErr)
    }

    fun disconnectSession(endpointsCsv: String, sessionId: String, sessionSecret: String) {
        val bases = candidateBases(endpointsCsv)
        val body = JSONObject().put("sessionId", sessionId).toString()
        for (base in bases) {
            try {
                requestJson(base, "proxy/disconnect", "POST", body, sessionSecret)
                return
            } catch (_: Exception) {
            }
        }
    }

    private fun parseSessionResponse(
        json: JSONObject,
        fallbackServer: RemoteVpnServer?,
        prevSecret: String? = null
    ): ExtensionSession? {
        val proxyObj = json.optJSONObject("proxy") ?: return null
        val host = proxyObj.optString("host", "").ifBlank { proxyObj.optString("ip", "") }.trim()
        val port = proxyObj.optInt("port", 0)
        if (host.isEmpty() || port !in 1..65535) return null

        val scheme = proxyObj.optString("scheme", "http")
        val transport = RemoteServerTransport.fromWire(scheme)
        val cc = proxyObj.optString("countryCode", fallbackServer?.countryCode ?: "UN")
            .trim().uppercase(Locale.US).take(2).ifEmpty { "UN" }
        val country = proxyObj.optString("country", fallbackServer?.country ?: cc).trim()
        val srvId = json.optString("serverId", fallbackServer?.id ?: "${cc}_${host}_$port")
        val name = fallbackServer?.name?.takeIf { !fallbackServer.isCustom } ?: "$country · $host:$port"

        val resolvedProxy = RemoteVpnServer(
            id = srvId,
            name = name,
            country = country,
            countryCode = cc,
            host = host,
            port = port,
            transport = transport,
            username = proxyObj.optString("username", fallbackServer?.username ?: ""),
            password = proxyObj.optString("password", fallbackServer?.password ?: ""),
            premium = json.optBoolean("premium", fallbackServer?.premium ?: false),
            isCustom = fallbackServer?.isCustom ?: false
        )

        val sessionId = json.optString("sessionId", "sess_${System.currentTimeMillis()}")
        val secret = json.optString("sessionSecret", prevSecret ?: "").ifBlank { prevSecret ?: "" }
        val expiresAt = json.optString("expiresAt", "")

        return ExtensionSession(
            connected = json.optBoolean("connected", true),
            sessionId = sessionId,
            sessionSecret = secret,
            proxy = resolvedProxy,
            expiresAt = expiresAt,
            remainingSeconds = json.optInt("remainingSeconds", 0),
            premium = json.optBoolean("premium", false),
            serverId = srvId,
            authorizationAdded = json.optBoolean("authorizationAdded", false)
        )
    }

    private class SealedEnvelope(
        val body: ByteArray,
        val open: (ByteArray) -> JSONObject
    )

    private fun sealEncryptedRequest(pubKeyB64: String, payload: JSONObject): SealedEnvelope {
        val serverPubBytes = Base64.decode(pubKeyB64.trim(), Base64.DEFAULT)
        val serverPubKey = decodeUncompressedP256PublicKey(serverPubBytes)

        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), rng)
        val kp = kpg.generateKeyPair()
        val ephPubBytes = encodeUncompressedP256PublicKey(kp.public as ECPublicKey)

        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(kp.private)
        ka.doPhase(serverPubKey, true)
        val sharedSecret = ka.generateSecret()

        val aesKeyBytes = hkdfSha256(
            ikm = sharedSecret,
            salt = ephPubBytes,
            info = "boost-proxy-payload-v1".toByteArray(StandardCharsets.UTF_8),
            length = 32
        )
        val gcmKey = SecretKeySpec(aesKeyBytes, "AES")

        val gcmIv = ByteArray(GCM_IV_LEN).also { rng.nextBytes(it) }
        val gcmCipher = Cipher.getInstance("AES/GCM/NoPadding")
        gcmCipher.init(Cipher.ENCRYPT_MODE, gcmKey, GCMParameterSpec(GCM_TAG_BITS, gcmIv))
        gcmCipher.updateAAD("request".toByteArray(StandardCharsets.UTF_8))
        val plainBytes = payload.toString().toByteArray(StandardCharsets.UTF_8)
        val ctAndTag = gcmCipher.doFinal(plainBytes)

        val padLen = rng.nextInt(MAX_PAD_LEN + 1)
        val padBytes = ByteArray(padLen).also { rng.nextBytes(it) }

        val innerLen = 2 + ephPubBytes.size + gcmIv.size + ctAndTag.size + padBytes.size
        val inner = ByteArrayOutputStream(innerLen)
        inner.write(PAYLOAD_VERSION.toInt())
        inner.write(padLen and 0xFF)
        inner.write(ephPubBytes)
        inner.write(gcmIv)
        inner.write(ctAndTag)
        inner.write(padBytes)

        val ctrKey = deriveCtrKey(serverPubBytes)
        val outerBody = aesCtrEncrypt(ctrKey, inner.toByteArray())

        return SealedEnvelope(
            body = outerBody,
            open = { respBytes ->
                val dec = aesCtrDecrypt(ctrKey, respBytes)
                if (dec.size < 2 + GCM_IV_LEN + 16) {
                    throw IllegalArgumentException("Malformed encrypted response")
                }
                if (dec[0] != PAYLOAD_VERSION) {
                    throw IllegalArgumentException("Unsupported payload version ${dec[0]}")
                }
                val rPadLen = dec[1].toInt() and 0xFF
                if (dec.size < 2 + rPadLen + GCM_IV_LEN + 16) {
                    throw IllegalArgumentException("Truncated payload padding")
                }
                val bodySlice = dec.copyOfRange(2, dec.size - rPadLen)
                val rIv = bodySlice.copyOfRange(0, GCM_IV_LEN)
                val rCt = bodySlice.copyOfRange(GCM_IV_LEN, bodySlice.size)

                val decCipher = Cipher.getInstance("AES/GCM/NoPadding")
                decCipher.init(Cipher.DECRYPT_MODE, gcmKey, GCMParameterSpec(GCM_TAG_BITS, rIv))
                decCipher.updateAAD("response".toByteArray(StandardCharsets.UTF_8))
                val outPlain = decCipher.doFinal(rCt)
                JSONObject(String(outPlain, StandardCharsets.UTF_8))
            }
        )
    }

    private fun deriveCtrKey(serverPubBytes: ByteArray): SecretKeySpec {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("boost-proxy-mask-v1".toByteArray(StandardCharsets.UTF_8))
        md.update(serverPubBytes)
        val digest = md.digest()
        return SecretKeySpec(digest, 0, 32, "AES")
    }

    private fun aesCtrEncrypt(key: SecretKeySpec, data: ByteArray): ByteArray {
        val iv = ByteArray(CTR_IV_LEN).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(iv))
        val enc = cipher.doFinal(data)
        return iv + enc
    }

    private fun aesCtrDecrypt(key: SecretKeySpec, ivAndData: ByteArray): ByteArray {
        if (ivAndData.size <= CTR_IV_LEN) throw IllegalArgumentException("CTR data too short")
        val iv = ivAndData.copyOfRange(0, CTR_IV_LEN)
        val enc = ivAndData.copyOfRange(CTR_IV_LEN, ivAndData.size)
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, IvParameterSpec(iv))
        return cipher.doFinal(enc)
    }

    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        mac.init(SecretKeySpec(actualSalt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)

        val okm = ByteArrayOutputStream(length)
        var t = ByteArray(0)
        var counter = 1
        while (okm.size() < length) {
            val h = Mac.getInstance("HmacSHA256")
            h.init(SecretKeySpec(prk, "HmacSHA256"))
            h.update(t)
            h.update(info)
            h.update(counter.toByte())
            t = h.doFinal()
            val take = minOf(length - okm.size(), t.size)
            okm.write(t, 0, take)
            counter++
        }
        return okm.toByteArray()
    }

    private fun decodeUncompressedP256PublicKey(raw: ByteArray): java.security.PublicKey {
        if (raw.size != 65 || raw[0].toInt() != 0x04) {
            throw IllegalArgumentException("Expected 65-byte uncompressed P-256 key, got ${raw.size}")
        }
        val x = java.math.BigInteger(1, raw.copyOfRange(1, 33))
        val y = java.math.BigInteger(1, raw.copyOfRange(33, 65))
        val params = java.security.AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }
        val ecSpec = params.getParameterSpec(ECParameterSpec::class.java)
        val kf = KeyFactory.getInstance("EC")
        return kf.generatePublic(ECPublicKeySpec(ECPoint(x, y), ecSpec))
    }

    private fun encodeUncompressedP256PublicKey(pub: ECPublicKey): ByteArray {
        val xBytes = toFixedUnsignedBytes(pub.w.affineX, 32)
        val yBytes = toFixedUnsignedBytes(pub.w.affineY, 32)
        return byteArrayOf(0x04) + xBytes + yBytes
    }

    private fun toFixedUnsignedBytes(bi: java.math.BigInteger, size: Int): ByteArray {
        val src = bi.toByteArray()
        val out = ByteArray(size)
        if (src.size >= size) {
            System.arraycopy(src, src.size - size, out, 0, size)
        } else {
            System.arraycopy(src, 0, out, size - src.size, src.size)
        }
        return out
    }

    private fun requestJson(
        base: String,
        path: String,
        method: String,
        jsonBody: String?,
        sessionSecret: String? = null
    ): String? {
        val url = URL("${base.trimEnd('/')}/${path.trimStart('/')}")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 6500
            readTimeout = 8000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "SmartDNS-ByeDPI/2.3")
            setRequestProperty("Accept", "application/json, */*")
            setRequestProperty("Accept-Encoding", "gzip")
            if (!sessionSecret.isNullOrBlank()) {
                setRequestProperty("X-Proxy-Session-Secret", sessionSecret)
            }
            if (jsonBody != null && (method == "POST" || method == "PUT")) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
        }
        return try {
            if (jsonBody != null && (method == "POST" || method == "PUT")) {
                conn.outputStream.use { out ->
                    out.write(jsonBody.toByteArray(StandardCharsets.UTF_8))
                }
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code from $url")
            }
            readAllText(conn)
        } finally {
            conn.disconnect()
        }
    }

    private fun requestBinary(
        base: String,
        path: String,
        bodyBytes: ByteArray,
        sessionSecret: String? = null
    ): ByteArray {
        val url = URL("${base.trimEnd('/')}/${path.trimStart('/')}")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 6500
            readTimeout = 8000
            doOutput = true
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "SmartDNS-ByeDPI/2.3")
            setRequestProperty("Content-Type", "application/octet-stream")
            setRequestProperty("Accept", "application/octet-stream, application/json, */*")
            if (!sessionSecret.isNullOrBlank()) {
                setRequestProperty("X-Proxy-Session-Secret", sessionSecret)
            }
        }
        return try {
            conn.outputStream.use { out -> out.write(bodyBytes) }
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code from $url")
            }
            readAllBytes(conn.inputStream ?: throw IllegalStateException("Empty response body"))
        } finally {
            conn.disconnect()
        }
    }

    private fun readAllText(conn: HttpURLConnection): String {
        val rawStream = conn.inputStream ?: return ""
        val isGzip = "gzip".equals(conn.contentEncoding, ignoreCase = true)
        val readerStream: InputStream = if (isGzip) GZIPInputStream(rawStream) else rawStream
        return readerStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
    }

    private fun readAllBytes(inp: InputStream): ByteArray {
        val buf = ByteArrayOutputStream(4096)
        val tmp = ByteArray(4096)
        inp.use { s ->
            while (true) {
                val n = s.read(tmp)
                if (n <= 0) break
                buf.write(tmp, 0, n)
            }
        }
        return buf.toByteArray()
    }
}
