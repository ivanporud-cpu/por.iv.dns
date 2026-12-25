package ru.muratoptimizer.smartdns.mirage

import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.TreeMap
import java.util.concurrent.PriorityBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.withLock

/**
 * Mirage VK-TURN Transport v1 (RTP 0x80 + Multi-Channel + SACK ARQ).
 * 100% бинарно совместим с Mirage_VK_TURN_Bridge_PC_v5_0 (mirage_turn_core.py).
 */
data class MirageTurnInviteConfig(
    val host: String,
    val port: Int,
    val transport: String,
    val username: String,
    val password: String,
    val pskBytes: ByteArray,
    val relays: List<Pair<String, Int>>,
    val paceMbps: Double,
    val timestamp: Long
) {
    fun withTransportOverride(overrideMode: String): MirageTurnInviteConfig {
        return when (overrideMode.lowercase()) {
            "udp" -> copy(transport = "udp", port = 19302)
            "tls" -> copy(transport = "tls", port = 443)
            "tcp" -> copy(transport = "tcp", port = 443)
            else -> this
        }
    }
}

object MirageTurnInviteParser {

    fun decodeInviteToken(token: String): MirageTurnInviteConfig {
        var s = token.trim()
        if (s.startsWith("mirage-turn://")) {
            s = s.removePrefix("mirage-turn://").trim()
        }
        val rawCompressed = Base64.decode(s, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val jsonStr = try {
            val inflater = Inflater()
            inflater.setInput(rawCompressed)
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
            }
            inflater.end()
            out.toString("UTF-8")
        } catch (_: Exception) {
            String(rawCompressed, Charsets.UTF_8)
        }
        return parseJsonObject(JSONObject(jsonStr))
    }

    fun parseJsonObject(obj: JSONObject): MirageTurnInviteConfig {
        val host = obj.getString("host").trim()
        val port = obj.optInt("port", 19302)
        val tr = obj.optString("tr", "udp").trim().lowercase()
        val user = obj.getString("u").trim()
        val pass = obj.getString("p").trim()
        val pskStr = obj.getString("psk").trim()
        val pskBytes = Base64.decode(pskStr, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val relArr = obj.getJSONArray("relays")
        val relays = mutableListOf<Pair<String, Int>>()
        for (i in 0 until relArr.length()) {
            val item = relArr.getString(i).trim()
            val idx = item.lastIndexOf(':')
            if (idx > 0) {
                relays.add(item.substring(0, idx) to item.substring(idx + 1).toInt())
            }
        }
        val pace = obj.optDouble("pace", 2.25)
        val ts = obj.optLong("ts", 0L)
        require(relays.isNotEmpty()) { "В инвайте нет адресов Relay ПК" }
        return MirageTurnInviteConfig(host, port, tr, user, pass, pskBytes, relays, pace, ts)
    }

    fun sendPcCommand(oauthToken: String, basePath: String, cmd: String): Long {
        val tok = oauthToken.trim()
        require(tok.isNotEmpty()) { "Не указан OAuth-токен Яндекс Диска" }
        val authHdr = if (tok.lowercase().startsWith("oauth ")) tok else "OAuth $tok"
        val cleanBase = basePath.trim().ifEmpty { "/PorivNet/mirage_turn.json" }
        val normBase = if (cleanBase.startsWith("/")) cleanBase else "/$cleanBase"
        val dirPath = if (normBase.trim('/').contains("/")) normBase.substringBeforeLast("/") else "/PorivNet"
        val cmdPath = "$dirPath/mirage_cmd.json"

        // На всякий случай создаём папку /PorivNet (409 = уже существует — игнорируем)
        try {
            val encDir = URLEncoder.encode(dirPath, "UTF-8").replace("+", "%20")
            val cDir = (URL("https://cloud-api.yandex.net/v1/disk/resources?path=$encDir").openConnection() as HttpURLConnection).apply {
                requestMethod = "PUT"
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("Authorization", authHdr)
            }
            cDir.responseCode
            cDir.disconnect()
        } catch (_: Exception) {}

        val encPath = URLEncoder.encode(cmdPath, "UTF-8").replace("+", "%20")
        val metaUrl = "https://cloud-api.yandex.net/v1/disk/resources/upload?path=$encPath&overwrite=true"
        val c1 = (URL(metaUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 8000
            readTimeout = 8000
            setRequestProperty("Authorization", authHdr)
        }
        val code1 = c1.responseCode
        val body1 = (if (code1 in 200..299) c1.inputStream else c1.errorStream)
            ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
        c1.disconnect()
        if (code1 !in 200..299) {
            throw IllegalStateException("Яндекс Диск upload HTTP $code1")
        }
        val href = JSONObject(body1).optString("href", "")
        require(href.isNotBlank()) { "Яндекс Диск не вернул ссылку загрузки" }

        val cmdId = System.currentTimeMillis() / 1000L
        val payload = JSONObject()
            .put("id", cmdId)
            .put("cmd", cmd.trim().lowercase())
            .toString()
            .toByteArray(Charsets.UTF_8)

        val c2 = (URL(href).openConnection() as HttpURLConnection).apply {
            requestMethod = "PUT"
            doOutput = true
            connectTimeout = 8000
            readTimeout = 8000
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setFixedLengthStreamingMode(payload.size)
        }
        c2.outputStream.use { it.write(payload) }
        val code2 = c2.responseCode
        c2.disconnect()
        if (code2 !in 200..299) {
            throw IllegalStateException("Ошибка записи команды на Я.Диск (HTTP $code2)")
        }
        return cmdId
    }

    /**
     * Загружает текстовый диагностический лог клиента на Яндекс Диск в папку <dir>/client_logs/<fileName>.
     * Возвращает имя загруженного файла.
     */
    fun uploadClientLog(
        oauthToken: String,
        basePath: String,
        fileName: String,
        content: String,
        preferSocks5Port: Int = 0
    ): String {
        val tok = oauthToken.trim()
        require(tok.isNotEmpty()) { "Не указан OAuth-токен Яндекс Диска" }
        val authHdr = if (tok.lowercase().startsWith("oauth ")) tok else "OAuth $tok"
        val cleanBase = basePath.trim().ifEmpty { "/PorivNet/mirage_turn.json" }
        val normBase = if (cleanBase.startsWith("/")) cleanBase else "/$cleanBase"
        val dirPath = if (normBase.trim('/').contains("/")) normBase.substringBeforeLast("/") else "/PorivNet"
        val logsDir = "$dirPath/client_logs"
        val safeName = fileName.trim()
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .ifBlank { "porivnet_log_${System.currentTimeMillis() / 1000L}.txt" }
        val remotePath = "$logsDir/$safeName"
        val payload = content.toByteArray(Charsets.UTF_8)

        if (preferSocks5Port > 0 && MirageClient.isVkTurnRunning()) {
            try {
                uploadClientLogViaSocks5(
                    socksPort = preferSocks5Port,
                    authHdr = authHdr,
                    dirPath = dirPath,
                    logsDir = logsDir,
                    remotePath = remotePath,
                    payload = payload
                )
                return safeName
            } catch (_: Exception) {
                // Фолбэк на прямой канал, если локальный SOCKS5 временно недоступен
            }
        }

        for (folder in listOf(dirPath, logsDir)) {
            try {
                val encDir = URLEncoder.encode(folder, "UTF-8").replace("+", "%20")
                val cDir = (URL("https://cloud-api.yandex.net/v1/disk/resources?path=$encDir").openConnection() as HttpURLConnection).apply {
                    requestMethod = "PUT"
                    connectTimeout = 6000
                    readTimeout = 6000
                    setRequestProperty("Authorization", authHdr)
                }
                cDir.responseCode
                cDir.disconnect()
            } catch (_: Exception) {}
        }

        val encPath = URLEncoder.encode(remotePath, "UTF-8").replace("+", "%20")
        val metaUrl = "https://cloud-api.yandex.net/v1/disk/resources/upload?path=$encPath&overwrite=true"
        val c1 = (URL(metaUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10000
            readTimeout = 10000
            setRequestProperty("Authorization", authHdr)
            setRequestProperty("Accept", "application/json")
        }
        val code1 = c1.responseCode
        val body1 = (if (code1 in 200..299) c1.inputStream else c1.errorStream)
            ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
        c1.disconnect()
        if (code1 !in 200..299) {
            throw IllegalStateException("Яндекс Диск upload HTTP $code1")
        }
        val href = JSONObject(body1).optString("href", "")
        require(href.isNotBlank()) { "Яндекс Диск не вернул ссылку загрузки лога" }

        val c2 = (URL(href).openConnection() as HttpURLConnection).apply {
            requestMethod = "PUT"
            doOutput = true
            connectTimeout = 15000
            readTimeout = 25000
            setRequestProperty("Content-Type", "text/plain; charset=utf-8")
            setFixedLengthStreamingMode(payload.size)
        }
        c2.outputStream.use { it.write(payload) }
        val code2 = c2.responseCode
        c2.disconnect()
        if (code2 !in 200..299) {
            throw IllegalStateException("Ошибка загрузки лога на Я.Диск (HTTP $code2)")
        }
        return safeName
    }

    /** Выгрузка лога через локальный SOCKS5 Mirage (:1097) + FakeIP DNS — работает даже под жёсткими белыми списками Yota/T2! */
    private fun uploadClientLogViaSocks5(
        socksPort: Int,
        authHdr: String,
        dirPath: String,
        logsDir: String,
        remotePath: String,
        payload: ByteArray
    ) {
        val fakeDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val fake = MirageClient.allocateFakeIpForHost(hostname)
                if (fake != null) return listOf(fake)
                return Dns.SYSTEM.lookup(hostname)
            }
        }
        val http = OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort)))
            .dns(fakeDns)
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(25, TimeUnit.SECONDS)
            .writeTimeout(25, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()
        try {
            val emptyBody = ByteArray(0).toRequestBody(null)
            for (folder in listOf(dirPath, logsDir)) {
                try {
                    val encDir = URLEncoder.encode(folder, "UTF-8").replace("+", "%20")
                    val reqDir = Request.Builder()
                        .url("https://cloud-api.yandex.net/v1/disk/resources?path=$encDir")
                        .put(emptyBody)
                        .header("Authorization", authHdr)
                        .build()
                    http.newCall(reqDir).execute().use { it.code }
                } catch (_: Exception) {}
            }

            val encPath = URLEncoder.encode(remotePath, "UTF-8").replace("+", "%20")
            val reqMeta = Request.Builder()
                .url("https://cloud-api.yandex.net/v1/disk/resources/upload?path=$encPath&overwrite=true")
                .get()
                .header("Authorization", authHdr)
                .header("Accept", "application/json")
                .build()
            val href = http.newCall(reqMeta).execute().use { resp ->
                if (!resp.isSuccessful) {
                    throw IllegalStateException("Я.Диск upload(SOCKS5) HTTP ${resp.code}")
                }
                val b = resp.body?.string().orEmpty()
                JSONObject(b).optString("href", "")
            }
            require(href.isNotBlank()) { "Я.Диск не вернул href (SOCKS5)" }

            val reqPut = Request.Builder()
                .url(href)
                .put(payload.toRequestBody("text/plain; charset=utf-8".toMediaType()))
                .build()
            http.newCall(reqPut).execute().use { resp ->
                if (!resp.isSuccessful) {
                    throw IllegalStateException("Я.Диск PUT(SOCKS5) HTTP ${resp.code}")
                }
            }
        } finally {
            try { http.dispatcher.executorService.shutdown() } catch (_: Exception) {}
            try { http.connectionPool.evictAll() } catch (_: Exception) {}
        }
    }

    fun downloadPcPong(oauthToken: String, basePath: String): JSONObject? {
        val tok = oauthToken.trim()
        if (tok.isEmpty()) return null
        val authHdr = if (tok.lowercase().startsWith("oauth ")) tok else "OAuth $tok"
        val cleanBase = basePath.trim().ifEmpty { "/PorivNet/mirage_turn.json" }
        val normBase = if (cleanBase.startsWith("/")) cleanBase else "/$cleanBase"
        val dirPath = if (normBase.trim('/').contains("/")) normBase.substringBeforeLast("/") else "/PorivNet"
        val pongPath = "$dirPath/mirage_pong.json"
        val encPath = URLEncoder.encode(pongPath, "UTF-8").replace("+", "%20")
        val metaUrl = "https://cloud-api.yandex.net/v1/disk/resources/download?path=$encPath"
        val c1 = (URL(metaUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 6000
            readTimeout = 6000
            setRequestProperty("Authorization", authHdr)
            setRequestProperty("Cache-Control", "no-cache")
        }
        val code1 = c1.responseCode
        val body1 = (if (code1 in 200..299) c1.inputStream else c1.errorStream)
            ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
        c1.disconnect()
        if (code1 !in 200..299) return null
        val href = JSONObject(body1).optString("href", "")
        if (href.isBlank()) return null
        val c2 = (URL(href).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 6000
            readTimeout = 6000
            setRequestProperty("Cache-Control", "no-cache, no-store, max-age=0")
        }
        val code2 = c2.responseCode
        val body2 = if (code2 in 200..299) c2.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() } else ""
        c2.disconnect()
        return if (body2.isNotBlank()) JSONObject(body2) else null
    }

    fun downloadFromYandexDisk(oauthToken: String, remotePath: String): Pair<MirageTurnInviteConfig, String> {
        val tok = oauthToken.trim()
        require(tok.isNotEmpty()) { "Укажите OAuth-токен Яндекс Диска" }
        val authHdr = if (tok.lowercase().startsWith("oauth ")) tok else "OAuth $tok"
        var rpath = remotePath.trim().ifEmpty { MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }
        if (!rpath.startsWith("/") && !rpath.startsWith("app:/")) rpath = "/$rpath"

        val metaUrl = "https://cloud-api.yandex.net/v1/disk/resources/download?path=" +
            URLEncoder.encode(rpath, "UTF-8")
        val conn1 = (URL(metaUrl).openConnection() as HttpURLConnection).apply {
            connectTimeout = 8000
            readTimeout = 8000
            useCaches = false
            setRequestProperty("Authorization", authHdr)
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Cache-Control", "no-cache, no-store, max-age=0")
            setRequestProperty("Pragma", "no-cache")
        }
        val code1 = conn1.responseCode
        val body1 = (if (code1 in 200..299) conn1.inputStream else conn1.errorStream)
            ?.bufferedReader()?.use { it.readText() }.orEmpty()
        conn1.disconnect()
        if (code1 !in 200..299) {
            throw IllegalStateException("Яндекс Диск HTTP $code1: $body1")
        }
        val href = JSONObject(body1).getString("href")

        val conn2 = (URL(href).openConnection() as HttpURLConnection).apply {
            connectTimeout = 8000
            readTimeout = 8000
            useCaches = false
            setRequestProperty("Cache-Control", "no-cache, no-store, max-age=0")
            setRequestProperty("Pragma", "no-cache")
        }
        val body2 = conn2.inputStream.bufferedReader().use { it.readText() }
        conn2.disconnect()

        val cfg = parseJsonObject(JSONObject(body2))
        val rawBytes = body2.toByteArray(Charsets.UTF_8)
        val compressed = try {
            val def = Deflater(Deflater.BEST_COMPRESSION)
            def.setInput(rawBytes)
            def.finish()
            val out = ByteArrayOutputStream(rawBytes.size)
            val buf = ByteArray(1024)
            while (!def.finished()) {
                val n = def.deflate(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
            }
            def.end()
            out.toByteArray()
        } catch (_: Exception) {
            rawBytes
        }
        val b64 = Base64.encodeToString(
            compressed,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        return cfg to ("mirage-turn://$b64")
    }
}

class MirageTurnCrypto(pskRaw: ByteArray, private val direction: Int) {

    companion object {
        const val DIR_ANDROID_TO_PC = 0x01
        const val DIR_PC_TO_ANDROID = 0x02

        const val FT_HELLO = 0x01
        const val FT_HELLO_ACK = 0x02
        const val FT_PING = 0x03
        const val FT_PONG = 0x04
        const val FT_TCP_OPEN = 0x10
        const val FT_TCP_OPEN_OK = 0x11
        const val FT_TCP_DATA = 0x12
        const val FT_TCP_CLOSE = 0x13
        const val FT_ACK = 0x14
        const val FT_UDP_DGRAM = 0x20

        const val FLAG_RELIABLE = 0x01
        const val FLAG_FIN = 0x02
        const val FLAG_RST = 0x04

        const val MAX_CHUNK_SIZE = 1060

        fun wrapRtp(payload: ByteArray, rtpSeq: Int, chIdx: Int): ByteArray {
            val out = ByteArray(12 + payload.size)
            val seq16 = rtpSeq and 0xFFFF
            val ts32 = (rtpSeq * 960) and 0xFFFFFFFF.toInt()
            val ssrc = 0x4D524700 or (chIdx and 0xFF)
            val bb = ByteBuffer.wrap(out)
            bb.put(0x80.toByte())
            bb.put(0x6F.toByte())
            bb.putShort(seq16.toShort())
            bb.putInt(ts32)
            bb.putInt(ssrc)
            bb.put(payload)
            return out
        }

        fun unwrapRtp(raw: ByteArray): ByteArray? {
            if (raw.size < 12 || (raw[0].toInt() and 0xC0) != 0x80) return null
            return raw.copyOfRange(12, raw.size)
        }

        fun packFrame(ftype: Int, flags: Int, streamId: Int, seq: Int, ack: Int, payload: ByteArray = ByteArray(0)): ByteArray {
            val out = ByteArray(14 + payload.size)
            val bb = ByteBuffer.wrap(out)
            bb.put(ftype.toByte())
            bb.put(flags.toByte())
            bb.putInt(streamId)
            bb.putInt(seq)
            bb.putInt(ack)
            bb.put(payload)
            return out
        }
    }

    data class Frame(
        val ftype: Int,
        val flags: Int,
        val streamId: Int,
        val seq: Int,
        val ack: Int,
        val payload: ByteArray
    )

    private val psk: ByteArray = if (pskRaw.size < 16) {
        MessageDigest.getInstance("SHA-256").digest(pskRaw)
    } else {
        pskRaw.copyOf(minOf(32, pskRaw.size))
    }

    private var counter: Long = 1L
    private val ctrLock = Any()

    private fun keystream(nonce8: ByteArray, length: Int): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val out = ByteArray(length)
        var pos = 0
        var blk = 0
        val blkBytes = ByteArray(2)
        while (pos < length) {
            md.reset()
            md.update(psk)
            md.update(nonce8)
            blkBytes[0] = ((blk ushr 8) and 0xFF).toByte()
            blkBytes[1] = (blk and 0xFF).toByte()
            md.update(blkBytes)
            val digest = md.digest()
            val take = minOf(32, length - pos)
            System.arraycopy(digest, 0, out, pos, take)
            pos += take
            blk++
        }
        return out
    }

    private fun hmacTag8(nonce8: ByteArray, ct: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(psk, "HmacSHA256"))
        mac.update(nonce8)
        mac.update(ct)
        return mac.doFinal().copyOf(8)
    }

    fun encrypt(plaintext: ByteArray, chIdx: Int): ByteArray {
        val ctr = synchronized(ctrLock) {
            val c = counter
            counter = (counter + 1L) and 0xFFFFFFFFFFFFL
            c
        }
        val nonce8 = ByteArray(8)
        nonce8[0] = (direction and 0xFF).toByte()
        nonce8[1] = (chIdx and 0xFF).toByte()
        for (i in 0 until 6) {
            nonce8[2 + i] = ((ctr ushr ((5 - i) * 8)) and 0xFFL).toByte()
        }
        val ks = keystream(nonce8, plaintext.size)
        val ct = ByteArray(plaintext.size)
        for (i in plaintext.indices) {
            ct[i] = (plaintext[i].toInt() xor ks[i].toInt()).toByte()
        }
        val tag8 = hmacTag8(nonce8, ct)
        val out = ByteArray(16 + ct.size)
        System.arraycopy(nonce8, 0, out, 0, 8)
        System.arraycopy(tag8, 0, out, 8, 8)
        System.arraycopy(ct, 0, out, 16, ct.size)
        return out
    }

    fun decrypt(blob: ByteArray, expectedDir: Int): ByteArray? {
        if (blob.size < 16) return null
        if ((blob[0].toInt() and 0xFF) != (expectedDir and 0xFF)) return null
        val nonce8 = blob.copyOfRange(0, 8)
        val tag8 = blob.copyOfRange(8, 16)
        val ct = blob.copyOfRange(16, blob.size)
        val calc = hmacTag8(nonce8, ct)
        var diff = 0
        for (i in 0 until 8) diff = diff or (tag8[i].toInt() xor calc[i].toInt())
        if (diff != 0) return null
        val ks = keystream(nonce8, ct.size)
        val plain = ByteArray(ct.size)
        for (i in ct.indices) {
            plain[i] = (ct[i].toInt() xor ks[i].toInt()).toByte()
        }
        return plain
    }

    fun unpackFrame(data: ByteArray): Frame? {
        if (data.size < 14) return null
        val bb = ByteBuffer.wrap(data)
        val ftype = bb.get().toInt() and 0xFF
        val flags = bb.get().toInt() and 0xFF
        val sid = bb.int
        val seq = bb.int
        val ack = bb.int
        val payload = data.copyOfRange(14, data.size)
        return Frame(ftype, flags, sid, seq, ack, payload)
    }
}

class MirageTurnChannel(
    val chIdx: Int,
    private val host: String,
    private val port: Int,
    private val transport: String,
    private val username: String,
    private val password: String,
    private val peerHost: String,
    private val peerPort: Int,
    paceMbps: Double,
    private val protectUdp: (DatagramSocket) -> Boolean,
    private val protectTcp: (Socket) -> Boolean
) {
    companion object {
        private const val MAGIC = 0x2112A442
        private const val MSG_ALLOCATE_REQ = 0x0003
        private const val MSG_ALLOCATE_OK = 0x0103
        private const val MSG_REFRESH_REQ = 0x0004
        private const val MSG_REFRESH_OK = 0x0104
        private const val MSG_CREATE_PERM_REQ = 0x0008
        private const val MSG_CREATE_PERM_OK = 0x0108
        private const val MSG_CHANNEL_BIND_REQ = 0x0009
        private const val MSG_CHANNEL_BIND_OK = 0x0109
        private const val MSG_DATA_IND = 0x0017

        private const val ATTR_USERNAME = 0x0006
        private const val ATTR_MESSAGE_INTEGRITY = 0x0008
        private const val ATTR_ERROR_CODE = 0x0009
        private const val ATTR_CHANNEL_NUMBER = 0x000C
        private const val ATTR_LIFETIME = 0x000D
        private const val ATTR_XOR_PEER_ADDR = 0x0012
        private const val ATTR_DATA = 0x0013
        private const val ATTR_REALM = 0x0014
        private const val ATTR_NONCE = 0x0015
        private const val ATTR_XOR_RELAYED_ADDR = 0x0016
        private const val ATTR_REQUESTED_TRANSPORT = 0x0019
        private const val ATTR_FINGERPRINT = 0x8028

        private const val CHANNEL_NUM = 0x4000
    }

    data class StunMsg(
        val type: Int,
        val txidHex: String,
        val realm: String,
        val nonce: String,
        val errCode: Int,
        val errReason: String,
        val relayedIp: String?,
        val relayedPort: Int,
        val dataAttr: ByteArray?
    )

    data class RxPacket(val isStun: Boolean, val stun: StunMsg?, val payload: ByteArray?)

    private val rng = SecureRandom()
    private var udpSock: DatagramSocket? = null
    private var tcpSock: Socket? = null
    private var tcpIn: DataInputStream? = null
    private var tcpOut: OutputStream? = null
    private var resolvedAddr: InetAddress? = null

    private var realm: String = ""
    private var nonce: String = ""
    var relayedAddrStr: String = ""
        private set

    private val sendLock = Any()
    private val pacerLock = Any()
    private val rateBps = maxOf(0.3, paceMbps) * 1_000_000.0 / 8.0
    private val maxBurst = 48000.0
    private var tokens = maxBurst
    private var lastPacerNs = System.nanoTime()

    private val rtpSeq = AtomicInteger(rng.nextInt(30000))
    private val pendingStun = ConcurrentHashMap<String, Pair<CountDownLatch, Array<StunMsg?>>>()
    val closed = AtomicBoolean(false)
    val txBytes = AtomicLong(0L)
    val rxBytes = AtomicLong(0L)
    @Volatile var lastRefreshMs = System.currentTimeMillis()

    private fun pad4(n: Int): Int = (n + 3) and 3.inv()
    private fun bytesToHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    private fun authKey(): ByteArray {
        val md = MessageDigest.getInstance("MD5")
        return md.digest("$username:$realm:$password".toByteArray(Charsets.UTF_8))
    }

    private fun xorEncodeAddr(ip: String, p: Int): ByteArray {
        val ipBytes = InetAddress.getByName(ip).address
        val xport = p xor (MAGIC ushr 16)
        val cookie = ByteBuffer.allocate(4).putInt(MAGIC).array()
        val out = ByteArray(8)
        out[0] = 0
        out[1] = 1
        out[2] = ((xport ushr 8) and 0xFF).toByte()
        out[3] = (xport and 0xFF).toByte()
        for (i in 0 until 4) out[4 + i] = (ipBytes[i].toInt() xor cookie[i].toInt()).toByte()
        return out
    }

    private fun xorDecodeAddr(v: ByteArray): Pair<String, Int>? {
        if (v.size < 8 || v[1].toInt() != 1) return null
        val xport = ((v[2].toInt() and 0xFF) shl 8) or (v[3].toInt() and 0xFF)
        val p = xport xor (MAGIC ushr 16)
        val cookie = ByteBuffer.allocate(4).putInt(MAGIC).array()
        val ipB = ByteArray(4)
        for (i in 0 until 4) ipB[i] = (v[4 + i].toInt() xor cookie[i].toInt()).toByte()
        return InetAddress.getByAddress(ipB).hostAddress!! to p
    }

    private fun buildAttr(atype: Int, value: ByteArray): ByteArray {
        val padded = pad4(value.size)
        val out = ByteArray(4 + padded)
        out[0] = ((atype ushr 8) and 0xFF).toByte()
        out[1] = (atype and 0xFF).toByte()
        out[2] = ((value.size ushr 8) and 0xFF).toByte()
        out[3] = (value.size and 0xFF).toByte()
        System.arraycopy(value, 0, out, 4, value.size)
        return out
    }

    private fun buildStun(mtype: Int, txid: ByteArray, attrs: List<Pair<Int, ByteArray>>, auth: Boolean): ByteArray {
        val chunks = mutableListOf<ByteArray>()
        for ((t, v) in attrs) chunks.add(buildAttr(t, v))
        if (auth) {
            chunks.add(buildAttr(ATTR_USERNAME, username.toByteArray(Charsets.UTF_8)))
            chunks.add(buildAttr(ATTR_REALM, realm.toByteArray(Charsets.UTF_8)))
            chunks.add(buildAttr(ATTR_NONCE, nonce.toByteArray(Charsets.UTF_8)))
        }
        var bodyLen = chunks.sumOf { it.size }
        if (auth) {
            val pre = ByteBuffer.allocate(20 + bodyLen)
            pre.putShort(mtype.toShort()).putShort((bodyLen + 24).toShort()).putInt(MAGIC).put(txid)
            for (c in chunks) pre.put(c)
            val mac = Mac.getInstance("HmacSHA1")
            mac.init(SecretKeySpec(authKey(), "HmacSHA1"))
            val mi = buildAttr(ATTR_MESSAGE_INTEGRITY, mac.doFinal(pre.array()))
            chunks.add(mi)
            bodyLen += mi.size
        }
        val preFp = ByteBuffer.allocate(20 + bodyLen)
        preFp.putShort(mtype.toShort()).putShort((bodyLen + 8).toShort()).putInt(MAGIC).put(txid)
        for (c in chunks) preFp.put(c)
        val crc = CRC32().apply { update(preFp.array()) }.value.toInt() xor 0x5354554E
        val fpAttr = buildAttr(ATTR_FINGERPRINT, ByteBuffer.allocate(4).putInt(crc).array())
        chunks.add(fpAttr)
        bodyLen += fpAttr.size

        val finalBuf = ByteBuffer.allocate(20 + bodyLen)
        finalBuf.putShort(mtype.toShort()).putShort(bodyLen.toShort()).putInt(MAGIC).put(txid)
        for (c in chunks) finalBuf.put(c)
        return finalBuf.array()
    }

    private fun parseStun(pkt: ByteArray): StunMsg? {
        if (pkt.size < 20) return null
        val bb = ByteBuffer.wrap(pkt)
        val mtype = bb.short.toInt() and 0xFFFF
        val mlen = bb.short.toInt() and 0xFFFF
        val cookie = bb.int
        if (cookie != MAGIC) return null
        val txid = ByteArray(12)
        bb.get(txid)
        var pos = 20
        val end = minOf(pkt.size, 20 + mlen)
        var rlm = ""
        var nnc = ""
        var ec = 0
        var er = ""
        var relIp: String? = null
        var relPort = 0
        var dataAttr: ByteArray? = null
        while (pos + 4 <= end) {
            val at = ((pkt[pos].toInt() and 0xFF) shl 8) or (pkt[pos + 1].toInt() and 0xFF)
            val al = ((pkt[pos + 2].toInt() and 0xFF) shl 8) or (pkt[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + al > end) break
            val v = pkt.copyOfRange(pos, pos + al)
            pos += pad4(al)
            when (at) {
                ATTR_REALM -> rlm = String(v, Charsets.UTF_8)
                ATTR_NONCE -> nnc = String(v, Charsets.UTF_8)
                ATTR_ERROR_CODE -> if (v.size >= 4) {
                    ec = (v[2].toInt() and 0x07) * 100 + (v[3].toInt() and 0xFF)
                    er = String(v, 4, v.size - 4, Charsets.UTF_8).trim()
                }
                ATTR_XOR_RELAYED_ADDR -> xorDecodeAddr(v)?.let { relIp = it.first; relPort = it.second }
                ATTR_DATA -> dataAttr = v
            }
        }
        return StunMsg(mtype, bytesToHex(txid), rlm, nnc, ec, er, relIp, relPort, dataAttr)
    }

    private fun sendRaw(data: ByteArray) {
        synchronized(sendLock) {
            if (closed.get()) return
            if (transport == "udp") {
                val s = udpSock ?: return
                s.send(DatagramPacket(data, data.size, resolvedAddr, port))
            } else {
                val os = tcpOut ?: return
                os.write(data)
                os.flush()
            }
            txBytes.addAndGet(data.size.toLong())
        }
    }

    fun recvOne(timeoutMs: Int = 350): RxPacket? {
        if (closed.get()) return null
        if (transport == "udp") {
            val s = udpSock ?: return null
            s.soTimeout = timeoutMs
            val buf = ByteArray(65535)
            val dp = DatagramPacket(buf, buf.size)
            try {
                s.receive(dp)
            } catch (_: SocketTimeoutException) {
                return null
            }
            val len = dp.length
            rxBytes.addAndGet(len.toLong())
            if (len >= 4 && (buf[0].toInt() and 0xC0) == 0x40) {
                val plen = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
                val end = minOf(len, 4 + plen)
                return RxPacket(false, null, buf.copyOfRange(4, end))
            }
            val msg = parseStun(buf.copyOf(len)) ?: return null
            if (msg.type == MSG_DATA_IND && msg.dataAttr != null) {
                return RxPacket(false, null, msg.dataAttr)
            }
            return RxPacket(true, msg, null)
        }

        val sock = tcpSock ?: return null
        val dis = tcpIn ?: return null
        sock.soTimeout = timeoutMs
        val hdr4 = ByteArray(4)
        try {
            dis.readFully(hdr4)
        } catch (_: SocketTimeoutException) {
            return null
        }
        rxBytes.addAndGet(4)
        val top2 = hdr4[0].toInt() and 0xC0
        return if (top2 == 0x40) {
            val plen = ((hdr4[2].toInt() and 0xFF) shl 8) or (hdr4[3].toInt() and 0xFF)
            val padded = pad4(plen)
            val body = ByteArray(padded)
            if (padded > 0) {
                sock.soTimeout = 4000
                dis.readFully(body)
                rxBytes.addAndGet(padded.toLong())
            }
            RxPacket(false, null, body.copyOf(plen))
        } else {
            val mlen = ((hdr4[2].toInt() and 0xFF) shl 8) or (hdr4[3].toInt() and 0xFF)
            val rest = ByteArray(16 + pad4(mlen))
            sock.soTimeout = 4000
            dis.readFully(rest)
            rxBytes.addAndGet(rest.size.toLong())
            val full = ByteArray(4 + rest.size)
            System.arraycopy(hdr4, 0, full, 0, 4)
            System.arraycopy(rest, 0, full, 4, rest.size)
            val msg = parseStun(full) ?: return null
            if (msg.type == MSG_DATA_IND && msg.dataAttr != null) {
                RxPacket(false, null, msg.dataAttr)
            } else {
                RxPacket(true, msg, null)
            }
        }
    }

    private fun syncStun(mtype: Int, attrs: List<Pair<Int, ByteArray>>, auth: Boolean): StunMsg {
        val txid = ByteArray(12).also { rng.nextBytes(it) }
        val txHex = bytesToHex(txid)
        val pkt = buildStun(mtype, txid, attrs, auth)
        val tries = if (transport == "udp") 3 else 1
        for (attempt in 0 until tries) {
            sendRaw(pkt)
            val dl = System.currentTimeMillis() + (if (tries > 1) 1800L else 5000L)
            while (System.currentTimeMillis() < dl && !closed.get()) {
                val rx = recvOne(350) ?: continue
                if (rx.isStun && rx.stun != null && rx.stun.txidHex == txHex) {
                    return rx.stun
                }
            }
        }
        throw SocketTimeoutException("TURN STUN timeout (Ch#$chIdx)")
    }

    fun dispatchStunReply(msg: StunMsg) {
        val entry = pendingStun.remove(msg.txidHex) ?: return
        entry.second[0] = msg
        entry.first.countDown()
    }

    private fun asyncStun(mtype: Int, attrs: List<Pair<Int, ByteArray>>): StunMsg {
        for (attempt in 0 until 2) {
            val txid = ByteArray(12).also { rng.nextBytes(it) }
            val txHex = bytesToHex(txid)
            val pkt = buildStun(mtype, txid, attrs, true)
            val latch = CountDownLatch(1)
            val box = arrayOfNulls<StunMsg>(1)
            pendingStun[txHex] = latch to box
            sendRaw(pkt)
            val ok = latch.await(3000, TimeUnit.MILLISECONDS)
            pendingStun.remove(txHex)
            if (ok && box[0] != null) {
                val r = box[0]!!
                if (r.errCode == 438 && r.nonce.isNotEmpty() && attempt == 0) {
                    nonce = r.nonce
                    continue
                }
                return r
            }
        }
        throw SocketTimeoutException("TURN async refresh timeout")
    }

    fun connectAndBind() {
        resolvedAddr = InetAddress.getByName(host)
        if (transport == "udp") {
            val s = DatagramSocket()
            protectUdp(s)
            s.receiveBufferSize = 1024 * 1024
            s.sendBufferSize = 1024 * 1024
            udpSock = s
        } else {
            val raw = Socket()
            protectTcp(raw)
            raw.tcpNoDelay = true
            raw.receiveBufferSize = 1024 * 1024
            raw.sendBufferSize = 1024 * 1024
            raw.connect(InetSocketAddress(resolvedAddr, port), 5000)
            val sock: Socket = if (transport == "tls") {
                val tm = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}
                    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, tm, rng)
                val sslSock = ctx.socketFactory.createSocket(raw, host, port, true) as SSLSocket
                sslSock.soTimeout = 5000
                sslSock.startHandshake()
                sslSock
            } else {
                raw
            }
            tcpSock = sock
            tcpIn = DataInputStream(sock.getInputStream())
            tcpOut = sock.getOutputStream()
        }

        val reqTr = listOf(ATTR_REQUESTED_TRANSPORT to byteArrayOf(17, 0, 0, 0))
        val r1 = syncStun(MSG_ALLOCATE_REQ, reqTr, auth = false)
        val r2 = if (r1.errCode == 401) {
            if (r1.realm.isNotEmpty()) realm = r1.realm
            if (r1.nonce.isNotEmpty()) nonce = r1.nonce
            var rr = syncStun(MSG_ALLOCATE_REQ, reqTr, auth = true)
            if (rr.errCode == 438 && rr.nonce.isNotEmpty()) {
                nonce = rr.nonce
                rr = syncStun(MSG_ALLOCATE_REQ, reqTr, auth = true)
            }
            rr
        } else r1
        if (r2.type != MSG_ALLOCATE_OK || r2.relayedIp == null) {
            throw IllegalStateException("Ch#$chIdx Allocate failed [${r2.errCode}] ${r2.errReason}")
        }
        relayedAddrStr = "${r2.relayedIp}:${r2.relayedPort}"

        val peerAttr = ATTR_XOR_PEER_ADDR to xorEncodeAddr(peerHost, peerPort)
        val rp = syncStun(MSG_CREATE_PERM_REQ, listOf(peerAttr), auth = true)
        if (rp.type != MSG_CREATE_PERM_OK) {
            throw IllegalStateException("Ch#$chIdx CreatePermission failed [${rp.errCode}] ${rp.errReason}")
        }
        val chAttr = ATTR_CHANNEL_NUMBER to byteArrayOf(
            ((CHANNEL_NUM ushr 8) and 0xFF).toByte(),
            (CHANNEL_NUM and 0xFF).toByte(),
            0, 0
        )
        val rb = syncStun(MSG_CHANNEL_BIND_REQ, listOf(chAttr, peerAttr), auth = true)
        if (rb.type != MSG_CHANNEL_BIND_OK) {
            throw IllegalStateException("Ch#$chIdx ChannelBind failed [${rb.errCode}] ${rb.errReason}")
        }
        lastRefreshMs = System.currentTimeMillis()
    }

    fun refresh(): Boolean {
        return try {
            val lt = ByteBuffer.allocate(4).putInt(600).array()
            var r = asyncStun(MSG_REFRESH_REQ, listOf(ATTR_LIFETIME to lt))
            if (r.type != MSG_REFRESH_OK && r.errCode == 438 && r.nonce.isNotEmpty()) {
                nonce = r.nonce
                if (r.realm.isNotEmpty()) realm = r.realm
                r = asyncStun(MSG_REFRESH_REQ, listOf(ATTR_LIFETIME to lt))
            }
            if (r.type != MSG_REFRESH_OK) return false
            val peerAttr = ATTR_XOR_PEER_ADDR to xorEncodeAddr(peerHost, peerPort)
            val chAttr = ATTR_CHANNEL_NUMBER to byteArrayOf(
                ((CHANNEL_NUM ushr 8) and 0xFF).toByte(),
                (CHANNEL_NUM and 0xFF).toByte(),
                0, 0
            )
            var rb = asyncStun(MSG_CHANNEL_BIND_REQ, listOf(chAttr, peerAttr))
            if (rb.type != MSG_CHANNEL_BIND_OK && rb.errCode == 438 && rb.nonce.isNotEmpty()) {
                nonce = rb.nonce
                if (rb.realm.isNotEmpty()) realm = rb.realm
                rb = asyncStun(MSG_CHANNEL_BIND_REQ, listOf(chAttr, peerAttr))
            }
            lastRefreshMs = System.currentTimeMillis()
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun paceConsume(bytes: Int) {
        while (!closed.get()) {
            var sleepMs = 0L
            synchronized(pacerLock) {
                val now = System.nanoTime()
                val elapsedSec = (now - lastPacerNs) / 1_000_000_000.0
                lastPacerNs = now
                tokens = minOf(maxBurst, tokens + elapsedSec * rateBps)
                if (tokens >= bytes) {
                    tokens -= bytes
                    return
                }
                val need = bytes - tokens
                sleepMs = maxOf(1L, minOf(12L, ((need / rateBps) * 1000.0).toLong()))
            }
            try { Thread.sleep(sleepMs) } catch (_: InterruptedException) { return }
        }
    }

    fun sendRtpEncrypted(encBlob: ByteArray, bypassPacer: Boolean = false, wireStamp: AtomicLong? = null) {
        if (closed.get()) return
        val seq = rtpSeq.incrementAndGet() and 0xFFFF
        val rtp = MirageTurnCrypto.wrapRtp(encBlob, seq, chIdx)
        if (!bypassPacer) paceConsume(rtp.size + 4)
        if (closed.get()) return
        val paddedLen = if (transport == "udp") rtp.size else pad4(rtp.size)
        val wire = ByteArray(4 + paddedLen)
        wire[0] = ((CHANNEL_NUM ushr 8) and 0xFF).toByte()
        wire[1] = (CHANNEL_NUM and 0xFF).toByte()
        wire[2] = ((rtp.size ushr 8) and 0xFF).toByte()
        wire[3] = (rtp.size and 0xFF).toByte()
        System.arraycopy(rtp, 0, wire, 4, rtp.size)
        sendRaw(wire)
        wireStamp?.set(System.currentTimeMillis())
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        // Освобождаем слот квоты VK TURN (lifetime=0), чтобы не ловить [486] Allocation Quota Reached
        if (relayedAddrStr.isNotEmpty() && realm.isNotEmpty() && nonce.isNotEmpty()) {
            try {
                val txid = ByteArray(12).also { rng.nextBytes(it) }
                val lt0 = ByteBuffer.allocate(4).putInt(0).array()
                val pkt = buildStun(MSG_REFRESH_REQ, txid, listOf(ATTR_LIFETIME to lt0), auth = true)
                if (transport == "udp") {
                    udpSock?.send(DatagramPacket(pkt, pkt.size, resolvedAddr, port))
                } else {
                    tcpOut?.write(pkt)
                    tcpOut?.flush()
                }
            } catch (_: Exception) {}
        }
        try { udpSock?.close() } catch (_: Exception) {}
        try { tcpSock?.close() } catch (_: Exception) {}
        udpSock = null
        tcpSock = null
    }
}

class MirageArqStream(
    val streamId: Int,
    private val sendFn: (Int, Int, Int, Int, Int, ByteArray, AtomicLong?) -> Boolean,
    private val onDataFn: (Int, Int, ByteArray) -> Unit,
    private val onCloseFn: () -> Unit
) {
    companion object {
        private const val WINDOW_PKTS = 64
        private const val BASE_RETX_MS = 140L
    }

    private data class Unacked(
        val ftype: Int,
        val flags: Int,
        val payload: ByteArray,
        var enqMs: Long,
        var wireStamp: AtomicLong,
        var retx: Int = 0,
        var sacked: Boolean = false,
        var queued: Boolean = true
    )

    private val lock = ReentrantLock()
    private val canSend = lock.newCondition()
    private val deliverLock = ReentrantLock()

    private var nextTxSeq = 0
    private val txUnacked = TreeMap<Int, Unacked>()
    private var srttMs = 80.0

    private var rxExpected = 0
    private val rxOoo = HashMap<Int, Triple<Int, Int, ByteArray>>()
    private var rxSinceAck = 0
    private var ackDirtyMs = 0L

    @Volatile var closed = false
    @Volatile var lastActivityMs = System.currentTimeMillis()

    fun hasUnackedTx(): Boolean = lock.withLock { txUnacked.isNotEmpty() }

    fun queueReliable(
        ftype: Int,
        payload: ByteArray = ByteArray(0),
        flags: Int = MirageTurnCrypto.FLAG_RELIABLE,
        waitMs: Long = 15000L
    ): Boolean {
        val dl = System.currentTimeMillis() + waitMs
        val seq: Int
        val ackNow: Int
        val ws = AtomicLong(0L)
        lock.withLock {
            while (txUnacked.size >= WINDOW_PKTS && !closed) {
                val rem = dl - System.currentTimeMillis()
                if (rem <= 0) return false
                canSend.awaitNanos(minOf(100L, rem) * 1_000_000L)
            }
            if (closed && ftype != MirageTurnCrypto.FT_TCP_CLOSE) return false
            seq = nextTxSeq++
            ackNow = rxExpected
            val fl = flags or MirageTurnCrypto.FLAG_RELIABLE
            val nowMs = System.currentTimeMillis()
            txUnacked[seq] = Unacked(ftype, fl, payload, nowMs, ws)
            rxSinceAck = 0
            ackDirtyMs = 0L
            lastActivityMs = nowMs
        }
        val ok = sendFn(ftype, flags or MirageTurnCrypto.FLAG_RELIABLE, streamId, seq, ackNow, payload, ws)
        if (!ok) {
            lock.withLock { txUnacked[seq]?.queued = false }
        }
        return true
    }

    fun onAckReceived(ackNum: Int, sackMask: Int) {
        val now = System.currentTimeMillis()
        val fastRetx = mutableListOf<Triple<Int, Unacked, AtomicLong>>()
        var ackNow = 0
        lock.withLock {
            lastActivityMs = now
            var removedAny = false
            val it = txUnacked.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (e.key < ackNum) {
                    val wt = e.value.wireStamp.get()
                    if (e.value.retx == 0 && wt > 0L) {
                        val rtt = maxOf(10.0, minOf(1200.0, (now - wt).toDouble()))
                        srttMs = 0.8 * srttMs + 0.2 * rtt
                    }
                    it.remove()
                    removedAny = true
                } else break
            }
            if (sackMask != 0 && !closed) {
                var highest = ackNum
                for (bit in 0 until 32) {
                    if ((sackMask and (1 shl bit)) != 0) {
                        val sSeq = ackNum + 1 + bit
                        txUnacked[sSeq]?.let {
                            it.sacked = true
                            if (sSeq > highest) highest = sSeq
                        }
                    }
                }
                // RFC 6675-стиль: быстрый повтор только если пакет реально ушёл в сокет (wireStamp > 0),
                // выше него подтверждено >= 3 пакета и прошло >= max(65мс, 1.15 * srttMs). Лимит: 6 за один SACK.
                val sackedSeqs = txUnacked.entries.filter { it.value.sacked }.map { it.key }
                if (sackedSeqs.size >= 3) {
                    val minWait = maxOf(65L, (srttMs * 1.15).toLong())
                    for ((s, ent) in txUnacked) {
                        if (fastRetx.size >= 6 || s >= highest) break
                        if (ent.sacked) continue
                        val wt = ent.wireStamp.get()
                        if (wt <= 0L) continue
                        val aboveCnt = sackedSeqs.count { it > s }
                        if (aboveCnt >= 3 && (now - wt) >= minWait) {
                            val newWs = AtomicLong(0L)
                            ent.enqMs = now
                            ent.wireStamp = newWs
                            ent.queued = true
                            ent.retx++
                            fastRetx.add(Triple(s, ent, newWs))
                        }
                    }
                }
                ackNow = rxExpected
            }
            if (removedAny) canSend.signalAll()
        }
        for ((s, ent, ws) in fastRetx) {
            val ok = sendFn(ent.ftype, ent.flags, streamId, s, ackNow, ent.payload, ws)
            if (!ok) {
                lock.withLock { txUnacked[s]?.queued = false }
            }
        }
    }

    fun onReliablePacket(ftype: Int, flags: Int, seq: Int, ack: Int, payload: ByteArray) {
        onAckReceived(ack, 0)
        var sendAckNow = false
        lock.withLock {
            lastActivityMs = System.currentTimeMillis()
            if (seq >= rxExpected) {
                if (seq - rxExpected <= 256) {
                    rxOoo[seq] = Triple(ftype, flags, payload)
                }
                if (seq > rxExpected) sendAckNow = true
            } else {
                sendAckNow = true
            }
            rxSinceAck++
            if (rxSinceAck >= 2 || ftype == MirageTurnCrypto.FT_TCP_OPEN_OK || ftype == MirageTurnCrypto.FT_TCP_CLOSE) {
                sendAckNow = true
            } else if (ackDirtyMs == 0L) {
                ackDirtyMs = System.currentTimeMillis()
            }
        }

        deliverLock.withLock {
            while (true) {
                val item = lock.withLock {
                    val v = rxOoo.remove(rxExpected)
                    if (v != null) rxExpected++
                    v
                } ?: break
                if (item.first == MirageTurnCrypto.FT_TCP_CLOSE) {
                    closeLocal(notify = true)
                } else {
                    onDataFn(item.first, item.second, item.third)
                }
            }
        }

        if (sendAckNow) {
            var ackVal = 0
            var sackMask = 0
            lock.withLock {
                ackVal = rxExpected
                for (bit in 0 until 32) {
                    if (rxOoo.containsKey(ackVal + 1 + bit)) sackMask = sackMask or (1 shl bit)
                }
                rxSinceAck = 0
                ackDirtyMs = 0L
            }
            val pl = ByteBuffer.allocate(4).putInt(sackMask).array()
            sendFn(MirageTurnCrypto.FT_ACK, 0, streamId, 0, ackVal, pl, null)
        }
    }

    fun tick(now: Long): Boolean {
        val retxList = mutableListOf<Triple<Int, Unacked, AtomicLong>>()
        var delayedAck: Pair<Int, Int>? = null
        var ackNow = 0
        var dead = false
        lock.withLock {
            val rto = maxOf(BASE_RETX_MS, minOf(1600L, (srttMs * 2.4).toLong()))
            ackNow = rxExpected
            for ((s, ent) in txUnacked) {
                if (ent.sacked) continue
                val wt = ent.wireStamp.get()
                val refMs = if (wt <= 0L) {
                    if (ent.queued && (now - ent.enqMs) < 2000L) continue
                    ent.enqMs
                } else {
                    wt
                }
                val mult = when (minOf(ent.retx, 4)) {
                    0 -> 1.0; 1 -> 1.35; 2 -> 1.82; 3 -> 2.45; else -> 3.2
                }
                if (now - refMs >= (rto * mult).toLong()) {
                    if (ent.retx >= 8) {
                        dead = true
                        break
                    }
                    val newWs = AtomicLong(0L)
                    ent.enqMs = now
                    ent.wireStamp = newWs
                    ent.queued = true
                    ent.retx++
                    retxList.add(Triple(s, ent, newWs))
                }
            }
            if (ackDirtyMs > 0L && (now - ackDirtyMs) >= 4L) {
                var sack = 0
                for (bit in 0 until 32) {
                    if (rxOoo.containsKey(rxExpected + 1 + bit)) sack = sack or (1 shl bit)
                }
                delayedAck = rxExpected to sack
                rxSinceAck = 0
                ackDirtyMs = 0L
            }
            if (closed && txUnacked.isEmpty() && (now - lastActivityMs) > 2000L) return false
            if ((now - lastActivityMs) > 180_000L) dead = true
        }
        if (dead) {
            resetLocal(notify = true)
            return false
        }
        for ((s, ent, ws) in retxList) {
            val ok = sendFn(ent.ftype, ent.flags, streamId, s, ackNow, ent.payload, ws)
            if (!ok) {
                lock.withLock { txUnacked[s]?.queued = false }
            }
        }
        delayedAck?.let { (av, sm) ->
            sendFn(MirageTurnCrypto.FT_ACK, 0, streamId, 0, av, ByteBuffer.allocate(4).putInt(sm).array(), null)
        }
        return true
    }

    fun closeLocal(notify: Boolean) {
        val wasClosed = lock.withLock {
            val prev = closed
            closed = true
            canSend.signalAll()
            prev
        }
        if (notify && !wasClosed) {
            try { onCloseFn() } catch (_: Exception) {}
        }
    }

    fun resetLocal(notify: Boolean) {
        val wasClosed = lock.withLock {
            val prev = closed
            closed = true
            txUnacked.clear()
            rxOoo.clear()
            ackDirtyMs = 0L
            canSend.signalAll()
            prev
        }
        if (notify && !wasClosed) {
            try { onCloseFn() } catch (_: Exception) {}
        }
    }
}

class MirageTurnEngine(
    val cfg: MirageTurnInviteConfig,
    private val protectUdp: (DatagramSocket) -> Boolean,
    private val protectTcp: (Socket) -> Boolean,
    private val logCb: (String) -> Unit
) {
    private val crypto = MirageTurnCrypto(cfg.pskBytes, MirageTurnCrypto.DIR_ANDROID_TO_PC)
    private val sessionId = ByteArray(8).also { SecureRandom().nextBytes(it) }
    private val stopFlag = AtomicBoolean(false)

    private class TxItem(
        val prio: Int,
        val order: Long,
        val bypassPacer: Boolean,
        val wireStamp: AtomicLong?,
        val enc: ByteArray
    ) : Comparable<TxItem> {
        override fun compareTo(other: TxItem): Int {
            val c = prio.compareTo(other.prio)
            return if (c != 0) c else order.compareTo(other.order)
        }
    }

    private val channels = mutableListOf<MirageTurnChannel>()
    private val txQueues = mutableListOf<PriorityBlockingQueue<TxItem>>()
    private val txOrder = AtomicLong(0L)
    private val rrIdx = AtomicInteger(0)

    private val streams = ConcurrentHashMap<Int, MirageArqStream>()
    private val rstSentMs = ConcurrentHashMap<Int, Long>()
    private val udpCallbacks = ConcurrentHashMap<Int, (String, Int, ByteArray) -> Unit>()
    private val nextSid = AtomicInteger(1)
    private val ackedChannels = ConcurrentHashMap.newKeySet<Int>()
    @Volatile private var allHelloLatch = CountDownLatch(1)

    @Volatile var connected = false
    @Volatile var pingMs = 0L
    @Volatile var lastRxMs = System.currentTimeMillis()
    @Volatile var refreshFailed = false

    fun isLinkDead(maxIdleMs: Long = 26_000L): Boolean {
        if (stopFlag.get() || !connected) return true
        if (refreshFailed) return true
        if (activeChannelCount() == 0) return true
        return (System.currentTimeMillis() - lastRxMs) > maxIdleMs
    }

    fun totalTxBytes(): Long = channels.sumOf { it.txBytes.get() }
    fun totalRxBytes(): Long = channels.sumOf { it.rxBytes.get() }
    fun activeChannelCount(): Int = channels.count { !it.closed.get() }
    fun totalChannelCount(): Int = channels.size
    fun activeStreamCount(): Int = streams.size

    fun start(handshakeTimeoutMs: Long = 8500L): Boolean {
        stopFlag.set(false)
        ackedChannels.clear()
        channels.clear()
        txQueues.clear()

        for ((idx, relayPair) in cfg.relays.withIndex()) {
            val (pcIp, pcPort) = relayPair
            val localIdx = channels.size
            val ch = MirageTurnChannel(
                chIdx = localIdx,
                host = cfg.host,
                port = cfg.port,
                transport = cfg.transport,
                username = cfg.username,
                password = cfg.password,
                peerHost = pcIp,
                peerPort = pcPort,
                paceMbps = cfg.paceMbps,
                protectUdp = protectUdp,
                protectTcp = protectTcp
            )
            try {
                ch.connectAndBind()
                channels.add(ch)
                txQueues.add(PriorityBlockingQueue(128))
                logCb("✓ VK-TURN Ch#$localIdx готов (${cfg.transport.uppercase()} ${cfg.host}:${cfg.port} · Relay ${ch.relayedAddrStr})")
            } catch (e: Exception) {
                try { ch.close() } catch (_: Exception) {}
                if (channels.isEmpty()) throw e
                logCb("[WARN] VK-TURN Ch#$idx пропущен (${e.message}) — работаю на ${channels.size} кан.")
                if (e.message?.contains("486") == true) break
            }
        }

        for (ch in channels) {
            Thread({ rxLoop(ch) }, "MirageTurnRX-${ch.chIdx}").apply { isDaemon = true; start() }
            Thread({ txLoop(ch) }, "MirageTurnTX-${ch.chIdx}").apply { isDaemon = true; start() }
        }
        Thread({ maintenanceLoop() }, "MirageTurnMaint").apply { isDaemon = true; start() }

        val totalCh = channels.size
        allHelloLatch = CountDownLatch(totalCh.coerceAtLeast(1))
        val dl = System.currentTimeMillis() + handshakeTimeoutMs
        var firstAckAtMs = 0L
        while (!stopFlag.get() && ackedChannels.size < totalCh) {
            val now = System.currentTimeMillis()
            if (now >= dl) break
            if (ackedChannels.isNotEmpty()) {
                if (firstAckAtMs == 0L) firstAckAtMs = now
                if ((now - firstAckAtMs) >= 1800L) break
            }
            for (ch in channels) {
                if (!ch.closed.get() && !ackedChannels.contains(ch.chIdx)) {
                    sendHelloOnChannel(ch.chIdx)
                }
            }
            val waitStep = if (ackedChannels.isNotEmpty()) 150L else 300L
            allHelloLatch.await(waitStep, TimeUnit.MILLISECONDS)
        }
        connected = ackedChannels.isNotEmpty()
        if (connected) {
            logCb("✓ VK-TURN хэндшейк завершён: подтверждено ${ackedChannels.size}/$totalCh кан.")
        }
        return connected
    }

    fun openTcpStream(host: String, port: Int, onData: (Int, Int, ByteArray) -> Unit, onClose: () -> Unit): MirageArqStream {
        val sid = nextSid.getAndIncrement()
        val st = MirageArqStream(
            streamId = sid,
            sendFn = { ft, fl, s, sq, ak, pl, ws -> sendFrame(ft, fl, s, sq, ak, pl, wireStamp = ws) },
            onDataFn = onData,
            onCloseFn = {
                streams.remove(sid)
                onClose()
            }
        )
        streams[sid] = st
        val hBytes = host.toByteArray(Charsets.UTF_8)
        val pl = ByteBuffer.allocate(2 + hBytes.size).putShort(port.toShort()).put(hBytes).array()
        st.queueReliable(MirageTurnCrypto.FT_TCP_OPEN, pl)
        return st
    }

    fun closeTcpStream(st: MirageArqStream) {
        if (!st.closed) {
            if (!st.hasUnackedTx()) {
                // Исходящих неподтверждённых данных нет — шлём мгновенный RST, чтобы ПК сразу остановил отправку!
                sendFrame(MirageTurnCrypto.FT_TCP_CLOSE, MirageTurnCrypto.FLAG_RST, st.streamId, 0, 0, byteArrayOf(0x72, 0x73, 0x74))
                st.resetLocal(notify = false)
                streams.remove(st.streamId)
                return
            }
            st.queueReliable(MirageTurnCrypto.FT_TCP_CLOSE, ByteArray(0), MirageTurnCrypto.FLAG_RELIABLE or MirageTurnCrypto.FLAG_FIN, 1500L)
            st.closeLocal(notify = false)
        } else {
            streams.remove(st.streamId)
        }
    }

    private fun sendRstThrottled(streamId: Int, ackVal: Int) {
        val now = System.currentTimeMillis()
        val prev = rstSentMs[streamId] ?: 0L
        if (now - prev < 120L) return
        if (rstSentMs.size > 512) rstSentMs.clear()
        rstSentMs[streamId] = now
        sendFrame(MirageTurnCrypto.FT_TCP_CLOSE, MirageTurnCrypto.FLAG_RST, streamId, 0, ackVal, byteArrayOf(0x72, 0x73, 0x74))
    }

    fun registerUdpSession(cb: (String, Int, ByteArray) -> Unit): Int {
        val sid = nextSid.getAndIncrement()
        udpCallbacks[sid] = cb
        return sid
    }

    fun unregisterUdpSession(sid: Int) {
        udpCallbacks.remove(sid)
    }

    fun sendUdpDatagram(sessId: Int, host: String, port: Int, data: ByteArray) {
        val hBytes = host.toByteArray(Charsets.UTF_8)
        if (hBytes.size > 255 || data.size > MirageTurnCrypto.MAX_CHUNK_SIZE - 16) return
        val pl = ByteBuffer.allocate(3 + hBytes.size + data.size)
            .putShort(port.toShort())
            .put(hBytes.size.toByte())
            .put(hBytes)
            .put(data)
            .array()
        sendFrame(MirageTurnCrypto.FT_UDP_DGRAM, 0, sessId, 0, 0, pl)
    }

    private fun sendHelloOnChannel(chIdx: Int) {
        val pl = ByteArray(10)
        System.arraycopy(sessionId, 0, pl, 0, 8)
        pl[8] = chIdx.toByte()
        pl[9] = channels.size.toByte()
        sendFrame(MirageTurnCrypto.FT_HELLO, 0, 0, 0, 0, pl, forceCh = chIdx)
    }

    private fun pickChannel(streamId: Int = 0): Int {
        val n = channels.size
        if (n == 0) return -1
        // Маршрутизируем потоки ТОЛЬКО в подтверждённые ПК каналы (HELLO_ACK), чтобы не терять первые TCP на непривязанном Ch#1!
        val confirmed = ArrayList<Int>(n)
        for (i in 0 until n) {
            if (!channels[i].closed.get() && ackedChannels.contains(i)) {
                confirmed.add(i)
            }
        }
        if (confirmed.isNotEmpty()) {
            if (streamId > 0) {
                return confirmed[streamId % confirmed.size]
            }
            var best = confirmed[0]
            var bestSize = txQueues[best].size
            for (i in 1 until confirmed.size) {
                val ci = confirmed[i]
                val qs = txQueues[ci].size
                if (qs < bestSize) {
                    bestSize = qs
                    best = ci
                }
            }
            return best
        }
        if (streamId > 0) {
            val pref = streamId % n
            if (!channels[pref].closed.get()) {
                return pref
            }
        }
        val start = ((rrIdx.getAndIncrement() % n) + n) % n
        var best = -1
        var bestSize = Int.MAX_VALUE
        for (off in 0 until n) {
            val i = (start + off) % n
            if (!channels[i].closed.get()) {
                val qs = txQueues[i].size
                if (qs < bestSize) {
                    bestSize = qs
                    best = i
                }
            }
        }
        return best
    }

    private fun isHighPriority(ftype: Int): Boolean {
        return ftype == MirageTurnCrypto.FT_HELLO ||
            ftype == MirageTurnCrypto.FT_HELLO_ACK ||
            ftype == MirageTurnCrypto.FT_PING ||
            ftype == MirageTurnCrypto.FT_PONG ||
            ftype == MirageTurnCrypto.FT_ACK ||
            ftype == MirageTurnCrypto.FT_UDP_DGRAM ||
            ftype == MirageTurnCrypto.FT_TCP_OPEN ||
            ftype == MirageTurnCrypto.FT_TCP_OPEN_OK ||
            ftype == MirageTurnCrypto.FT_TCP_CLOSE
    }

    private fun sendFrame(
        ftype: Int,
        flags: Int,
        streamId: Int,
        seq: Int,
        ack: Int,
        payload: ByteArray,
        forceCh: Int? = null,
        wireStamp: AtomicLong? = null
    ): Boolean {
        if (stopFlag.get()) return false
        val chI = forceCh ?: pickChannel(streamId)
        if (chI < 0 || chI >= channels.size) return false
        val plain = MirageTurnCrypto.packFrame(ftype, flags, streamId, seq, ack, payload)
        val enc = crypto.encrypt(plain, chI)
        val q = txQueues[chI]
        val hi = isHighPriority(ftype)
        if (!hi && q.size >= 512) return false
        return q.offer(TxItem(if (hi) 0 else 1, txOrder.getAndIncrement(), hi, wireStamp, enc))
    }

    private fun txLoop(ch: MirageTurnChannel) {
        val q = txQueues[ch.chIdx]
        while (!stopFlag.get() && !ch.closed.get()) {
            val item = try { q.poll(200, TimeUnit.MILLISECONDS) } catch (_: InterruptedException) { break } ?: continue
            try {
                ch.sendRtpEncrypted(item.enc, bypassPacer = item.bypassPacer, wireStamp = item.wireStamp)
            } catch (e: Exception) {
                if (!stopFlag.get()) logCb("[WARN] VK-TURN Ch#${ch.chIdx} TX: ${e.message}")
            }
        }
    }

    private fun rxLoop(ch: MirageTurnChannel) {
        while (!stopFlag.get() && !ch.closed.get()) {
            val rx = try {
                ch.recvOne(350)
            } catch (e: Exception) {
                if (!stopFlag.get() && !ch.closed.get()) {
                    logCb("[WARN] VK-TURN Ch#${ch.chIdx} RX: ${e.message}")
                    try { Thread.sleep(200) } catch (_: InterruptedException) { break }
                }
                continue
            } ?: continue

            if (rx.isStun && rx.stun != null) {
                ch.dispatchStunReply(rx.stun)
                continue
            }
            val raw = rx.payload ?: continue
            val rtpInner = MirageTurnCrypto.unwrapRtp(raw) ?: continue
            val plain = crypto.decrypt(rtpInner, MirageTurnCrypto.DIR_PC_TO_ANDROID) ?: continue
            val fr = crypto.unpackFrame(plain) ?: continue
            handleFrame(ch, fr)
        }
    }

    private fun handleFrame(ch: MirageTurnChannel, fr: MirageTurnCrypto.Frame) {
        lastRxMs = System.currentTimeMillis()
        when (fr.ftype) {
            MirageTurnCrypto.FT_HELLO_ACK -> {
                val ackIdx = if (fr.payload.size >= 9) (fr.payload[8].toInt() and 0xFF) else ch.chIdx
                val idxToMark = if (ackIdx in 0 until channels.size) ackIdx else ch.chIdx
                if (ackedChannels.add(idxToMark)) {
                    allHelloLatch.countDown()
                    logCb("✓ VK-TURN Ch#$idxToMark подтверждён ПК (HELLO_ACK · ${ackedChannels.size}/${channels.size})")
                }
            }
            MirageTurnCrypto.FT_PING -> sendFrame(MirageTurnCrypto.FT_PONG, 0, 0, 0, 0, fr.payload, forceCh = ch.chIdx)
            MirageTurnCrypto.FT_PONG -> if (fr.payload.size >= 8) {
                val t0 = ByteBuffer.wrap(fr.payload).long
                pingMs = maxOf(1L, System.currentTimeMillis() - t0)
            }
            MirageTurnCrypto.FT_ACK -> {
                val sack = if (fr.payload.size >= 4) ByteBuffer.wrap(fr.payload).int else 0
                streams[fr.streamId]?.onAckReceived(fr.ack, sack)
            }
            MirageTurnCrypto.FT_UDP_DGRAM -> {
                if (fr.payload.size >= 4) {
                    val bb = ByteBuffer.wrap(fr.payload)
                    val p = bb.short.toInt() and 0xFFFF
                    val hlen = bb.get().toInt() and 0xFF
                    if (fr.payload.size >= 3 + hlen) {
                        val h = String(fr.payload, 3, hlen, Charsets.UTF_8)
                        val dg = fr.payload.copyOfRange(3 + hlen, fr.payload.size)
                        udpCallbacks[fr.streamId]?.invoke(h, p, dg)
                    }
                }
            }
            else -> {
                if (fr.ftype == MirageTurnCrypto.FT_TCP_CLOSE &&
                    ((fr.flags and MirageTurnCrypto.FLAG_RST) != 0 || (fr.flags and MirageTurnCrypto.FLAG_RELIABLE) == 0)
                ) {
                    streams.remove(fr.streamId)?.resetLocal(notify = true)
                    return
                }
                val st = streams[fr.streamId]
                if (st != null && !st.closed) {
                    st.onReliablePacket(fr.ftype, fr.flags, fr.seq, fr.ack, fr.payload)
                } else if (st != null && st.closed) {
                    if (fr.ftype == MirageTurnCrypto.FT_TCP_CLOSE) {
                        st.onReliablePacket(fr.ftype, fr.flags, fr.seq, fr.ack, fr.payload)
                    } else if (fr.ftype == MirageTurnCrypto.FT_TCP_DATA || fr.ftype == MirageTurnCrypto.FT_TCP_OPEN_OK) {
                        sendRstThrottled(fr.streamId, fr.seq + 1)
                    }
                } else if (fr.ftype == MirageTurnCrypto.FT_TCP_DATA || fr.ftype == MirageTurnCrypto.FT_TCP_OPEN_OK) {
                    // Поток уже закрыт на телефоне — сразу шлём RST на ПК, чтобы убрать зомби-повторы!
                    sendRstThrottled(fr.streamId, fr.seq + 1)
                }
            }
        }
    }

    private fun maintenanceLoop() {
        var lastPing = 0L
        var lastReHello = 0L
        while (!stopFlag.get()) {
            val now = System.currentTimeMillis()
            val it = streams.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (!e.value.tick(now)) it.remove()
            }
            for (ch in channels) {
                if (!ch.closed.get() && (now - ch.lastRefreshMs) >= 180_000L) {
                    ch.lastRefreshMs = now
                    Thread({
                        if (ch.refresh()) {
                            logCb("↻ VK-TURN Ch#${ch.chIdx} Refresh OK")
                        } else {
                            refreshFailed = true
                            logCb("[WARN] VK-TURN Ch#${ch.chIdx} Refresh сбой -> автопереподключение")
                        }
                    }, "MirageTurnRef-${ch.chIdx}").apply { isDaemon = true; start() }
                }
            }
            if (connected && ackedChannels.size < channels.size && (now - lastReHello) >= 2_000L) {
                lastReHello = now
                for (ch in channels) {
                    if (!ch.closed.get() && !ackedChannels.contains(ch.chIdx)) {
                        sendHelloOnChannel(ch.chIdx)
                    }
                }
            }
            if (connected && (now - lastPing) >= 8_000L) {
                lastPing = now
                val ts = ByteBuffer.allocate(8).putLong(now).array()
                for (ch in channels) {
                    if (!ch.closed.get()) {
                        if (ackedChannels.contains(ch.chIdx)) {
                            sendFrame(MirageTurnCrypto.FT_PING, 0, 0, 0, 0, ts, forceCh = ch.chIdx)
                        } else {
                            sendHelloOnChannel(ch.chIdx)
                        }
                    }
                }
            }
            try { Thread.sleep(8) } catch (_: InterruptedException) { break }
        }
    }

    fun stop() {
        stopFlag.set(true)
        connected = false
        for (st in streams.values) st.closeLocal(notify = true)
        streams.clear()
        udpCallbacks.clear()
        ackedChannels.clear()
        for (ch in channels) ch.close()
        channels.clear()
    }
}
