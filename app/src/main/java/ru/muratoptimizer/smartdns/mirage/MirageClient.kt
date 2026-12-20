package ru.muratoptimizer.smartdns.mirage

import android.content.Context
import android.net.Network
import android.os.PowerManager
import org.json.JSONObject
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.SettingsSnapshot
import ru.muratoptimizer.smartdns.WifiProfileMonitor
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

data class MirageRuntimeSnapshot(
    val running: Boolean = false,
    val statusText: String = "Выключен",
    val activeStreams: Int = 0,
    val chunksDownloaded: Long = 0L,
    val chunksUploaded: Long = 0L,
    val lastSeq: Long = 0L,
    val lastError: String = ""
)

object MirageStateBus {
    @Volatile
    var snapshot: MirageRuntimeSnapshot = MirageRuntimeSnapshot()
        private set

    private val listeners = CopyOnWriteArrayList<(MirageRuntimeSnapshot) -> Unit>()

    fun update(next: MirageRuntimeSnapshot) {
        snapshot = next
        for (l in listeners) {
            try { l(next) } catch (_: Exception) {}
        }
    }

    fun addListener(l: (MirageRuntimeSnapshot) -> Unit) {
        listeners.addIfAbsent(l)
    }

    fun removeListener(l: (MirageRuntimeSnapshot) -> Unit) {
        listeners.remove(l)
    }
}

class MirageClient(
    private val context: Context,
    private val protectSocket: (Socket) -> Boolean = { true }
) {
    companion object {
        const val LOCAL_MIRAGE_SOCKS_PORT = 1097
        private const val DISK_API_BASE = "https://cloud-api.yandex.net/v1/disk/resources"
        private const val DISK_FOLDER = "app:/porivnet_mirage"
        private const val UP_SLOTS = 8
        private const val DL_SLOTS = 16

        private const val FRAME_OPEN = 1
        private const val FRAME_DATA = 2
        private const val FRAME_CLOSE = 3

        private val MAGIC_JPG_PREFIX = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(),
            'M'.code.toByte(), 'R'.code.toByte(), 'G'.code.toByte(), '4'.code.toByte()
        )
    }

    private val running = AtomicBoolean(false)
    private val streamIdSeq = AtomicInteger(1)
    private val upSeq = AtomicLong(0L)
    private val upSlotIdx = AtomicInteger(0)
    private val chunksDl = AtomicLong(0L)
    private val chunksUp = AtomicLong(0L)
    private val epoch = (System.currentTimeMillis() / 1000L).toInt()
    private val rng = SecureRandom()

    private val streams = ConcurrentHashMap<Int, ClientStream>()
    private val upQueueLock = Any()
    private val upQueue = ByteArrayOutputStream()
    private val hrefCache = ConcurrentHashMap<String, String>()
    private val seenDlSeqs = ConcurrentHashMap.newKeySet<Long>()

    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var oauthToken: String = ""
    @Volatile private var secret: String = ""
    @Volatile private var bypassRu: Boolean = true
    @Volatile private var lastSeenDlSeq: Long = 0L
    @Volatile private var lastError: String = ""

    private data class ClientStream(
        val id: Int,
        val sock: Socket,
        val out: OutputStream,
        val closed: AtomicBoolean = AtomicBoolean(false)
    )

    fun isRunning(): Boolean = running.get()

    fun start(settings: SettingsSnapshot): Pair<Boolean, String> {
        stop()
        val tok = settings.mirageDiskToken.trim()
        val sec = settings.mirageSecret.trim()
        if (tok.isEmpty() || sec.isEmpty()) {
            val msg = "Mirage: не задан OAuth-токен Яндекс Диска или секретный ключ"
            lastError = msg
            MirageStateBus.update(MirageRuntimeSnapshot(running = false, statusText = msg, lastError = msg))
            return false to msg
        }
        oauthToken = tok
        secret = sec
        bypassRu = settings.mirageBypassRu
        seenDlSeqs.clear()
        hrefCache.clear()
        lastSeenDlSeq = 0L
        lastError = ""

        return try {
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress("127.0.0.1", LOCAL_MIRAGE_SOCKS_PORT), 64)
            serverSocket = ss
            running.set(true)

            thread(name = "MirageSocksAccept", isDaemon = true) { acceptLoop(ss) }
            thread(name = "MirageDiskPump", isDaemon = true) { diskPumpLoop() }

            publish("✓ Mirage Pure-Disk активен (:1097)")
            AppSettings.logI("MIRAGE", "Запущен MirageClient на 127.0.0.1:$LOCAL_MIRAGE_SOCKS_PORT (folder=$DISK_FOLDER)")
            true to ""
        } catch (e: Exception) {
            val msg = e.message ?: e.javaClass.simpleName
            lastError = msg
            MirageStateBus.update(MirageRuntimeSnapshot(running = false, statusText = "✖ $msg", lastError = msg))
            false to msg
        }
    }

    fun stop() {
        running.set(false)
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        for ((_, st) in streams) {
            st.closed.set(true)
            try { st.sock.close() } catch (_: Exception) {}
        }
        streams.clear()
        MirageStateBus.update(MirageRuntimeSnapshot(running = false, statusText = "Выключен"))
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running.get()) {
            try {
                val client = ss.accept()
                thread(name = "MirageSocksConn", isDaemon = true) { handleSocksClient(client) }
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private fun handleSocksClient(sock: Socket) {
        var streamId = -1
        try {
            sock.tcpNoDelay = true
            sock.soTimeout = 30_000
            val inp = DataInputStream(sock.getInputStream())
            val out = sock.getOutputStream()

            val ver = inp.readUnsignedByte()
            if (ver != 5) { sock.close(); return }
            val nMethods = inp.readUnsignedByte()
            val methods = ByteArray(nMethods)
            inp.readFully(methods)
            out.write(byteArrayOf(5, 0))
            out.flush()

            val sVer = inp.readUnsignedByte()
            val cmd = inp.readUnsignedByte()
            inp.readUnsignedByte()
            val atyp = inp.readUnsignedByte()
            if (sVer != 5 || cmd != 1) {
                out.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                sock.close()
                return
            }

            val host = when (atyp) {
                1 -> {
                    val b = ByteArray(4); inp.readFully(b)
                    "${b[0].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.${b[2].toInt() and 0xFF}.${b[3].toInt() and 0xFF}"
                }
                3 -> {
                    val l = inp.readUnsignedByte()
                    val b = ByteArray(l); inp.readFully(b)
                    String(b, Charsets.US_ASCII)
                }
                4 -> {
                    val b = ByteArray(16); inp.readFully(b)
                    "ipv6"
                }
                else -> { sock.close(); return }
            }
            val port = inp.readUnsignedShort()

            if (bypassRu && isDirectRuHost(host)) {
                val direct = openProtectedDirect(host, port)
                if (direct != null) {
                    out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0))
                    out.flush()
                    spliceSockets(sock, direct)
                    return
                }
            }

            out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0))
            out.flush()

            streamId = streamIdSeq.getAndIncrement()
            val st = ClientStream(streamId, sock, out)
            streams[streamId] = st

            val initialBuf = ByteArray(16_384)
            sock.soTimeout = 120
            val firstN = try { inp.read(initialBuf) } catch (_: Exception) { -1 }
            val initialBytes = if (firstN > 0) initialBuf.copyOf(firstN) else ByteArray(0)

            val hb = host.toByteArray(Charsets.UTF_8)
            val openBody = ByteArrayOutputStream(4 + hb.size + initialBytes.size)
            openBody.write((hb.size shr 8) and 0xFF); openBody.write(hb.size and 0xFF)
            openBody.write(hb)
            openBody.write((port shr 8) and 0xFF); openBody.write(port and 0xFF)
            if (initialBytes.isNotEmpty()) openBody.write(initialBytes)

            enqueueUplinkFrame(FRAME_OPEN, streamId, openBody.toByteArray())
            flushUplinkChunk(force = true)

            sock.soTimeout = 60_000
            val buf = ByteArray(32_768)
            while (running.get() && !st.closed.get()) {
                val n = try { inp.read(buf) } catch (_: Exception) { -1 }
                if (n <= 0) break
                enqueueUplinkFrame(FRAME_DATA, streamId, buf.copyOf(n))
            }
        } catch (_: Exception) {
        } finally {
            if (streamId > 0) {
                streams.remove(streamId)
                enqueueUplinkFrame(FRAME_CLOSE, streamId, ByteArray(0))
            }
            try { sock.close() } catch (_: Exception) {}
        }
    }

    private fun openProtectedDirect(host: String, port: Int): Socket? {
        return try {
            val net: Network? = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
            val s = if (net != null) net.socketFactory.createSocket() else Socket()
            protectSocket(s)
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(host, port), 3000)
            s.soTimeout = 45_000
            s
        } catch (_: Exception) {
            null
        }
    }

    private fun spliceSockets(a: Socket, b: Socket) {
        val t1 = thread(name = "MirageDirectAB", isDaemon = true) {
            copyStream(a.getInputStream(), b.getOutputStream())
            try { b.shutdownOutput() } catch (_: Exception) {}
        }
        copyStream(b.getInputStream(), a.getOutputStream())
        try { a.shutdownOutput() } catch (_: Exception) {}
        try { t1.join(1500L) } catch (_: Exception) {}
        try { a.close() } catch (_: Exception) {}
        try { b.close() } catch (_: Exception) {}
    }

    private fun copyStream(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(16_384)
        try {
            while (true) {
                val n = inp.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
                out.flush()
            }
        } catch (_: Exception) {
        }
    }

    private fun enqueueUplinkFrame(ftype: Int, streamId: Int, data: ByteArray) {
        synchronized(upQueueLock) {
            val bb = ByteBuffer.allocate(9 + data.size)
            bb.put(ftype.toByte())
            bb.putInt(streamId)
            bb.putInt(data.size)
            bb.put(data)
            upQueue.write(bb.array())
        }
    }

    private fun flushUplinkChunk(force: Boolean) {
        val raw = synchronized(upQueueLock) {
            if (upQueue.size() == 0) return
            if (!force && upQueue.size() < 2048) return
            val arr = upQueue.toByteArray()
            upQueue.reset()
            arr
        }
        val seq = upSeq.incrementAndGet()
        val slot = upSlotIdx.getAndIncrement() % UP_SLOTS
        val path = String.format("%s/up_%02d.jpg", DISK_FOLDER, slot)
        val inner = packInner(epoch, seq, 0, raw)
        val enc = encryptMirage(secret, epoch, seq, 0, inner)
        if (diskUpload(path, enc)) {
            chunksUp.incrementAndGet()
        }
    }

    private fun diskPumpLoop() {
        var idleTicks = 0
        while (running.get()) {
            try {
                val screenOn = try {
                    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                    pm?.isInteractive ?: true
                } catch (_: Exception) { true }

                if (!screenOn && streams.isEmpty()) {
                    Thread.sleep(2500L)
                    continue
                }

                flushUplinkChunk(force = true)

                val headBlob = diskDownload("$DISK_FOLDER/dl_head.jpg", useCacheHref = false)
                var gotAny = false
                if (headBlob != null) {
                    val parsedHead = decryptMirage(secret, headBlob)
                    if (parsedHead != null && parsedHead.direction == 1) {
                        try {
                            val hObj = JSONObject(String(parsedHead.payload, Charsets.UTF_8))
                            val seq = hObj.optLong("seq", 0L)
                            val slot = hObj.optInt("slot", 0) % DL_SLOTS
                            if (seq > lastSeenDlSeq && seenDlSeqs.add(seq)) {
                                lastSeenDlSeq = seq
                                gotAny = true
                                val dlPath = String.format("%s/dl_%02d.jpg", DISK_FOLDER, slot)
                                val dlBlob = diskDownload(dlPath, useCacheHref = false)
                                if (dlBlob != null) {
                                    val parsedChunk = decryptMirage(secret, dlBlob)
                                    if (parsedChunk != null && parsedChunk.direction == 1) {
                                        chunksDl.incrementAndGet()
                                        dispatchDownlinkFrames(parsedChunk.payload)
                                    }
                                }
                            }
                        } catch (_: Exception) {
                        }
                    }
                }

                if (gotAny || streams.isNotEmpty()) {
                    idleTicks = 0
                    publish("✓ Mirage · потоков=${streams.size} ↓${chunksDl.get()} ↑${chunksUp.get()}")
                    Thread.sleep(260L)
                } else {
                    idleTicks++
                    val sleepMs = when {
                        idleTicks < 6 -> 650L
                        idleTicks < 20 -> 1500L
                        else -> 3200L
                    }
                    Thread.sleep(sleepMs)
                }
            } catch (_: InterruptedException) {
                break
            } catch (_: Exception) {
                try { Thread.sleep(1200L) } catch (_: InterruptedException) { break }
            }
        }
    }

    private fun dispatchDownlinkFrames(payload: ByteArray) {
        if (payload.isEmpty()) return
        val compressed = payload[0].toInt() == 1
        val rawBody = payload.copyOfRange(1, payload.size)
        val framesBytes = if (compressed) {
            try {
                val inf = Inflater()
                inf.setInput(rawBody)
                val out = ByteArrayOutputStream(rawBody.size * 2)
                val tmp = ByteArray(16_384)
                while (!inf.finished()) {
                    val n = inf.inflate(tmp)
                    if (n <= 0) break
                    out.write(tmp, 0, n)
                }
                inf.end()
                out.toByteArray()
            } catch (_: Exception) {
                return
            }
        } else {
            rawBody
        }

        var pos = 0
        while (pos + 9 <= framesBytes.size) {
            val ftype = framesBytes[pos].toInt() and 0xFF
            val sid = ByteBuffer.wrap(framesBytes, pos + 1, 4).int
            val dlen = ByteBuffer.wrap(framesBytes, pos + 5, 4).int
            pos += 9
            if (dlen < 0 || pos + dlen > framesBytes.size) break
            val data = framesBytes.copyOfRange(pos, pos + dlen)
            pos += dlen

            val st = streams[sid]
            when (ftype) {
                FRAME_DATA -> {
                    if (st != null && !st.closed.get()) {
                        try {
                            st.out.write(data)
                            st.out.flush()
                        } catch (_: Exception) {
                            st.closed.set(true)
                            streams.remove(sid)
                            try { st.sock.close() } catch (_: Exception) {}
                        }
                    }
                }
                FRAME_CLOSE -> {
                    if (st != null) {
                        st.closed.set(true)
                        streams.remove(sid)
                        try { st.sock.close() } catch (_: Exception) {}
                    }
                }
            }
        }
    }

    private fun diskDownload(path: String, useCacheHref: Boolean): ByteArray? {
        val cached = if (useCacheHref) hrefCache[path] else null
        val href: String = if (!cached.isNullOrBlank()) {
            cached
        } else {
            val encPath = java.net.URLEncoder.encode(path, "UTF-8")
            val meta = httpGet("$DISK_API_BASE/download?path=$encPath") ?: return null
            val resolved = try { JSONObject(meta).optString("href", "").orEmpty() } catch (_: Exception) { "" }
            if (resolved.isBlank()) return null
            hrefCache[path] = resolved
            resolved
        }
        return httpGetBytes(href)
    }

    private fun diskUpload(path: String, blob: ByteArray): Boolean {
        val encPath = java.net.URLEncoder.encode(path, "UTF-8")
        val meta = httpGet("$DISK_API_BASE/upload?path=$encPath&overwrite=true") ?: return false
        val href = try { JSONObject(meta).optString("href", "") } catch (_: Exception) { "" }
        if (href.isBlank()) return false
        return httpPutBytes(href, blob)
    }

    private fun httpGet(url: String): String? {
        val bytes = httpGetBytes(url) ?: return null
        return String(bytes, Charsets.UTF_8)
    }

    private fun httpGetBytes(url: String): ByteArray? {
        var sock: Socket? = null
        return try {
            val u = java.net.URL(url)
            val host = u.host
            val port = if (u.port > 0) u.port else 443
            val path = u.file.ifBlank { "/" }
            val net = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
            val raw = if (net != null) net.socketFactory.createSocket() else Socket()
            protectSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(host, port), 6000)
            raw.soTimeout = 12_000
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = sf.createSocket(raw, host, port, true) as SSLSocket
            sock = ssl
            ssl.startHandshake()
            val req = "GET $path HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "Authorization: OAuth $oauthToken\r\n" +
                "Accept: application/json\r\n" +
                "Connection: close\r\n\r\n"
            ssl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()
            val rawResp = ssl.inputStream.readBytes()
            val sep = indexOfHeaderEnd(rawResp)
            if (sep < 0) return null
            val hdr = String(rawResp, 0, sep, Charsets.ISO_8859_1)
            val code = hdr.substringBefore("\r\n").split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            if (code !in 200..299) return null
            val body = rawResp.copyOfRange(sep + 4, rawResp.size)
            if (hdr.contains("Transfer-Encoding: chunked", ignoreCase = true)) decodeChunked(body) else body
        } catch (_: Exception) {
            null
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    private fun httpPutBytes(url: String, data: ByteArray): Boolean {
        var sock: Socket? = null
        return try {
            val u = java.net.URL(url)
            val host = u.host
            val port = if (u.port > 0) u.port else 443
            val path = u.file.ifBlank { "/" }
            val net = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
            val raw = if (net != null) net.socketFactory.createSocket() else Socket()
            protectSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(host, port), 8000)
            raw.soTimeout = 18_000
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = sf.createSocket(raw, host, port, true) as SSLSocket
            sock = ssl
            ssl.startHandshake()
            val hdr = "PUT $path HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "Content-Type: image/jpeg\r\n" +
                "Content-Length: ${data.size}\r\n" +
                "Connection: close\r\n\r\n"
            ssl.outputStream.write(hdr.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.write(data)
            ssl.outputStream.flush()
            val buf = ByteArray(512)
            val n = ssl.inputStream.read(buf)
            if (n <= 0) return false
            val line = String(buf, 0, n, Charsets.ISO_8859_1).substringBefore("\r\n")
            val code = line.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            code in 200..299
        } catch (_: Exception) {
            false
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    private fun indexOfHeaderEnd(b: ByteArray): Int {
        for (i in 0..b.size - 4) {
            if (b[i] == '\r'.code.toByte() && b[i + 1] == '\n'.code.toByte() &&
                b[i + 2] == '\r'.code.toByte() && b[i + 3] == '\n'.code.toByte()
            ) return i
        }
        return -1
    }

    private fun decodeChunked(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < b.size) {
            val crlf = indexOfCrlf(b, pos)
            if (crlf < 0) break
            val szHex = String(b, pos, crlf - pos, Charsets.US_ASCII).substringBefore(';').trim()
            val sz = szHex.toIntOrNull(16) ?: break
            if (sz == 0) break
            pos = crlf + 2
            if (pos + sz > b.size) break
            out.write(b, pos, sz)
            pos += sz + 2
        }
        return out.toByteArray()
    }

    private fun indexOfCrlf(b: ByteArray, start: Int): Int {
        for (i in start until b.size - 1) {
            if (b[i] == '\r'.code.toByte() && b[i + 1] == '\n'.code.toByte()) return i
        }
        return -1
    }

    private fun isDirectRuHost(host: String): Boolean {
        val h = host.lowercase()
        return h.endsWith(".ru") || h.endsWith(".su") || h.endsWith(".xn--p1ai") ||
            h.contains("yandex.") || h.contains("vk.com") || h.contains("mail.ru") ||
            h.contains("gosuslugi.ru") || h.contains("sberbank.ru") || h.contains("tbank.ru")
    }

    private fun packInner(epoch: Int, seq: Long, direction: Int, payload: ByteArray): ByteArray {
        val bb = ByteBuffer.allocate(17 + payload.size)
        bb.putInt(epoch)
        bb.putLong(seq)
        bb.put((direction and 1).toByte())
        bb.putInt(payload.size)
        bb.put(payload)
        return bb.array()
    }

    private data class DecryptedMirage(val epoch: Int, val seq: Long, val direction: Int, val payload: ByteArray)

    private fun deriveKeys(secretStr: String, salt: ByteArray): Pair<ByteArray, ByteArray> {
        val specEnc = PBEKeySpec(secretStr.toCharArray(), salt + "|enc".toByteArray(), 120_000, 256)
        val specMac = PBEKeySpec(secretStr.toCharArray(), salt + "|mac".toByteArray(), 120_000, 256)
        val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return skf.generateSecret(specEnc).encoded to skf.generateSecret(specMac).encoded
    }

    private fun encryptMirage(secretStr: String, epochVal: Int, seqVal: Long, direction: Int, plain: ByteArray): ByteArray {
        val salt = ByteArray(16).also { rng.nextBytes(it) }
        val (encKey, _) = deriveKeys(secretStr, salt)
        val nonce = ByteBuffer.allocate(12).apply {
            putInt(epochVal)
            putLong(seqVal)
        }.array()
        val aad = MAGIC_JPG_PREFIX + salt
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(encKey, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plain)
        return MAGIC_JPG_PREFIX + byteArrayOf('G'.code.toByte()) + salt + nonce + ct
    }

    private fun decryptMirage(secretStr: String, blob: ByteArray): DecryptedMirage? {
        if (blob.size < 8 + 1 + 16 + 12 + 16) return null
        for (i in 0 until 8) if (blob[i] != MAGIC_JPG_PREFIX[i]) return null
        val mode = blob[8].toInt().toChar()
        val salt = blob.copyOfRange(9, 25)
        val nonce = blob.copyOfRange(25, 37)
        val body = blob.copyOfRange(37, blob.size)
        val (encKey, macKey) = deriveKeys(secretStr, salt)
        val plain = when (mode) {
            'G' -> {
                try {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(encKey, "AES"), GCMParameterSpec(128, nonce))
                    cipher.updateAAD(MAGIC_JPG_PREFIX + salt)
                    cipher.doFinal(body)
                } catch (_: Exception) {
                    return null
                }
            }
            'C' -> {
                if (body.size < 16) return null
                val ct = body.copyOfRange(0, body.size - 16)
                val tag = body.copyOfRange(body.size - 16, body.size)
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(macKey, "HmacSHA256"))
                mac.update(MAGIC_JPG_PREFIX)
                mac.update('C'.code.toByte())
                mac.update(salt)
                mac.update(nonce)
                mac.update(ct)
                val exp = mac.doFinal().copyOf(16)
                if (!exp.contentEquals(tag)) return null
                val ks = ctrKeystream(encKey, nonce, ct.size)
                ByteArray(ct.size) { i -> (ct[i].toInt() xor ks[i].toInt()).toByte() }
            }
            else -> return null
        }
        if (plain.size < 17) return null
        val bb = ByteBuffer.wrap(plain)
        val ep = bb.int
        val sq = bb.long
        val dir = bb.get().toInt() and 0xFF
        val plen = bb.int
        if (plen < 0 || 17 + plen > plain.size) return null
        return DecryptedMirage(ep, sq, dir, plain.copyOfRange(17, 17 + plen))
    }

    private fun ctrKeystream(key: ByteArray, nonce: ByteArray, length: Int): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val out = ByteArrayOutputStream(length + 32)
        var counter = 0L
        while (out.size() < length) {
            md.reset()
            md.update(key)
            md.update(nonce)
            md.update(ByteBuffer.allocate(8).putLong(counter).array())
            out.write(md.digest())
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    private fun publish(status: String) {
        MirageStateBus.update(
            MirageRuntimeSnapshot(
                running = running.get(),
                statusText = status,
                activeStreams = streams.size,
                chunksDownloaded = chunksDl.get(),
                chunksUploaded = chunksUp.get(),
                lastSeq = lastSeenDlSeq,
                lastError = lastError
            )
        )
    }
}
