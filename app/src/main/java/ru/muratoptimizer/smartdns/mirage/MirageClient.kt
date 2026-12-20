package ru.muratoptimizer.smartdns.mirage

import android.content.Context
import android.net.Network
import android.os.PowerManager
import android.util.Base64
import okhttp3.ConnectionPool
import okhttp3.Dispatcher
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.SettingsSnapshot
import ru.muratoptimizer.smartdns.SmartDnsLocalDnsServer
import ru.muratoptimizer.smartdns.WifiProfileMonitor
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.ArrayDeque
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.SocketFactory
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

/**
 * Клиент «Split-Carrier Mirage · Pure-Disk» v5 (Turbo Dual-FastPath · SOCKS5 UDP DNS · 0 ₽).
 *
 * Ключевые исправления v5:
 * 1. ПОЛНОЦЕННЫЙ SOCKS5 UDP ASSOCIATE (cmd=3) + TCP DNS (:53):
 *    `hev-socks5-tunnel` отправляет все системные DNS-запросы Chrome/DeepSeek/VK/Яндекс Погоды
 *    через SOCKS5 UDP на `:1097`. Теперь они мгновенно переадресуются в локальный DNS (`:1053`),
 *    а QUIC (`UDP:443`) тихо глушится, чтобы Chrome/YouTube/DeepSeek сразу переходили на TCP TLS.
 * 2. ПАРАЛЛЕЛЬНЫЙ АПЛИНК `tx00..tx23` (24 слота, 6 потоков, 1 ключ на 920 симв. Base64 < 1024 Б):
 *    0 ошибок HTTP 400, 0 затираний слотов при залпе из Chrome, отправка 6 частей за ~350 мс.
 * 3. БЫСТРЫЙ ДАУНЛИНК `rx00..rx07` + ТЯЖЁЛЫЙ `dl_00..15.jpg`:
 *    Мелкие ответы ПК (PONG, TLS ServerHello, API) читаются прямо из одного GET-листинга папки
 *    без запросов к `downloader.disk.yandex.ru`, а крупные чанки (видео 720p60) качаются параллельно.
 */
class MirageClient(
    private val context: Context,
    private val protectSocket: (Socket) -> Boolean = { true }
) {
    companion object {
        const val LOCAL_MIRAGE_SOCKS_PORT = 1097
        private const val DISK_API_BASE = "https://cloud-api.yandex.net/v1/disk/resources"
        private val DISK_FOLDERS_CANDIDATES = listOf(
            "app:/porivnet_mirage",
            "disk:/Приложения/porivnet_mirage"
        )
        private const val TX_SLOTS = 24
        private const val B64_SLICE_CHARS = 920 // 1 ключ "p" -> ~965 Б JSON < лимита 1024 Б

        private const val FRAME_OPEN = 1
        private const val FRAME_DATA = 2
        private const val FRAME_CLOSE = 3
        private const val FRAME_PING = 4
        private const val FRAME_PONG = 5
        private const val FRAME_ZLIB = 6

        private val MAGIC_JPG_PREFIX = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(),
            'M'.code.toByte(), 'R'.code.toByte(), 'G'.code.toByte(), '4'.code.toByte()
        )
        private val MEDIA_TYPE_JSON = "application/json; charset=utf-8".toMediaType()
    }

    private val running = AtomicBoolean(false)
    private val streamIdSeq = AtomicInteger(1)
    private val upSeq = AtomicLong(0L)
    private val txSlotIdx = AtomicInteger(0)
    private val chunksDl = AtomicLong(0L)
    private val chunksUp = AtomicLong(0L)
    private val udpDnsOkCount = AtomicLong(0L)
    private val openLogCount = AtomicInteger(0)
    private val epoch = (System.currentTimeMillis() / 1000L).toInt()
    private val rng = SecureRandom()

    private val streams = ConcurrentHashMap<Int, ClientStream>()
    private val upQueueLock = Object()
    private val upFrames = ArrayDeque<ByteArray>()
    private val seenDlMd5 = ConcurrentHashMap<String, String>()
    private val seenRxProp = ConcurrentHashMap<String, String>()
    private val seenDlKeys = ConcurrentHashMap.newKeySet<String>()
    private val txCreated = ConcurrentHashMap.newKeySet<Int>()
    private val rxReassembly = ConcurrentHashMap<String, RxAssembly>()

    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var apiHttpClient: OkHttpClient? = null
    @Volatile private var txPool: ExecutorService? = null
    @Volatile private var dlPool: ExecutorService? = null
    @Volatile private var udpDnsPool: ExecutorService? = null
    @Volatile private var activeFolder: String = DISK_FOLDERS_CANDIDATES[0]
    @Volatile private var oauthToken: String = ""
    @Volatile private var masterKey: ByteArray = ByteArray(0)
    @Volatile private var bypassRu: Boolean = true
    @Volatile private var lastSeenDlSeq: Long = 0L
    @Volatile private var lastError: String = ""
    @Volatile private var bridgeAlive: Boolean = false
    @Volatile private var lastErrLogMs: Long = 0L
    @Volatile private var lastActivityMs: Long = 0L

    private data class ClientStream(
        val id: Int,
        val sock: Socket,
        val out: OutputStream,
        val closed: AtomicBoolean = AtomicBoolean(false)
    )

    private data class DiskItem(
        val name: String,
        val md5: String,
        val fileUrl: String,
        val rxPropVal: String
    )

    private data class RxAssembly(
        val totalParts: Int,
        val parts: ConcurrentHashMap<Int, String> = ConcurrentHashMap(),
        val firstSeenMs: Long = System.currentTimeMillis()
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
        masterKey = deriveMasterKey(sec)
        bypassRu = settings.mirageBypassRu
        activeFolder = DISK_FOLDERS_CANDIDATES[0]
        seenDlMd5.clear()
        seenRxProp.clear()
        seenDlKeys.clear()
        txCreated.clear()
        rxReassembly.clear()
        udpDnsOkCount.set(0L)
        openLogCount.set(0)
        synchronized(upQueueLock) { upFrames.clear() }
        lastSeenDlSeq = 0L
        lastError = ""
        bridgeAlive = false
        lastActivityMs = System.currentTimeMillis()

        apiHttpClient = buildProtectedOkHttp(connectSec = 6, readSec = 15, writeSec = 15)
        txPool = Executors.newFixedThreadPool(6) { r -> Thread(r, "MirageTxWorker").apply { isDaemon = true } }
        dlPool = Executors.newFixedThreadPool(4) { r -> Thread(r, "MirageDlWorker").apply { isDaemon = true } }
        udpDnsPool = Executors.newFixedThreadPool(12) { r -> Thread(r, "MirageUdpDns").apply { isDaemon = true } }

        return try {
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress("127.0.0.1", LOCAL_MIRAGE_SOCKS_PORT), 128)
            serverSocket = ss
            running.set(true)

            thread(name = "MirageSocksAccept", isDaemon = true) { acceptLoop(ss) }
            thread(name = "MirageUplinkPump", isDaemon = true) { uplinkPumpLoop() }
            thread(name = "MirageDownlinkPump", isDaemon = true) { downlinkPumpLoop() }

            publish("⟳ Mirage v5 (:1097) · рукопожатие с ПК…")
            AppSettings.logI("MIRAGE", "Запущен MirageClient v5 на 127.0.0.1:$LOCAL_MIRAGE_SOCKS_PORT (TX00..23 + RX00..07 + UDP-DNS)")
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
        synchronized(upQueueLock) { upQueueLock.notifyAll() }
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        try { txPool?.shutdownNow() } catch (_: Exception) {}
        try { dlPool?.shutdownNow() } catch (_: Exception) {}
        try { udpDnsPool?.shutdownNow() } catch (_: Exception) {}
        txPool = null
        dlPool = null
        udpDnsPool = null
        try { apiHttpClient?.dispatcher?.executorService?.shutdownNow() } catch (_: Exception) {}
        try { apiHttpClient?.connectionPool?.evictAll() } catch (_: Exception) {}
        apiHttpClient = null
        for ((_, st) in streams) {
            st.closed.set(true)
            try { st.sock.close() } catch (_: Exception) {}
        }
        streams.clear()
        MirageStateBus.update(MirageRuntimeSnapshot(running = false, statusText = "Выключен"))
    }

    private fun buildProtectedOkHttp(connectSec: Long, readSec: Long, writeSec: Long): OkHttpClient {
        val dynamicFactory = object : SocketFactory() {
            private fun createProtected(): Socket {
                val net: Network? = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
                val s = if (net != null) net.socketFactory.createSocket() else Socket()
                protectSocket(s)
                s.tcpNoDelay = true
                return s
            }
            override fun createSocket(): Socket = createProtected()
            override fun createSocket(host: String?, port: Int): Socket =
                createProtected().apply { connect(InetSocketAddress(host, port), (connectSec * 1000L).toInt()) }
            override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
                createProtected().apply {
                    if (localHost != null) bind(InetSocketAddress(localHost, localPort))
                    connect(InetSocketAddress(host, port), (connectSec * 1000L).toInt())
                }
            override fun createSocket(host: InetAddress?, port: Int): Socket =
                createProtected().apply { connect(InetSocketAddress(host, port), (connectSec * 1000L).toInt()) }
            override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
                createProtected().apply {
                    if (localAddress != null) bind(InetSocketAddress(localAddress, localPort))
                    connect(InetSocketAddress(address, port), (connectSec * 1000L).toInt())
                }
        }
        val dynamicDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val net = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
                val all = if (net != null) net.getAllByName(hostname).toList() else Dns.SYSTEM.lookup(hostname)
                val v4 = all.filter { it.address.size == 4 }
                return if (v4.isNotEmpty()) v4 else all
            }
        }
        val disp = Dispatcher().apply {
            maxRequests = 32
            maxRequestsPerHost = 12
        }
        return OkHttpClient.Builder()
            .dispatcher(disp)
            .connectionPool(ConnectionPool(12, 90, TimeUnit.SECONDS))
            .socketFactory(dynamicFactory)
            .dns(dynamicDns)
            .connectTimeout(connectSec, TimeUnit.SECONDS)
            .readTimeout(readSec, TimeUnit.SECONDS)
            .writeTimeout(writeSec, TimeUnit.SECONDS)
            .protocols(listOf(Protocol.HTTP_1_1))
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    private fun logWarnThrottled(msg: String) {
        lastError = msg
        val now = System.currentTimeMillis()
        if (now - lastErrLogMs >= 2_500L) {
            lastErrLogMs = now
            AppSettings.logW("MIRAGE", msg)
        }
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

    private fun isPrivateOrVirtualIp(host: String): Boolean {
        return host.startsWith("10.") || host.startsWith("127.") ||
            host.startsWith("192.168.") || host.startsWith("169.254.") ||
            host == "0.0.0.0" || host.startsWith("172.16.") || host.startsWith("172.17.") ||
            host.startsWith("172.18.") || host.startsWith("172.19.") || host.startsWith("172.2") ||
            host.startsWith("172.30.") || host.startsWith("172.31.")
    }

    // --- SOCKS5 UDP ASSOCIATE (cmd = 3): перехват системного DNS -> 127.0.0.1:1053 + блок QUIC ---

    private fun handleUdpAssociate(ctrlSock: Socket, inp: DataInputStream, out: OutputStream) {
        var relaySock: DatagramSocket? = null
        try {
            val loopback = InetAddress.getByName("127.0.0.1")
            val udp = DatagramSocket(0, loopback)
            udp.soTimeout = 5000
            relaySock = udp
            val bndPort = udp.localPort
            out.write(
                byteArrayOf(
                    5, 0, 0, 1,
                    127, 0, 0, 1,
                    ((bndPort shr 8) and 0xFF).toByte(),
                    (bndPort and 0xFF).toByte()
                )
            )
            out.flush()

            val assocAlive = AtomicBoolean(true)
            val udpThread = thread(name = "MirageUdpRelay", isDaemon = true) {
                val buf = ByteArray(4096)
                while (running.get() && assocAlive.get() && !udp.isClosed) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        udp.receive(pkt)
                        val len = pkt.length
                        if (len < 10) continue
                        val data = buf.copyOf(len)
                        val clientAddr = pkt.address
                        val clientPort = pkt.port

                        // RFC 1928: RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT(2) PAYLOAD
                        val frag = data[2].toInt() and 0xFF
                        if (frag != 0) continue
                        val atyp = data[3].toInt() and 0xFF
                        val hdrEnd = when (atyp) {
                            1 -> 4 + 4 + 2
                            4 -> 4 + 16 + 2
                            3 -> {
                                if (len < 5) continue
                                4 + 1 + (data[4].toInt() and 0xFF) + 2
                            }
                            else -> continue
                        }
                        if (hdrEnd >= len) continue
                        val dstPort = ((data[hdrEnd - 2].toInt() and 0xFF) shl 8) or (data[hdrEnd - 1].toInt() and 0xFF)

                        // QUIC (UDP:443) и DoT (853) тихо дропаем -> Chrome/YouTube/DeepSeek мгновенно уходят на TCP TLS
                        if (dstPort == 443 || dstPort == 853) continue

                        if (dstPort == 53) {
                            val socksHdr = data.copyOfRange(0, hdrEnd)
                            val dnsPayload = data.copyOfRange(hdrEnd, len)
                            val pool = udpDnsPool ?: continue
                            try {
                                pool.execute {
                                    forwardUdpDnsToLocal1053(udp, clientAddr, clientPort, socksHdr, dnsPayload)
                                }
                            } catch (_: Exception) {
                            }
                        }
                    } catch (_: SocketTimeoutException) {
                    } catch (_: Exception) {
                        break
                    }
                }
            }

            // Держим управляющий TCP-сокет до закрытия со стороны hev-socks5-tunnel
            ctrlSock.soTimeout = 0
            val tmp = ByteArray(64)
            while (running.get()) {
                val n = try { inp.read(tmp) } catch (_: Exception) { -1 }
                if (n < 0) break
            }
            assocAlive.set(false)
            try { udp.close() } catch (_: Exception) {}
            try { udpThread.join(300L) } catch (_: Exception) {}
        } catch (_: Exception) {
        } finally {
            try { relaySock?.close() } catch (_: Exception) {}
            try { ctrlSock.close() } catch (_: Exception) {}
        }
    }

    private fun forwardUdpDnsToLocal1053(
        relayUdp: DatagramSocket,
        clientAddr: InetAddress,
        clientPort: Int,
        socksHdr: ByteArray,
        dnsQuery: ByteArray
    ) {
        val localDnsPort = SmartDnsLocalDnsServer.activeBoundPort
        var s: DatagramSocket? = null
        try {
            s = DatagramSocket()
            s.soTimeout = 3500
            val loopback = InetAddress.getByName("127.0.0.1")
            s.send(DatagramPacket(dnsQuery, dnsQuery.size, loopback, localDnsPort))
            val respBuf = ByteArray(2048)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            s.receive(respPkt)
            val rLen = respPkt.length
            if (rLen >= 12 && !relayUdp.isClosed) {
                val outBytes = ByteArray(socksHdr.size + rLen)
                System.arraycopy(socksHdr, 0, outBytes, 0, socksHdr.size)
                System.arraycopy(respBuf, 0, outBytes, socksHdr.size, rLen)
                synchronized(relayUdp) {
                    if (!relayUdp.isClosed) {
                        relayUdp.send(DatagramPacket(outBytes, outBytes.size, clientAddr, clientPort))
                    }
                }
                val cnt = udpDnsOkCount.incrementAndGet()
                if (cnt == 1L || cnt == 10L) {
                    AppSettings.logI("MIRAGE", "✓ SOCKS5 UDP-DNS (:1097 -> 127.0.0.1:$localDnsPort) доставил $cnt ответов")
                }
            }
        } catch (_: Exception) {
        } finally {
            try { s?.close() } catch (_: Exception) {}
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
            if (sVer != 5) {
                sock.close()
                return
            }

            val rawHost = when (atyp) {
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

            // Команда 3: UDP ASSOCIATE (системный DNS 10.215.0.2/3:53 и блокировка QUIC:443)
            if (cmd == 3) {
                handleUdpAssociate(sock, inp, out)
                return
            }
            if (cmd != 1 || rawHost == "ipv6") {
                out.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                sock.close()
                return
            }

            // TCP DNS на 10.215.0.2/3:53 -> перенаправляем в локальный 127.0.0.1:1053
            if (port == 53 && rawHost.startsWith("10.215.")) {
                val localDns = try {
                    Socket().apply {
                        tcpNoDelay = true
                        connect(InetSocketAddress("127.0.0.1", SmartDnsLocalDnsServer.activeBoundPort), 2000)
                        soTimeout = 5000
                    }
                } catch (_: Exception) { null }
                if (localDns != null) {
                    out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0))
                    out.flush()
                    spliceSockets(sock, localDns)
                    return
                }
            }

            // DoT (:853) на виртуальные VPN IP мгновенно отбиваем
            if (rawHost.startsWith("10.215.") || (port == 853 && isPrivateOrVirtualIp(rawHost))) {
                out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                sock.close()
                return
            }

            out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0))
            out.flush()

            val initialBuf = ByteArray(8_192)
            sock.soTimeout = 160
            var initialBytes = ByteArray(0)
            var eofEarly = false
            try {
                val firstN = inp.read(initialBuf)
                if (firstN > 0) {
                    initialBytes = initialBuf.copyOf(firstN)
                } else if (firstN < 0) {
                    eofEarly = true
                }
            } catch (_: SocketTimeoutException) {
            }
            if (eofEarly) {
                sock.close()
                return
            }

            val sniffedHost = extractTlsSni(initialBytes) ?: extractHttpHost(initialBytes)
            val effectiveHost = if (!sniffedHost.isNullOrBlank()) sniffedHost else rawHost

            if (sniffedHost.isNullOrBlank() && isPrivateOrVirtualIp(effectiveHost)) {
                sock.close()
                return
            }

            if (bypassRu && isDirectRuHost(effectiveHost)) {
                val direct = openProtectedDirect(effectiveHost, port)
                if (direct != null) {
                    if (openLogCount.incrementAndGet() <= 10) {
                        AppSettings.logI("MIRAGE", "→ DIRECT $effectiveHost:$port")
                    }
                    if (initialBytes.isNotEmpty()) {
                        direct.getOutputStream().write(initialBytes)
                        direct.getOutputStream().flush()
                    }
                    sock.soTimeout = 45_000
                    spliceSockets(sock, direct)
                    return
                }
            }

            streamId = streamIdSeq.getAndIncrement()
            val st = ClientStream(streamId, sock, out)
            streams[streamId] = st

            if (openLogCount.incrementAndGet() <= 10) {
                AppSettings.logI("MIRAGE", "→ TUNNEL sid=$streamId $effectiveHost:$port (0-RTT=${initialBytes.size}Б)")
            }

            val hb = effectiveHost.toByteArray(Charsets.UTF_8)
            val openBody = ByteArrayOutputStream(4 + hb.size + initialBytes.size)
            openBody.write((hb.size shr 8) and 0xFF); openBody.write(hb.size and 0xFF)
            openBody.write(hb)
            openBody.write((port shr 8) and 0xFF); openBody.write(port and 0xFF)
            if (initialBytes.isNotEmpty()) openBody.write(initialBytes)

            enqueueUplinkFrame(FRAME_OPEN, streamId, openBody.toByteArray())

            sock.soTimeout = 60_000
            val buf = ByteArray(4_096)
            while (running.get() && !st.closed.get()) {
                val n = try { inp.read(buf) } catch (_: SocketTimeoutException) { continue } catch (_: Exception) { -1 }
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
            val addr = if (net != null) net.getByName(host) else InetAddress.getByName(host)
            val s = if (net != null) net.socketFactory.createSocket() else Socket()
            protectSocket(s)
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(addr, port), 3500)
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
        lastActivityMs = System.currentTimeMillis()
        val bb = ByteBuffer.allocate(9 + data.size)
        bb.put(ftype.toByte())
        bb.putInt(streamId)
        bb.putInt(data.size)
        bb.put(data)
        val frame = bb.array()
        synchronized(upQueueLock) {
            upFrames.addLast(frame)
            upQueueLock.notifyAll()
        }
    }

    private fun drainUplinkBatch(targetMaxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream(targetMaxBytes)
        synchronized(upQueueLock) {
            while (upFrames.isEmpty() && running.get()) {
                try { upQueueLock.wait(500L) } catch (_: InterruptedException) { return ByteArray(0) }
            }
            if (!running.get()) return ByteArray(0)

            val deadline = System.currentTimeMillis() + 20L
            while (running.get()) {
                var queuedBytes = 0
                for (f in upFrames) {
                    queuedBytes += f.size
                    if (queuedBytes >= targetMaxBytes) break
                }
                if (queuedBytes >= targetMaxBytes) break
                val rem = deadline - System.currentTimeMillis()
                if (rem <= 0L) break
                try { upQueueLock.wait(rem) } catch (_: InterruptedException) { break }
            }

            while (upFrames.isNotEmpty()) {
                val next = upFrames.peekFirst() ?: break
                if (out.size() > 0 && out.size() + next.size > targetMaxBytes) break
                upFrames.removeFirst()
                out.write(next)
            }
        }
        return out.toByteArray()
    }

    private fun maybeCompressUplink(raw: ByteArray): ByteArray {
        if (raw.size < 180) return raw
        return try {
            val def = Deflater(Deflater.BEST_SPEED)
            def.setInput(raw)
            def.finish()
            val out = ByteArrayOutputStream(raw.size)
            val tmp = ByteArray(4096)
            while (!def.finished()) {
                val n = def.deflate(tmp)
                if (n <= 0) break
                out.write(tmp, 0, n)
            }
            def.end()
            val comp = out.toByteArray()
            if (comp.size + 9 < (raw.size * 92) / 100) {
                val bb = ByteBuffer.allocate(9 + comp.size)
                bb.put(FRAME_ZLIB.toByte())
                bb.putInt(0)
                bb.putInt(comp.size)
                bb.put(comp)
                bb.array()
            } else {
                raw
            }
        } catch (_: Exception) {
            raw
        }
    }

    private fun ensureFolderOnStartup(): Boolean {
        for (cand in DISK_FOLDERS_CANDIDATES) {
            val encPath = URLEncoder.encode(cand, "UTF-8")
            val (code, _, err) = apiRequest("PUT", "$DISK_API_BASE?path=$encPath")
            if (code in listOf(200, 201, 409)) {
                activeFolder = cand
                AppSettings.logI("MIRAGE", "✓ Папка Диска готова: $activeFolder (HTTP $code)")
                return true
            }
            AppSettings.logW("MIRAGE", "ensureFolder($cand) fail: $err")
        }
        return false
    }

    private fun ensureTxSlot(slot: Int): Boolean {
        if (txCreated.contains(slot)) return true
        val name = String.format("tx%02d", slot)
        val encPath = URLEncoder.encode("$activeFolder/$name", "UTF-8")
        val (code, _, err) = apiRequest("PUT", "$DISK_API_BASE?path=$encPath")
        if (code in listOf(200, 201, 409)) {
            txCreated.add(slot)
            return true
        }
        logWarnThrottled("ensureTx($name) fail: $err")
        return false
    }

    private fun patchOneTxSlice(slot: Int, propValue: String): Pair<Boolean, String> {
        val name = String.format("tx%02d", slot)
        val encPath = URLEncoder.encode("$activeFolder/$name", "UTF-8")
        val payload = JSONObject()
            .put("custom_properties", JSONObject().put("p", propValue))
            .toString()

        var lastErr = ""
        for (retry in 0 until 3) {
            if (!running.get()) return false to "stopped"
            val (code, _, err) = apiRequest("PATCH", "$DISK_API_BASE?path=$encPath", payload)
            if (code in 200..299) {
                txCreated.add(slot)
                return true to ""
            } else if (code == 404) {
                txCreated.remove(slot)
                if (!ensureTxSlot(slot)) return false to "404+ensure($name)"
            } else {
                lastErr = "PATCH $name: $err"
                try { Thread.sleep(160L * (retry + 1)) } catch (_: InterruptedException) { return false to "interrupted" }
            }
        }
        return false to lastErr
    }

    private fun sendChunkViaTxPatch(seq: Long, encBlob: ByteArray): Pair<Boolean, String> {
        val b64 = Base64.encodeToString(encBlob, Base64.NO_WRAP)
        val slices = ArrayList<String>((b64.length / B64_SLICE_CHARS) + 1)
        var offset = 0
        while (offset < b64.length) {
            val end = minOf(b64.length, offset + B64_SLICE_CHARS)
            slices.add(b64.substring(offset, end))
            offset = end
        }
        if (slices.isEmpty()) return true to "TX(0p)"
        val totalParts = slices.size

        if (totalParts == 1) {
            val slot = txSlotIdx.getAndIncrement() % TX_SLOTS
            val valStr = "v4|$epoch|$seq|0|1|${slices[0]}"
            val (ok, err) = patchOneTxSlice(slot, valStr)
            return if (ok) (true to "TX(1p)") else (false to err)
        }

        // Параллельная отправка всех частей по OkHttp Keep-Alive (6 частей за ~350 мс вместо 4 сек!)
        val pool = txPool
        if (pool == null) {
            for (idx in 0 until totalParts) {
                val slot = txSlotIdx.getAndIncrement() % TX_SLOTS
                val (ok, err) = patchOneTxSlice(slot, "v4|$epoch|$seq|$idx|$totalParts|${slices[idx]}")
                if (!ok) return false to err
            }
            return true to "TX(${totalParts}p)"
        }

        val tasks = ArrayList<Callable<Pair<Boolean, String>>>(totalParts)
        for (idx in 0 until totalParts) {
            val slot = txSlotIdx.getAndIncrement() % TX_SLOTS
            val valStr = "v4|$epoch|$seq|$idx|$totalParts|${slices[idx]}"
            tasks.add(Callable { patchOneTxSlice(slot, valStr) })
        }
        return try {
            val futs = pool.invokeAll(tasks, 14, TimeUnit.SECONDS)
            for (f in futs) {
                if (!f.isDone || f.isCancelled) return false to "tx_parallel_timeout"
                val (ok, err) = f.get()
                if (!ok) return false to err
            }
            true to "TX(${totalParts}p∥)"
        } catch (e: Exception) {
            false to "tx_parallel: ${e.message}"
        }
    }

    private fun uplinkPumpLoop() {
        ensureFolderOnStartup()
        enqueueUplinkFrame(FRAME_PING, 0, "MIRAGE_HELLO".toByteArray(Charsets.US_ASCII))

        while (running.get()) {
            // До 4 КБ за пачку (~6 параллельных PATCH за ~350 мс)
            val raw = drainUplinkBatch(4096)
            if (raw.isEmpty()) continue

            val seq = upSeq.incrementAndGet()
            val prepared = maybeCompressUplink(raw)
            val inner = packInner(epoch, seq, 0, prepared)
            val enc = encryptMirage(epoch, seq, 0, inner)

            val (ok, infoOrErr) = sendChunkViaTxPatch(seq, enc)
            if (ok) {
                chunksUp.incrementAndGet()
                if (chunksUp.get() <= 6L) {
                    AppSettings.logI("MIRAGE", "↑ [$infoOrErr] seq=$seq (${enc.size}Б, raw=${raw.size}Б)")
                }
                publishStatusNow()
            } else {
                logWarnThrottled("↑ Ошибка TX-аплинка seq=$seq: $infoOrErr")
                synchronized(upQueueLock) {
                    upFrames.addFirst(raw)
                }
                try { Thread.sleep(350L) } catch (_: InterruptedException) { return }
            }
        }
    }

    private fun ingestRxPart(rxName: String, propVal: String, readyOut: MutableList<DecryptedMirage>) {
        // Формат: v5|<epoch>|<seq>|<partIdx>|<totalParts>|<b64Slice>
        val parts = propVal.split("|", limit = 6)
        if (parts.size != 6 || parts[0] != "v5") return
        val ep = parts[1].toIntOrNull() ?: return
        val sq = parts[2].toLongOrNull() ?: return
        val pIdx = parts[3].toIntOrNull() ?: return
        val pTot = parts[4].toIntOrNull() ?: return
        val slice = parts[5]
        if (pTot <= 0 || pIdx < 0 || pIdx >= pTot) return

        val key = "$ep:$sq"
        if (seenDlKeys.contains(key)) return

        val fullB64 = if (pTot == 1) {
            slice
        } else {
            val asm = rxReassembly.computeIfAbsent(key) { RxAssembly(pTot) }
            asm.parts[pIdx] = slice
            if (asm.parts.size < pTot) return
            rxReassembly.remove(key)
            buildString {
                for (i in 0 until pTot) {
                    val s = asm.parts[i] ?: return
                    append(s)
                }
            }
        }

        val blob = try { Base64.decode(fullB64, Base64.DEFAULT) } catch (_: Exception) { return }
        val (parsed, decErr) = decryptMirage(blob)
        if (parsed == null) {
            logWarnThrottled("↓ Ошибка расшифровки $rxName: $decErr")
            return
        }
        if (parsed.direction != 1) return
        if (!seenDlKeys.add("${parsed.epoch}:${parsed.seq}")) return
        if (seenDlKeys.size > 8192) seenDlKeys.clear()
        readyOut.add(parsed)
    }

    private fun downlinkPumpLoop() {
        // Запоминаем старые файлы и rx-слоты прошлых сессий
        val (initItems, _) = diskListFolder()
        if (initItems != null) {
            for (it in initItems) {
                if (it.name.startsWith("dl_") && it.name.endsWith(".jpg") && it.md5.isNotEmpty()) {
                    seenDlMd5[it.name] = it.md5
                } else if (it.name.startsWith("rx") && it.rxPropVal.isNotEmpty()) {
                    seenRxProp[it.name] = it.rxPropVal
                }
            }
        }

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

                val (items, listErr) = diskListFolder()
                if (items == null) {
                    logWarnThrottled("↓ Ошибка листинга папки: $listErr")
                    Thread.sleep(900L)
                    continue
                }

                val nowMs = System.currentTimeMillis()
                if (rxReassembly.isNotEmpty()) {
                    val itStale = rxReassembly.entries.iterator()
                    while (itStale.hasNext()) {
                        if (nowMs - itStale.next().value.firstSeenMs > 25_000L) itStale.remove()
                    }
                }

                val readyChunks = ArrayList<DecryptedMirage>()
                val dlCandidates = ArrayList<DiskItem>()

                for (it in items) {
                    if (!running.get()) break
                    if (it.name.startsWith("rx") && it.rxPropVal.isNotEmpty()) {
                        if (seenRxProp[it.name] == it.rxPropVal) continue
                        seenRxProp[it.name] = it.rxPropVal
                        if (it.rxPropVal.startsWith("v5|")) {
                            ingestRxPart(it.name, it.rxPropVal, readyChunks)
                        }
                    } else if (it.name.startsWith("dl_") && it.name.endsWith(".jpg") && it.fileUrl.isNotBlank()) {
                        if (it.md5.isNotEmpty() && seenDlMd5[it.name] == it.md5) continue
                        dlCandidates.add(it)
                    }
                }

                // Скачиваем крупные dl_*.jpg (если их >1 — параллельно через dlPool!)
                if (dlCandidates.size == 1) {
                    val it = dlCandidates[0]
                    val (blob, dlErr) = downloadDirectUrl(it.fileUrl)
                    if (blob == null) {
                        logWarnThrottled("↓ Ошибка скачивания ${it.name}: $dlErr")
                    } else {
                        if (it.md5.isNotEmpty()) seenDlMd5[it.name] = it.md5
                        val (parsed, decErr) = decryptMirage(blob)
                        if (parsed == null) {
                            logWarnThrottled("↓ Ошибка расшифровки ${it.name}: $decErr")
                        } else if (parsed.direction == 1 && seenDlKeys.add("${parsed.epoch}:${parsed.seq}")) {
                            readyChunks.add(parsed)
                        }
                    }
                } else if (dlCandidates.size > 1) {
                    val pool = dlPool
                    val callables = dlCandidates.map { it ->
                        Callable {
                            val (blob, dlErr) = downloadDirectUrl(it.fileUrl)
                            Triple(it, blob, dlErr)
                        }
                    }
                    val futs = pool?.invokeAll(callables, 18, TimeUnit.SECONDS).orEmpty()
                    for (f in futs) {
                        if (!f.isDone || f.isCancelled) continue
                        val (it, blob, dlErr) = try { f.get() } catch (_: Exception) { continue }
                        if (blob == null) {
                            logWarnThrottled("↓ Ошибка скачивания ${it.name}: $dlErr")
                            continue
                        }
                        if (it.md5.isNotEmpty()) seenDlMd5[it.name] = it.md5
                        val (parsed, decErr) = decryptMirage(blob)
                        if (parsed == null) {
                            logWarnThrottled("↓ Ошибка расшифровки ${it.name}: $decErr")
                            continue
                        }
                        if (parsed.direction == 1 && seenDlKeys.add("${parsed.epoch}:${parsed.seq}")) {
                            readyChunks.add(parsed)
                        }
                    }
                }

                if (readyChunks.isNotEmpty()) {
                    readyChunks.sortWith(compareBy<DecryptedMirage> { it.epoch }.thenBy { it.seq })
                    for (chunk in readyChunks) {
                        lastSeenDlSeq = chunk.seq
                        chunksDl.incrementAndGet()
                        dispatchDownlinkFrames(chunk.payload)
                    }
                    lastActivityMs = System.currentTimeMillis()
                    idleTicks = 0
                    publishStatusNow()
                    Thread.sleep(110L)
                } else {
                    val recent = (System.currentTimeMillis() - lastActivityMs) < 12_000L
                    if (streams.isNotEmpty() || recent) {
                        idleTicks = 0
                        publishStatusNow()
                        Thread.sleep(170L)
                    } else {
                        idleTicks++
                        val sleepMs = when {
                            idleTicks < 6 -> 450L
                            idleTicks < 20 -> 1000L
                            else -> 2200L
                        }
                        Thread.sleep(sleepMs)
                    }
                }
            } catch (_: InterruptedException) {
                break
            } catch (e: Exception) {
                logWarnThrottled("↓ Сбой цикла downlink: ${e.javaClass.simpleName}: ${e.message}")
                try { Thread.sleep(800L) } catch (_: InterruptedException) { break }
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
            } catch (e: Exception) {
                logWarnThrottled("↓ Ошибка распаковки zlib: ${e.message}")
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

            when (ftype) {
                FRAME_PONG -> {
                    if (!bridgeAlive) {
                        bridgeAlive = true
                        AppSettings.logI("MIRAGE", "✓ Получен PONG от домашнего шлюза ПК — туннель подтверждён!")
                    }
                    publishStatusNow()
                }
                FRAME_DATA -> {
                    bridgeAlive = true
                    val st = streams[sid]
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
                    val st = streams.remove(sid)
                    if (st != null) {
                        st.closed.set(true)
                        try { st.sock.close() } catch (_: Exception) {}
                    }
                }
            }
        }
    }

    private fun apiRequest(method: String, url: String, jsonBody: String? = null): Triple<Int, String, String> {
        val cli = apiHttpClient ?: return Triple(-1, "", "client_stopped")
        return try {
            val rb = Request.Builder()
                .url(url)
                .header("Authorization", "OAuth $oauthToken")
                .header("Accept", "application/json")
                .header("User-Agent", "PorivNet-MirageClient/5.0")
            when (method) {
                "PUT" -> rb.put(ByteArray(0).toRequestBody(null))
                "PATCH" -> rb.patch((jsonBody ?: "{}").toRequestBody(MEDIA_TYPE_JSON))
                else -> rb.get()
            }
            cli.newCall(rb.build()).execute().use { resp ->
                val code = resp.code
                val body = resp.body?.string().orEmpty()
                if (code in 200..299 || (method == "PUT" && code == 409)) {
                    Triple(code, body, "")
                } else {
                    Triple(code, body, "HTTP $code ${body.take(160).replace('\n', ' ')}")
                }
            }
        } catch (e: Exception) {
            Triple(-1, "", "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun diskListFolder(): Pair<List<DiskItem>?, String> {
        val encPath = URLEncoder.encode(activeFolder, "UTF-8")
        val fields = URLEncoder.encode(
            "_embedded.items.name,_embedded.items.custom_properties,_embedded.items.md5,_embedded.items.file",
            "UTF-8"
        )
        val (code, body, err) = apiRequest("GET", "$DISK_API_BASE?path=$encPath&limit=100&fields=$fields")
        if (code != 200) return null to err
        return try {
            val arr = JSONObject(body).optJSONObject("_embedded")?.optJSONArray("items")
            val out = ArrayList<DiskItem>()
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val n = o.optString("name", "")
                    if (n.isEmpty()) continue
                    val m = o.optString("md5", "")
                    val f = o.optString("file", "")
                    val rxP = if (n.startsWith("rx")) {
                        o.optJSONObject("custom_properties")?.optString("p", "").orEmpty()
                    } else ""
                    out.add(DiskItem(n, m, f, rxP))
                }
            }
            out to ""
        } catch (e: Exception) {
            null to "JSON: ${e.message}"
        }
    }

    private fun downloadDirectUrl(url: String): Pair<ByteArray?, String> {
        val cli = apiHttpClient ?: return null to "client_stopped"
        return try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "PorivNet-MirageClient/5.0")
                .get()
                .build()
            cli.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null to "HTTP ${resp.code}"
                val bytes = resp.body?.bytes() ?: return null to "empty_body"
                bytes to ""
            }
        } catch (e: Exception) {
            null to "${e.javaClass.simpleName}: ${e.message}"
        }
    }

    // --- Извлечение TLS SNI и HTTP Host из 0-RTT пакета ---

    private fun extractTlsSni(buf: ByteArray): String? {
        if (buf.size < 45 || buf[0] != 0x16.toByte() || buf[5] != 0x01.toByte()) return null
        return try {
            var pos = 5 + 4 + 2 + 32
            if (pos >= buf.size) return null
            val sidLen = buf[pos].toInt() and 0xFF
            pos += 1 + sidLen
            if (pos + 2 > buf.size) return null
            val csLen = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            pos += 2 + csLen
            if (pos + 1 > buf.size) return null
            val compLen = buf[pos].toInt() and 0xFF
            pos += 1 + compLen
            if (pos + 2 > buf.size) return null
            val extTotalLen = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            pos += 2
            val end = minOf(buf.size, pos + extTotalLen)
            while (pos + 4 <= end) {
                val extType = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                val extLen = ((buf[pos + 2].toInt() and 0xFF) shl 8) or (buf[pos + 3].toInt() and 0xFF)
                pos += 4
                if (pos + extLen > end) break
                if (extType == 0 && extLen >= 5) {
                    var p = pos + 2
                    while (p + 3 <= pos + extLen) {
                        val nameType = buf[p].toInt() and 0xFF
                        val nameLen = ((buf[p + 1].toInt() and 0xFF) shl 8) or (buf[p + 2].toInt() and 0xFF)
                        p += 3
                        if (p + nameLen > pos + extLen) break
                        if (nameType == 0 && nameLen > 0) {
                            return String(buf, p, nameLen, Charsets.US_ASCII).trim()
                        }
                        p += nameLen
                    }
                }
                pos += extLen
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun extractHttpHost(buf: ByteArray): String? {
        if (buf.size < 16) return null
        val head = String(buf, 0, minOf(buf.size, 1024), Charsets.ISO_8859_1)
        val first = head.substringBefore("\r\n")
        if (!(first.startsWith("GET ") || first.startsWith("POST ") || first.startsWith("HEAD ") || first.startsWith("PUT "))) {
            return null
        }
        for (line in head.lineSequence().drop(1)) {
            if (line.isBlank()) break
            if (line.startsWith("Host:", ignoreCase = true)) {
                return line.substringAfter(':').trim().substringBefore(':').trim().takeIf { it.isNotEmpty() }
            }
        }
        return null
    }

    private fun isDirectRuHost(host: String): Boolean {
        val h = host.lowercase()
        return h.endsWith(".ru") || h.endsWith(".su") || h.endsWith(".xn--p1ai") ||
            h.contains("yandex.") || h.contains("yastatic.net") ||
            h.contains("vk.com") || h.contains("userapi.com") || h.contains("vk-cdn.net") ||
            h.contains("mail.ru") || h.contains("gosuslugi.ru") ||
            h.contains("sberbank.ru") || h.contains("tbank.ru") || h.contains("ozon.ru") || h.contains("wb.ru")
    }

    // --- Криптография v2–v5 (CTR-HMAC-SHA256) ---

    private fun deriveMasterKey(secretStr: String): ByteArray {
        val spec = PBEKeySpec(
            secretStr.toCharArray(),
            "PorivNet-Mirage-v2".toByteArray(Charsets.UTF_8),
            10_000,
            256
        )
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    private fun deriveChunkKeys(salt: ByteArray): Pair<ByteArray, ByteArray> {
        val mac1 = Mac.getInstance("HmacSHA256")
        mac1.init(SecretKeySpec(masterKey, "HmacSHA256"))
        mac1.update(salt)
        mac1.update("|enc".toByteArray(Charsets.US_ASCII))
        val encKey = mac1.doFinal()

        val mac2 = Mac.getInstance("HmacSHA256")
        mac2.init(SecretKeySpec(masterKey, "HmacSHA256"))
        mac2.update(salt)
        mac2.update("|mac".toByteArray(Charsets.US_ASCII))
        val macKey = mac2.doFinal()
        return encKey to macKey
    }

    private fun packInner(epochVal: Int, seqVal: Long, direction: Int, payload: ByteArray): ByteArray {
        val bb = ByteBuffer.allocate(17 + payload.size)
        bb.putInt(epochVal)
        bb.putLong(seqVal)
        bb.put((direction and 1).toByte())
        bb.putInt(payload.size)
        bb.put(payload)
        return bb.array()
    }

    private data class DecryptedMirage(val epoch: Int, val seq: Long, val direction: Int, val payload: ByteArray)

    private fun encryptMirage(epochVal: Int, seqVal: Long, direction: Int, plain: ByteArray): ByteArray {
        val salt = ByteArray(16).also { rng.nextBytes(it) }
        val (encKey, macKey) = deriveChunkKeys(salt)
        val nonce = ByteBuffer.allocate(12).apply {
            putInt(epochVal)
            putLong(seqVal)
        }.array()
        val ks = ctrKeystream(encKey, nonce, plain.size)
        val ct = ByteArray(plain.size) { i -> (plain[i].toInt() xor ks[i].toInt()).toByte() }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(macKey, "HmacSHA256"))
        mac.update(MAGIC_JPG_PREFIX)
        mac.update('C'.code.toByte())
        mac.update(salt)
        mac.update(nonce)
        mac.update(ct)
        val tag = mac.doFinal().copyOf(16)
        return MAGIC_JPG_PREFIX + byteArrayOf('C'.code.toByte()) + salt + nonce + ct + tag
    }

    private fun decryptMirage(blob: ByteArray): Pair<DecryptedMirage?, String> {
        if (blob.size < 8 + 1 + 16 + 12 + 16) return null to "too_short(${blob.size})"
        for (i in 0 until 8) if (blob[i] != MAGIC_JPG_PREFIX[i]) return null to "bad_magic"
        val mode = blob[8].toInt().toChar()
        val salt = blob.copyOfRange(9, 25)
        val nonce = blob.copyOfRange(25, 37)
        val body = blob.copyOfRange(37, blob.size)
        val (encKey, macKey) = deriveChunkKeys(salt)
        val plain = when (mode) {
            'C' -> {
                if (body.size < 16) return null to "c_short"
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
                if (!exp.contentEquals(tag)) return null to "hmac_mismatch"
                val ks = ctrKeystream(encKey, nonce, ct.size)
                ByteArray(ct.size) { i -> (ct[i].toInt() xor ks[i].toInt()).toByte() }
            }
            'G' -> {
                try {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(encKey, "AES"), GCMParameterSpec(128, nonce))
                    cipher.updateAAD(MAGIC_JPG_PREFIX + salt)
                    cipher.doFinal(body)
                } catch (e: Exception) {
                    return null to "gcm_fail(${e.message})"
                }
            }
            else -> return null to "bad_mode($mode)"
        }
        if (plain.size < 17) return null to "inner_short"
        val bb = ByteBuffer.wrap(plain)
        val ep = bb.int
        val sq = bb.long
        val dir = bb.get().toInt() and 0xFF
        val plen = bb.int
        if (plen < 0 || 17 + plen > plain.size) return null to "inner_trunc"
        return DecryptedMirage(ep, sq, dir, plain.copyOfRange(17, 17 + plen)) to ""
    }

    private fun ctrKeystream(key: ByteArray, nonce: ByteArray, length: Int): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val out = ByteArrayOutputStream(length + 32)
        var counter = 0L
        val ctrBytes = ByteArray(8)
        while (out.size() < length) {
            for (b in 7 downTo 0) ctrBytes[b] = ((counter shr ((7 - b) * 8)) and 0xFF).toByte()
            md.reset()
            md.update(key)
            md.update(nonce)
            md.update(ctrBytes)
            out.write(md.digest())
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    private fun publishStatusNow() {
        val tag = if (bridgeAlive) "✓ Mirage v5" else "⟳ Mirage v5 (жду ПК)"
        val errSuffix = if (lastError.isNotEmpty() && !bridgeAlive) " · $lastError" else ""
        publish("$tag · потоков=${streams.size} ↓${chunksDl.get()} ↑${chunksUp.get()} dns=${udpDnsOkCount.get()}$errSuffix")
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
