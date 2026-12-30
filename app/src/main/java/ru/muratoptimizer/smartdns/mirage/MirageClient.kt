package ru.muratoptimizer.smartdns.mirage

import android.content.Context
import android.net.Network
import android.os.PowerManager
import android.util.Base64
import okhttp3.ConnectionPool
import okhttp3.Dispatcher
import okhttp3.Dns
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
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
import java.util.TreeMap
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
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
    val lastError: String = "",
    val activeSlotId: Int = 0,
    val waitingForPc: Boolean = false,
    val wifiStandby: Boolean = false,
    val activeServerName: String = ""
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
 * Клиент «Split-Carrier Mirage» v10:
 * - Режим 1: Pure-Disk Quad-Disk (1..4 Яндекс Диска, Zero-429).
 * - Режим 2: VK Bots Long Poll (потоковый мост через api.vk.com + lp.vk.com,
 *   сквозное CTR-HMAC-SHA256 шифрование, батчинг, мультипарт-чанки и Smart DIRECT).
 */
class MirageClient(
    private val context: Context,
    private val protectSocket: (Socket) -> Boolean = { true },
    private val protectDatagram: (DatagramSocket) -> Boolean = { true }
) {
    companion object {
        const val LOCAL_MIRAGE_SOCKS_PORT = 1097

        @Volatile
        private var activeVkTurnInstance: MirageClient? = null

        /**
         * Мгновенный 0-мс FakeIP-DNS перехват для SmartDnsLocalDnsServer (:1053 UDP/TCP),
         * чтобы системные DNS-запросы при активном VK-TURN не уходили на операторский DNS.
         */
        fun resolveInstantDnsIfActive(dnsQuery: ByteArray): ByteArray? {
            val inst = activeVkTurnInstance ?: return null
            if (!inst.running.get() || !inst.vkTurnActive) return null
            return inst.resolveInstantVkTurnDns(dnsQuery)
        }

        fun isVkTurnRunning(): Boolean {
            val inst = activeVkTurnInstance ?: return false
            return inst.running.get() && inst.vkTurnActive && inst.turnEngine != null
        }

        fun requestPriorityServerSwitch(reason: String = "смена приоритетного сервера") {
            val inst = activeVkTurnInstance ?: return
            if (!inst.running.get() || !inst.vkTurnActive) return
            inst.forceReconnectReason = reason
            inst.forceReconnectRequested = true
        }

        fun allocateFakeIpForHost(host: String): InetAddress? {
            val inst = activeVkTurnInstance ?: return null
            if (!inst.running.get() || !inst.vkTurnActive) return null
            val clean = host.trim().lowercase().trimEnd('.')
            if (clean.isEmpty()) return null
            val bytes = inst.allocateFakeIp(clean)
            return try {
                InetAddress.getByAddress(clean, bytes)
            } catch (_: Exception) {
                null
            }
        }
        private const val DISK_API_BASE = "https://cloud-api.yandex.net/v1/disk/resources"
        private val DISK_FOLDERS_CANDIDATES = listOf(
            "app:/porivnet_mirage",
            "disk:/Приложения/porivnet_mirage"
        )
        private const val TX_SLOTS = 32
        private const val B64_SLICE_CHARS = 920
        private const val VK_B64_SLICE_CHARS = 3800
        private const val VK_API_VERSION = "5.199"
        private const val DIRECT_BLOCK_TTL_MS = 15 * 60_000L
        private const val STREAM_GAP_TIMEOUT_MS = 45_000L

        private const val FRAME_OPEN = 1
        private const val FRAME_DATA = 2
        private const val FRAME_CLOSE = 3
        private const val FRAME_PING = 4
        private const val FRAME_PONG = 5
        private const val FRAME_ZLIB = 6
        private const val FRAME_DATA_SEQ = 7
        private const val FRAME_CLOSE_SEQ = 8

        private val MAGIC_JPG_PREFIX = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(),
            'M'.code.toByte(), 'R'.code.toByte(), 'G'.code.toByte(), '4'.code.toByte()
        )
        private val MEDIA_TYPE_JSON = "application/json; charset=utf-8".toMediaType()
        private val MEDIA_TYPE_OCTET = "application/octet-stream".toMediaType()

        private val TRACKER_SUFFIXES = listOf(
            "shalltry.com",
            "geniex.com",
            "appsflyersdk.com",
            "datadoghq.com",
            "hightouch-events.com",
            "onetrust.com",
            "cookielaw.org",
            "mixpanel.com",
            "appcenter.ms"
        )
        private val TRACKER_EXACT = setOf(
            "mobile.yandexadexchange.net",
            "report.appmetrica.yandex.net",
            "mc.yandex.ru",
            "crashlyticsreports-pa.googleapis.com",
            "firebase-settings.crashlytics.com",
            "www.google-analytics.com",
            "www.googletagmanager.com",
            "public-api.uxfeedback.ru"
        )
    }

    private class DiskRateLimiter(rps: Double, minMs: Long = 80L, private val maxPerMin: Int = 0) {
        private val minIntervalMs: Long = (1000.0 / rps.coerceAtLeast(0.15)).toLong().coerceAtLeast(minMs)
        private val lock = Any()
        private var nextAllowedMs: Long = 0L
        private var backoffUntilMs: Long = 0L
        private var consecutive429: Int = 0
        private val windowTs = ArrayDeque<Long>()

        fun acquire(runningFlag: AtomicBoolean): Boolean {
            while (runningFlag.get()) {
                val waitMs = synchronized(lock) {
                    val now = System.currentTimeMillis()
                    var winWait = 0L
                    if (maxPerMin > 0) {
                        val cutoff = now - 60_000L
                        while (windowTs.isNotEmpty() && windowTs.peekFirst() <= cutoff) {
                            windowTs.removeFirst()
                        }
                        if (windowTs.size >= maxPerMin) {
                            winWait = (windowTs.peekFirst() + 60_050L) - now
                        }
                    }
                    val target = maxOf(nextAllowedMs, backoffUntilMs, now + winWait)
                    val diff = target - now
                    if (diff <= 0L) {
                        nextAllowedMs = now + minIntervalMs
                        if (maxPerMin > 0) windowTs.addLast(now)
                        0L
                    } else {
                        diff
                    }
                }
                if (waitMs <= 0L) return true
                try {
                    Thread.sleep(minOf(waitMs, 250L))
                } catch (_: InterruptedException) {
                    return false
                }
            }
            return false
        }

        fun noteOk() {
            synchronized(lock) { consecutive429 = 0 }
        }

        fun note429(retryAfterSec: Double = 0.0): Long {
            return synchronized(lock) {
                consecutive429 = minOf(6, consecutive429 + 1)
                val baseMs = if (retryAfterSec > 0.0) {
                    (retryAfterSec * 1000.0).toLong()
                } else {
                    1100L + 550L * consecutive429
                }
                val pauseMs = baseMs.coerceIn(450L, 4500L)
                backoffUntilMs = maxOf(backoffUntilMs, System.currentTimeMillis() + pauseMs)
                pauseMs
            }
        }
    }

    private val running = AtomicBoolean(false)
    private val vkLpReady = AtomicBoolean(false)
    private val streamIdSeq = AtomicInteger(1)
    private val upSeq = AtomicLong(0L)
    private val txSlotIdx = AtomicInteger(0)
    private val chunksDl = AtomicLong(0L)
    private val chunksUp = AtomicLong(0L)
    private val udpDnsOkCount = AtomicLong(0L)
    private val fakeDnsCount = AtomicLong(0L)
    private val directOkCount = AtomicLong(0L)
    private val blockedTrackersCount = AtomicLong(0L)
    private val quicRejectedCount = AtomicLong(0L)
    private val ipv6RejectedCount = AtomicLong(0L)
    private val count429 = AtomicLong(0L)
    private val openLogCount = AtomicInteger(0)
    private val fakeIpSeq = AtomicInteger(1)
    private val epoch = (System.currentTimeMillis() / 1000L).toInt()
    private val rng = SecureRandom()

    private val streams = ConcurrentHashMap<Int, ClientStream>()
    private val upQueueLock = Object()
    private val hiUpFrames = ArrayDeque<ByteArray>()
    private val loUpFrames = ArrayDeque<ByteArray>()
    private val txBatchSem = Semaphore(2)

    private val seenDlMd5 = ConcurrentHashMap<String, String>()
    private val inFlightDlMd5 = ConcurrentHashMap.newKeySet<String>()
    private val seenRxProp = ConcurrentHashMap<String, String>()
    private val seenDlKeys = ConcurrentHashMap.newKeySet<String>()
    private val txCreated = ConcurrentHashMap.newKeySet<Int>()
    private val rxReassembly = ConcurrentHashMap<String, RxAssembly>()
    private val directBlockedHosts = ConcurrentHashMap<String, Long>()

    private val hostToFakeIp = ConcurrentHashMap<String, ByteArray>()
    private val fakeIpToHost = ConcurrentHashMap<String, String>()

    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var apiHttpClient: OkHttpClient? = null
    @Volatile private var vkLpHttpClient: OkHttpClient? = null
    @Volatile private var txBatchExec: ExecutorService? = null
    @Volatile private var txSlicePool: ExecutorService? = null
    @Volatile private var dlPool: ExecutorService? = null
    @Volatile private var udpDnsPool: ExecutorService? = null

    @Volatile private var upLimiter: DiskRateLimiter = DiskRateLimiter(5.5)
    @Volatile private var up2Limiter: DiskRateLimiter = DiskRateLimiter(5.5)
    @Volatile private var rxLimiter: DiskRateLimiter = DiskRateLimiter(6.0)
    @Volatile private var dlLimiter: DiskRateLimiter = DiskRateLimiter(4.0)
    @Volatile private var upFolder: String = DISK_FOLDERS_CANDIDATES[0]
    @Volatile private var up2Folder: String = DISK_FOLDERS_CANDIDATES[0]
    @Volatile private var rxFolder: String = DISK_FOLDERS_CANDIDATES[0]
    @Volatile private var dlFolder: String = DISK_FOLDERS_CANDIDATES[0]
    @Volatile private var upOauthToken: String = ""
    @Volatile private var up2OauthToken: String = ""
    @Volatile private var rxOauthToken: String = ""
    @Volatile private var dlOauthToken: String = ""
    @Volatile private var activeDiskCount: Int = 1
    @Volatile private var dualDiskActive: Boolean = false
    @Volatile private var hasSeparateUp2: Boolean = false
    @Volatile private var hasSeparateRx: Boolean = false

    private class VkChannel(
        val index: Int,
        val groupId: Long,
        val token: String,
        val msgLimiter: DiskRateLimiter,
        val apiLimiter: DiskRateLimiter
    ) {
        val uploadLock = Any()
        val floodLock = Any()
        @Volatile var uploadUrlCache: String = ""
        @Volatile var uploadUrlExpMs: Long = 0L
        @Volatile var floodUntilMs: Long = 0L
        @Volatile var floodHits: Int = 0
        @Volatile var docCooldownUntilMs: Long = 0L
        @Volatile var docConsecFails: Int = 0
        @Volatile var lpReady: Boolean = false

        fun isFloodCooling(nowMs: Long = System.currentTimeMillis()): Boolean = nowMs < floodUntilMs
        fun isDocCooling(nowMs: Long = System.currentTimeMillis()): Boolean = nowMs < docCooldownUntilMs
        fun label(): String = "Гр.${index + 1}(club$groupId)"
    }

    @Volatile private var vkTurnActive: Boolean = false
    @Volatile private var forceReconnectRequested: Boolean = false
    @Volatile private var forceReconnectReason: String = ""
    @Volatile private var turnEngine: MirageTurnEngine? = null
    @Volatile private var statsThread: Thread? = null
    @Volatile private var recentDiagLines: List<String> = emptyList()
    private val autoLogDiagListener: (List<String>, Int) -> Unit = { recent, _ ->
        recentDiagLines = if (recent.size > 60) recent.takeLast(60) else recent.toList()
    }
    @Volatile private var vkTransportActive: Boolean = false
    @Volatile private var vkChannels: List<VkChannel> = emptyList()
    private val vkFastRrIdx = AtomicInteger(0)
    private val vkBulkRrIdx = AtomicInteger(0)
    @Volatile private var vkUserId: Long = 0L
    @Volatile private var vkApiHost: String = MirageVkPrefs.DEFAULT_API_HOST
    @Volatile private var vkPacketMode: String = MirageVkPrefs.PACKET_MODE_HYBRID
    @Volatile private var vkMaxDocBytes: Int = 1024 * 1024
    @Volatile private var vkDocThresholdBytes: Int = 3 * 1024
    @Volatile private var vkDocsUploadCooldownUntilMs: Long = 0L
    private val vkDocsDlCount = AtomicLong(0L)
    private val vkDocsUpCount = AtomicLong(0L)
    private val vkConsecDocDlFails = AtomicInteger(0)
    private val vkNoDocsSent = AtomicBoolean(false)

    @Volatile private var masterKey: ByteArray = ByteArray(0)
    @Volatile private var bypassRu: Boolean = true
    @Volatile private var blockTrackers: Boolean = true
    @Volatile private var lastSeenDlSeq: Long = 0L
    @Volatile private var lastError: String = ""
    @Volatile private var bridgeAlive: Boolean = false
    @Volatile private var lastErrLogMs: Long = 0L
    @Volatile private var lastActivityMs: Long = 0L

    private class ClientStream(
        val id: Int,
        val sock: Socket,
        val out: OutputStream
    ) {
        val closed = AtomicBoolean(false)
        val dlLock = Any()
        var nextDlSeq: Int = 0
        var closeAtDlSeq: Int = -1
        var gapSinceMs: Long = 0L
        val pendingDl = TreeMap<Int, ByteArray>()
    }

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
        val vkCfg = MirageVkPrefs.load(context)
        val sec = settings.mirageSecret.trim()

        if (vkCfg.isTurnMode) {
            return startVkTurnMode(settings, vkCfg)
        }
        vkTurnActive = false
        vkTransportActive = vkCfg.isVkMode
        vkLpReady.set(false)

        if (vkTransportActive) {
            val activeGrps = vkCfg.activeGroups()
            if (activeGrps.isEmpty() || vkCfg.userId <= 0L || sec.isEmpty()) {
                val msg = "Mirage VK: укажите хотя бы 1 токен телефона (vk1...), Group ID, User ID и секретный ключ"
                lastError = msg
                MirageStateBus.update(MirageRuntimeSnapshot(running = false, statusText = msg, lastError = msg))
                return false to msg
            }
            vkUserId = vkCfg.userId
            vkApiHost = vkCfg.apiHost.ifBlank { MirageVkPrefs.DEFAULT_API_HOST }
            vkPacketMode = vkCfg.packetMode
            vkMaxDocBytes = vkCfg.maxDocKb.coerceIn(16, 1024) * 1024
            vkDocThresholdBytes = vkCfg.docThresholdKb.coerceIn(1, 64) * 1024
            val rps = vkCfg.vkRps.toDouble().coerceIn(0.2, 12.0)
            val minMs = (1000.0 / rps).toLong().coerceAtLeast(80L)
            val capPerMin = (rps * 45.0).toInt().coerceIn(12, 90)
            vkChannels = activeGrps.mapIndexed { idx, slot ->
                VkChannel(
                    index = idx,
                    groupId = slot.groupId,
                    token = slot.token.trim(),
                    msgLimiter = DiskRateLimiter(rps, minMs = minMs, maxPerMin = capPerMin),
                    apiLimiter = DiskRateLimiter(12.0, minMs = 60L)
                )
            }
            vkFastRrIdx.set(0)
            vkBulkRrIdx.set(0)
            vkDocsUploadCooldownUntilMs = 0L
            vkDocsDlCount.set(0L)
            vkDocsUpCount.set(0L)
            vkConsecDocDlFails.set(0)
            vkNoDocsSent.set(false)
        } else {
            val tokUp = settings.mirageDiskToken.trim()
                .let { if (it == MirageVkPrefs.VK_TOKEN_SENTINEL) "" else it }
            val tokUp2Raw = settings.mirageDiskUp2Token.trim()
            val tokRxRaw = settings.mirageDiskRxToken.trim()
            val tokDlRaw = settings.mirageDiskDlToken.trim()
            if (tokUp.isEmpty() || sec.isEmpty()) {
                val msg = "Mirage: не задан OAuth-токен Яндекс Диска или секретный ключ"
                lastError = msg
                MirageStateBus.update(MirageRuntimeSnapshot(running = false, statusText = msg, lastError = msg))
                return false to msg
            }
            upOauthToken = tokUp
            up2OauthToken = if (tokUp2Raw.isNotEmpty() && tokUp2Raw != tokUp) tokUp2Raw else ""
            dlOauthToken = if (tokDlRaw.isNotEmpty()) tokDlRaw else tokUp
            rxOauthToken = if (tokRxRaw.isNotEmpty()) tokRxRaw else dlOauthToken

            hasSeparateUp2 = up2OauthToken.isNotEmpty()
            hasSeparateRx = rxOauthToken != dlOauthToken
            activeDiskCount = setOf(upOauthToken, up2OauthToken, rxOauthToken, dlOauthToken).count { it.isNotEmpty() }
            dualDiskActive = activeDiskCount >= 2

            val limMap = HashMap<String, DiskRateLimiter>()
            fun getLim(tok: String, rps: Double): DiskRateLimiter = limMap.getOrPut(tok) { DiskRateLimiter(rps) }
            if (dualDiskActive) {
                upLimiter = getLim(upOauthToken, 6.0)
                up2Limiter = if (hasSeparateUp2) getLim(up2OauthToken, 6.0) else upLimiter
                rxLimiter = getLim(rxOauthToken, if (hasSeparateRx) 6.5 else 4.2)
                dlLimiter = getLim(dlOauthToken, if (hasSeparateRx) 4.2 else 4.0)
            } else {
                val shared = DiskRateLimiter(4.6)
                upLimiter = shared
                up2Limiter = shared
                rxLimiter = shared
                dlLimiter = shared
            }
        }

        masterKey = deriveMasterKey(sec)
        bypassRu = settings.mirageBypassRu
        blockTrackers = settings.mirageBlockTrackers
        upFolder = DISK_FOLDERS_CANDIDATES[0]
        dlFolder = DISK_FOLDERS_CANDIDATES[0]
        seenDlMd5.clear()
        inFlightDlMd5.clear()
        seenRxProp.clear()
        seenDlKeys.clear()
        txCreated.clear()
        rxReassembly.clear()
        directBlockedHosts.clear()
        hostToFakeIp.clear()
        fakeIpToHost.clear()
        udpDnsOkCount.set(0L)
        fakeDnsCount.set(0L)
        directOkCount.set(0L)
        blockedTrackersCount.set(0L)
        quicRejectedCount.set(0L)
        ipv6RejectedCount.set(0L)
        count429.set(0L)
        openLogCount.set(0)
        synchronized(upQueueLock) {
            hiUpFrames.clear()
            loUpFrames.clear()
        }
        txBatchSem.drainPermits()
        val vkChCount = vkChannels.size.coerceAtLeast(1)
        txBatchSem.release(
            if (vkTransportActive) maxOf(2, vkChCount) else if (hasSeparateUp2) 4 else if (dualDiskActive) 2 else 1
        )
        lastSeenDlSeq = 0L
        lastError = ""
        bridgeAlive = false
        lastActivityMs = System.currentTimeMillis()

        apiHttpClient = buildProtectedOkHttp(connectSec = 8, readSec = 28, writeSec = 28)
        if (vkTransportActive) {
            vkLpHttpClient = buildProtectedOkHttp(connectSec = 8, readSec = 32, writeSec = 15)
            txBatchExec = Executors.newFixedThreadPool(maxOf(2, vkChCount)) { r ->
                Thread(r, "MirageVkTx").apply { isDaemon = true }
            }
            dlPool = Executors.newFixedThreadPool(maxOf(4, vkChCount * 2)) { r ->
                Thread(r, "MirageVkDocDl").apply { isDaemon = true }
            }
        } else {
            txBatchExec = Executors.newFixedThreadPool(if (dualDiskActive) 2 else 1) { r ->
                Thread(r, "MirageTxBatch").apply { isDaemon = true }
            }
            txSlicePool = Executors.newFixedThreadPool(if (dualDiskActive) 8 else 4) { r ->
                Thread(r, "MirageTxSlice").apply { isDaemon = true }
            }
            dlPool = Executors.newFixedThreadPool(6) { r -> Thread(r, "MirageDlWorker").apply { isDaemon = true } }
        }
        udpDnsPool = Executors.newFixedThreadPool(16) { r -> Thread(r, "MirageUdpDns").apply { isDaemon = true } }

        return try {
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress("127.0.0.1", LOCAL_MIRAGE_SOCKS_PORT), 128)
            serverSocket = ss
            running.set(true)

            thread(name = "MirageSocksAccept", isDaemon = true) { acceptLoop(ss) }
            if (vkTransportActive) {
                for (ch in vkChannels) {
                    thread(name = "MirageVkLP-${ch.index + 1}", isDaemon = true) { vkDownlinkPumpLoop(ch) }
                }
                thread(name = "MirageVkUplink", isDaemon = true) { vkUplinkPumpLoop() }
                val directDesc = if (bypassRu) "SmartDirect=ВКЛ" else "SmartDirect=ВЫКЛ"
                val gList = vkChannels.joinToString(",") { it.groupId.toString() }
                publish("⟳ Mirage VK (${vkChannels.size}Гр) · подключение Long Poll…")
                AppSettings.logI("MIRAGE", "Запущен MirageClient Quad-VK (${vkChannels.size} групп: [$gList]) на 127.0.0.1:$LOCAL_MIRAGE_SOCKS_PORT (user=$vkUserId, api=$vkApiHost, mode=$vkPacketMode, $directDesc, AdBlock=$blockTrackers)")
            } else {
                thread(name = "MirageUplinkPump", isDaemon = true) { uplinkPumpLoop() }
                thread(name = "MirageDownlinkPump", isDaemon = true) { downlinkPumpLoop() }
                if (hasSeparateRx) {
                    thread(name = "MirageFastRxPump", isDaemon = true) { fastRxPumpLoop() }
                }
                val diskDesc = "${activeDiskCount}D" + if (activeDiskCount >= 4) " (2UP+RX+DL)" else ""
                val directDesc = if (bypassRu) "SmartDirect=ВКЛ" else "SmartDirect=ВЫКЛ"
                publish("⟳ Mirage v9 ($diskDesc) · рукопожатие с ПК…")
                AppSettings.logI("MIRAGE", "Запущен MirageClient v9 на 127.0.0.1:$LOCAL_MIRAGE_SOCKS_PORT ($diskDesc, $directDesc, AdBlock=$blockTrackers)")
            }
            true to ""
        } catch (e: Exception) {
            val msg = e.message ?: e.javaClass.simpleName
            lastError = msg
            MirageStateBus.update(MirageRuntimeSnapshot(running = false, statusText = "✖ $msg", lastError = msg))
            false to msg
        }
    }

    private fun startVkTurnMode(settings: SettingsSnapshot, vkCfg: MirageVkConfig): Pair<Boolean, String> {
        // В режиме VK-TURN не тратим время на пробы прямого доступа/блокировок — весь трафик сразу в туннель (0-RTT)
        bypassRu = false
        blockTrackers = settings.mirageBlockTrackers
        directBlockedHosts.clear()
        hostToFakeIp.clear()
        fakeIpToHost.clear()
        udpDnsOkCount.set(0L)
        fakeDnsCount.set(0L)
        directOkCount.set(0L)
        blockedTrackersCount.set(0L)
        quicRejectedCount.set(0L)
        ipv6RejectedCount.set(0L)
        openLogCount.set(0)
        lastError = ""
        lastActivityMs = System.currentTimeMillis()
        udpDnsPool = Executors.newFixedThreadPool(16) { r -> Thread(r, "MirageUdpDns").apply { isDaemon = true } }

        val defaultYadiskToken = "y0__wgBEKHshaAHGNuWAyCrjJiwGjDzmKv3CEjD4dkFXt1VI_TUsNJWhPd3koCW"
        val effectiveYadiskToken = vkCfg.turnYadiskToken.trim().ifBlank { defaultYadiskToken }
        val effectiveYadiskPath = vkCfg.turnYadiskPath.trim().ifBlank { "/PorivNet/mirage_turn.json" }

        val deviceKey = MirageVkPrefs.getOrCreateDeviceKey(context)
        val friendlyName = MirageVkPrefs.getFriendlyDeviceName(context)
        val prefSlotId = MirageVkPrefs.getPreferredSlotId(context)
        val prioServerStart = MirageVkPrefs.getPriorityServer(context)
        var inviteStr = vkCfg.turnInvite.trim()
        val candidates = mutableListOf<MirageTurnInviteParser.SlotCandidate>()

        val syncedRecently = (System.currentTimeMillis() - MirageVkPrefs.getLastInviteSyncMs(context)) in 0L..6_000L
        if (syncedRecently) {
            val cachedAll = MirageVkPrefs.loadCachedPoolCandidates(context)
            if (cachedAll.isNotEmpty()) {
                candidates.addAll(cachedAll)
                if (prioServerStart.isNotBlank() && candidates.size > 1) {
                    candidates.sortWith(compareBy { if (MirageTurnInviteParser.matchesServerName(it.serverName, it.pcId, prioServerStart)) 0 else 1 })
                }
            }
        }
        if (candidates.isEmpty()) {
            try {
                val fetched = MirageTurnInviteParser.fetchSlotCandidates(
                    oauthToken = effectiveYadiskToken,
                    basePath = effectiveYadiskPath,
                    preferredSlotId = prefSlotId,
                    deviceKey = deviceKey,
                    priorityServer = prioServerStart
                )
                candidates.addAll(fetched)
                if (fetched.isNotEmpty()) {
                    val top = fetched.first()
                    inviteStr = top.token
                    MirageVkPrefs.recordKnownPoolServers(context, fetched.mapNotNull { it.serverName.trim().takeIf { n -> n.isNotEmpty() } })
                    MirageVkPrefs.saveCachedPoolCandidates(context, fetched)
                    MirageVkPrefs.save(
                        context,
                        vkCfg.copy(
                            turnInvite = top.token,
                            turnYadiskToken = effectiveYadiskToken,
                            turnYadiskPath = effectiveYadiskPath,
                            turnAutoSyncYadisk = true
                        )
                    )
                    MirageVkPrefs.markInviteSyncedNow(context)
                    AppSettings.logI(
                        "MIRAGE",
                        "☁ Пул VK-TURN получен (${top.source}): доступно ${fetched.size} сл., приоритет S${top.slotId} (${top.cfg.host}:${top.cfg.port})"
                    )
                }
            } catch (e: Exception) {
                AppSettings.logW("MIRAGE", "Синхронизация пула (VK боты + Я.Диск) не удалась (${e.message}) — проверяю кэш")
            }
        }

        val myModelStart = friendlyName
        val prioCandsStart = if (prioServerStart.isNotBlank()) {
            candidates.filter { MirageTurnInviteParser.matchesServerName(it.serverName, it.pcId, prioServerStart) }
        } else candidates
        val checkPoolStart = if (prioServerStart.isNotBlank()) prioCandsStart else candidates
        val hasFreeOrMineStart = checkPoolStart.any { c ->
            c.clients == 0 || c.devs.any { it.equals(myModelStart, ignoreCase = true) }
        }
        var needSlotSentMs = 0L
        if (checkPoolStart.isEmpty() || !hasFreeOrMineStart) {
            try {
                val (_, viaNeed) = MirageTurnInviteParser.requestNewSlotFromPc(
                    oauthToken = effectiveYadiskToken,
                    basePath = effectiveYadiskPath,
                    failedSlotId = 0,
                    deviceName = myModelStart,
                    deviceKey = deviceKey,
                    targetServer = prioServerStart
                )
                needSlotSentMs = System.currentTimeMillis()
                AppSettings.logI("MIRAGE", "⚡ Слоты на ПК спят/заняты — отправил автопробуждение (need_slot) через $viaNeed…")
                MirageStateBus.update(
                    MirageRuntimeSnapshot(
                        running = true,
                        statusText = "⚡ Разбудил ПК ($viaNeed) — жду поднятия слота…",
                        activeSlotId = 0,
                        waitingForPc = true
                    )
                )
            } catch (_: Exception) {}
        }

        if (candidates.isEmpty() && needSlotSentMs == 0L && inviteStr.isNotBlank()) {
            try {
                val parsedFallback = MirageTurnInviteParser.decodeInviteToken(inviteStr)
                candidates.add(
                    MirageTurnInviteParser.SlotCandidate(
                        cfg = parsedFallback,
                        token = inviteStr,
                        slotId = prefSlotId.coerceAtLeast(1),
                        source = "кэш",
                        poolTs = parsedFallback.timestamp
                    )
                )
            } catch (_: Exception) {}
        }

        var connectedEng: MirageTurnEngine? = null
        var connectedCfg: MirageTurnInviteConfig? = null
        var connectedSlotId = prefSlotId.coerceAtLeast(1)
        var connectedServerName = ""
        var connectedServerPcId = ""
        var connectedSource = "кэш"
        var lastConnectErr = "ПК ещё не запущен"

        for ((attemptIdx, cand) in candidates.withIndex()) {
            val finalCfg = cand.cfg.withTransportOverride(vkCfg.turnTransportOverride)
            MirageStateBus.update(
                MirageRuntimeSnapshot(
                    running = true,
                    statusText = "⟳ VK-TURN [S${cand.slotId}] (${finalCfg.transport.uppercase()}:${finalCfg.port}) · подключение…",
                    activeSlotId = cand.slotId,
                    waitingForPc = true
                )
            )
            val eng = MirageTurnEngine(
                cfg = finalCfg,
                protectUdp = { ds -> protectDatagram(ds) },
                protectTcp = { s -> protectSocket(s) },
                logCb = { m -> AppSettings.logI("MIRAGE", m) },
                deviceKey = deviceKey,
                deviceDisplayName = friendlyName
            )
            val ok = try {
                eng.start(handshakeTimeoutMs = if (candidates.size > 1) 2800L else 3500L)
            } catch (e: Exception) {
                lastConnectErr = e.message ?: e.javaClass.simpleName
                false
            }
            if (ok) {
                connectedEng = eng
                connectedCfg = finalCfg
                connectedSlotId = cand.slotId
                connectedSource = cand.source
                connectedServerName = cand.serverName.ifBlank { finalCfg.serverName }
                connectedServerPcId = cand.pcId
                MirageVkPrefs.savePreferredSlotId(context, cand.slotId)
                MirageVkPrefs.save(
                    context,
                    vkCfg.copy(
                        turnInvite = cand.token,
                        turnYadiskToken = effectiveYadiskToken,
                        turnYadiskPath = effectiveYadiskPath,
                        turnAutoSyncYadisk = true
                    )
                )
                break
            } else {
                try { eng.stop() } catch (_: Exception) {}
                if (attemptIdx + 1 < candidates.size) {
                    AppSettings.logW("MIRAGE", "⚠ Слот S${cand.slotId} не ответил ($lastConnectErr) — мгновенно пробую S${candidates[attemptIdx + 1].slotId}…")
                }
            }
        }

        // Если кандидаты были, но ни один не ответил (например протухший слот с clients=0) — сразу будим ПК командой need_slot!
        if (connectedEng == null && needSlotSentMs == 0L) {
            try {
                val failSid = candidates.firstOrNull()?.slotId ?: 0
                val (_, viaWake) = MirageTurnInviteParser.requestNewSlotFromPc(
                    oauthToken = effectiveYadiskToken,
                    basePath = effectiveYadiskPath,
                    failedSlotId = failSid,
                    deviceName = myModelStart,
                    deviceKey = deviceKey
                )
                needSlotSentMs = System.currentTimeMillis()
                AppSettings.logI("MIRAGE", "⚡ Кандидаты не ответили ($lastConnectErr) — отправил автопробуждение (need_slot) через $viaWake…")
            } catch (_: Exception) {}
        }

        // КРИТИЧНО: даже если ПК сейчас выключен/перезапускается — НЕ закрываем VK-TURN!
        // Поднимаем локальный SOCKS5 :1097 в режиме ожидания и автоматически подхватываем ПК каждые 4с!
        return try {
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress("127.0.0.1", LOCAL_MIRAGE_SOCKS_PORT), 128)
            serverSocket = ss
            turnEngine = connectedEng
            vkTurnActive = true
            bridgeAlive = (connectedEng != null)
            running.set(true)
            activeVkTurnInstance = this

            thread(name = "MirageSocksAccept", isDaemon = true) { acceptLoop(ss) }
            statsThread = thread(name = "MirageTurnStats", isDaemon = true) {
                turnStatsPumpLoop(
                    initialEng = connectedEng,
                    initialCfg = connectedCfg,
                    initialSlotId = if (connectedEng != null) connectedSlotId else 0,
                    initialServerName = if (connectedEng != null) connectedServerName else "",
                    initialServerPcId = if (connectedEng != null) connectedServerPcId else "",
                    vkCfg = vkCfg.copy(
                        turnYadiskToken = effectiveYadiskToken,
                        turnYadiskPath = effectiveYadiskPath,
                        turnAutoSyncYadisk = true
                    ),
                    initialNeedSlotSentMs = needSlotSentMs
                )
            }

            if (connectedEng != null && connectedCfg != null) {
                val directDesc = if (bypassRu) "SmartDirect=ВКЛ" else "SmartDirect=ВЫКЛ"
                MirageStateBus.update(
                    MirageRuntimeSnapshot(
                        running = true,
                        statusText = "🚀 VK-TURN [S$connectedSlotId] (${connectedEng.activeChannelCount()}/${connectedEng.totalChannelCount()} ${connectedCfg.transport.uppercase()} · OK)",
                        activeSlotId = connectedSlotId,
                        waitingForPc = false,
                        activeServerName = connectedServerName
                    )
                )
                AppSettings.logI(
                    "MIRAGE",
                    "🚀 Запущен Mirage VK-TURN [S$connectedSlotId · $connectedSource] (${connectedCfg.relays.size} кан. · ${connectedCfg.transport.uppercase()} ${connectedCfg.host}:${connectedCfg.port}) на 127.0.0.1:$LOCAL_MIRAGE_SOCKS_PORT ($directDesc, AdBlock=$blockTrackers)"
                )
            } else {
                MirageStateBus.update(
                    MirageRuntimeSnapshot(
                        running = true,
                        statusText = "⏳ Ожидание запуска ПК-моста (автоподхват через VK боты)…",
                        lastError = lastConnectErr,
                        activeSlotId = 0,
                        waitingForPc = true
                    )
                )
                AppSettings.logW(
                    "MIRAGE",
                    "⏳ ПК-мост сейчас недоступен ($lastConnectErr) — VK-TURN остаётся в режиме автоподхвата (проверка каждые 4с)"
                )
            }
            true to ""
        } catch (e: Exception) {
            try { connectedEng?.stop() } catch (_: Exception) {}
            val msg = e.message ?: e.javaClass.simpleName
            lastError = msg
            MirageStateBus.update(MirageRuntimeSnapshot(running = false, statusText = "✖ VK-TURN: $msg", lastError = msg, activeSlotId = 0))
            false to msg
        }
    }

    private fun turnStatsPumpLoop(
        initialEng: MirageTurnEngine?,
        initialCfg: MirageTurnInviteConfig?,
        initialSlotId: Int,
        initialServerName: String = "",
        initialServerPcId: String = "",
        vkCfg: MirageVkConfig,
        initialNeedSlotSentMs: Long = 0L
    ) {
        var eng: MirageTurnEngine? = initialEng
        var cfg: MirageTurnInviteConfig? = initialCfg
        var curSlotId = initialSlotId
        var curServerName = initialServerName
        var curServerPcId = initialServerPcId
        val deviceKey = MirageVkPrefs.getOrCreateDeviceKey(context)
        val friendlyName = MirageVkPrefs.getFriendlyDeviceName(context)
        val jitterMs = (MirageTurnInviteParser.deviceCrcIndex(deviceKey, 5) * 120L)
        var lastRx = 0L
        var lastTx = 0L
        var lastT = System.currentTimeMillis()
        var lastReconnectAttemptMs = 0L
        var lastNeedSlotReqMs = initialNeedSlotSentMs
        var reconnectBackoffMs = if (eng == null) (1_400L + jitterMs) else 1_500L
        var lastAutoLogMs = System.currentTimeMillis()
        try { ru.muratoptimizer.smartdns.DiagLogger.addListener(autoLogDiagListener) } catch (_: Exception) {}

        while (running.get() && vkTurnActive && turnEngine === eng) {
            try { Thread.sleep(1000L) } catch (_: InterruptedException) { break }
            if (!running.get() || !vkTurnActive || turnEngine !== eng) break
            try {
                val now = System.currentTimeMillis()
                val curEng = eng
                val switchRequested = forceReconnectRequested
                if (switchRequested) {
                    forceReconnectRequested = false
                    lastReconnectAttemptMs = 0L
                    reconnectBackoffMs = 0L
                }
                val needConnect = switchRequested || (curEng == null) || curEng.isLinkDead(13_000L)

                if (needConnect && (now - lastReconnectAttemptMs) >= reconnectBackoffMs) {
                    if (!running.get() || !vkTurnActive || turnEngine !== eng) break
                    lastReconnectAttemptMs = now
                    val prioServerNow = MirageVkPrefs.getPriorityServer(context)
                    val wasStandby = (curEng == null)
                    if (switchRequested) {
                        AppSettings.logI("MIRAGE", "🎯 Смена сервера (${forceReconnectReason.ifBlank { prioServerNow.ifBlank { "АВТО" } }}) — проверяю доступные слоты…")
                    } else if (!wasStandby) {
                        AppSettings.logW("MIRAGE", "⟳ VK-TURN [S$curSlotId]: потеря связи — ищу живой слот (VK боты / Я.Диск)…")
                    }
                    MirageStateBus.update(
                        MirageRuntimeSnapshot(
                            running = true,
                            statusText = if (wasStandby) "⏳ Ожидание запуска ПК-моста (проверка VK ботов)…" else "⟳ VK-TURN · переподключение…",
                            activeSlotId = 0,
                            waitingForPc = true
                        )
                    )

                    val reconnCands = mutableListOf<MirageTurnInviteParser.SlotCandidate>()
                    try {
                        val fetched = MirageTurnInviteParser.fetchSlotCandidates(
                            oauthToken = vkCfg.turnYadiskToken,
                            basePath = vkCfg.turnYadiskPath,
                            preferredSlotId = if (curSlotId > 0) curSlotId else MirageVkPrefs.getPreferredSlotId(context),
                            deviceKey = deviceKey,
                            excludeSlotId = if (!wasStandby && !switchRequested && curSlotId > 0) curSlotId else 0,
                            priorityServer = prioServerNow
                        )
                        if (!running.get() || !vkTurnActive || turnEngine !== eng) break
                        reconnCands.addAll(fetched)
                        if (fetched.isNotEmpty()) {
                            MirageVkPrefs.recordKnownPoolServers(context, fetched.mapNotNull { it.serverName.trim().takeIf { n -> n.isNotEmpty() } })
                            MirageVkPrefs.saveCachedPoolCandidates(context, fetched)
                            MirageVkPrefs.markInviteSyncedNow(context)
                        }
                        if (switchRequested && curEng != null && !curEng.isLinkDead(13_000L)) {
                            if (prioServerNow.isNotBlank()) {
                                val targetOnline = fetched.any { MirageTurnInviteParser.matchesServerName(it.serverName, it.pcId, prioServerNow) }
                                val alreadyOnTarget = MirageTurnInviteParser.matchesServerName(curServerName, curServerPcId, prioServerNow)
                                if (alreadyOnTarget) {
                                    AppSettings.logI("MIRAGE", "🎯 Уже подключены к приоритетному серверу $curServerName — продолжаю работу.")
                                    continue
                                }
                                if (!targetOnline) {
                                    AppSettings.logW("MIRAGE", "⚠ Приоритетный сервер «$prioServerNow» сейчас не в сети — бужу его и остаюсь на резервном ${curServerName.ifBlank { "ПК" }}!")
                                    try {
                                        MirageTurnInviteParser.requestNewSlotFromPc(
                                            oauthToken = vkCfg.turnYadiskToken,
                                            basePath = vkCfg.turnYadiskPath,
                                            failedSlotId = 0,
                                            deviceName = friendlyName,
                                            deviceKey = deviceKey,
                                            targetServer = prioServerNow
                                        )
                                        lastNeedSlotReqMs = now
                                    } catch (_: Exception) {}
                                    continue
                                }
                            } else {
                                AppSettings.logI("MIRAGE", "🤖 Режим выбора сервера: АВТО (текущий ${curServerName.ifBlank { "S$curSlotId" }} активен).")
                                continue
                            }
                        }
                        val myModelRec = friendlyName
                        val hasFreeOther = fetched.any { c ->
                            c.clients == 0 && (wasStandby || c.slotId != curSlotId)
                        }
                        if (!hasFreeOther && (now - lastNeedSlotReqMs) >= 12_000L) {
                            lastNeedSlotReqMs = now
                            try {
                                val (_, viaNeed) = MirageTurnInviteParser.requestNewSlotFromPc(
                                    oauthToken = vkCfg.turnYadiskToken,
                                    basePath = vkCfg.turnYadiskPath,
                                    failedSlotId = if (!wasStandby) curSlotId else 0,
                                    deviceName = myModelRec,
                                    deviceKey = deviceKey,
                                    targetServer = prioServerNow
                                )
                                AppSettings.logI("MIRAGE", "⚡ Свободного слота нет — отправил need_slot через $viaNeed (упавший S$curSlotId)")
                            } catch (_: Exception) {}
                        }
                    } catch (e: Exception) {
                        if (!running.get() || !vkTurnActive || turnEngine !== eng) break
                        if (!wasStandby) {
                            AppSettings.logW("MIRAGE", "Обновление пула: ${e.message}")
                        }
                    }
                    // Если пул вернул 0 живых слотов и мы уже разбудили ПК — НЕ долбимся в старый кэш по 3.5с, ждём свежий слот!
                    if (reconnCands.isEmpty() && (now - lastNeedSlotReqMs) > 20_000L && cfg != null && vkCfg.turnInvite.startsWith("mirage-turn://")) {
                        reconnCands.add(MirageTurnInviteParser.SlotCandidate(cfg, vkCfg.turnInvite, curSlotId.coerceAtLeast(1), "кэш", cfg.timestamp))
                    }
                    if (!running.get() || !vkTurnActive || turnEngine !== eng) break

                    if (curEng != null) {
                        try { curEng.stop() } catch (_: Exception) {}
                        turnEngine = null
                        eng = null
                        bridgeAlive = false
                        try { Thread.sleep(300L) } catch (_: InterruptedException) { break }
                        if (!running.get() || !vkTurnActive) break
                    }

                    var switchedEng: MirageTurnEngine? = null
                    var switchedCfg: MirageTurnInviteConfig? = null
                    var switchedSlotId = 0
                    var switchedSource = ""
                    var switchedServerName = ""
                    var switchedServerPcId = ""
                    var startErr = ""

                    for (cand in reconnCands) {
                        if (!running.get() || !vkTurnActive) break
                        val tryCfg = cand.cfg.withTransportOverride(vkCfg.turnTransportOverride)
                        val candidateEng = MirageTurnEngine(
                            cfg = tryCfg,
                            protectUdp = { ds -> protectDatagram(ds) },
                            protectTcp = { s -> protectSocket(s) },
                            logCb = { m -> AppSettings.logI("MIRAGE", m) },
                            deviceKey = deviceKey,
                            deviceDisplayName = friendlyName
                        )
                        val ok = try {
                            candidateEng.start(handshakeTimeoutMs = if (reconnCands.size > 1) 2800L else 3500L)
                        } catch (e: Exception) {
                            startErr = e.message ?: e.javaClass.simpleName
                            false
                        }
                        if (!running.get() || !vkTurnActive) {
                            try { candidateEng.stop() } catch (_: Exception) {}
                            break
                        }
                        if (ok) {
                            switchedEng = candidateEng
                            switchedCfg = tryCfg
                            switchedSlotId = cand.slotId
                            switchedSource = cand.source
                            switchedServerName = cand.serverName.ifBlank { tryCfg.serverName }
                            switchedServerPcId = cand.pcId
                            MirageVkPrefs.savePreferredSlotId(context, cand.slotId)
                            if (cand.token.startsWith("mirage-turn://")) {
                                MirageVkPrefs.save(context, vkCfg.copy(turnInvite = cand.token))
                            }
                            break
                        } else {
                            try { candidateEng.stop() } catch (_: Exception) {}
                        }
                    }

                    if (!running.get() || !vkTurnActive) {
                        try { switchedEng?.stop() } catch (_: Exception) {}
                        break
                    }
                    if (switchedEng != null && switchedCfg != null) {
                        turnEngine = switchedEng
                        eng = switchedEng
                        cfg = switchedCfg
                        curSlotId = switchedSlotId
                        curServerName = switchedServerName
                        curServerPcId = switchedServerPcId
                        bridgeAlive = true
                        lastRx = 0L
                        lastTx = 0L
                        lastT = System.currentTimeMillis()
                        lastError = ""
                        reconnectBackoffMs = 2_500L
                        AppSettings.logI("MIRAGE", "✓ VK-TURN автоподключение успешно [S$curSlotId · $switchedSource] (${switchedCfg.host}:${switchedCfg.port})!")
                        MirageStateBus.update(
                            MirageRuntimeSnapshot(
                                running = true,
                                statusText = "🚀 VK-TURN [S$curSlotId] (${switchedEng.activeChannelCount()}/${switchedEng.totalChannelCount()} ${switchedCfg.transport.uppercase()} · OK)",
                                activeSlotId = curSlotId,
                                waitingForPc = false,
                                activeServerName = curServerName
                            )
                        )
                        continue
                    } else {
                        val nowFail = System.currentTimeMillis()
                        if ((nowFail - lastNeedSlotReqMs) >= 12_000L) {
                            lastNeedSlotReqMs = nowFail
                            try {
                                val failSid = reconnCands.firstOrNull()?.slotId ?: if (!wasStandby) curSlotId else 0
                                val (_, viaWake) = MirageTurnInviteParser.requestNewSlotFromPc(
                                    oauthToken = vkCfg.turnYadiskToken,
                                    basePath = vkCfg.turnYadiskPath,
                                    failedSlotId = failSid,
                                    deviceName = friendlyName,
                                    deviceKey = deviceKey
                                )
                                AppSettings.logI("MIRAGE", "⚡ Все слоты недоступны — отправил автопробуждение (need_slot) через $viaWake (S$failSid)")
                            } catch (_: Exception) {}
                        }
                        val isQuota = startErr.contains("486") || startErr.contains("Quota", ignoreCase = true)
                        reconnectBackoffMs = if (isQuota) 6_000L else 1_500L
                        lastError = startErr
                        if (!wasStandby) {
                            val errInfo = if (startErr.isNotBlank()) " ($startErr)" else ""
                            AppSettings.logW("MIRAGE", "✖ VK-TURN автоподключение не удалось$errInfo — повтор через ${reconnectBackoffMs / 1000L}с")
                        }
                        if (running.get() && vkTurnActive) {
                            val wakeRecent = (nowFail - lastNeedSlotReqMs) <= 25_000L
                            MirageStateBus.update(
                                MirageRuntimeSnapshot(
                                    running = true,
                                    statusText = when {
                                        isQuota -> "⚠ Квота 486 — повтор через 6с…"
                                        wakeRecent -> "⚡ Разбудил ПК — жду поднятия слота…"
                                        else -> "⏳ Ожидание слота от ПК-моста (проверка каждые 1.5с)…"
                                    },
                                    lastError = startErr,
                                    activeSlotId = 0,
                                    waitingForPc = true
                                )
                            )
                        }
                        continue
                    }
                }

                val liveEng = eng ?: continue
                val liveCfg = cfg ?: continue
                val dt = maxOf(0.2, (now - lastT) / 1000.0)
                lastT = now
                val rx = liveEng.totalRxBytes()
                val tx = liveEng.totalTxBytes()
                val rxMbps = maxOf(0.0, (rx - lastRx) * 8.0 / (dt * 1_000_000.0))
                val txMbps = maxOf(0.0, (tx - lastTx) * 8.0 / (dt * 1_000_000.0))
                lastRx = rx
                lastTx = tx
                val pingTxt = if (liveEng.pingMs > 0L) "${liveEng.pingMs}мс" else "OK"
                val stTxt = "🚀 VK-TURN [S$curSlotId] (${liveEng.activeChannelCount()}/${liveEng.totalChannelCount()} ${liveCfg.transport.uppercase()} · $pingTxt) ↓%.2f/↑%.2f Мбит/с"
                    .format(rxMbps, txMbps)
                if (!running.get() || !vkTurnActive || turnEngine !== eng) break
                MirageStateBus.update(
                    MirageRuntimeSnapshot(
                        running = true,
                        statusText = stTxt,
                        activeStreams = liveEng.activeStreamCount(),
                        chunksDownloaded = rx / 1024L,
                        chunksUploaded = tx / 1024L,
                        lastSeq = liveEng.pingMs,
                        lastError = lastError,
                        activeSlotId = curSlotId,
                        waitingForPc = false,
                        activeServerName = curServerName
                    )
                )

                // Автовыгрузка компактного технического лога каждые 10 минут (ротация до 5 файлов на телефон)
                if ((now - lastAutoLogMs) >= 600_000L) {
                    lastAutoLogMs = now
                    val snapSlot = curSlotId
                    val snapHost = "${liveCfg.host}:${liveCfg.port}"
                    val snapCh = "${liveEng.activeChannelCount()}/${liveEng.totalChannelCount()} ${liveCfg.transport.uppercase()}"
                    val snapPing = liveEng.pingMs
                    val snapRxKb = rx / 1024L
                    val snapTxKb = tx / 1024L
                    val snapStreams = liveEng.activeStreamCount()
                    val snapErr = lastError
                    val snapEvents = recentDiagLines
                    Thread({
                        try {
                            uploadCompactAutoLog(
                                vkCfg = vkCfg,
                                slotId = snapSlot,
                                hostPort = snapHost,
                                chInfo = snapCh,
                                pingMs = snapPing,
                                rxKb = snapRxKb,
                                txKb = snapTxKb,
                                activeStreams = snapStreams,
                                lastErr = snapErr,
                                events = snapEvents
                            )
                        } catch (_: Exception) {}
                    }, "MirageAutoLog10m").apply { isDaemon = true; start() }
                }
            } catch (e: Exception) {
                AppSettings.logW("MIRAGE", "Ошибка цикла телеметрии VK-TURN: ${e.message ?: e.javaClass.simpleName}")
            }
        }
        try { ru.muratoptimizer.smartdns.DiagLogger.removeListener(autoLogDiagListener) } catch (_: Exception) {}
    }

    private fun uploadCompactAutoLog(
        vkCfg: MirageVkConfig,
        slotId: Int,
        hostPort: String,
        chInfo: String,
        pingMs: Long,
        rxKb: Long,
        txKb: Long,
        activeStreams: Int,
        lastErr: String,
        events: List<String>
    ) {
        val tok = vkCfg.turnYadiskToken.trim().ifBlank { MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN }
        val path = vkCfg.turnYadiskPath.trim().ifBlank { MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }
        val stamp = java.text.SimpleDateFormat("yyyyMMdd_HHmmss", java.util.Locale.US).format(java.util.Date())
        val humanTs = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date())
        val rawModel = (android.os.Build.MODEL ?: "android").trim()
            .replace(Regex("[^A-Za-z0-9_-]+"), "_")
            .trim('_')
            .take(24)
            .ifBlank { "android" }
        val netId = WifiProfileMonitor.queryCurrentNetwork(context)
        val body = buildString {
            appendLine("=== PORIVNET COMPACT AUTO-LOG (10 min) ===")
            appendLine("time=$humanTs | device=${android.os.Build.MODEL} | api=${android.os.Build.VERSION.SDK_INT}")
            appendLine("slot=S$slotId | turn=$hostPort | channels=$chInfo | ping=${pingMs}ms")
            appendLine("traffic: rx=${rxKb}KB tx=${txKb}KB | active_streams=$activeStreams | quic_blocked=${quicRejectedCount.get()} | ipv6_rst=${ipv6RejectedCount.get()}")
            appendLine("network=${netId.displayLabel()} | fake_dns=${fakeDnsCount.get()} | last_err=$lastErr")
            appendLine("--- LAST ${events.size} EVENTS ---")
            for (line in events) appendLine(line)
        }
        val fileName = "auto_${rawModel}_${stamp}.txt"
        val (upName, upVia) = MirageTurnInviteParser.uploadClientLogWithVia(
            oauthToken = tok,
            basePath = path,
            fileName = fileName,
            content = body,
            preferSocks5Port = if (isVkTurnRunning()) LOCAL_MIRAGE_SOCKS_PORT else 0,
            isAutoLog = true
        )
        AppSettings.logI("MIRAGE", "⏱ Авто-лог (10 мин) выгружен ($upVia): $upName")
    }

    private fun handleTurnTcpStream(
        sock: Socket,
        inp: DataInputStream,
        out: OutputStream,
        host: String,
        port: Int,
        initialBytes: ByteArray
    ) {
        val eng = turnEngine ?: run {
            try { sock.close() } catch (_: Exception) {}
            return
        }
        var arq: MirageArqStream? = null
        try {
            if (openLogCount.incrementAndGet() <= 15) {
                AppSettings.logI("MIRAGE", "→ VK-TURN $host:$port (0-RTT=${initialBytes.size}Б)")
            }
            val openLatch = CountDownLatch(1)
            val openOk = AtomicBoolean(false)
            val outLock = Any()

            val st = eng.openTcpStream(
                host = host,
                port = port,
                onData = { ftype, _, pl ->
                    if (ftype == MirageTurnCrypto.FT_TCP_OPEN_OK) {
                        openOk.set(true)
                        openLatch.countDown()
                    } else if (ftype == MirageTurnCrypto.FT_TCP_DATA && pl.isNotEmpty()) {
                        try {
                            synchronized(outLock) {
                                out.write(pl)
                                out.flush()
                            }
                        } catch (_: Exception) {
                            try { sock.close() } catch (_: Exception) {}
                        }
                    }
                },
                onClose = {
                    openLatch.countDown()
                    if (arq?.wasReset == true) {
                        try { sock.setSoLinger(true, 0) } catch (_: Exception) {}
                    }
                    try { sock.close() } catch (_: Exception) {}
                }
            )
            arq = st

            // Настоящий 0-RTT: шлём TLS ClientHello / HTTP сразу вдогонку за TCP_OPEN, не теряя RTT на ожидание OPEN_OK!
            if (initialBytes.isNotEmpty()) {
                var off = 0
                while (off < initialBytes.size && running.get() && !st.closed) {
                    val end = minOf(initialBytes.size, off + MirageTurnCrypto.MAX_CHUNK_SIZE)
                    if (!st.queueReliable(MirageTurnCrypto.FT_TCP_DATA, initialBytes.copyOfRange(off, end))) {
                        return
                    }
                    off = end
                }
            }

            if (!openLatch.await(3000, TimeUnit.MILLISECONDS) || !openOk.get()) {
                if (openLogCount.get() <= 15) {
                    AppSettings.logW("MIRAGE", "✖ VK-TURN OPEN таймаут/отказ: $host:$port (sid=${st.streamId})")
                }
                try { sock.setSoLinger(true, 0) } catch (_: Exception) {}
                return
            }
            if (openLogCount.get() <= 10) {
                AppSettings.logI("MIRAGE", "✓ VK-TURN OPEN_OK: $host:$port (sid=${st.streamId})")
            }

            sock.soTimeout = 1000
            val buf = ByteArray(MirageTurnCrypto.MAX_CHUNK_SIZE)
            while (running.get() && !st.closed) {
                val n = try {
                    inp.read(buf)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: Exception) {
                    -1
                }
                if (n <= 0) break
                if (!st.queueReliable(MirageTurnCrypto.FT_TCP_DATA, buf.copyOf(n))) break
            }
        } catch (_: Exception) {
        } finally {
            arq?.let { eng.closeTcpStream(it) }
            try { sock.close() } catch (_: Exception) {}
        }
    }

    fun stop() {
        if (activeVkTurnInstance === this) {
            activeVkTurnInstance = null
        }
        running.set(false)
        vkTurnActive = false
        try { ru.muratoptimizer.smartdns.DiagLogger.removeListener(autoLogDiagListener) } catch (_: Exception) {}
        val stTh = statsThread
        statsThread = null
        try { stTh?.interrupt() } catch (_: Exception) {}
        val te = turnEngine
        turnEngine = null
        try { te?.stop() } catch (_: Exception) {}
        vkLpReady.set(false)
        synchronized(upQueueLock) { upQueueLock.notifyAll() }
        txBatchSem.release(4)
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        listOf(txBatchExec, txSlicePool, dlPool, udpDnsPool).forEach { ex ->
            try { ex?.shutdownNow() } catch (_: Exception) {}
        }
        txBatchExec = null
        txSlicePool = null
        dlPool = null
        udpDnsPool = null
        try { vkLpHttpClient?.dispatcher?.cancelAll() } catch (_: Exception) {}
        try { vkLpHttpClient?.dispatcher?.executorService?.shutdownNow() } catch (_: Exception) {}
        try { vkLpHttpClient?.connectionPool?.evictAll() } catch (_: Exception) {}
        vkLpHttpClient = null
        try { apiHttpClient?.dispatcher?.cancelAll() } catch (_: Exception) {}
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
            maxRequests = 40
            maxRequestsPerHost = 16
        }
        return OkHttpClient.Builder()
            .dispatcher(disp)
            .connectionPool(ConnectionPool(18, 90, TimeUnit.SECONDS))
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
        val parts = host.split('.')
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        val c = parts[2].toIntOrNull() ?: return false
        val d = parts[3].toIntOrNull() ?: return false
        if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return false
        return a == 10 ||
            a == 127 ||
            a == 0 ||
            (a == 192 && b == 168) ||
            (a == 169 && b == 254) ||
            (a == 172 && b in 16..31)
    }

    private fun isJunkTrackerHost(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        if (TRACKER_EXACT.contains(h)) return true
        for (suf in TRACKER_SUFFIXES) {
            if (h == suf || h.endsWith(".$suf")) return true
        }
        return false
    }

    private fun isDirectBlockedCached(host: String): Boolean {
        val h = host.lowercase()
        val exp = directBlockedHosts[h] ?: return false
        if (System.currentTimeMillis() > exp) {
            directBlockedHosts.remove(h)
            return false
        }
        return true
    }

    private fun markDirectBlocked(host: String) {
        val h = host.lowercase()
        val prev = directBlockedHosts.put(h, System.currentTimeMillis() + DIRECT_BLOCK_TTL_MS)
        if (prev == null) {
            AppSettings.logW("MIRAGE", "⚠ Yota режет DIRECT для $h -> переключаю в туннель Mirage (15 мин)")
        }
    }

    // --- Fake-IP (198.18.x.y) fallback при NXDOMAIN / таймауте операторского DNS ---

    private fun parseDnsQuestion(pkt: ByteArray): Triple<String, Int, Int>? {
        if (pkt.size < 17) return null
        val sb = StringBuilder()
        var pos = 12
        while (pos < pkt.size) {
            val len = pkt[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if ((len and 0xC0) != 0 || pos + 1 + len > pkt.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(pkt, pos + 1, len, Charsets.US_ASCII))
            pos += 1 + len
        }
        if (pos + 4 > pkt.size) return null
        val qType = ((pkt[pos].toInt() and 0xFF) shl 8) or (pkt[pos + 1].toInt() and 0xFF)
        return Triple(sb.toString().lowercase(), qType, pos + 4)
    }

    private fun allocateFakeIp(host: String): ByteArray {
        hostToFakeIp[host]?.let { return it }
        synchronized(hostToFakeIp) {
            hostToFakeIp[host]?.let { return it }
            if (fakeIpToHost.size > 4096) {
                fakeIpToHost.clear()
                hostToFakeIp.clear()
            }
            val idx = (fakeIpSeq.getAndIncrement() and 0x7FFF)
            val b3 = (idx % 254) + 1
            val rem = idx / 254
            val b2 = rem and 0xFF
            val b1 = 18 + ((rem ushr 8) and 1)
            val ipBytes = byteArrayOf(198.toByte(), b1.toByte(), b2.toByte(), b3.toByte())
            val ipStr = "198.$b1.$b2.$b3"
            hostToFakeIp[host] = ipBytes
            fakeIpToHost[ipStr] = host
            return ipBytes
        }
    }

    private fun buildSyntheticAResponse(query: ByteArray, qEnd: Int, ipBytes: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(qEnd + 16)
        out.write(query[0].toInt()); out.write(query[1].toInt())
        out.write(0x81); out.write(0x80)
        out.write(0); out.write(1)
        out.write(0); out.write(1)
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        out.write(query, 12, qEnd - 12)
        out.write(0xC0); out.write(0x0C)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00); out.write(0x01); out.write(0x2C)
        out.write(0x00); out.write(0x04)
        out.write(ipBytes)
        return out.toByteArray()
    }

    private fun buildNxDomainResponse(query: ByteArray, qEnd: Int): ByteArray {
        val out = ByteArrayOutputStream(qEnd)
        out.write(query[0].toInt()); out.write(query[1].toInt())
        out.write(0x81); out.write(0x83)
        out.write(0); out.write(1)
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        out.write(query, 12, qEnd - 12)
        return out.toByteArray()
    }

    private fun buildEmptyNoErrorResponse(query: ByteArray, qEnd: Int): ByteArray {
        val out = ByteArrayOutputStream(qEnd)
        out.write(query[0].toInt()); out.write(query[1].toInt())
        out.write(0x81); out.write(0x80)
        out.write(0); out.write(1)
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        out.write(query, 12, qEnd - 12)
        return out.toByteArray()
    }

    /**
     * RFC 9000 §17.2.1: Строит валидный пакет QUIC Version Negotiation с неподдерживаемой GREASE-версией.
     * YouTube / Chrome / приложения получают его за ~1 мс и сразу переключаются на TCP/HTTPS без ожидания таймаута QUIC.
     */
    private fun buildQuicVersionNegotiation(pkt: ByteArray): ByteArray? {
        if (pkt.size < 7) return null
        if ((pkt[0].toInt() and 0x80) == 0) return null // не Long Header
        val v0 = pkt[1].toInt() and 0xFF
        val v1 = pkt[2].toInt() and 0xFF
        val v2 = pkt[3].toInt() and 0xFF
        val v3 = pkt[4].toInt() and 0xFF
        if (v0 == 0 && v1 == 0 && v2 == 0 && v3 == 0) return null // уже Version Negotiation
        val dcidLen = pkt[5].toInt() and 0xFF
        if (6 + dcidLen >= pkt.size) return null
        val scidLen = pkt[6 + dcidLen].toInt() and 0xFF
        if (7 + dcidLen + scidLen > pkt.size) return null

        val grease = if (v0 == 0x0A && v1 == 0x0A && v2 == 0x0A && v3 == 0x0A) {
            byteArrayOf(0x1A, 0x2A, 0x3A, 0x4A)
        } else {
            byteArrayOf(0x0A, 0x0A, 0x0A, 0x0A)
        }
        val out = ByteArray(1 + 4 + 1 + scidLen + 1 + dcidLen + 4)
        var pos = 0
        out[pos++] = 0xC0.toByte() // Header Form = 1 (Long Header)
        out[pos++] = 0; out[pos++] = 0; out[pos++] = 0; out[pos++] = 0 // Version = 0 (Version Negotiation)
        out[pos++] = scidLen.toByte() // DCID ответа = SCID клиента
        if (scidLen > 0) {
            System.arraycopy(pkt, 7 + dcidLen, out, pos, scidLen)
            pos += scidLen
        }
        out[pos++] = dcidLen.toByte() // SCID ответа = DCID клиента
        if (dcidLen > 0) {
            System.arraycopy(pkt, 6, out, pos, dcidLen)
            pos += dcidLen
        }
        System.arraycopy(grease, 0, out, pos, 4)
        return out
    }

    /** Мгновенный локальный DNS-ответ (0 мс) для режима VK-TURN: FakeIP для A, NXDOMAIN для трекеров, пустой NOERROR для AAAA/HTTPS/SVCB/прочих. */
    private fun resolveInstantVkTurnDns(dnsQuery: ByteArray): ByteArray? {
        val qInfo = parseDnsQuestion(dnsQuery) ?: return null
        val (qHost, qType, qEnd) = qInfo
        if (blockTrackers && isJunkTrackerHost(qHost)) {
            blockedTrackersCount.incrementAndGet()
            return buildNxDomainResponse(dnsQuery, qEnd)
        }
        if (qType == 1) {
            return when {
                qHost == "localhost" -> buildSyntheticAResponse(dnsQuery, qEnd, byteArrayOf(127, 0, 0, 1))
                qHost.contains('.') && !qHost.endsWith(".local") && !qHost.endsWith(".arpa") -> {
                    val fakeIp = allocateFakeIp(qHost)
                    val fc = fakeDnsCount.incrementAndGet()
                    if (fc <= 5L) {
                        AppSettings.logI("MIRAGE", "⚡ Instant FakeIP-DNS для $qHost -> 198.${fakeIp[1].toInt() and 0xFF}.${fakeIp[2].toInt() and 0xFF}.${fakeIp[3].toInt() and 0xFF}")
                    }
                    buildSyntheticAResponse(dnsQuery, qEnd, fakeIp)
                }
                else -> buildEmptyNoErrorResponse(dnsQuery, qEnd)
            }
        }
        return buildEmptyNoErrorResponse(dnsQuery, qEnd)
    }

    /** Локальный 0-мс обработчик DNS-over-TCP (RFC 1035 §4.2.2) для режима VK-TURN. */
    private fun handleInstantTcpDns(sock: Socket, inp: DataInputStream, out: OutputStream) {
        try {
            sock.soTimeout = 3000
            while (running.get() && !sock.isClosed) {
                val msgLen = try {
                    inp.readUnsignedShort()
                } catch (_: Exception) {
                    break
                }
                if (msgLen < 12 || msgLen > 4096) break
                val q = ByteArray(msgLen)
                inp.readFully(q)
                val resp = resolveInstantVkTurnDns(q) ?: break
                val frame = ByteArray(2 + resp.size)
                frame[0] = ((resp.size shr 8) and 0xFF).toByte()
                frame[1] = (resp.size and 0xFF).toByte()
                System.arraycopy(resp, 0, frame, 2, resp.size)
                out.write(frame)
                out.flush()
                udpDnsOkCount.incrementAndGet()
            }
        } catch (_: Exception) {
        } finally {
            try { sock.close() } catch (_: Exception) {}
        }
    }

    // --- SOCKS5 UDP ASSOCIATE (cmd = 3) ---

    private fun handleUdpAssociate(ctrlSock: Socket, inp: DataInputStream, out: OutputStream) {
        var relaySock: DatagramSocket? = null
        try {
            val loopback = InetAddress.getByName("127.0.0.1")
            val udp = DatagramSocket(0, loopback)
            udp.soTimeout = 1500
            relaySock = udp
            val bndPort = udp.localPort
            // КРИТИЧНО: Отдельный монитор на отправку! В Android/Java DatagramSocket.receive() сам синхронизирован на `this` —
            // синхронизация на `udp` из рабочего потока блокировала каждый DNS-ответ на 5 секунд (дедлок)!
            val udpSendLock = Any()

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

                        if (dstPort == 443 || dstPort == 853) {
                            if (vkTurnActive) {
                                val qc = quicRejectedCount.incrementAndGet()
                                if (qc == 1L || qc == 25L) {
                                    AppSettings.logI("MIRAGE", "⚡ QUIC (UDP:$dstPort) заблокирован (#$qc) -> переход на TCP")
                                }
                            }
                            continue
                        }

                        if (dstPort == 53) {
                            val socksHdr = data.copyOfRange(0, hdrEnd)
                            val dnsPayload = data.copyOfRange(hdrEnd, len)
                            // В режиме VK-TURN отвечаем FakeIP-DNS за <0.1 мс прямо здесь, без пула потоков и ожиданий!
                            if (vkTurnActive) {
                                val instantResp = resolveInstantVkTurnDns(dnsPayload)
                                if (instantResp != null) {
                                    sendSocksUdpReply(udp, udpSendLock, clientAddr, clientPort, socksHdr, instantResp)
                                    val cnt = udpDnsOkCount.incrementAndGet()
                                    if (cnt == 1L || cnt == 10L) {
                                        AppSettings.logI("MIRAGE", "✓ VK-TURN Instant FakeIP-DNS доставил $cnt ответов (0 мс)")
                                    }
                                    continue
                                }
                            }
                            val pool = udpDnsPool ?: continue
                            try {
                                pool.execute {
                                    forwardUdpDnsToLocal1053(udp, udpSendLock, clientAddr, clientPort, socksHdr, dnsPayload)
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

            out.write(
                byteArrayOf(
                    5, 0, 0, 1,
                    127, 0, 0, 1,
                    ((bndPort shr 8) and 0xFF).toByte(),
                    (bndPort and 0xFF).toByte()
                )
            )
            out.flush()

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
        sendLock: Any,
        clientAddr: InetAddress,
        clientPort: Int,
        socksHdr: ByteArray,
        dnsQuery: ByteArray
    ) {
        val qInfo = parseDnsQuestion(dnsQuery)
        if (blockTrackers && qInfo != null && isJunkTrackerHost(qInfo.first)) {
            val nx = buildNxDomainResponse(dnsQuery, qInfo.third)
            blockedTrackersCount.incrementAndGet()
            sendSocksUdpReply(relayUdp, sendLock, clientAddr, clientPort, socksHdr, nx)
            return
        }

        // В режиме VK-TURN резолвинг доменов идёт на ПК-мосте: отвечаем за 0 мс на все типы без операторского DNS!
        if (vkTurnActive) {
            val instantResp = resolveInstantVkTurnDns(dnsQuery)
            if (instantResp != null) {
                sendSocksUdpReply(relayUdp, sendLock, clientAddr, clientPort, socksHdr, instantResp)
                val cnt = udpDnsOkCount.incrementAndGet()
                if (cnt == 1L || cnt == 10L) {
                    AppSettings.logI("MIRAGE", "✓ VK-TURN Instant FakeIP-DNS доставил $cnt ответов (0 мс)")
                }
                return
            }
        }

        val localDnsPort = SmartDnsLocalDnsServer.activeBoundPort
        var s: DatagramSocket? = null
        var finalResp: ByteArray? = null
        try {
            val loopback = InetAddress.getByName("127.0.0.1")
            s = DatagramSocket(0, loopback)
            s.soTimeout = if (vkTurnActive) 900 else 2400
            s.send(DatagramPacket(dnsQuery, dnsQuery.size, loopback, localDnsPort))
            val respBuf = ByteArray(2048)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            s.receive(respPkt)
            if (respPkt.length >= 12) {
                finalResp = respBuf.copyOf(respPkt.length)
            }
        } catch (_: Exception) {
        } finally {
            try { s?.close() } catch (_: Exception) {}
        }

        if (qInfo != null) {
            val (qHost, qType, qEnd) = qInfo
            if (qType == 1) {
                val validDomain = qHost.contains('.') && !qHost.endsWith(".local") && !qHost.endsWith(".arpa")
                val r = finalResp
                val needsFake = validDomain && (
                    r == null || r.size < 12 ||
                        ((r[3].toInt() and 0x0F) != 0) ||
                        (((r[6].toInt() and 0xFF) shl 8) or (r[7].toInt() and 0xFF)) == 0
                    )
                if (needsFake) {
                    val fakeIp = allocateFakeIp(qHost)
                    finalResp = buildSyntheticAResponse(dnsQuery, qEnd, fakeIp)
                    val fc = fakeDnsCount.incrementAndGet()
                    if (fc <= 5L) {
                        AppSettings.logI("MIRAGE", "⚡ FakeIP-DNS для $qHost -> 198.${fakeIp[1].toInt() and 0xFF}.${fakeIp[2].toInt() and 0xFF}.${fakeIp[3].toInt() and 0xFF}")
                    }
                }
            } else if (finalResp == null && (qType == 28 || qType == 64 || qType == 65 || vkTurnActive)) {
                finalResp = buildEmptyNoErrorResponse(dnsQuery, qEnd)
            }
        }

        val respOut = finalResp ?: return
        sendSocksUdpReply(relayUdp, sendLock, clientAddr, clientPort, socksHdr, respOut)
        val cnt = udpDnsOkCount.incrementAndGet()
        if (cnt == 1L || cnt == 10L) {
            AppSettings.logI("MIRAGE", "✓ SOCKS5 UDP-DNS (:1097 -> 127.0.0.1:$localDnsPort) доставил $cnt ответов")
        }
    }

    private fun sendSocksUdpReply(
        relayUdp: DatagramSocket,
        sendLock: Any,
        clientAddr: InetAddress,
        clientPort: Int,
        socksHdr: ByteArray,
        payload: ByteArray
    ) {
        if (relayUdp.isClosed) return
        val outBytes = ByteArray(socksHdr.size + payload.size)
        System.arraycopy(socksHdr, 0, outBytes, 0, socksHdr.size)
        System.arraycopy(payload, 0, outBytes, socksHdr.size, payload.size)
        try {
            synchronized(sendLock) {
                if (!relayUdp.isClosed) {
                    relayUdp.send(DatagramPacket(outBytes, outBytes.size, clientAddr, clientPort))
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun handleSocksClient(sock: Socket) {
        var streamId = -1
        var upStreamSeq = 1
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

            if (cmd == 3) {
                handleUdpAssociate(sock, inp, out)
                return
            }
            if (cmd != 1) {
                out.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                sock.close()
                return
            }
            if (rawHost == "ipv6") {
                // Отдаём 0x05 (Connection Refused) -> hev-socks5-tunnel мгновенно шлёт TCP RST, и приложение переходит на IPv4!
                val c6 = ipv6RejectedCount.incrementAndGet()
                if (c6 <= 5L) {
                    AppSettings.logI("MIRAGE", "⚡ IPv6 TCP:$port отбит (RST #$c6) -> мгновенный переход на IPv4")
                }
                out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                sock.close()
                return
            }

            // В режиме VK-TURN мгновенно отбиваем DoT (TCP:853) на любые IP и обслуживаем TCP:53 локально за 0 мс
            if (vkTurnActive && port == 853) {
                out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                sock.close()
                return
            }
            if (vkTurnActive && port == 53) {
                out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0))
                out.flush()
                handleInstantTcpDns(sock, inp, out)
                return
            }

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

            if (rawHost.startsWith("10.215.") || (port == 853 && isPrivateOrVirtualIp(rawHost))) {
                out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                sock.close()
                return
            }

            out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0))
            out.flush()

            val initialBuf = ByteArray(8_192)
            sock.soTimeout = 45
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
            val mappedFakeHost = fakeIpToHost[rawHost]
            val effectiveHost = when {
                !sniffedHost.isNullOrBlank() -> sniffedHost
                !mappedFakeHost.isNullOrBlank() -> mappedFakeHost
                else -> rawHost
            }

            if (blockTrackers && isJunkTrackerHost(effectiveHost)) {
                blockedTrackersCount.incrementAndGet()
                try { sock.setSoLinger(true, 0) } catch (_: Exception) {}
                sock.close()
                return
            }

            if (sniffedHost.isNullOrBlank() && mappedFakeHost.isNullOrBlank() && isPrivateOrVirtualIp(effectiveHost)) {
                sock.close()
                return
            }

            if (!vkTurnActive && bypassRu && isDirectRuHost(effectiveHost) && !isDirectBlockedCached(effectiveHost)) {
                val direct = openProtectedDirect(effectiveHost, port)
                if (direct != null) {
                    var directVerified = true
                    var firstDirectResp: ByteArray? = null
                    if (initialBytes.isNotEmpty()) {
                        try {
                            direct.getOutputStream().write(initialBytes)
                            direct.getOutputStream().flush()
                            direct.soTimeout = if (vkTurnActive) 750 else 1250
                            val probeBuf = ByteArray(16_384)
                            val rn = direct.getInputStream().read(probeBuf)
                            if (rn > 0) {
                                firstDirectResp = probeBuf.copyOf(rn)
                            } else {
                                directVerified = false
                            }
                        } catch (_: Exception) {
                            directVerified = false
                        }
                    }
                    if (directVerified) {
                        val dc = directOkCount.incrementAndGet()
                        if (dc <= 8L) {
                            AppSettings.logI("MIRAGE", "→ DIRECT ✓ $effectiveHost:$port")
                        }
                        if (firstDirectResp != null) {
                            out.write(firstDirectResp)
                            out.flush()
                        }
                        direct.soTimeout = 45_000
                        sock.soTimeout = 45_000
                        spliceSockets(sock, direct)
                        return
                    } else {
                        try { direct.close() } catch (_: Exception) {}
                        markDirectBlocked(effectiveHost)
                    }
                } else {
                    markDirectBlocked(effectiveHost)
                }
            }

            if (vkTurnActive) {
                handleTurnTcpStream(sock, inp, out, effectiveHost, port, initialBytes)
                return
            }

            streamId = streamIdSeq.getAndIncrement()
            val st = ClientStream(streamId, sock, out)
            streams[streamId] = st

            if (openLogCount.incrementAndGet() <= 15) {
                AppSettings.logI("MIRAGE", "→ TUNNEL sid=$streamId $effectiveHost:$port (0-RTT=${initialBytes.size}Б)")
            }

            val hb = effectiveHost.toByteArray(Charsets.UTF_8)
            val openBody = ByteArrayOutputStream(4 + hb.size + initialBytes.size)
            openBody.write((hb.size shr 8) and 0xFF); openBody.write(hb.size and 0xFF)
            openBody.write(hb)
            openBody.write((port shr 8) and 0xFF); openBody.write(port and 0xFF)
            if (initialBytes.isNotEmpty()) openBody.write(initialBytes)

            enqueueUplinkFrame(FRAME_OPEN, streamId, openBody.toByteArray(), highPriority = true)

            sock.soTimeout = 60_000
            val buf = ByteArray(3_400)
            while (running.get() && !st.closed.get()) {
                val n = try { inp.read(buf) } catch (_: SocketTimeoutException) { continue } catch (_: Exception) { -1 }
                if (n <= 0) break
                val sseq = upStreamSeq++
                val body = ByteArray(4 + n)
                body[0] = ((sseq shr 24) and 0xFF).toByte()
                body[1] = ((sseq shr 16) and 0xFF).toByte()
                body[2] = ((sseq shr 8) and 0xFF).toByte()
                body[3] = (sseq and 0xFF).toByte()
                System.arraycopy(buf, 0, body, 4, n)
                enqueueUplinkFrame(FRAME_DATA_SEQ, streamId, body, highPriority = n <= 1600)
            }
        } catch (_: Exception) {
        } finally {
            if (streamId > 0) {
                streams.remove(streamId)
                val endSeq = upStreamSeq
                val closeBody = byteArrayOf(
                    ((endSeq shr 24) and 0xFF).toByte(),
                    ((endSeq shr 16) and 0xFF).toByte(),
                    ((endSeq shr 8) and 0xFF).toByte(),
                    (endSeq and 0xFF).toByte()
                )
                enqueueUplinkFrame(FRAME_CLOSE_SEQ, streamId, closeBody, highPriority = true)
            }
            try { sock.close() } catch (_: Exception) {}
        }
    }

    private fun openProtectedDirect(host: String, port: Int): Socket? {
        return try {
            val net: Network? = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
            val pool = udpDnsPool
            val addr: InetAddress = if (vkTurnActive && pool != null) {
                val fut = pool.submit(Callable {
                    if (net != null) net.getByName(host) else InetAddress.getByName(host)
                })
                try {
                    fut.get(700L, TimeUnit.MILLISECONDS)
                } catch (e: Exception) {
                    fut.cancel(true)
                    return null
                }
            } else {
                if (net != null) net.getByName(host) else InetAddress.getByName(host)
            }
            val s = if (net != null) net.socketFactory.createSocket() else Socket()
            protectSocket(s)
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(addr, port), if (vkTurnActive) 850 else 1600)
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

    private fun enqueueUplinkFrame(ftype: Int, streamId: Int, data: ByteArray, highPriority: Boolean) {
        lastActivityMs = System.currentTimeMillis()
        val bb = ByteBuffer.allocate(9 + data.size)
        bb.put(ftype.toByte())
        bb.putInt(streamId)
        bb.putInt(data.size)
        bb.put(data)
        val frame = bb.array()
        synchronized(upQueueLock) {
            if (highPriority) {
                hiUpFrames.addLast(frame)
            } else {
                if (loUpFrames.size < 320) {
                    loUpFrames.addLast(frame)
                }
            }
            upQueueLock.notifyAll()
        }
    }

    private fun drainUplinkBatch(targetMaxBytes: Int, waitMs: Long = 35L): ByteArray {
        val out = ByteArrayOutputStream(targetMaxBytes)
        synchronized(upQueueLock) {
            while (hiUpFrames.isEmpty() && loUpFrames.isEmpty() && running.get()) {
                try { upQueueLock.wait(400L) } catch (_: InterruptedException) { return ByteArray(0) }
            }
            if (!running.get()) return ByteArray(0)

            // Если в очереди только 13-байтные CLOSE/CLOSE_SEQ (и мы в VK-режиме), ждём до 450мс, чтобы приклеить к реальному трафику!
            val onlyCloses = vkTransportActive && loUpFrames.isEmpty() && hiUpFrames.isNotEmpty() &&
                hiUpFrames.all { it.isNotEmpty() && (it[0].toInt() == FRAME_CLOSE || it[0].toInt() == FRAME_CLOSE_SEQ) }
            val effWaitMs = if (onlyCloses) maxOf(waitMs, 450L) else waitMs
            val deadline = System.currentTimeMillis() + effWaitMs
            while (running.get()) {
                var queuedBytes = 0
                var hasNonClose = false
                for (f in hiUpFrames) {
                    queuedBytes += f.size
                    if (f.isNotEmpty() && f[0].toInt() != FRAME_CLOSE && f[0].toInt() != FRAME_CLOSE_SEQ) hasNonClose = true
                    if (queuedBytes >= targetMaxBytes) break
                }
                if (queuedBytes < targetMaxBytes) {
                    for (f in loUpFrames) {
                        queuedBytes += f.size
                        hasNonClose = true
                        if (queuedBytes >= targetMaxBytes) break
                    }
                }
                if (queuedBytes >= targetMaxBytes) break
                // Если к CLOSE приклеился реальный пакет — больше не держим 450мс, переходим на штатное окно waitMs
                val activeDeadline = if (onlyCloses && hasNonClose) minOf(deadline, System.currentTimeMillis() + waitMs) else deadline
                val rem = activeDeadline - System.currentTimeMillis()
                if (rem <= 0L) break
                try { upQueueLock.wait(rem) } catch (_: InterruptedException) { break }
            }

            while (hiUpFrames.isNotEmpty()) {
                val next = hiUpFrames.peekFirst() ?: break
                if (out.size() > 0 && out.size() + next.size > targetMaxBytes) break
                hiUpFrames.removeFirst()
                out.write(next)
            }
            while (loUpFrames.isNotEmpty()) {
                val next = loUpFrames.peekFirst() ?: break
                if (out.size() > 0 && out.size() + next.size > targetMaxBytes) break
                loUpFrames.removeFirst()
                out.write(next)
            }
        }
        return out.toByteArray()
    }

    private fun maybeCompressUplink(raw: ByteArray): ByteArray {
        if (raw.size < 160) return raw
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

    // ==================== ТРАНСПОРТ 2: QUAD-VK BOTS LONG POLL (ДО 4 ГРУПП + ГИБРИД 1 МБ + FAILOVER [9]) ====================

    private fun markVkChannelFlood(ch: VkChannel) {
        val now = System.currentTimeMillis()
        val coolMin: Long
        synchronized(ch.floodLock) {
            // Защита от повторной эскалации 10->20->30 мин из параллельных потоков
            if (now < ch.floodUntilMs) return
            val hits = (ch.floodHits + 1).coerceAtMost(3)
            ch.floodHits = hits
            val cooldownMs = (600_000L * hits).coerceAtMost(1_800_000L) // 10..30 мин
            ch.floodUntilMs = now + cooldownMs
            coolMin = cooldownMs / 60_000L
        }
        AppSettings.logW("MIRAGE", "⚠ [${ch.label()}] Flood Control [9] -> пауза ${coolMin} мин (перенос на остальные группы)")
        publishStatusNow()
    }

    private fun pickVkChannelOrder(wantFile: Boolean): List<VkChannel> {
        val all = vkChannels
        if (all.isEmpty()) return emptyList()
        val now = System.currentTimeMillis()
        val healthy = all.filter { !it.isFloodCooling(now) }
        if (healthy.isEmpty()) return emptyList()
        if (healthy.size == 1) return healthy

        // Равномерный Round-Robin по ВСЕМ здоровым группам (Гр.1..4) — не перегружаем Гр.1!
        val ordered = ArrayList<VkChannel>(healthy.size)
        val idx = ((if (wantFile) vkBulkRrIdx else vkFastRrIdx).getAndIncrement() and 0x7FFFFFFF) % healthy.size
        for (k in healthy.indices) {
            ordered.add(healthy[(idx + k) % healthy.size])
        }
        return ordered
    }

    private fun vkApiCall(
        ch: VkChannel,
        method: String,
        params: Map<String, String>,
        limiter: DiskRateLimiter? = ch.apiLimiter
    ): Triple<Int, JSONObject?, String> {
        val cli = apiHttpClient ?: return Triple(-1, null, "client_stopped")
        if (limiter != null && !limiter.acquire(running)) return Triple(-2, null, "stopped")
        return try {
            val fb = FormBody.Builder()
            for ((k, v) in params) fb.add(k, v)
            fb.add("access_token", ch.token)
            fb.add("v", VK_API_VERSION)

            val req = Request.Builder()
                .url("https://$vkApiHost/method/$method")
                .header("User-Agent", "PorivNet-MirageVK/10.3")
                .post(fb.build())
                .build()

            cli.newCall(req).execute().use { resp ->
                val httpCode = resp.code
                val body = resp.body?.string().orEmpty()
                if (httpCode == 429) {
                    count429.incrementAndGet()
                    limiter?.note429(1.2)
                    return Triple(429, null, "HTTP 429")
                }
                if (httpCode !in 200..299) {
                    return Triple(httpCode, null, "HTTP $httpCode ${body.take(120)}")
                }
                val json = JSONObject(body)
                if (json.has("error")) {
                    val err = json.optJSONObject("error")
                    val ec = err?.optInt("error_code", -1) ?: -1
                    val em = err?.optString("error_msg", "vk_err").orEmpty()
                    if (ec == 6 || ec == 29) {
                        count429.incrementAndGet()
                        limiter?.note429(0.7)
                    } else if (ec == 9) {
                        count429.incrementAndGet()
                        ch.msgLimiter.note429(4.5)
                    }
                    return Triple(ec, null, "VK[$ec] $em")
                }
                limiter?.noteOk()
                Triple(0, json, "")
            }
        } catch (e: Exception) {
            Triple(-1, null, "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun vkSendMessageOnChannel(ch: VkChannel, text: String, attachment: String? = null): Triple<Int, Boolean, String> {
        var lastErr = ""
        var lastCode = -1
        for (attempt in 0 until 4) {
            if (!running.get()) return Triple(-2, false, "stopped")
            val rid = (rng.nextInt() and 0x7FFFFFFF).coerceAtLeast(1)
            val params = LinkedHashMap<String, String>()
            params["peer_id"] = vkUserId.toString()
            params["random_id"] = rid.toString()
            params["message"] = text
            if (!attachment.isNullOrEmpty()) {
                params["attachment"] = attachment
            }
            val (code, _, err) = vkApiCall(ch, "messages.send", params, limiter = ch.msgLimiter)
            if (code == 0) {
                ch.floodHits = 0
                return Triple(0, true, "")
            }
            lastCode = code
            lastErr = err
            if (code == 9) {
                markVkChannelFlood(ch)
                return Triple(9, false, err)
            }
            val sleepMs = if (code == 6) 400L * (attempt + 1) else 300L * (attempt + 1)
            try { Thread.sleep(minOf(sleepMs, 3000L)) } catch (_: InterruptedException) { return Triple(-2, false, "interrupted") }
        }
        return Triple(lastCode, false, lastErr)
    }

    private fun vkGetDocUploadUrl(ch: VkChannel, forceRefresh: Boolean): Pair<String?, String> {
        val now = System.currentTimeMillis()
        synchronized(ch.uploadLock) {
            if (!forceRefresh && ch.uploadUrlCache.isNotEmpty() && now < ch.uploadUrlExpMs) {
                return ch.uploadUrlCache to ""
            }
        }
        val (code, json, err) = vkApiCall(
            ch = ch,
            method = "docs.getMessagesUploadServer",
            params = mapOf("type" to "doc", "peer_id" to vkUserId.toString()),
            limiter = ch.apiLimiter
        )
        if (code != 0 || json == null) return null to err
        val url = json.optJSONObject("response")?.optString("upload_url", "").orEmpty()
        if (url.isEmpty()) return null to "empty_upload_url"
        synchronized(ch.uploadLock) {
            ch.uploadUrlCache = url
            ch.uploadUrlExpMs = System.currentTimeMillis() + 120_000L
        }
        return url to ""
    }

    private fun sendChunkViaVkDocOnChannel(ch: VkChannel, seq: Long, encBlob: ByteArray): Triple<Int, Boolean, String> {
        val cli = apiHttpClient ?: return Triple(-1, false, "client_stopped")
        var lastErr = ""
        for (attempt in 0 until 3) {
            if (!running.get()) return Triple(-2, false, "stopped")
            val (uploadUrl, urlErr) = vkGetDocUploadUrl(ch, forceRefresh = attempt > 0)
            if (uploadUrl == null) {
                lastErr = "getUploadUrl: $urlErr"
                continue
            }
            try {
                val fname = "m_u_${seq}.txt"
                val mbody = MultipartBody.Builder()
                    .setType(MultipartBody.FORM)
                    .addFormDataPart("file", fname, encBlob.toRequestBody(MEDIA_TYPE_OCTET))
                    .build()
                val upReq = Request.Builder()
                    .url(uploadUrl)
                    .header("Connection", "close")
                    .header("User-Agent", "PorivNet-MirageVK/10.4")
                    .post(mbody)
                    .build()
                val fileField = cli.newCall(upReq).execute().use { r ->
                    val b = r.body?.string().orEmpty()
                    if (!r.isSuccessful) throw RuntimeException("upload HTTP ${r.code}")
                    val j = JSONObject(b)
                    if (j.has("error")) throw RuntimeException("upload err: ${j.optString("error")}")
                    j.optString("file", "")
                }
                if (fileField.isEmpty()) throw RuntimeException("empty_file_field")

                val (saveCode, saveJson, saveErr) = vkApiCall(
                    ch = ch,
                    method = "docs.save",
                    params = mapOf("file" to fileField, "title" to fname),
                    limiter = ch.apiLimiter
                )
                if (saveCode != 0 || saveJson == null) {
                    lastErr = "docs.save: $saveErr"
                    continue
                }
                val respObj = saveJson.optJSONObject("response")
                val docObj = respObj?.optJSONObject("doc")
                    ?: saveJson.optJSONArray("response")?.optJSONObject(0)
                    ?: respObj
                val ownerId = docObj?.optLong("owner_id", 0L) ?: 0L
                val docId = docObj?.optLong("id", 0L) ?: 0L
                if (docId == 0L) {
                    lastErr = "docs.save_no_id"
                    continue
                }
                val attach = "doc${ownerId}_${docId}"
                val (mCode, mOk, mErr) = vkSendMessageOnChannel(ch, "MUF|$epoch|$seq", attachment = attach)
                if (mOk) {
                    ch.docConsecFails = 0
                    ch.docCooldownUntilMs = 0L
                    vkDocsUpCount.incrementAndGet()
                    return Triple(0, true, "VK-FILE[${ch.index + 1}](${encBlob.size / 1024}КБ)")
                }
                return Triple(mCode, false, mErr)
            } catch (e: Exception) {
                synchronized(ch.uploadLock) {
                    ch.uploadUrlCache = ""
                    ch.uploadUrlExpMs = 0L
                }
                lastErr = "docUpload: ${e.message}"
            }
        }
        return Triple(-1, false, lastErr)
    }

    private fun sendChunkViaVkTextOnChannel(ch: VkChannel, seq: Long, encBlob: ByteArray): Triple<Int, Boolean, String> {
        val b64 = Base64.encodeToString(encBlob, Base64.NO_WRAP)
        val slices = ArrayList<String>((b64.length / VK_B64_SLICE_CHARS) + 1)
        var offset = 0
        while (offset < b64.length) {
            val end = minOf(b64.length, offset + VK_B64_SLICE_CHARS)
            slices.add(b64.substring(offset, end))
            offset = end
        }
        if (slices.isEmpty()) return Triple(0, true, "VK[${ch.index + 1}](0p)")
        val total = slices.size
        for (idx in 0 until total) {
            val msg = "MU|$epoch|$seq|$idx|$total|${slices[idx]}"
            val (code, ok, err) = vkSendMessageOnChannel(ch, msg)
            if (!ok) return Triple(code, false, err)
        }
        return Triple(0, true, "VK[${ch.index + 1}](${total}p)")
    }

    private fun sendChunkViaVk(seq: Long, encBlob: ByteArray): Pair<Boolean, String> {
        val now = System.currentTimeMillis()
        val docsAllowed = vkPacketMode != MirageVkPrefs.PACKET_MODE_TEXT_ONLY &&
            now >= vkDocsUploadCooldownUntilMs
        val fitsInOneText = ((encBlob.size + 2) / 3) * 4 <= VK_B64_SLICE_CHARS
        val wantDoc = docsAllowed && (
            !fitsInOneText ||
                encBlob.size >= vkDocThresholdBytes ||
                (vkPacketMode == MirageVkPrefs.PACKET_MODE_ANTIFLOOD && encBlob.size >= 1536)
            )

        val candidates = pickVkChannelOrder(wantFile = wantDoc)
        if (candidates.isEmpty()) return false to "ALL_FLOOD_COOLING"

        var lastErr = ""
        for (ch in candidates) {
            if (!running.get()) return false to "stopped"
            if (wantDoc) {
                if (!ch.isDocCooling()) {
                    val (code, ok, info) = sendChunkViaVkDocOnChannel(ch, seq, encBlob)
                    if (ok) return true to info
                    lastErr = info
                    if (code == 9) {
                        continue
                    }
                    ch.docConsecFails++
                    if (ch.docConsecFails >= 3) {
                        ch.docCooldownUntilMs = System.currentTimeMillis() + 30_000L
                    }
                    logWarnThrottled("↑ [${ch.label()}] Файл VK не прошёл ($info) -> следующая группа")
                    if (encBlob.size > 8192 && candidates.size > 1) {
                        continue
                    }
                } else if (encBlob.size > 8192 && candidates.size > 1) {
                    continue
                }
            }
            val (tCode, tOk, tInfo) = sendChunkViaVkTextOnChannel(ch, seq, encBlob)
            if (tOk) return true to tInfo
            lastErr = tInfo
            if (tCode == 9) {
                continue
            }
        }
        return false to lastErr
    }

    private fun vkUplinkPumpLoop() {
        val waitStart = System.currentTimeMillis()
        while (running.get() && !vkLpReady.get() && (System.currentTimeMillis() - waitStart) < 2500L) {
            try { Thread.sleep(100L) } catch (_: InterruptedException) { return }
        }
        if (!running.get()) return

        enqueueUplinkFrame(FRAME_PING, 0, "MIRAGE_HELLO".toByteArray(Charsets.US_ASCII), highPriority = true)
        var lastHelloMs = System.currentTimeMillis()

        while (running.get()) {
            if (!bridgeAlive && (System.currentTimeMillis() - lastHelloMs) >= 12_000L) {
                lastHelloMs = System.currentTimeMillis()
                enqueueUplinkFrame(FRAME_PING, 0, "MIRAGE_HELLO".toByteArray(Charsets.US_ASCII), highPriority = true)
            }

            try { txBatchSem.acquire() } catch (_: InterruptedException) { break }
            if (!running.get()) {
                txBatchSem.release()
                break
            }

            val docsActive = vkPacketMode != MirageVkPrefs.PACKET_MODE_TEXT_ONLY &&
                System.currentTimeMillis() >= vkDocsUploadCooldownUntilMs
            val maxBatch = if (docsActive) vkMaxDocBytes else 2650
            val waitWindow = when {
                vkPacketMode == MirageVkPrefs.PACKET_MODE_ANTIFLOOD -> 220L
                docsActive -> 140L
                else -> 120L
            }

            val raw = drainUplinkBatch(targetMaxBytes = maxBatch, waitMs = waitWindow)
            if (raw.isEmpty()) {
                txBatchSem.release()
                continue
            }

            val seq = upSeq.incrementAndGet()
            val prepared = maybeCompressUplink(raw)
            val inner = packInner(epoch, seq, 0, prepared)
            val enc = encryptMirage(epoch, seq, 0, inner)
            val exec = txBatchExec
            if (exec == null) {
                txBatchSem.release()
                break
            }
            try {
                exec.execute {
                    try {
                        val (ok, infoOrErr) = sendChunkViaVk(seq, enc)
                        if (ok) {
                            chunksUp.incrementAndGet()
                            if (chunksUp.get() <= 8L) {
                                AppSettings.logI("MIRAGE", "↑ [$infoOrErr] seq=$seq (${enc.size}Б, raw=${raw.size}Б)")
                            }
                            publishStatusNow()
                        } else if (running.get()) {
                            if (infoOrErr == "ALL_FLOOD_COOLING") {
                                logWarnThrottled("⏸ Все группы VK в паузе Flood [9] — жду 25с, не долблю API")
                                synchronized(upQueueLock) {
                                    hiUpFrames.addFirst(raw)
                                    upQueueLock.notifyAll()
                                }
                                try { Thread.sleep(25_000L) } catch (_: InterruptedException) {}
                            } else {
                                logWarnThrottled("↑ Ошибка VK аплинка seq=$seq: $infoOrErr")
                                synchronized(upQueueLock) {
                                    hiUpFrames.addFirst(raw)
                                    upQueueLock.notifyAll()
                                }
                                try { Thread.sleep(2000L) } catch (_: InterruptedException) {}
                            }
                        }
                    } finally {
                        txBatchSem.release()
                    }
                }
            } catch (_: Exception) {
                txBatchSem.release()
            }
        }
    }

    private fun ingestVkDownlinkText(text: String, readyOut: MutableList<DecryptedMirage>) {
        if (!text.startsWith("MD|")) return
        val parts = text.split("|", limit = 6)
        if (parts.size != 6) return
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
            logWarnThrottled("↓ Ошибка расшифровки VK MD|$ep|$sq: $decErr")
            return
        }
        if (parsed.direction != 1) return
        if (!seenDlKeys.add("${parsed.epoch}:${parsed.seq}")) return
        if (seenDlKeys.size > 16384) seenDlKeys.clear()
        readyOut.add(parsed)
    }

    private fun scheduleVkDocDownload(ch: VkChannel, textTag: String, msgObj: JSONObject) {
        val parts = textTag.split("|", limit = 3)
        if (parts.size != 3) return
        val ep = parts[1].toIntOrNull() ?: return
        val sq = parts[2].toLongOrNull() ?: return
        val dedupKey = "$ep:$sq"
        if (seenDlKeys.contains(dedupKey)) return

        val atts = msgObj.optJSONArray("attachments") ?: return
        var docObj: JSONObject? = null
        for (i in 0 until atts.length()) {
            val a = atts.optJSONObject(i) ?: continue
            if (a.optString("type") == "doc") {
                docObj = a.optJSONObject("doc")
                if (docObj != null) break
            }
        }
        val doc = docObj ?: return
        val initialUrl = doc.optString("url", "")
        val ownerId = doc.optLong("owner_id", 0L)
        val docId = doc.optLong("id", 0L)
        val accessKey = doc.optString("access_key", "")

        val inflightTag = "vkdoc:$dedupKey"
        if (!inFlightDlMd5.add(inflightTag)) return
        val pool = dlPool ?: run {
            inFlightDlMd5.remove(inflightTag)
            return
        }
        try {
            pool.execute {
                try {
                    var targetUrl = initialUrl
                    if (targetUrl.isBlank() && docId != 0L) {
                        val docSpec = if (accessKey.isNotEmpty()) "${ownerId}_${docId}_${accessKey}" else "${ownerId}_${docId}"
                        val (c, j, _) = vkApiCall(ch, "docs.getById", mapOf("docs" to docSpec), limiter = ch.apiLimiter)
                        if (c == 0 && j != null) {
                            targetUrl = j.optJSONArray("response")?.optJSONObject(0)?.optString("url", "").orEmpty()
                        }
                    }
                    if (targetUrl.isBlank()) {
                        logWarnThrottled("↓ [${ch.label()}] MDF|$dedupKey: пустая ссылка doc.url")
                        return@execute
                    }

                    var blob: ByteArray? = null
                    var lastErr = ""
                    for (attempt in 0 until 3) {
                        if (!running.get()) return@execute
                        val (b, err) = downloadDirectUrl(targetUrl)
                        if (b != null) {
                            blob = b
                            break
                        }
                        lastErr = err
                        try { Thread.sleep(250L * (attempt + 1)) } catch (_: InterruptedException) { return@execute }
                    }

                    if (blob == null) {
                        logWarnThrottled("↓ [${ch.label()}] Ошибка скачивания MDF|$dedupKey: $lastErr")
                        val fails = vkConsecDocDlFails.incrementAndGet()
                        if (fails >= 3 && vkNoDocsSent.compareAndSet(false, true)) {
                            AppSettings.logW("MIRAGE", "⚠ Оператор режет загрузку файлов VK (doc.url) -> сообщаю ПК о переходе на текст!")
                            vkDocsUploadCooldownUntilMs = System.currentTimeMillis() + 600_000L
                            enqueueUplinkFrame(FRAME_PING, 0, "MIRAGE_NO_DOCS".toByteArray(Charsets.US_ASCII), highPriority = true)
                        }
                        return@execute
                    }

                    vkConsecDocDlFails.set(0)
                    val (parsed, decErr) = decryptMirage(blob)
                    if (parsed == null) {
                        logWarnThrottled("↓ [${ch.label()}] Ошибка расшифровки MDF|$dedupKey: $decErr")
                        return@execute
                    }
                    if (parsed.direction == 1 && seenDlKeys.add("${parsed.epoch}:${parsed.seq}")) {
                        if (seenDlKeys.size > 16384) seenDlKeys.clear()
                        lastSeenDlSeq = maxOf(lastSeenDlSeq, parsed.seq)
                        chunksDl.incrementAndGet()
                        val fc = vkDocsDlCount.incrementAndGet()
                        if (fc <= 8L) {
                            AppSettings.logI("MIRAGE", "↓ [VK-FILE/${ch.index + 1}] seq=${parsed.seq} (${blob.size / 1024}КБ)")
                        }
                        lastActivityMs = System.currentTimeMillis()
                        dispatchDownlinkFrames(parsed.payload)
                        publishStatusNow()
                    }
                } finally {
                    inFlightDlMd5.remove(inflightTag)
                }
            }
        } catch (_: Exception) {
            inFlightDlMd5.remove(inflightTag)
        }
    }

    private fun vkDownlinkPumpLoop(ch: VkChannel) {
        val (setCode, _, setErr) = vkApiCall(
            ch = ch,
            method = "groups.setLongPollSettings",
            params = mapOf(
                "group_id" to ch.groupId.toString(),
                "enabled" to "1",
                "api_version" to VK_API_VERSION,
                "message_new" to "1",
                "message_reply" to "1"
            ),
            limiter = null
        )
        if (setCode == 0) {
            AppSettings.logI("MIRAGE", "✓ [${ch.label()}] Long Poll Settings подтверждены (message_reply=1)")
        } else if (running.get()) {
            AppSettings.logW("MIRAGE", "[${ch.label()}] setLongPollSettings: $setErr")
        }

        while (running.get()) {
            try {
                val (lpCode, lpRoot, lpErr) = vkApiCall(
                    ch = ch,
                    method = "groups.getLongPollServer",
                    params = mapOf("group_id" to ch.groupId.toString()),
                    limiter = null
                )
                if (lpCode != 0 || lpRoot == null) {
                    logWarnThrottled("↓ [${ch.label()}] getLongPollServer: $lpErr")
                    publishStatusNow()
                    try { Thread.sleep(2500L) } catch (_: InterruptedException) { break }
                    continue
                }
                val resp = lpRoot.optJSONObject("response")
                val server = resp?.optString("server", "").orEmpty()
                val key = resp?.optString("key", "").orEmpty()
                var ts = resp?.opt("ts")?.toString().orEmpty()
                if (server.isEmpty() || key.isEmpty()) {
                    logWarnThrottled("↓ [${ch.label()}] Long Poll вернул пустой server/key")
                    try { Thread.sleep(2500L) } catch (_: InterruptedException) { break }
                    continue
                }

                ch.lpReady = true
                vkLpReady.set(true)
                AppSettings.logI("MIRAGE", "✓ [${ch.label()}] Long Poll подключён (ts=$ts)")
                publishStatusNow()

                val lpCli = vkLpHttpClient ?: break
                while (running.get()) {
                    val url = "$server?act=a_check" +
                        "&key=${URLEncoder.encode(key, "UTF-8")}" +
                        "&ts=${URLEncoder.encode(ts, "UTF-8")}" +
                        "&wait=20"
                    val req = Request.Builder()
                        .url(url)
                        .header("User-Agent", "PorivNet-MirageVK/10.3")
                        .get()
                        .build()

                    val evBody = lpCli.newCall(req).execute().use { r ->
                        if (!r.isSuccessful) throw RuntimeException("LP HTTP ${r.code}")
                        r.body?.string().orEmpty()
                    }
                    if (!running.get()) break

                    val ev = JSONObject(evBody)
                    if (ev.has("failed")) {
                        val fCode = ev.optInt("failed", 0)
                        if (fCode == 1) {
                            ts = ev.opt("ts")?.toString().orEmpty()
                            continue
                        }
                        AppSettings.logW("MIRAGE", "[${ch.label()}] LP failed=$fCode — обновляю ключ…")
                        break
                    }

                    ts = ev.opt("ts")?.toString().orEmpty()
                    val nowMs = System.currentTimeMillis()
                    if (rxReassembly.isNotEmpty()) {
                        val itStale = rxReassembly.entries.iterator()
                        while (itStale.hasNext()) {
                            if (nowMs - itStale.next().value.firstSeenMs > 25_000L) itStale.remove()
                        }
                    }
                    sweepStaleGapStreams()

                    val updates = ev.optJSONArray("updates")
                    if (updates != null && updates.length() > 0) {
                        val readyChunks = ArrayList<DecryptedMirage>()
                        for (i in 0 until updates.length()) {
                            val upd = updates.optJSONObject(i) ?: continue
                            val etype = upd.optString("type", "")
                            if (etype != "message_reply" && etype != "message_new") continue
                            val obj = upd.optJSONObject("object") ?: continue
                            val msg = obj.optJSONObject("message") ?: obj
                            val peerId = msg.optLong("peer_id", 0L)
                            if (peerId != 0L && peerId != vkUserId) continue
                            val txt = msg.optString("text", "")
                            if (txt.startsWith("MD|")) {
                                ingestVkDownlinkText(txt, readyChunks)
                            } else if (txt.startsWith("MDF|")) {
                                scheduleVkDocDownload(ch, txt, msg)
                            }
                        }
                        if (readyChunks.isNotEmpty()) {
                            readyChunks.sortWith(compareBy<DecryptedMirage> { it.epoch }.thenBy { it.seq })
                            for (chunk in readyChunks) {
                                lastSeenDlSeq = maxOf(lastSeenDlSeq, chunk.seq)
                                chunksDl.incrementAndGet()
                                dispatchDownlinkFrames(chunk.payload)
                            }
                            lastActivityMs = System.currentTimeMillis()
                            publishStatusNow()
                        }
                    }
                }
            } catch (_: InterruptedException) {
                break
            } catch (e: Exception) {
                if (!running.get()) break
                ch.lpReady = false
                logWarnThrottled("↓ [${ch.label()}] LP reconnect: ${e.javaClass.simpleName}: ${e.message}")
                publishStatusNow()
                try { Thread.sleep(1500L) } catch (_: InterruptedException) { break }
            }
        }
        ch.lpReady = false
    }

    // ==================== ТРАНСПОРТ 1: PURE-DISK QUAD-DISK ====================

    private fun ensureFolderFor(token: String, limiter: DiskRateLimiter, label: String): String {
        for (cand in DISK_FOLDERS_CANDIDATES) {
            val encPath = URLEncoder.encode(cand, "UTF-8")
            val (code, _, err) = apiRequest("PUT", "$DISK_API_BASE?path=$encPath", token = token, limiter = limiter)
            if (code in listOf(200, 201, 409)) {
                AppSettings.logI("MIRAGE", "✓ [$label] Папка готова: $cand (HTTP $code)")
                return cand
            }
            AppSettings.logW("MIRAGE", "[$label] ensureFolder($cand) fail: $err")
        }
        return DISK_FOLDERS_CANDIDATES[0]
    }

    private fun ensureTxSlot(slot: Int, diskIdx: Int): Boolean {
        val key = diskIdx * 100 + slot
        if (txCreated.contains(key)) return true
        val folder = if (diskIdx == 1 && hasSeparateUp2) up2Folder else upFolder
        val tok = if (diskIdx == 1 && hasSeparateUp2) up2OauthToken else upOauthToken
        val lim = if (diskIdx == 1 && hasSeparateUp2) up2Limiter else upLimiter
        val name = String.format("tx%02d", slot)
        val encPath = URLEncoder.encode("$folder/$name", "UTF-8")
        val (code, _, err) = apiRequest("PUT", "$DISK_API_BASE?path=$encPath", token = tok, limiter = lim)
        if (code in listOf(200, 201, 409)) {
            txCreated.add(key)
            return true
        }
        logWarnThrottled("ensureTx(d$diskIdx/$name) fail: $err")
        return false
    }

    private fun patchOneTxSlice(slot: Int, propValue: String, diskIdx: Int): Pair<Boolean, String> {
        val useUp2 = diskIdx == 1 && hasSeparateUp2
        val folder = if (useUp2) up2Folder else upFolder
        val tok = if (useUp2) up2OauthToken else upOauthToken
        val lim = if (useUp2) up2Limiter else upLimiter
        val key = (if (useUp2) 1 else 0) * 100 + slot
        val name = String.format("tx%02d", slot)
        val encPath = URLEncoder.encode("$folder/$name", "UTF-8")
        val payload = JSONObject()
            .put("custom_properties", JSONObject().put("p", propValue))
            .toString()

        var lastErr = ""
        for (retry in 0 until 7) {
            if (!running.get()) return false to "stopped"
            val (code, _, err) = apiRequest(
                "PATCH",
                "$DISK_API_BASE?path=$encPath",
                jsonBody = payload,
                token = tok,
                limiter = lim
            )
            if (code in 200..299) {
                txCreated.add(key)
                return true to ""
            } else if (code == 404) {
                txCreated.remove(key)
                if (!ensureTxSlot(slot, if (useUp2) 1 else 0)) return false to "404+ensure($name)"
            } else if (code == 429) {
                lastErr = "PATCH $name: HTTP 429"
                continue
            } else {
                lastErr = "PATCH $name: $err"
                try { Thread.sleep(200L * (retry + 1)) } catch (_: InterruptedException) { return false to "interrupted" }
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
            val rawIdx = txSlotIdx.getAndIncrement()
            val slot = rawIdx % TX_SLOTS
            val dIdx = if (hasSeparateUp2) (rawIdx % 2) else 0
            val valStr = "v4|$epoch|$seq|0|1|${slices[0]}"
            val (ok, err) = patchOneTxSlice(slot, valStr, dIdx)
            return if (ok) (true to "TX(1p)") else (false to err)
        }

        val pool = txSlicePool
        if (pool == null) {
            for (idx in 0 until totalParts) {
                val rawIdx = txSlotIdx.getAndIncrement()
                val slot = rawIdx % TX_SLOTS
                val dIdx = if (hasSeparateUp2) (rawIdx % 2) else 0
                val (ok, err) = patchOneTxSlice(slot, "v4|$epoch|$seq|$idx|$totalParts|${slices[idx]}", dIdx)
                if (!ok) return false to err
            }
            return true to "TX(${totalParts}p)"
        }

        val tasks = ArrayList<Callable<Pair<Boolean, String>>>(totalParts)
        for (idx in 0 until totalParts) {
            val rawIdx = txSlotIdx.getAndIncrement()
            val slot = rawIdx % TX_SLOTS
            val dIdx = if (hasSeparateUp2) (rawIdx % 2) else 0
            val valStr = "v4|$epoch|$seq|$idx|$totalParts|${slices[idx]}"
            tasks.add(Callable { patchOneTxSlice(slot, valStr, dIdx) })
        }
        return try {
            val futs = pool.invokeAll(tasks, 22, TimeUnit.SECONDS)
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
        upFolder = ensureFolderFor(upOauthToken, upLimiter, "UP1-DISK")
        if (hasSeparateUp2) {
            up2Folder = ensureFolderFor(up2OauthToken, up2Limiter, "UP2-DISK")
        }
        enqueueUplinkFrame(FRAME_PING, 0, "MIRAGE_HELLO".toByteArray(Charsets.US_ASCII), highPriority = true)

        while (running.get()) {
            try { txBatchSem.acquire() } catch (_: InterruptedException) { break }
            if (!running.get()) {
                txBatchSem.release()
                break
            }

            val raw = drainUplinkBatch(3500)
            if (raw.isEmpty()) {
                txBatchSem.release()
                continue
            }

            val seq = upSeq.incrementAndGet()
            val prepared = maybeCompressUplink(raw)
            val inner = packInner(epoch, seq, 0, prepared)
            val enc = encryptMirage(epoch, seq, 0, inner)
            val exec = txBatchExec
            if (exec == null) {
                txBatchSem.release()
                break
            }
            try {
                exec.execute {
                    try {
                        var attempt = 0
                        var ok = false
                        var infoOrErr = ""
                        while (running.get() && attempt < 4 && !ok) {
                            attempt++
                            val res = sendChunkViaTxPatch(seq, enc)
                            ok = res.first
                            infoOrErr = res.second
                            if (!ok) {
                                try { Thread.sleep(300L * attempt) } catch (_: InterruptedException) { break }
                            }
                        }
                        if (ok) {
                            chunksUp.incrementAndGet()
                            if (chunksUp.get() <= 6L) {
                                AppSettings.logI("MIRAGE", "↑ [$infoOrErr] seq=$seq (${enc.size}Б, raw=${raw.size}Б)")
                            }
                            publishStatusNow()
                        } else if (running.get()) {
                            logWarnThrottled("↑ Ошибка TX-аплинка seq=$seq: $infoOrErr")
                            synchronized(upQueueLock) {
                                hiUpFrames.addFirst(raw)
                                upQueueLock.notifyAll()
                            }
                        }
                    } finally {
                        txBatchSem.release()
                    }
                }
            } catch (_: Exception) {
                txBatchSem.release()
            }
        }
    }

    private fun ingestRxPart(rxName: String, propVal: String, readyOut: MutableList<DecryptedMirage>) {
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
        if (seenDlKeys.size > 16384) seenDlKeys.clear()
        readyOut.add(parsed)
    }

    private fun scheduleAsyncDlFileDownload(item: DiskItem) {
        val dedupTag = "${item.name}:${item.md5}"
        if (!inFlightDlMd5.add(dedupTag)) return
        val pool = dlPool ?: run {
            inFlightDlMd5.remove(dedupTag)
            return
        }
        try {
            pool.execute {
                try {
                    var blob: ByteArray? = null
                    var lastErr = ""
                    for (attempt in 0 until 3) {
                        if (!running.get()) return@execute
                        val (b, err) = downloadDirectUrl(item.fileUrl)
                        if (b != null) {
                            blob = b
                            break
                        }
                        lastErr = err
                        try { Thread.sleep(250L * (attempt + 1)) } catch (_: InterruptedException) { return@execute }
                    }
                    if (blob == null) {
                        logWarnThrottled("↓ Ошибка скачивания ${item.name}: $lastErr")
                        return@execute
                    }
                    val (parsed, decErr) = decryptMirage(blob)
                    if (parsed == null) {
                        logWarnThrottled("↓ Ошибка расшифровки ${item.name}: $decErr")
                        return@execute
                    }
                    if (item.md5.isNotEmpty()) seenDlMd5[item.name] = item.md5
                    if (parsed.direction == 1 && seenDlKeys.add("${parsed.epoch}:${parsed.seq}")) {
                        if (seenDlKeys.size > 16384) seenDlKeys.clear()
                        lastSeenDlSeq = maxOf(lastSeenDlSeq, parsed.seq)
                        chunksDl.incrementAndGet()
                        lastActivityMs = System.currentTimeMillis()
                        dispatchDownlinkFrames(parsed.payload)
                        publishStatusNow()
                    }
                } finally {
                    inFlightDlMd5.remove(dedupTag)
                }
            }
        } catch (_: Exception) {
            inFlightDlMd5.remove(dedupTag)
        }
    }

    private fun sweepStaleGapStreams() {
        val now = System.currentTimeMillis()
        for ((sid, st) in streams) {
            var shouldClose = false
            synchronized(st.dlLock) {
                if (st.pendingDl.isNotEmpty() && st.gapSinceMs > 0L && (now - st.gapSinceMs) > STREAM_GAP_TIMEOUT_MS) {
                    shouldClose = true
                }
            }
            if (shouldClose) {
                st.closed.set(true)
                streams.remove(sid)
                try { st.sock.close() } catch (_: Exception) {}
            }
        }
    }

    private fun fastRxPumpLoop() {
        rxFolder = ensureFolderFor(rxOauthToken, rxLimiter, "RX-DISK")
        val (initItems, _) = diskListFolderGeneric(rxFolder, rxOauthToken, rxLimiter)
        if (initItems != null) {
            for (it in initItems) {
                if (it.name.startsWith("rx") && it.rxPropVal.isNotEmpty()) {
                    seenRxProp[it.name] = it.rxPropVal
                }
            }
        }
        var idleTicks = 0
        while (running.get()) {
            try {
                val (items, listErr) = diskListFolderGeneric(rxFolder, rxOauthToken, rxLimiter)
                if (items == null) {
                    logWarnThrottled("↓ Ошибка листинга RX-папки: $listErr")
                    Thread.sleep(450L)
                    continue
                }
                val fastChunks = ArrayList<DecryptedMirage>()
                for (it in items) {
                    if (!running.get()) break
                    if (it.name.startsWith("rx") && it.rxPropVal.isNotEmpty()) {
                        if (seenRxProp[it.name] == it.rxPropVal) continue
                        seenRxProp[it.name] = it.rxPropVal
                        if (it.rxPropVal.startsWith("v5|")) {
                            ingestRxPart(it.name, it.rxPropVal, fastChunks)
                        }
                    }
                }
                if (fastChunks.isNotEmpty()) {
                    fastChunks.sortWith(compareBy<DecryptedMirage> { it.epoch }.thenBy { it.seq })
                    for (chunk in fastChunks) {
                        lastSeenDlSeq = maxOf(lastSeenDlSeq, chunk.seq)
                        chunksDl.incrementAndGet()
                        dispatchDownlinkFrames(chunk.payload)
                    }
                    lastActivityMs = System.currentTimeMillis()
                    idleTicks = 0
                    publishStatusNow()
                    Thread.sleep(120L)
                } else {
                    val recent = (System.currentTimeMillis() - lastActivityMs) < 12_000L
                    if (streams.isNotEmpty() || recent) {
                        idleTicks = 0
                        Thread.sleep(150L)
                    } else {
                        idleTicks++
                        Thread.sleep(if (idleTicks < 6) 450L else 1100L)
                    }
                }
            } catch (_: InterruptedException) {
                break
            } catch (_: Exception) {
                try { Thread.sleep(500L) } catch (_: InterruptedException) { break }
            }
        }
    }

    private fun diskListFolderGeneric(folder: String, token: String, limiter: DiskRateLimiter): Pair<List<DiskItem>?, String> {
        val encPath = URLEncoder.encode(folder, "UTF-8")
        val fields = URLEncoder.encode(
            "_embedded.items.name,_embedded.items.custom_properties,_embedded.items.md5,_embedded.items.file",
            "UTF-8"
        )
        val (code, body, err) = apiRequest(
            "GET",
            "$DISK_API_BASE?path=$encPath&limit=200&fields=$fields",
            token = token,
            limiter = limiter
        )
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

    private fun downlinkPumpLoop() {
        dlFolder = if (dualDiskActive) {
            ensureFolderFor(dlOauthToken, dlLimiter, "DL-DISK")
        } else {
            upFolder
        }

        val (initItems, _) = diskListDlFolder()
        if (initItems != null) {
            for (it in initItems) {
                if (it.name.startsWith("dl_") && it.name.endsWith(".jpg") && it.md5.isNotEmpty()) {
                    seenDlMd5[it.name] = it.md5
                } else if (it.name.startsWith("rx") && it.rxPropVal.isNotEmpty()) {
                    seenRxProp[it.name] = it.rxPropVal
                }
            }
        }

        val activeSleepMs = if (dualDiskActive) 250L else 340L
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

                val (items, listErr) = diskListDlFolder()
                if (items == null) {
                    logWarnThrottled("↓ Ошибка листинга DL-папки: $listErr")
                    Thread.sleep(600L)
                    continue
                }

                val nowMs = System.currentTimeMillis()
                if (rxReassembly.isNotEmpty()) {
                    val itStale = rxReassembly.entries.iterator()
                    while (itStale.hasNext()) {
                        if (nowMs - itStale.next().value.firstSeenMs > 25_000L) itStale.remove()
                    }
                }
                sweepStaleGapStreams()

                val fastChunks = ArrayList<DecryptedMirage>()
                var scheduledDl = 0

                for (it in items) {
                    if (!running.get()) break
                    if (it.name.startsWith("rx") && it.rxPropVal.isNotEmpty()) {
                        if (seenRxProp[it.name] == it.rxPropVal) continue
                        seenRxProp[it.name] = it.rxPropVal
                        if (it.rxPropVal.startsWith("v5|")) {
                            ingestRxPart(it.name, it.rxPropVal, fastChunks)
                        }
                    } else if (it.name.startsWith("dl_") && it.name.endsWith(".jpg") && it.fileUrl.isNotBlank()) {
                        if (it.md5.isNotEmpty() && seenDlMd5[it.name] == it.md5) continue
                        scheduleAsyncDlFileDownload(it)
                        scheduledDl++
                    }
                }

                if (fastChunks.isNotEmpty()) {
                    fastChunks.sortWith(compareBy<DecryptedMirage> { it.epoch }.thenBy { it.seq })
                    for (chunk in fastChunks) {
                        lastSeenDlSeq = maxOf(lastSeenDlSeq, chunk.seq)
                        chunksDl.incrementAndGet()
                        dispatchDownlinkFrames(chunk.payload)
                    }
                    lastActivityMs = System.currentTimeMillis()
                }

                if (fastChunks.isNotEmpty() || scheduledDl > 0) {
                    idleTicks = 0
                    publishStatusNow()
                    Thread.sleep(activeSleepMs)
                } else {
                    val recent = (System.currentTimeMillis() - lastActivityMs) < 12_000L
                    if (streams.isNotEmpty() || recent || inFlightDlMd5.isNotEmpty()) {
                        idleTicks = 0
                        publishStatusNow()
                        Thread.sleep(activeSleepMs + 40L)
                    } else {
                        idleTicks++
                        val sleepMs = when {
                            idleTicks < 5 -> 550L
                            idleTicks < 16 -> 1100L
                            else -> 2200L
                        }
                        Thread.sleep(sleepMs)
                    }
                }
            } catch (_: InterruptedException) {
                break
            } catch (e: Exception) {
                logWarnThrottled("↓ Сбой цикла downlink: ${e.javaClass.simpleName}: ${e.message}")
                try { Thread.sleep(750L) } catch (_: InterruptedException) { break }
            }
        }
    }

    private fun deliverOrderedStreamBytes(st: ClientStream, sseq: Int, data: ByteArray) {
        synchronized(st.dlLock) {
            if (st.closed.get() || sseq < st.nextDlSeq) return
            st.pendingDl[sseq] = data
            var wroteAny = false
            try {
                while (st.pendingDl.containsKey(st.nextDlSeq)) {
                    val chunk = st.pendingDl.remove(st.nextDlSeq) ?: break
                    if (chunk.isNotEmpty()) {
                        st.out.write(chunk)
                        wroteAny = true
                    }
                    st.nextDlSeq++
                }
                if (wroteAny) st.out.flush()
                if (st.pendingDl.isEmpty()) {
                    st.gapSinceMs = 0L
                } else if (st.gapSinceMs == 0L || wroteAny) {
                    st.gapSinceMs = System.currentTimeMillis()
                }
                if (st.closeAtDlSeq >= 0 && st.nextDlSeq >= st.closeAtDlSeq) {
                    st.closed.set(true)
                    streams.remove(st.id)
                    try { st.sock.close() } catch (_: Exception) {}
                }
            } catch (_: Exception) {
                st.closed.set(true)
                streams.remove(st.id)
                try { st.sock.close() } catch (_: Exception) {}
            }
        }
    }

    private fun deliverOrderedStreamClose(st: ClientStream, sseq: Int) {
        synchronized(st.dlLock) {
            st.closeAtDlSeq = sseq
            if (st.nextDlSeq >= sseq) {
                st.closed.set(true)
                streams.remove(st.id)
                try { st.sock.close() } catch (_: Exception) {}
            } else if (st.gapSinceMs == 0L) {
                st.gapSinceMs = System.currentTimeMillis()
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
                FRAME_DATA_SEQ -> {
                    bridgeAlive = true
                    if (data.size >= 4) {
                        val sseq = ByteBuffer.wrap(data, 0, 4).int
                        val body = data.copyOfRange(4, data.size)
                        val st = streams[sid]
                        if (st != null && !st.closed.get()) {
                            deliverOrderedStreamBytes(st, sseq, body)
                        }
                    }
                }
                FRAME_CLOSE_SEQ -> {
                    if (data.size >= 4) {
                        val sseq = ByteBuffer.wrap(data, 0, 4).int
                        val st = streams[sid]
                        if (st != null) {
                            deliverOrderedStreamClose(st, sseq)
                        }
                    }
                }
                FRAME_DATA -> {
                    bridgeAlive = true
                    val st = streams[sid]
                    if (st != null && !st.closed.get()) {
                        synchronized(st.dlLock) {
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

    private fun apiRequest(
        method: String,
        url: String,
        jsonBody: String? = null,
        token: String,
        limiter: DiskRateLimiter
    ): Triple<Int, String, String> {
        val cli = apiHttpClient ?: return Triple(-1, "", "client_stopped")
        if (!limiter.acquire(running)) return Triple(-2, "", "stopped")
        return try {
            val rb = Request.Builder()
                .url(url)
                .header("Authorization", "OAuth $token")
                .header("Accept", "application/json")
                .header("User-Agent", "PorivNet-MirageClient/10.0")
            when (method) {
                "PUT" -> rb.put(ByteArray(0).toRequestBody(null))
                "PATCH" -> rb.patch((jsonBody ?: "{}").toRequestBody(MEDIA_TYPE_JSON))
                else -> rb.get()
            }
            cli.newCall(rb.build()).execute().use { resp ->
                val code = resp.code
                val body = resp.body?.string().orEmpty()
                if (code == 429) {
                    count429.incrementAndGet()
                    val ra = resp.header("Retry-After")?.toDoubleOrNull() ?: 0.0
                    limiter.note429(ra)
                } else if (code in 200..299) {
                    limiter.noteOk()
                }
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

    private fun diskListDlFolder(): Pair<List<DiskItem>?, String> {
        val encPath = URLEncoder.encode(dlFolder, "UTF-8")
        val fields = URLEncoder.encode(
            "_embedded.items.name,_embedded.items.custom_properties,_embedded.items.md5,_embedded.items.file",
            "UTF-8"
        )
        val (code, body, err) = apiRequest(
            "GET",
            "$DISK_API_BASE?path=$encPath&limit=200&fields=$fields",
            token = dlOauthToken,
            limiter = dlLimiter
        )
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
                .header("User-Agent", "PorivNet-MirageClient/10.0")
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

    // --- Извлечение TLS SNI и HTTP Host ---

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
            h.contains("vkuser.net") || h.contains("mail.ru") || h.contains("gosuslugi.ru") ||
            h.contains("sberbank.ru") || h.contains("tbank.ru") || h.contains("ozon.ru") ||
            h.contains("wb.ru") || h.contains("wbbasket.ru") || h.contains("avito.ru") ||
            h.contains("okcdn.ru") || h.contains("dzen.ru") ||
            h.contains("ozonusercontent.com") || h.contains("ozone.ru") ||
            h.contains("vk.ru") || h.contains("vk.me") || h.contains("rustore.ru") ||
            h.contains("wildberries.ru") || h.contains("max.ru") || h.contains("2gis.ru") ||
            h.contains("alfabank.ru") || h.contains("vtb.ru")
    }

    // --- Криптография v2–v10 (CTR-HMAC-SHA256) ---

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
        val tag = if (vkTransportActive) {
            val mTag = when (vkPacketMode) {
                MirageVkPrefs.PACKET_MODE_ANTIFLOOD -> "F"
                MirageVkPrefs.PACKET_MODE_TEXT_ONLY -> "T"
                else -> "H"
            }
            val nowMs = System.currentTimeMillis()
            val totG = vkChannels.size
            val okG = vkChannels.count { !it.isFloodCooling(nowMs) }
            val gTag = if (okG == totG) "${totG}Гр" else "$okG/${totG}Гр"
            if (bridgeAlive) "✓ Mirage VK($gTag·$mTag)" else if (vkLpReady.get()) "⟳ Mirage VK($gTag·жду ПК)" else "⟳ Mirage VK($gTag·LP…)"
        } else {
            val dTag = "${activeDiskCount}D"
            if (bridgeAlive) "✓ Mirage v9($dTag)" else "⟳ Mirage v9($dTag · жду ПК)"
        }
        val fileTag = if (vkTransportActive) " f=${vkDocsDlCount.get()}/${vkDocsUpCount.get()}" else ""
        val errSuffix = if (lastError.isNotEmpty() && !bridgeAlive) " · $lastError" else ""
        publish(
            "$tag · пот=${streams.size} ↓${chunksDl.get()} ↑${chunksUp.get()}$fileTag " +
                "dir=${directOkCount.get()} ads=${blockedTrackersCount.get()} lim=${count429.get()}$errSuffix"
        )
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
