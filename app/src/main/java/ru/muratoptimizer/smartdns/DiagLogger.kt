package ru.muratoptimizer.smartdns

import android.app.UiModeManager
import android.content.Context
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.PowerManager
import android.os.SystemClock
import android.telephony.TelephonyManager
import android.util.Log
import ru.muratoptimizer.smartdns.dpi.ByeDpiProxy
import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import ru.muratoptimizer.smartdns.dpi.DpiScanReport
import ru.muratoptimizer.smartdns.dpi.DpiStrategyResult
import ru.muratoptimizer.smartdns.plus.PlusBlobAndFlowsealManager
import ru.muratoptimizer.smartdns.plus.TgWsPlusManager
import ru.muratoptimizer.smartdns.telegram.TelegramProxyCatalog
import ru.muratoptimizer.smartdns.telegram.TelegramStateBus
import ru.muratoptimizer.smartdns.vless.MobileOperatorProfile
import ru.muratoptimizer.smartdns.vless.VlessCatalog
import ru.muratoptimizer.smartdns.vless.VlessStateBus
import ru.muratoptimizer.smartdns.vless.VlessXrayEngine
import ru.muratoptimizer.smartdns.vless.WhitelistCidrCache
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.Date
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Диагностический кольцевой логгер и генератор полного дампа для отладки.
 *
 * Оптимизации производительности (Пакет 4):
 * - ThreadLocal<SimpleDateFormat> вместо создания нового SimpleDateFormat на каждую строку лога.
 * - Троттлинг/коалесинг уведомлений подписчиков (400 мс) на фоновом HandlerThread:
 *   при активном сканировании или потоке событий UI больше не заваливается сотнями перерисовок.
 * - Не копирует хвост очереди внутри append(), если подписчиков нет или уведомление отложено.
 * - В живых пробах используется реальный порт локального DNS (SmartDnsLocalDnsServer.activeBoundPort).
 * - В секции VLESS используется O(1) счётчик кэша (getVlessDownloadedCacheCount) вместо парсинга 3500 узлов.
 */
object DiagLogger {
    private const val MAX_LOG_LINES = 5000
    private const val UI_TAIL_LIMIT = 20
    private const val NOTIFY_THROTTLE_MS = 400L

    private val lock = Any()
    private val lines = ArrayDeque<String>(256)
    private val listeners = CopyOnWriteArrayList<(List<String>, Int) -> Unit>()

    private val timeFmt = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    }

    private val fullTimeFmt = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS Z", Locale.US)
    }

    private val notifyThread = HandlerThread("DiagLoggerNotify").apply {
        isDaemon = true
        start()
    }
    private val notifyHandler = Handler(notifyThread.looper)
    private val notifyScheduled = AtomicBoolean(false)
    private val lastNotifyUptimeMs = AtomicLong(0L)
    private val logcatClearedAtMs = AtomicLong(0L)

    private val dispatchRunnable = Runnable {
        notifyScheduled.set(false)
        dispatchNow()
    }

    @Volatile
    private var lastAiScanReport: FullStrategyScanReport? = null

    @Volatile
    private var lastWebScanReport: FullStrategyScanReport? = null

    @Volatile
    private var lastDpiScanReport: DpiScanReport? = null

    fun storeScanReport(report: FullStrategyScanReport) {
        when (report.scope) {
            StrategyScope.AI -> lastAiScanReport = report
            StrategyScope.WEB -> lastWebScanReport = report
        }
    }

    fun storeDpiScanReport(report: DpiScanReport) {
        lastDpiScanReport = report
    }

    fun d(tag: String, msg: String) = append("D", tag, msg)
    fun i(tag: String, msg: String) = append("I", tag, msg)
    fun w(tag: String, msg: String) = append("W", tag, msg)
    fun e(tag: String, msg: String) = append("E", tag, msg)

    private fun append(level: String, tag: String, msg: String) {
        val ts = timeFmt.get()?.format(Date()) ?: ""
        val clean = msg.replace('\r', ' ').replace('\n', ' ')
        val line = "$ts [$level/$tag] $clean"
        when (level) {
            "E" -> Log.e("PorivNet-$tag", clean)
            "W" -> Log.w("PorivNet-$tag", clean)
            "I" -> Log.i("PorivNet-$tag", clean)
            else -> Log.d("PorivNet-$tag", clean)
        }
        synchronized(lock) {
            lines.addLast(line)
            while (lines.size > MAX_LOG_LINES) lines.removeFirst()
        }
        if (listeners.isNotEmpty()) {
            scheduleNotifyThrottled()
        }
    }

    fun clear() {
        synchronized(lock) { lines.clear() }
        notifyHandler.removeCallbacks(dispatchRunnable)
        notifyScheduled.set(false)
        lastNotifyUptimeMs.set(SystemClock.uptimeMillis())
        for (cb in listeners) {
            try { cb(emptyList(), 0) } catch (_: Exception) {}
        }
    }

    /**
     * Полная очистка диагностического кольца, журнала DNS и отсечка старого Android logcat
     * перед новым тестом, чтобы выгрузка не содержала лишней истории.
     */
    fun clearAll() {
        logcatClearedAtMs.set(System.currentTimeMillis())
        clear()
        VpnStateBus.resetStats()
        Thread({
            try {
                val p = ProcessBuilder("logcat", "-c").redirectErrorStream(true).start()
                p.waitFor(1200L, TimeUnit.MILLISECONDS)
                try { p.destroy() } catch (_: Exception) {}
            } catch (_: Exception) {
            }
        }, "LogcatClear").apply {
            isDaemon = true
            start()
        }
    }

    fun recentLines(limit: Int = UI_TAIL_LIMIT): Pair<List<String>, Int> {
        return synchronized(lock) {
            val total = lines.size
            val takeCnt = minOf(limit, total)
            if (takeCnt <= 0) {
                emptyList<String>() to total
            } else {
                val out = ArrayList<String>(takeCnt)
                val startIdx = total - takeCnt
                for (i in startIdx until total) {
                    out.add(lines[i])
                }
                out to total
            }
        }
    }

    fun allLines(): List<String> = synchronized(lock) { lines.toList() }

    fun addListener(cb: (List<String>, Int) -> Unit) {
        listeners.addIfAbsent(cb)
        val (tail, total) = recentLines()
        try {
            cb(tail, total)
        } catch (_: Exception) {
        }
    }

    fun removeListener(cb: (List<String>, Int) -> Unit) {
        listeners.remove(cb)
    }

    private fun scheduleNotifyThrottled() {
        if (!notifyScheduled.compareAndSet(false, true)) return
        val elapsed = SystemClock.uptimeMillis() - lastNotifyUptimeMs.get()
        val delay = (NOTIFY_THROTTLE_MS - elapsed).coerceAtLeast(0L)
        if (delay == 0L) {
            notifyHandler.post(dispatchRunnable)
        } else {
            notifyHandler.postDelayed(dispatchRunnable, delay)
        }
    }

    private fun dispatchNow() {
        if (listeners.isEmpty()) return
        lastNotifyUptimeMs.set(SystemClock.uptimeMillis())
        val (tail, total) = recentLines()
        for (cb in listeners) {
            try { cb(tail, total) } catch (_: Exception) {}
        }
    }

    fun logNetworkSnapshot(context: Context, reason: String) {
        i("NET", "=== Снимок сети ($reason) ===")
        for (ln in collectNetworkLines(context)) i("NET", ln)
    }

    private fun collectNetworkLines(context: Context): List<String> {
        val out = mutableListOf<String>()
        try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            if (cm == null) {
                out.add("ConnectivityManager = null")
                return out
            }
            val active = cm.activeNetwork
            val allNets = cm.allNetworks
            out.add("nets_count=${allNets.size} activeNetwork=${active ?: "null"}")
            for ((idx, net) in allNets.withIndex()) {
                val caps = cm.getNetworkCapabilities(net)
                val lp = cm.getLinkProperties(net)
                val transports = mutableListOf<String>()
                val capFlags = mutableListOf<String>()
                if (caps != null) {
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) transports.add("WIFI")
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) transports.add("CELLULAR")
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) transports.add("ETHERNET")
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) transports.add("VPN")
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) capFlags.add("INET")
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) capFlags.add("VALID")
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) capFlags.add("NOT_VPN")
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) capFlags.add("UNMETERED")
                }
                val isAct = if (net == active) "*" else ""
                val iface = lp?.interfaceName ?: "?"
                val mtu = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && lp != null) "mtu=${lp.mtu}" else "mtu=?"
                val addrs = lp?.linkAddresses?.joinToString(",") { it.toString() } ?: "none"
                val dns = lp?.dnsServers?.joinToString(",") { it.hostAddress ?: "?" } ?: "none"
                val routes = lp?.routes?.joinToString(",") { "${it.destination}->${it.gateway?.hostAddress ?: "direct"}" } ?: "none"
                val proxy = lp?.httpProxy?.let { "${it.host}:${it.port}" } ?: "none"
                val privDns = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && lp != null) {
                    "privDns=${lp.isPrivateDnsActive}(${lp.privateDnsServerName ?: "auto"})"
                } else {
                    "privDns=n/a"
                }
                out.add("Net[$idx]$isAct [${transports.joinToString("+")}] caps=[${capFlags.joinToString(",")}] iface=$iface $mtu | DNS=[$dns] | $privDns | proxy=$proxy | IP=[$addrs] | routes=[$routes]")
            }
        } catch (exc: Exception) {
            out.add("net_err=${exc.javaClass.simpleName}:${exc.message}")
        }
        return out
    }

    private fun collectSimAndCarrierLines(context: Context): List<String> {
        val out = mutableListOf<String>()
        try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            if (tm == null) {
                out.add("TelephonyManager=null")
                return out
            }
            val (simOp, simDisplay) = MobileOperatorProfile.detectSimOperator(context)
            out.add("simOperatorName=${tm.simOperatorName} | networkOperatorName=${tm.networkOperatorName} | simMccMnc=${tm.simOperator} | netMccMnc=${tm.networkOperator}")
            out.add("detectedProfile=${simOp.code}(${simOp.title}) display=$simDisplay")
            val dataType = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) tm.dataNetworkType.toString() else "legacy"
            } catch (_: SecurityException) {
                "no_READ_PHONE_STATE"
            } catch (e: Exception) {
                "err:${e.javaClass.simpleName}"
            }
            out.add("dataNetworkType=$dataType | simState=${tm.simState}")
        } catch (e: Exception) {
            out.add("sim_err=${e.javaClass.simpleName}:${e.message}")
        }
        val curNet = WifiProfileMonitor.queryCurrentNetwork(context)
        val underDns = WifiProfileMonitor.getUnderlyingIpv4DnsServers(context)
        val underNet = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
        out.add("WifiProfileMonitor: kind=${curNet.kind} ssid='${curNet.wifiSsid}' key='${curNet.networkKey()}' transport='${curNet.transportKey()}'")
        out.add("UnderlyingIpv4Dns=[${underDns.joinToString(",")}] | underlyingNet=${underNet ?: "null"}")
        return out
    }

    private fun collectNativeLibLines(context: Context): List<String> {
        val out = mutableListOf<String>()
        val nativeDir = context.applicationInfo.nativeLibraryDir
        val ciadpiVer = try { ByeDpiProxy().getCoreVersion() } catch (_: Throwable) { "err" }
        out.add("ciadpi_core=$ciadpiVer | ABIs=[${Build.SUPPORTED_ABIS.joinToString(",")}] | nativeLibraryDir=$nativeDir")
        if (nativeDir != null) {
            val dir = File(nativeDir)
            val files = dir.listFiles()?.sortedBy { it.name }.orEmpty()
            out.add("native_files_count=${files.size}")
            for (f in files) {
                out.add("  ${f.name} size=${f.length()} exec=${f.canExecute()} read=${f.canRead()}")
            }
        }
        val xrayBin = VlessXrayEngine.findXrayBinary(context)
        if (xrayBin != null) {
            val verOut = runCommandQuick(listOf(xrayBin.absolutePath, "version"), timeoutMs = 2000L)
            out.add("xray_version_probe: $verOut")
        } else {
            out.add("xray_version_probe: MISSING_LIBXRAY_SO")
        }
        return out
    }

    private fun runCommandQuick(cmd: List<String>, timeoutMs: Long): String {
        var proc: Process? = null
        return try {
            val pb = ProcessBuilder(cmd).redirectErrorStream(true)
            proc = pb.start()
            val pRef = proc
            val buf = StringBuilder()
            val reader = Thread({
                try {
                    pRef.inputStream.bufferedReader().useLines { seq ->
                        var cnt = 0
                        for (ln in seq) {
                            if (cnt++ >= 80) break
                            if (buf.length < 16000) buf.append(ln).append('\n')
                        }
                    }
                } catch (_: Exception) {
                }
            }, "DiagCmdRead").apply { isDaemon = true; start() }
            reader.join(timeoutMs)
            val alive = proc.isAlive
            if (alive) {
                try { proc.destroy() } catch (_: Exception) {}
            }
            val code = try { if (!proc.isAlive) proc.exitValue() else -999 } catch (_: Exception) { -999 }
            "rc=$code alive=$alive | ${buf.toString().trim().replace('\n', ' ')}"
        } catch (e: Exception) {
            "ERR:${e.javaClass.simpleName}:${e.message}"
        } finally {
            try { proc?.destroy() } catch (_: Exception) {}
        }
    }

    private fun maskSecretInJson(rawJson: String): String {
        if (rawJson.isBlank()) return "(empty)"
        return rawJson
            .replace(Regex("""("id"\s*:\s*")([^"]{6})[^"]+(")"""), "$1$2***$3")
            .replace(Regex("""("password"\s*:\s*")([^"]{4})[^"]+(")"""), "$1$2***$3")
    }

    private fun runLiveDiagnosticProbes(context: Context, settings: SettingsSnapshot): List<String> {
        val vSnap = VlessStateBus.snapshot
        val pool = AppSettings.loadVlessPool(context)
        val activeNode = vSnap.activeNode
            ?: pool.firstOrNull { it.id == settings.vlessActiveNodeId }
            ?: pool.firstOrNull()
        val underNet = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
        val activeLocalDnsPort = SmartDnsLocalDnsServer.activeBoundPort.takeIf { it in 1..65535 }
            ?: DpiProtocol.LOCAL_SMARTDNS_PORT

        val results = Collections.synchronizedList(mutableListOf<Pair<Int, String>>())
        val tasks = mutableListOf<Pair<Int, () -> String>>()
        var ord = 0

        val dnsHosts = buildList {
            add("yandex.ru")
            add("gosuslugi.ru")
            add("vk.com")
            add("google.com")
            add("gemini.google.com")
            if (activeNode != null && !activeNode.host.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) {
                add(activeNode.host)
            }
        }.distinct()
        for (h in dnsHosts) {
            val idx = ord++
            tasks.add(idx to {
                val t0 = System.nanoTime()
                try {
                    val addrs = if (underNet != null) underNet.getAllByName(h) else InetAddress.getAllByName(h)
                    val ms = (System.nanoTime() - t0) / 1_000_000L
                    val ips = addrs.joinToString(",") { it.hostAddress ?: "?" }
                    "PROBE_OS_DNS[$h] OK ${ms}ms -> [$ips] (via=${if (underNet != null) "underNet" else "default"})"
                } catch (e: Exception) {
                    val ms = (System.nanoTime() - t0) / 1_000_000L
                    "PROBE_OS_DNS[$h] FAIL ${ms}ms -> ${e.javaClass.simpleName}: ${e.message}"
                }
            })
        }

        for (h in listOf("yandex.ru", "gosuslugi.ru", "google.com")) {
            val idx = ord++
            tasks.add(idx to { probeLocalUdpDns("127.0.0.1", activeLocalDnsPort, h) })
        }

        val directTcpTargets = buildList {
            add("yandex.ru" to 443)
            add("gosuslugi.ru" to 443)
            add("vk.com" to 443)
            add("77.88.8.8" to 53)
            add("1.1.1.1" to 443)
            if (activeNode != null) add(activeNode.host to activeNode.port)
        }
        for ((h, p) in directTcpTargets) {
            val idx = ord++
            tasks.add(idx to {
                val t0 = System.nanoTime()
                try {
                    val s = if (underNet != null) underNet.socketFactory.createSocket() else Socket()
                    s.use { sock ->
                        sock.connect(InetSocketAddress(h, p), 2200)
                    }
                    val ms = (System.nanoTime() - t0) / 1_000_000L
                    "PROBE_DIRECT_TCP[$h:$p] OK ${ms}ms"
                } catch (e: Exception) {
                    val ms = (System.nanoTime() - t0) / 1_000_000L
                    "PROBE_DIRECT_TCP[$h:$p] FAIL ${ms}ms -> ${e.javaClass.simpleName}: ${e.message}"
                }
            })
        }

        for ((label, port) in listOf(
            "SmartDNS_TCP:$activeLocalDnsPort" to activeLocalDnsPort,
            "DPIOff_SOCKS5:1080" to DpiProtocol.VPN_PROXY_PORT,
            "TgRelay:1083" to TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT,
            "Xray_SOCKS5:1095" to VlessCatalog.LOCAL_VLESS_SOCKS_PORT,
            "Mirage_SOCKS5:1097" to ru.muratoptimizer.smartdns.mirage.MirageClient.LOCAL_MIRAGE_SOCKS_PORT,
            "PlusTgWs:1443" to 1443
        )) {
            val idx = ord++
            tasks.add(idx to {
                val t0 = System.nanoTime()
                try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress("127.0.0.1", port), 600)
                    }
                    val ms = (System.nanoTime() - t0) / 1_000_000L
                    "PROBE_LOCAL_PORT[$label] OPEN ${ms}ms"
                } catch (e: Exception) {
                    "PROBE_LOCAL_PORT[$label] CLOSED (${e.javaClass.simpleName})"
                }
            })
        }

        val mirageActive = settings.mirageEnabled && !settings.vlessEnabled
        if (mirageActive) {
            for (dnsHost in listOf("yandex.ru", "google.com")) {
                val idx = ord++
                tasks.add(idx to {
                    probeSocks5UdpDns(
                        ru.muratoptimizer.smartdns.mirage.MirageClient.LOCAL_MIRAGE_SOCKS_PORT,
                        "10.215.0.2",
                        53,
                        dnsHost
                    ).replace("PROBE_XRAY_UDP_DNS", "PROBE_MIRAGE_UDP_DNS")
                })
            }
        } else {
            for (dnsHost in listOf("yandex.ru", "google.com")) {
                val idx = ord++
                tasks.add(idx to {
                    val res = probeSocks5UdpDns(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, "10.215.0.2", 53, dnsHost)
                    val note = if (!vSnap.running || activeNode?.isRealVerified() != true) {
                        " [proxy_unverified=${activeNode?.realPingMs ?: -1}ms]"
                    } else ""
                    "$res$note"
                })
            }
            // Независимая диагностика прямого DoH (развязана с proxy-0)
            for ((dohLabel, dohIp, dohHost, dohPath) in listOf(
                arrayOf("dns.yandex.ru", "77.88.8.8", "common.dot.dns.yandex.net", "/dns-query"),
                arrayOf("1.1.1.1", "1.1.1.1", "cloudflare-dns.com", "/dns-query")
            )) {
                val idx = ord++
                tasks.add(idx to { probeDirectDohTcp(underNet, dohLabel, dohIp, dohHost, dohPath) })
            }
            for ((host, path, note) in listOf(
                Triple("yandex.ru", "/", "expect_direct"),
                Triple("www.gosuslugi.ru", "/", "expect_direct"),
                Triple("cloudflare.com", "/cdn-cgi/trace", "expect_proxy"),
                Triple("www.gstatic.com", "/generate_204", "expect_proxy"),
                Triple("cp.cloudflare.com", "/generate_204", "expect_proxy"),
                Triple("gemini.google.com", "/app", "expect_proxy")
            )) {
                val idx = ord++
                tasks.add(idx to {
                    probeSocks5Https(VlessCatalog.LOCAL_VLESS_SOCKS_PORT, host, path, note)
                })
            }
        }

        val ex = Executors.newFixedThreadPool(10)
        try {
            val callables = tasks.map { (idx, fn) ->
                Callable {
                    val line = try { fn() } catch (e: Exception) { "PROBE_ERR[$idx]: ${e.javaClass.simpleName}:${e.message}" }
                    results.add(idx to line)
                }
            }
            ex.invokeAll(callables, 6, TimeUnit.SECONDS)
        } finally {
            ex.shutdownNow()
        }
        return results.sortedBy { it.first }.map { it.second }
    }

    private fun probeDirectDohTcp(
        underNet: android.net.Network?,
        label: String,
        ip: String,
        sniHost: String,
        path: String
    ): String {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            val sock: Socket = if (underNet != null) underNet.socketFactory.createSocket() else Socket()
            raw = sock
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(ip, 443), 2200)
            sock.soTimeout = 2600
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            val sslSock = sf.createSocket(sock, sniHost, 443, true) as SSLSocket
            ssl = sslSock
            sslSock.soTimeout = 2600
            sslSock.startHandshake()
            val req = "GET $path?name=yandex.ru&type=A HTTP/1.1\r\n" +
                "Host: $sniHost\r\n" +
                "Accept: application/dns-json\r\n" +
                "Connection: close\r\n\r\n"
            sslSock.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            sslSock.outputStream.flush()
            val buf = ByteArray(1024)
            val n = sslSock.inputStream.read(buf)
            val ms = (System.nanoTime() - t0) / 1_000_000L
            if (n <= 0) return "PROBE_DOH_DIRECT[$label] EOF ${ms}ms"
            val firstLine = String(buf, 0, n, Charsets.UTF_8).substringBefore("\r\n")
            "PROBE_DOH_DIRECT[$label] OK ${ms}ms -> $firstLine"
        } catch (e: Exception) {
            val ms = (System.nanoTime() - t0) / 1_000_000L
            "PROBE_DOH_DIRECT[$label] FAIL ${ms}ms -> ${e.javaClass.simpleName}: ${e.message}"
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun probeLocalUdpDns(host: String, port: Int, qName: String): String {
        val t0 = System.nanoTime()
        return try {
            val q = DnsCodec.buildQueryPacket(qName, DnsCodec.TYPE_A)
            DatagramSocket().use { ds ->
                ds.soTimeout = 2200
                ds.send(DatagramPacket(q, q.size, InetAddress.getByName(host), port))
                val rx = ByteArray(1024)
                val rp = DatagramPacket(rx, rx.size)
                ds.receive(rp)
                val resp = rx.copyOf(rp.length)
                val ips = DnsCodec.parseAnswerIpv4s(resp)
                val rcode = if (resp.size >= 4) (resp[3].toInt() and 0x0F) else -1
                val ms = (System.nanoTime() - t0) / 1_000_000L
                "PROBE_${port}_DNS[$qName] OK ${ms}ms rcode=$rcode bytes=${rp.length} ips=[${ips.joinToString(",")}]"
            }
        } catch (e: Exception) {
            val ms = (System.nanoTime() - t0) / 1_000_000L
            "PROBE_${port}_DNS[$qName] FAIL ${ms}ms -> ${e.javaClass.simpleName}: ${e.message}"
        }
    }

    private fun probeSocks5UdpDns(socksPort: Int, dnsIp: String, dnsPort: Int, qName: String): String {
        val t0 = System.nanoTime()
        var ctrl: Socket? = null
        var udp: DatagramSocket? = null
        return try {
            ctrl = Socket()
            ctrl.tcpNoDelay = true
            ctrl.connect(InetSocketAddress("127.0.0.1", socksPort), 1200)
            ctrl.soTimeout = 2500
            val out = ctrl.getOutputStream()
            val inp = DataInputStream(ctrl.getInputStream())

            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            val v0 = inp.readUnsignedByte()
            val m0 = inp.readUnsignedByte()
            if (v0 != 5 || m0 != 0) return "PROBE_XRAY_UDP_DNS[$qName] FAIL_GREET v=$v0 m=$m0"

            out.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
            out.flush()
            val rv = inp.readUnsignedByte()
            val rep = inp.readUnsignedByte()
            inp.readUnsignedByte()
            val atyp = inp.readUnsignedByte()
            if (rv != 5 || rep != 0) return "PROBE_XRAY_UDP_DNS[$qName] FAIL_UDP_ASSOC rv=$rv rep=$rep"

            val bndIp = when (atyp) {
                1 -> {
                    val b = ByteArray(4); inp.readFully(b)
                    InetAddress.getByAddress(b).hostAddress ?: "127.0.0.1"
                }
                4 -> {
                    val b = ByteArray(16); inp.readFully(b)
                    InetAddress.getByAddress(b).hostAddress ?: "127.0.0.1"
                }
                3 -> {
                    val l = inp.readUnsignedByte()
                    val b = ByteArray(l); inp.readFully(b)
                    String(b, Charsets.US_ASCII)
                }
                else -> "127.0.0.1"
            }
            val bndPort = inp.readUnsignedShort()
            val relayHost = if (bndIp == "0.0.0.0" || bndIp == "::") "127.0.0.1" else bndIp

            val dnsQuery = DnsCodec.buildQueryPacket(qName, DnsCodec.TYPE_A)
            val dstIpBytes = InetAddress.getByName(dnsIp).address
            val pkt = ByteArrayOutputStream(10 + dnsQuery.size)
            pkt.write(0); pkt.write(0); pkt.write(0); pkt.write(1)
            pkt.write(dstIpBytes)
            pkt.write((dnsPort shr 8) and 0xFF); pkt.write(dnsPort and 0xFF)
            pkt.write(dnsQuery)
            val payload = pkt.toByteArray()

            udp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
            udp.soTimeout = 2800
            udp.send(DatagramPacket(payload, payload.size, InetAddress.getByName(relayHost), bndPort))
            val rx = ByteArray(1500)
            val rp = DatagramPacket(rx, rx.size)
            udp.receive(rp)
            val rLen = rp.length
            val ms = (System.nanoTime() - t0) / 1_000_000L
            if (rLen < 12) return "PROBE_XRAY_UDP_DNS[$qName] SHORT_REPLY len=$rLen ${ms}ms"

            val rAtyp = rx[3].toInt() and 0xFF
            val hdrLen = when (rAtyp) {
                1 -> 10
                4 -> 22
                3 -> 7 + (rx[4].toInt() and 0xFF)
                else -> 10
            }
            if (rLen <= hdrLen + 12) return "PROBE_XRAY_UDP_DNS[$qName] BAD_HDR len=$rLen hdr=$hdrLen ${ms}ms"
            val dnsResp = rx.copyOfRange(hdrLen, rLen)
            val ips = DnsCodec.parseAnswerIpv4s(dnsResp)
            val rcode = dnsResp[3].toInt() and 0x0F
            "PROBE_XRAY_UDP_DNS[$qName] OK ${ms}ms bnd=$relayHost:$bndPort rcode=$rcode ips=[${ips.joinToString(",")}]"
        } catch (e: Exception) {
            val ms = (System.nanoTime() - t0) / 1_000_000L
            "PROBE_XRAY_UDP_DNS[$qName] FAIL ${ms}ms -> ${e.javaClass.simpleName}: ${e.message}"
        } finally {
            try { udp?.close() } catch (_: Exception) {}
            try { ctrl?.close() } catch (_: Exception) {}
        }
    }

    private fun probeSocks5Https(socksPort: Int, targetHost: String, path: String, note: String): String {
        val t0 = System.nanoTime()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            raw = Socket()
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", socksPort), 1200)
            raw.soTimeout = 3200
            val out = raw.getOutputStream()
            val inp = DataInputStream(raw.getInputStream())

            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            if (inp.readUnsignedByte() != 5 || inp.readUnsignedByte() != 0) {
                return "PROBE_XRAY_HTTPS[$targetHost|$note] FAIL_SOCKS_GREET"
            }

            val hb = targetHost.toByteArray(Charsets.US_ASCII)
            val req = ByteArray(4 + 1 + hb.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = hb.size.toByte()
            System.arraycopy(hb, 0, req, 5, hb.size)
            req[5 + hb.size] = 0x01; req[6 + hb.size] = 0xBB.toByte()
            out.write(req)
            out.flush()

            val rv = inp.readUnsignedByte()
            val rep = inp.readUnsignedByte()
            inp.readUnsignedByte()
            if (rv != 5 || rep != 0) {
                val ms = (System.nanoTime() - t0) / 1_000_000L
                return "PROBE_XRAY_HTTPS[$targetHost|$note] FAIL_CONNECT ${ms}ms socksRep=$rep"
            }
            when (inp.readUnsignedByte()) {
                1 -> inp.readFully(ByteArray(6))
                4 -> inp.readFully(ByteArray(18))
                3 -> {
                    val l = inp.readUnsignedByte()
                    inp.readFully(ByteArray(l + 2))
                }
            }

            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(raw, targetHost, 443, true) as SSLSocket
            ssl.soTimeout = 3200
            ssl.startHandshake()

            val httpReq = "GET $path HTTP/1.1\r\nHost: $targetHost\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
            ssl.outputStream.write(httpReq.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val buf = ByteArray(512)
            val n = ssl.inputStream.read(buf)
            val ms = (System.nanoTime() - t0) / 1_000_000L
            if (n <= 0) return "PROBE_XRAY_HTTPS[$targetHost|$note] EOF ${ms}ms"
            val firstLine = String(buf, 0, n, Charsets.UTF_8).substringBefore("\r\n").take(90)
            "PROBE_XRAY_HTTPS[$targetHost|$note] OK ${ms}ms -> $firstLine"
        } catch (e: Exception) {
            val ms = (System.nanoTime() - t0) / 1_000_000L
            "PROBE_XRAY_HTTPS[$targetHost|$note] FAIL ${ms}ms -> ${e.javaClass.simpleName}: ${e.message}"
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun isLogcatLineAfterCutoff(ln: String, cutoffMs: Long): Boolean {
        if (cutoffMs <= 0L) return true
        if (ln.length < 18 || ln[2] != '-' || ln[5] != ' ' || ln[8] != ':') return true
        return try {
            val year = SimpleDateFormat("yyyy", Locale.US).format(Date(cutoffMs))
            val dt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).parse("$year-${ln.substring(0, 18)}")
            dt == null || dt.time >= cutoffMs
        } catch (_: Exception) {
            true
        }
    }

    private fun collectAndroidLogcatTail(): List<String> {
        val out = mutableListOf<String>()
        val cutoffMs = logcatClearedAtMs.get()
        var proc: Process? = null
        try {
            val pb = ProcessBuilder("logcat", "-d", "-v", "time", "-t", "350").redirectErrorStream(true)
            proc = pb.start()
            val pRef = proc
            val linesBuf = Collections.synchronizedList(mutableListOf<String>())
            val reader = Thread({
                try {
                    pRef.inputStream.bufferedReader().useLines { seq ->
                        for (ln in seq) {
                            if (!isLogcatLineAfterCutoff(ln, cutoffMs)) continue
                            if (ln.contains("PorivNet", true) || ln.contains("SmartDNS", true) ||
                                ln.contains("XRAY", true) ||
                                ln.contains("VLESS", true) ||
                                ln.contains("HevTunnel", true) ||
                                ln.contains("DpiNative", true) ||
                                ln.contains("TProxy", true) ||
                                ln.contains("DPIOff", true) || ln.contains("ByeDPI", true) ||
                                ln.contains("Vpn", true) ||
                                ln.contains("AndroidRuntime", true) ||
                                ln.contains("muratoptimizer", true) ||
                                ln.contains("tgwsproxy", true)
                            ) {
                                linesBuf.add(ln)
                            }
                        }
                    }
                } catch (_: Exception) {
                }
            }, "LogcatReader").apply { isDaemon = true; start() }
            reader.join(2500L)
            if (proc.isAlive) try { proc.destroy() } catch (_: Exception) {}
            out.addAll(linesBuf.takeLast(220))
        } catch (e: Exception) {
            out.add("logcat_err=${e.javaClass.simpleName}:${e.message}")
        } finally {
            try { proc?.destroy() } catch (_: Exception) {}
        }
        return out
    }

    private fun buildHeader(context: Context, settings: SettingsSnapshot, reportTitle: String): String {
        val nowStr = fullTimeFmt.get()?.format(Date()) ?: ""
        val uiModeMgr = context.getSystemService(UiModeManager::class.java)
        val isTv = uiModeMgr?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
        val pm = context.getSystemService(PowerManager::class.java)
        val ignoreBatOpt = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            pm?.isIgnoringBatteryOptimizations(context.packageName) ?: false
        } else true
        val snap = VpnStateBus.snapshot()
        val pins = AppSettings.loadRankedRoutes(context)
        val activeStrat = settings.activeStrategyOrNull()

        val sb = StringBuilder()
        sb.append("========================================================================\n")
        sb.append("  $reportTitle\n")
        sb.append("========================================================================\n")
        sb.append("[META]\n")
        sb.append("time=$nowStr | app=v${BuildConfig.VERSION_NAME}(code=${BuildConfig.VERSION_CODE}) | pkg=${context.packageName}\n")
        sb.append("device=${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE}/${Build.HARDWARE}) | android=${Build.VERSION.RELEASE}(API=${Build.VERSION.SDK_INT}) | TV=$isTv | batOptIgnored=$ignoreBatOpt\n")
        sb.append("vpn_running=${snap.running} | banner='${snap.activeModeBanner}' | lastError='${snap.lastError}'\n")
        sb.append("dns_stats: smart=${snap.smartDnsHits} direct=${snap.directHits} cache=${snap.cacheHits} err=${snap.errors} avgMs=${snap.avgDnsMs} qpm=${snap.queriesPerMin}\n")

        sb.append("\n[SETTINGS_RAW]\n")
        sb.append("profile=${settings.activeProfileId} | engines=${settings.activeEngineSummary()} (dns=${settings.dnsEnabled} dpi=${settings.dpiEnabled} vless=${settings.vlessEnabled})\n")
        sb.append("vless_cfg: enabled=${settings.vlessEnabled} opCode=${settings.vlessOperatorCode} autoNetSwitch=${settings.vlessAutoNetworkSwitch} autoFailover=${settings.vlessAutoFailover} bypassRu=${settings.vlessBypassRuDirect} excludeRu=${settings.vlessExcludeRuNodes} preferReality=${settings.vlessPreferMobileReality} wifiHourly=${settings.vlessWifiHourlySync} activeNodeId='${settings.vlessActiveNodeId.take(60)}'\n")
        sb.append("vless_manual_override='${AppSettings.getVlessManualOverrideTransport(context)}' | lastSyncMs=${AppSettings.getVlessLastSyncMs(context)}\n")
        sb.append("dns_strat=${activeStrat?.let { "${it.name}[${it.transport.label}->${it.endpoint}](${settings.activeStrategyPingMs}ms)" } ?: "auto"} | mode=${settings.mode} excludeGemini=${settings.excludeGeminiInAllMode} directDns=${settings.directUpstreamDns} blockIpv6Quic=${settings.blockIpv6OnSmartDns}\n")
        sb.append("dpi_cmd='${settings.dpiCommand}' sni=${settings.dpiSni} ping=${settings.dpiActivePingMs}ms\n")
        sb.append("whitelist: enabled=${settings.useAppWhitelist} count=${settings.whitelistedApps.size} apps=${settings.whitelistedApps.take(15).joinToString(",")}\n")
        sb.append("plus_cfg: malwDot=${settings.plusAiMalwDotEnabled}('${settings.plusCustomAiDotEndpoint}') ruBypass=${settings.plusBypassRuApps} tgWs=${settings.plusTgWsEnabled}(run=${TgWsPlusManager.isRunning()} port=${TgWsPlusManager.state.port}) blobs=${settings.plusBlobsEnabled} hostAutolearn=${settings.plusHostAutolearnEnabled}(entries=${PlusBlobAndFlowsealManager.countHostCacheEntries(context)})\n")
        sb.append("mirage_cfg: enabled=${settings.mirageEnabled} bypassRu=${settings.mirageBypassRu} blockTrackers=${settings.mirageBlockTrackers} isolatedTest=${settings.mirageIsolatedTestMode} tokenSet=${settings.mirageDiskToken.isNotBlank()} disks=${setOf(settings.mirageDiskToken, settings.mirageDiskUp2Token, settings.mirageDiskRxToken, settings.mirageDiskDlToken).count { it.isNotBlank() }} state='${ru.muratoptimizer.smartdns.mirage.MirageStateBus.snapshot.statusText}'\n")
        sb.append("tg_cfg: mode=${settings.tgProxyMode} mediaGuard=${settings.tgMediaGuardEnabled} tgSnap='${TelegramStateBus.snapshot().statusText}'\n")

        sb.append("\n[SIM_AND_CARRIER]\n")
        for (ln in collectSimAndCarrierLines(context)) sb.append("  $ln\n")

        sb.append("\n[NETWORK_INTERFACES_AND_DNS]\n")
        for (ln in collectNetworkLines(context)) sb.append("  $ln\n")

        sb.append("\n[NATIVE_BINARIES_AND_XRAY_VER]\n")
        for (ln in collectNativeLibLines(context)) sb.append("  $ln\n")

        sb.append("\n[PINS:${pins.size}]\n")
        for ((host, rh) in pins.entries.take(25)) {
            val ipsStr = rh.ips.joinToString(",") { "${it.ip}(${it.rttMs}ms/${it.provider})" }
            sb.append("  $host -> $ipsStr\n")
        }
        return sb.toString()
    }

    private fun appendVlessDeepSection(sb: StringBuilder, context: Context, settings: SettingsSnapshot) {
        val vs = VlessStateBus.snapshot
        val pool = AppSettings.loadVlessPool(context)
        val cacheCount = AppSettings.getVlessDownloadedCacheCount(context)
        val sources = AppSettings.loadVlessSources(context)
        val effOp = MobileOperatorProfile.resolveEffective(context, settings.vlessOperatorCode)
        val scoringOp = MobileOperatorProfile.resolveScoringProfile(context, settings.vlessOperatorCode)
        val opSources = VlessCatalog.sourcesForOperator(sources, effOp)
        val verifiedCnt = pool.count { it.isRealVerified() }
        val ghostsCnt = pool.size - verifiedCnt

        sb.append("\n========================================================================\n")
        sb.append("  [VLESS_XRAY_DEEP_STATE]\n")
        sb.append("========================================================================\n")
        sb.append("running=${vs.running} | xrayBinPresent=${vs.xrayBinaryPresent} | activeIdx=${vs.activeIndex} | reserve=${vs.reserveCount} | lastPingMs=${vs.lastPingMs} | failovers=${vs.failovers}\n")
        sb.append("statusText='${vs.statusText}'\n")
        sb.append("lastStartError='${VlessXrayEngine.lastStartErrorDetail}' | lastXrayExitCode=${VlessXrayEngine.lastXrayExitCode}\n")
        sb.append("poolSize=${pool.size}(verified=$verifiedCnt, ghosts=$ghostsCnt) | offlineCacheSize=$cacheCount | cidrCache=${WhitelistCidrCache.getCidrCount()} | sniCache=${WhitelistCidrCache.getSniCount()}\n")
        sb.append("selectedOp=${settings.vlessOperatorCode} | effectiveOp=${effOp.code}(${effOp.title}) | scoringOp=${scoringOp.code}(${scoringOp.title}) | sourcesTotal=${sources.size} enabled=${sources.count { it.enabled }} matchedOp=${opSources.size}\n")

        val act = vs.activeNode ?: pool.firstOrNull { it.id == settings.vlessActiveNodeId }
        if (act != null) {
            sb.append("activeNode: name='${act.name}' host=${act.host}:${act.port} proto=${act.protocol} net=${act.network} sec=${act.security} flow='${act.flow}' sni='${act.sni}' fp='${act.fingerprint}' path='${act.path}' mode='${act.mode}' alpn='${act.alpn}' tier=${act.tier.name} tcp=${act.tcpPingMs}ms real=${act.realPingMs}ms cov=${act.passedTargets}/${act.totalTargets} score=${act.score} det='${act.targetDetails}'\n")
        } else {
            sb.append("activeNode: NULL\n")
        }

        sb.append("\n--- TOP 30 RESERVE NODES ---\n")
        for (i in 0 until minOf(30, pool.size)) {
            val n = pool[i]
            val mark = if (act != null && n.id == act.id) "*" else " "
            sb.append(
                "$mark#${i + 1} | ok=${n.ok} sc=${n.score} tcp=${n.tcpPingMs} real=${n.realPingMs} cov=${n.passedTargets}/${n.totalTargets} | " +
                    "${n.protocol}/${n.network}/${n.security} flow=${n.flow} | ${n.host}:${n.port} sni=${n.sni} fp=${n.fingerprint} | ${n.name.take(28)} | ${n.targetDetails}\n"
            )
        }

        sb.append("\n--- ACTIVE XRAY CONFIG JSON (xray_active.json) ---\n")
        val cfgRaw = VlessXrayEngine.lastGeneratedConfigJson.ifBlank {
            try {
                val f = File(context.cacheDir, "xray_active.json")
                if (f.isFile) f.readText() else "(no xray_active.json on disk)"
            } catch (e: Exception) {
                "(read err: ${e.message})"
            }
        }
        sb.append(maskSecretInJson(cfgRaw)).append('\n')

        val xrayLogs = VlessXrayEngine.recentXrayLogs()
        sb.append("\n--- XRAY PROCESS STDOUT/STDERR RING (${xrayLogs.size} lines) ---\n")
        if (xrayLogs.isEmpty()) {
            sb.append("(Xray process has not produced any stdout/stderr lines in this session)\n")
        } else {
            for (ln in xrayLogs) sb.append(ln).append('\n')
        }
    }

    private fun appendScanReportSection(sb: StringBuilder, title: String, report: FullStrategyScanReport?, cachedFallback: List<StrategyEvalResult>) {
        val list = report?.results ?: cachedFallback
        sb.append("\n========================================================================\n")
        sb.append("  $title (${list.size})\n")
        sb.append("========================================================================\n")
        if (list.isEmpty()) {
            sb.append("(empty)\n")
            return
        }
        val working = list.filter { it.passedCount > 0 }
        sb.append("working=${working.size}/${list.size}\n")
        for ((idx, ev) in list.take(20).withIndex()) {
            val pingS = if (ev.passedCount > 0 && ev.avgPingMs < 9000) "${ev.avgPingMs}ms" else "-"
            sb.append(
                String.format(
                    Locale.US, "%2d | %2d/%-2d | %-6s | sub=%2d | %-8s | %-32s | %s\n",
                    idx + 1, ev.passedCount, ev.totalCount, pingS, ev.substitutedCount,
                    ev.strategy.transport.label, ev.strategy.name.take(32), ev.strategy.endpoint
                )
            )
        }
    }

    private fun appendDpiScanSection(sb: StringBuilder, report: DpiScanReport?, cachedFallback: List<DpiStrategyResult>) {
        val list = report?.results ?: cachedFallback
        sb.append("\n========================================================================\n")
        sb.append("  DPIOFF SCAN (${list.size})\n")
        sb.append("========================================================================\n")
        if (list.isEmpty()) {
            sb.append("(empty)\n")
            return
        }
        for ((idx, ev) in list.take(15).withIndex()) {
            val pingS = if (ev.passedCount > 0 && ev.avgPingMs < 9000) "${ev.avgPingMs}ms" else "-"
            sb.append(String.format(Locale.US, "%2d | %2d/%-2d | %-6s | %s\n", idx + 1, ev.passedCount, ev.totalCount, pingS, ev.command))
        }
    }

    private fun appendDomainSummary(sb: StringBuilder, entries: List<DnsLogItem>) {
        sb.append("\n--- DNS DOMAIN SUMMARY (total=${entries.size}) ---\n")
        if (entries.isEmpty()) {
            sb.append("(no DNS queries recorded)\n")
            return
        }
        val grouped = LinkedHashMap<String, MutableList<DnsLogItem>>()
        for (e in entries) {
            grouped.computeIfAbsent("${e.host} | ${e.route}") { mutableListOf() }.add(e)
        }
        for ((key, list) in grouped.entries.sortedByDescending { it.value.size }.take(120)) {
            val okCnt = list.count { it.ok }
            val errCnt = list.size - okCnt
            val ips = list.map { it.ip }.distinct().take(3).joinToString(",")
            val types = list.map { it.qType }.distinct().joinToString("/")
            sb.append(String.format(Locale.US, "  %4dx  %-48s [%s] ok=%d err=%d ip=%s\n", list.size, key, types, okCnt, errCnt, ips))
        }
    }

    fun buildJournalTxt(context: Context, settings: SettingsSnapshot): String {
        val entries = VpnStateBus.allJournalEntriesChronological()
        val sb = StringBuilder(maxOf(4096, entries.size * 96))
        sb.append(buildHeader(context, settings, "ПОЛНЫЙ DNS-ЖУРНАЛ PorivNet"))
        appendDomainSummary(sb, entries)
        sb.append("\n--- ХРОНОЛОГИЯ DNS-ЗАПРОСОВ (${entries.size}) ---\n")
        if (entries.isEmpty()) {
            sb.append("(записей нет)\n")
        } else {
            for (e in entries) {
                val mark = if (e.ok) "OK " else "ERR"
                val cacheTag = if (e.fromCache) " [CACHE]" else ""
                sb.append("${e.ts} | $mark | ${e.host} [${e.qType}] -> ${e.route} | ip=${e.ip} | ${e.ms}ms$cacheTag\n")
            }
        }
        return sb.toString()
    }

    fun buildDiagLogTxt(context: Context, settings: SettingsSnapshot): String {
        val logLines = allLines()
        val entries = VpnStateBus.allJournalEntriesChronological()
        val sb = StringBuilder(maxOf(32768, logLines.size * 110 + entries.size * 80))

        sb.append(buildHeader(context, settings, "DEEP AI DIAGNOSTIC DUMP — PorivNet v${BuildConfig.VERSION_NAME}"))

        sb.append("\n========================================================================\n")
        sb.append("  [LIVE_NETWORK_AND_TUNNEL_PROBES]\n")
        sb.append("========================================================================\n")
        val liveProbes = runLiveDiagnosticProbes(context, settings)
        for (ln in liveProbes) sb.append("  $ln\n")

        appendVlessDeepSection(sb, context, settings)

        sb.append("\n========================================================================\n")
        sb.append("  [APP_EVENT_LOG_RING (${logLines.size} lines)]\n")
        sb.append("========================================================================\n")
        if (logLines.isEmpty()) sb.append("(empty)\n") else for (ln in logLines) sb.append(ln).append('\n')

        val lcLines = collectAndroidLogcatTail()
        sb.append("\n========================================================================\n")
        sb.append("  [ANDROID_LOGCAT_FILTERED (${lcLines.size} lines)]\n")
        sb.append("========================================================================\n")
        if (lcLines.isEmpty()) sb.append("(empty)\n") else for (ln in lcLines) sb.append(ln).append('\n')

        appendDomainSummary(sb, entries)
        sb.append("\n--- LAST 250 DNS JOURNAL ENTRIES ---\n")
        val tailEntries = entries.takeLast(250)
        if (tailEntries.isEmpty()) {
            sb.append("(empty)\n")
        } else {
            for (e in tailEntries) {
                val mark = if (e.ok) "OK " else "ERR"
                val cacheTag = if (e.fromCache) " [CACHE]" else ""
                sb.append("${e.ts} | $mark | ${e.host} [${e.qType}] -> ${e.route} | ip=${e.ip} | ${e.ms}ms$cacheTag\n")
            }
        }

        appendScanReportSection(sb, "AI_DNS_SCAN", lastAiScanReport, AppSettings.loadScanResults(context, StrategyScope.AI))
        appendScanReportSection(sb, "WEB_DNS_SCAN", lastWebScanReport, AppSettings.loadScanResults(context, StrategyScope.WEB))
        appendDpiScanSection(sb, lastDpiScanReport, AppSettings.loadDpiScanResults(context))

        return sb.toString()
    }
}
