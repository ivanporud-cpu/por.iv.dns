package ru.muratoptimizer.smartdns.dpi

import android.content.Context
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import ru.muratoptimizer.smartdns.DiagLogger
import ru.muratoptimizer.smartdns.DnsCodec
import ru.muratoptimizer.smartdns.StrategySortMode
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

object DpiStrategyTester {

    private val cleanDnsCache = ConcurrentHashMap<String, List<InetAddress>>()
    private val dnsMediaType = "application/dns-message".toMediaType()

    private val dohBootstrapClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(2500, TimeUnit.MILLISECONDS)
        .readTimeout(2500, TimeUnit.MILLISECONDS)
        .writeTimeout(2500, TimeUnit.MILLISECONDS)
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                return when (hostname.lowercase()) {
                    "cloudflare-dns.com" -> listOf(InetAddress.getByName("1.1.1.1"), InetAddress.getByName("1.0.0.1"))
                    "dns.google" -> listOf(InetAddress.getByName("8.8.8.8"), InetAddress.getByName("8.8.4.4"))
                    else -> Dns.SYSTEM.lookup(hostname)
                }
            }
        })
        .build()

    /**
     * Чистый DNS для DPI-теста: сначала DoH (Cloudflare / Google) в обход перехвата UDP:53 провайдером,
     * затем резервный UDP:53, чтобы youtube.com / googlevideo.com / telegram.org получали реальные IP.
     */
    private val cleanTestDns = object : Dns {
        private val dohUrls = listOf(
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query"
        )
        private val upstreams = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")

        override fun lookup(hostname: String): List<InetAddress> {
            val key = hostname.trim().lowercase()
            cleanDnsCache[key]?.let { if (it.isNotEmpty()) return it }

            val qWire = DnsCodec.buildQueryPacket(key, DnsCodec.TYPE_A)
            for (url in dohUrls) {
                val ips = queryDohIpv4(url, qWire)
                val addrs = toValidAddresses(ips)
                if (addrs.isNotEmpty()) {
                    cleanDnsCache[key] = addrs
                    return addrs
                }
            }
            for (dnsIp in upstreams) {
                val ips = queryUdpIpv4(dnsIp, qWire)
                val addrs = toValidAddresses(ips)
                if (addrs.isNotEmpty()) {
                    cleanDnsCache[key] = addrs
                    return addrs
                }
            }
            return Dns.SYSTEM.lookup(hostname)
        }

        private fun toValidAddresses(ips: List<String>): List<InetAddress> {
            return ips
                .filter { !it.startsWith("0.") && !it.startsWith("127.") && !it.startsWith("10.") }
                .mapNotNull { ip -> try { InetAddress.getByName(ip) } catch (_: Exception) { null } }
        }

        private fun queryDohIpv4(url: String, queryWire: ByteArray): List<String> {
            return try {
                val req = Request.Builder()
                    .url(url)
                    .header("Accept", "application/dns-message")
                    .post(queryWire.toRequestBody(dnsMediaType))
                    .build()
                dohBootstrapClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return emptyList()
                    val body = resp.body?.bytes() ?: return emptyList()
                    DnsCodec.parseAnswerIpv4s(body)
                }
            } catch (_: Exception) {
                emptyList()
            }
        }

        private fun queryUdpIpv4(serverIp: String, queryWire: ByteArray): List<String> {
            return try {
                DatagramSocket().use { sock ->
                    sock.soTimeout = 1500
                    val addr = InetAddress.getByName(serverIp)
                    sock.send(DatagramPacket(queryWire, queryWire.size, addr, 53))
                    val buf = ByteArray(1024)
                    val resp = DatagramPacket(buf, buf.size)
                    sock.receive(resp)
                    DnsCodec.parseAnswerIpv4s(buf.copyOf(resp.length))
                }
            } catch (_: Exception) {
                emptyList()
            }
        }
    }

    fun runAllStrategiesScan(
        context: Context,
        packId: String,
        sni: String,
        cancelFlag: AtomicBoolean,
        onProgress: (done: Int, total: Int, statusText: String, partialResults: List<DpiStrategyResult>) -> Unit
    ): DpiScanReport {
        val tAll = System.nanoTime()
        val pack = DpiCatalog.SITE_PACKS.firstOrNull { it.id == packId } ?: DpiCatalog.SITE_PACKS.first()
        val strategies = DpiCatalog.loadAllStrategies(context, sni)
        val sites = DpiCatalog.loadSitesForPack(context, pack.id)
        val results = mutableListOf<DpiStrategyResult>()

        DiagLogger.i(
            "DPI_SCAN",
            "=== Старт подбора DPI: стратегий=${strategies.size}, набор=${pack.title} (${sites.size} сайтов), SNI=$sni ==="
        )

        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress(DpiProtocol.TEST_PROXY_HOST, DpiProtocol.TEST_PROXY_PORT))
        val client = OkHttpClient.Builder()
            .proxy(proxy)
            .dns(cleanTestDns)
            .connectTimeout(3200, TimeUnit.MILLISECONDS)
            .readTimeout(3200, TimeUnit.MILLISECONDS)
            .writeTimeout(3200, TimeUnit.MILLISECONDS)
            .callTimeout(4500, TimeUnit.MILLISECONDS)
            .followRedirects(true)
            .connectionPool(ConnectionPool(0, 1, TimeUnit.MILLISECONDS))
            .build()

        val sitePool = Executors.newFixedThreadPool(minOf(10, maxOf(2, sites.size)))

        try {
            for ((idx, cmd) in strategies.withIndex()) {
                if (cancelFlag.get()) break

                onProgress(
                    idx,
                    strategies.size,
                    "DPI ${idx + 1}/${strategies.size}: запуск DPIOff…",
                    sortDpiResults(results, StrategySortMode.BY_COVERAGE)
                )

                val argv = DpiCatalog.buildByeDpiArgv(
                    command = cmd,
                    host = DpiProtocol.TEST_PROXY_HOST,
                    port = DpiProtocol.TEST_PROXY_PORT,
                    sni = sni,
                    context = context
                )

                val nativeClient = DpiNativeClient(
                    context = context,
                    serviceClass = DpiTestProxyService::class.java,
                    processSuffix = ":native_test"
                )

                val (startedOk, startErr) = nativeClient.startBlocking(
                    args = argv,
                    host = DpiProtocol.TEST_PROXY_HOST,
                    port = DpiProtocol.TEST_PROXY_PORT,
                    dnsRedirectPort = 0,
                    tunFd = null,
                    timeoutMs = 5500L
                )

                val siteResults: List<DpiSiteResult> = if (!startedOk) {
                    DiagLogger.w("DPI_SCAN", "  #${idx + 1} не запустилась: $startErr | $cmd")
                    sites.map { host ->
                        DpiSiteResult(host, false, 0, 0, "запуск: ${startErr.take(40)}")
                    }
                } else {
                    try {
                        try { Thread.sleep(120) } catch (_: InterruptedException) {}

                        val tasks = sites.map { site ->
                            Callable {
                                if (cancelFlag.get()) {
                                    DpiSiteResult(site, false, 0, 0, "отменено")
                                } else {
                                    probeSiteViaSocks5(client, site)
                                }
                            }
                        }
                        val futures = sitePool.invokeAll(tasks, 12_000L, TimeUnit.MILLISECONDS)
                        sites.mapIndexed { sIdx, site ->
                            val f = futures[sIdx]
                            if (f.isCancelled) {
                                DpiSiteResult(site, false, 0, 0, "таймаут")
                            } else {
                                try {
                                    f.get()
                                } catch (e: Exception) {
                                    DpiSiteResult(site, false, 0, 0, (e.message ?: "err").take(45))
                                }
                            }
                        }
                    } finally {
                        nativeClient.stopBlocking()
                        try { Thread.sleep(100) } catch (_: InterruptedException) {}
                    }
                }

                val okList = siteResults.filter { it.ok }
                val pings = okList.map { it.pingMs }.filter { it > 0 }
                val avgPing = if (pings.isNotEmpty()) (pings.sum() / pings.size) else 9999
                val bestPing = pings.minOrNull() ?: 9999

                val eval = DpiStrategyResult(
                    index = idx + 1,
                    command = cmd,
                    passedCount = okList.size,
                    totalCount = sites.size,
                    avgPingMs = avgPing,
                    bestPingMs = bestPing,
                    siteResults = siteResults
                )
                results.add(eval)

                DiagLogger.i(
                    "DPI_SCAN",
                    "  #${idx + 1}/${strategies.size}: OK=${okList.size}/${sites.size}, avgPing=${if (avgPing < 9000) "${avgPing}ms" else "—"} | $cmd"
                )

                onProgress(
                    idx + 1,
                    strategies.size,
                    "DPI ${idx + 1}/${strategies.size}: ${okList.size}/${sites.size} (${if (avgPing < 9000) "${avgPing} мс" else "—"})",
                    sortDpiResults(results, StrategySortMode.BY_COVERAGE)
                )
            }
        } finally {
            sitePool.shutdownNow()
            DpiNativeClient.killOrphanProcess(context, ":native_test")
        }

        val sorted = sortDpiResults(results, StrategySortMode.BY_COVERAGE)
        val elapsedMs = ((System.nanoTime() - tAll) / 1_000_000L).toInt()
        DiagLogger.i(
            "DPI_SCAN",
            "=== Подбор DPI завершён за ${elapsedMs} мс: проверено=${sorted.size}, рабочих=${sorted.count { it.passedCount > 0 }} ==="
        )
        val report = DpiScanReport(
            packId = pack.id,
            packTitle = pack.title,
            sni = sni,
            results = sorted,
            totalStrategies = strategies.size,
            totalSites = sites.size,
            elapsedMs = elapsedMs,
            cancelled = cancelFlag.get()
        )
        DiagLogger.storeDpiScanReport(report)
        return report
    }

    private fun probeSiteViaSocks5(client: OkHttpClient, host: String): DpiSiteResult {
        val url = if (host.startsWith("http://") || host.startsWith("https://")) host else "https://$host/"
        val req = Request.Builder()
            .url(url)
            .header("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36")
            .header("Connection", "close")
            .get()
            .build()
        val t0 = System.nanoTime()
        return try {
            client.newCall(req).execute().use { resp ->
                val code = resp.code
                val body = resp.body
                var readBytes = 0L
                val buf = ByteArray(8192)
                if (body != null) {
                    val stream = body.byteStream()
                    try {
                        while (readBytes < 24_576L) {
                            val n = stream.read(buf)
                            if (n <= 0) break
                            readBytes += n
                        }
                    } catch (_: IOException) {
                        val declared = body.contentLength()
                        if (declared > 16_384L && readBytes < 16_384L) {
                            return DpiSiteResult(host, false, 0, code, "обрыв потока (${readBytes} Б)")
                        }
                    }
                }
                val pingMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                val ok = code in 200..499 && code != 451
                val det = if (ok) "HTTP $code (${readBytes / 1024} КБ)" else "HTTP $code"
                DpiSiteResult(host, ok, pingMs, code, det)
            }
        } catch (exc: Exception) {
            val msg = (exc.message ?: exc.javaClass.simpleName).take(55)
            DpiSiteResult(host, false, 0, 0, msg)
        }
    }

    fun sortDpiResults(list: List<DpiStrategyResult>, mode: StrategySortMode): List<DpiStrategyResult> {
        val maxPassed = list.maxOfOrNull { it.passedCount } ?: 0
        val minReliablePassed = if (maxPassed >= 4) (maxPassed + 1) / 2 else 1
        return when (mode) {
            StrategySortMode.BY_PING -> list.sortedWith(
                compareBy<DpiStrategyResult>(
                    { if (it.passedCount >= minReliablePassed) 0 else if (it.passedCount > 0) 1 else 2 },
                    { it.avgPingMs },
                    { -it.passedCount },
                    { it.index }
                )
            )
            StrategySortMode.BY_COVERAGE -> list.sortedWith(
                compareBy<DpiStrategyResult>(
                    { -it.passedCount },
                    { if (it.hasTelegramAccess() && it.hasYoutubeAccess()) 0 else if (it.hasTelegramAccess() || it.hasYoutubeAccess()) 1 else 2 },
                    { it.avgPingMs },
                    { it.index }
                )
            )
        }
    }
}
