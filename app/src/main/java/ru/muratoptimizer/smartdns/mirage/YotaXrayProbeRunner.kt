package ru.muratoptimizer.smartdns.mirage

import android.content.Context
import android.net.Network
import android.os.Build
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import ru.muratoptimizer.smartdns.ActiveNetKind
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.VpnStateBus
import ru.muratoptimizer.smartdns.WifiProfileMonitor
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class YotaProbeConfig(
    val homeHost: String = "",
    val homePort: Int = 52014,
    val yandexDiskTestUrl: String = ""
)

data class YotaProbeReport(
    val fullText: String,
    val recommendedScenario: String,
    val z1HomeRealTcp: Boolean,
    val z2EmptySni256k: Boolean,
    val z3PlainHttp256k: Boolean,
    val z4RawBinary256k: Boolean,
    val z5Paced10kPassed: Int,
    val z6YandexDiskOk: Boolean,
    val z6BulkMbps: Double,
    val z7CarrierDnsOk: Boolean,
    val z8UdpPassed: Int
)

/**
 * Автономный модуль разведки вышки Yota LTE («8 зондов Yota X-Ray», 0 ₽).
 * Не меняет настройки VPN и не требует платных серверов.
 * Последний отчёт сохраняется в памяти и автоматически включается в DiagLogger (⬇ Лог).
 */
object YotaXrayProbeRunner {

    private const val PAYLOAD_256K = 262_144
    private const val PAYLOAD_10K = 10_240
    private val rng = SecureRandom()

    @Volatile
    var lastReportText: String = ""
        private set

    @Volatile
    var lastReportTimestampMs: Long = 0L
        private set

    fun runAllProbes(
        context: Context,
        config: YotaProbeConfig,
        cancelFlag: AtomicBoolean = AtomicBoolean(false),
        onLine: ((String) -> Unit)? = null
    ): YotaProbeReport {
        val sb = StringBuilder(4096)
        fun emit(line: String) {
            sb.append(line).append('\n')
            AppSettings.logI("YOTA_XRAY", line)
            onLine?.invoke(line)
        }

        val netId = WifiProfileMonitor.queryCurrentNetwork(context)
        val underNet = WifiProfileMonitor.getActiveUnderlyingNetwork(context)
        val sysDns = WifiProfileMonitor.getUnderlyingIpv4DnsServers(context)
        val vpnOn = VpnStateBus.isRunning()
        val homeHost = config.homeHost.trim()
        val homePort = config.homePort.coerceIn(1, 65535)

        emit("============================================================")
        emit("  YOTA X-RAY · 8 ЗОНДОВ (Split-Carrier Mirage · 0 ₽)")
        emit("============================================================")
        emit("Сеть: ${netId.displayLabel()} (kind=${netId.kind}) | VPN=$vpnOn")
        emit("DNS оператора: ${sysDns.joinToString(",").ifBlank { "нет" }}")
        if (netId.kind != ActiveNetKind.MOBILE) {
            emit("⚠ ВНИМАНИЕ: активна НЕ мобильная сеть! Для чистого замера БС выключите Wi-Fi.")
        }
        if (vpnOn) {
            emit("⚠ ВНИМАНИЕ: VPN включён (сокеты привязаны к underlyingNet, но чище тестировать при выкл. VPN).")
        }
        emit("Домашний тест-сервер: ${if (homeHost.isNotEmpty()) "$homeHost:$homePort" else "не задан (прогон Z1-ctrl, Z6, Z7)"}")
        emit("------------------------------------------------------------")

        // Z1: L4 TCP Reality
        var z1HomeReal = false
        if (!cancelFlag.get()) {
            emit("[Z1] L4 TCP-рукопожатие (контроль + дом):")
            val yaMs = tcpConnectMs(underNet, "ya.ru", 443, 3000)
            val cfMs = tcpConnectMs(underNet, "1.1.1.1", 443, 3000)
            emit("  ya.ru:443 -> ${fmtMs(yaMs)} | 1.1.1.1:443 -> ${fmtMs(cfMs)}")
            if (homeHost.isNotEmpty()) {
                val (ok, detail) = probeZ1Home(underNet, homeHost, homePort)
                z1HomeReal = ok
                emit("  Дом $homeHost:$homePort -> ${if (ok) "OK ✓" else "FAIL ✖"} ($detail)")
            } else {
                emit("  Дом: пропущено (IP не указан — режим 0 ₽ без белого IP)")
            }
        }

        // Z2: TLS с пустым SNI (256 КБ)
        var z2Ok = false
        if (!cancelFlag.get() && homeHost.isNotEmpty()) {
            emit("[Z2] TLS с пустым SNI (server_name удалён, 256 КБ):")
            val (ok, detail) = probeZ2EmptySni(underNet, homeHost, homePort)
            z2Ok = ok
            emit("  Результат: ${if (ok) "PASS ✓" else "FAIL ✖"} | $detail")
        }

        // Z3: Plaintext HTTP/1.1 Host: yandex.ru (256 КБ)
        var z3Ok = false
        if (!cancelFlag.get() && homeHost.isNotEmpty()) {
            emit("[Z3] Plaintext HTTP/1.1 (Host: yandex.ru, 256 КБ):")
            val (ok, detail) = probeZ3PlainHttp(underNet, homeHost, homePort)
            z3Ok = ok
            emit("  Результат: ${if (ok) "PASS ✓" else "FAIL ✖"} | $detail")
        }

        // Z4: Сырой бинарный высокоэнтропийный TCP без TLS/HTTP (256 КБ)
        var z4Ok = false
        if (!cancelFlag.get() && homeHost.isNotEmpty()) {
            emit("[Z4] Сырой бинарный TCP без TLS/HTTP (256 КБ):")
            val (ok, detail) = probeZ4RawBinary(underNet, homeHost, homePort)
            z4Ok = ok
            emit("  Результат: ${if (ok) "PASS ✓" else "FAIL ✖"} | $detail")
        }

        // Z5: Порог 16 КБ + пейсинг (10 × 10 КБ с паузой 500 мс)
        var z5Passed = 0
        if (!cancelFlag.get() && homeHost.isNotEmpty()) {
            emit("[Z5] Sub-16K Paced (10 сокетов × 10 КБ, пауза 500 мс):")
            val (passed, detail) = probeZ5Sub16kPaced(underNet, homeHost, homePort, cancelFlag)
            z5Passed = passed
            emit("  Результат: $passed/10 | $detail")
        }

        // Z6: Белые потребительские домены РФ + реальная скорость Bulk (0 ₽)
        var z6DiskOk = false
        var z6Mbps = 0.0
        if (!cancelFlag.get()) {
            emit("[Z6] Потребительские белые домены РФ (нативный TLS Android, 0 ₽):")
            val client = buildDirectOkHttp(underNet)
            val targets = listOf(
                "cloud-api.yandex.net" to "https://cloud-api.yandex.net/v1/disk/",
                "downloader.disk.yandex.ru" to "https://downloader.disk.yandex.ru/",
                "disk.yandex.ru" to "https://disk.yandex.ru/",
                "cloud.mail.ru" to "https://cloud.mail.ru/",
                "gitverse.ru" to "https://gitverse.ru/",
                "vk.com" to "https://vk.com/"
            )
            var apiOk = false
            var dlOk = false
            for ((label, url) in targets) {
                if (cancelFlag.get()) break
                val (code, ms, err) = httpGetCode(client, url)
                val alive = code in 200..499
                if (label == "cloud-api.yandex.net" && alive) apiOk = true
                if (label == "downloader.disk.yandex.ru" && alive) dlOk = true
                emit("  $label -> ${if (alive) "HTTP $code (${ms}мс) ✓" else "FAIL ✖ ($err)"}")
            }
            z6DiskOk = apiOk || dlOk

            val customUrl = config.yandexDiskTestUrl.trim()
            val speedTargets = buildList {
                if (customUrl.startsWith("http://") || customUrl.startsWith("https://")) {
                    add("Ваш URL (Яндекс Диск)" to customUrl)
                }
                add("gitverse.ru (белый РФ)" to "https://gitverse.ru/api/repos/zieng2/wl/raw/branch/master/list_universal.txt")
                add("yandex.ru (главная)" to "https://yandex.ru/")
            }
            for ((label, url) in speedTargets) {
                if (cancelFlag.get()) break
                val (bytes, ms, mbps, err) = downloadSpeedProbe(client, url, maxBytes = 2 * 1024 * 1024)
                if (bytes > 0) {
                    if (mbps > z6Mbps) z6Mbps = mbps
                    emit(
                        String.format(
                            Locale.US,
                            "  Скорость [%s]: %d КБ за %d мс -> %.2f Мбит/с %s",
                            label,
                            bytes / 1024,
                            ms,
                            mbps,
                            if (mbps >= 6.0) "✓ (хватит на 720p60)" else "(малый файл или узкий канал)"
                        )
                    )
                } else {
                    emit("  Скорость [$label]: FAIL ✖ ($err)")
                }
            }
        }

        // Z7: DNS-сигнализация (AAAA / TXT + некэшируемый рекурсивный запрос через оператора и 77.88.8.8:53/1253)
        var z7CarrierOk = false
        if (!cancelFlag.get()) {
            emit("[Z7] DNS-сигнализация (AAAA/TXT + uncached RTT, EDNS0 1232 Б):")
            val carrierIp = sysDns.firstOrNull().orEmpty()
            val dnsTargets = buildList {
                if (carrierIp.isNotEmpty()) add(Triple("DNS оператора ($carrierIp:53)", carrierIp, 53))
                add(Triple("Яндекс DNS (77.88.8.8:53)", "77.88.8.8", 53))
                add(Triple("Яндекс DNS alt (77.88.8.8:1253)", "77.88.8.8", 1253))
                add(Triple("Cloudflare (1.1.1.1:53)", "1.1.1.1", 53))
            }
            for ((label, ip, port) in dnsTargets) {
                if (cancelFlag.get()) break
                val st = probeDnsServer(underNet, ip, port)
                if (ip == carrierIp && st.ok >= 3) z7CarrierOk = true
                emit("  $label -> ${st.ok}/${st.total} OK | avg=${st.avgMs}мс | uncached=${fmtMs(st.uncachedMs)} | maxResp=${st.maxBytes}Б")
            }
        }

        // Z8: UDP-дыры до дома (200 Б и 1000 Б)
        var z8Passed = 0
        if (!cancelFlag.get() && homeHost.isNotEmpty()) {
            emit("[Z8] UDP-канал до дома ($homeHost:$homePort, 5×200Б + 5×1000Б):")
            val (passed, detail) = probeZ8Udp(underNet, homeHost, homePort, cancelFlag)
            z8Passed = passed
            emit("  Результат: $passed/10 | $detail")
        }

        val verdict = when {
            z2Ok || z3Ok || z4Ok -> {
                val modes = buildList {
                    if (z4Ok) add("Z4 Raw-AEAD")
                    if (z2Ok) add("Z2 Empty-SNI TLS")
                    if (z3Ok) add("Z3 HTTP-body")
                }.joinToString(" / ")
                "СЦЕНАРИЙ 1 (0 ₽ · Прямой до дома): прошли 256 КБ ($modes)! Собираем быстрый прямой носитель (40–70 мс, 720p60+ без облаков)."
            }
            (z5Passed >= 8 || z8Passed >= 7) && z6DiskOk -> {
                "СЦЕНАРИЙ 2 (0 ₽ · Гибрид): 256 КБ режется, но прямой микро-канал жив (Z5=$z5Passed/10, Z8=$z8Passed/10) + Яндекс Диск открыт! Собираем Direct-Micro-Uplink + Signed-Disk-Downlink (720p60)."
            }
            z6DiskOk -> {
                "СЦЕНАРИЙ 4 (0 ₽ · Pure-Disk без белого IP и домена): потребительский Яндекс Диск открыт! Собираем Zero-Domain Pure-Disk (домашний ПК сам ходит наружу, супер-чанки 1 МБ для 720p60)."
            }
            else -> {
                "ТРЕБУЕТСЯ УТОЧНЕНИЕ: ни домашний IP, ни Яндекс Диск не ответили — проверьте, что тест шёл на чистой Yota LTE и пришлите этот лог."
            }
        }

        emit("============================================================")
        emit("ВЕРДИКТ: $verdict")
        emit("============================================================")

        val reportStr = sb.toString()
        lastReportText = reportStr
        lastReportTimestampMs = System.currentTimeMillis()

        return YotaProbeReport(
            fullText = reportStr,
            recommendedScenario = verdict,
            z1HomeRealTcp = z1HomeReal,
            z2EmptySni256k = z2Ok,
            z3PlainHttp256k = z3Ok,
            z4RawBinary256k = z4Ok,
            z5Paced10kPassed = z5Passed,
            z6YandexDiskOk = z6DiskOk,
            z6BulkMbps = z6Mbps,
            z7CarrierDnsOk = z7CarrierOk,
            z8UdpPassed = z8Passed
        )
    }

    private fun openBoundSocket(net: Network?, host: String, port: Int, timeoutMs: Int): Socket {
        val addr = resolveIpv4(net, host)
        val s = if (net != null) net.socketFactory.createSocket() else Socket()
        s.tcpNoDelay = true
        s.connect(InetSocketAddress(addr, port), timeoutMs)
        s.soTimeout = timeoutMs
        return s
    }

    private fun resolveIpv4(net: Network?, host: String): InetAddress {
        val addrs = if (net != null) net.getAllByName(host) else InetAddress.getAllByName(host)
        return addrs.firstOrNull { it is Inet4Address } ?: addrs.first()
    }

    private fun tcpConnectMs(net: Network?, host: String, port: Int, timeoutMs: Int): Int {
        val t0 = System.nanoTime()
        return try {
            openBoundSocket(net, host, port, timeoutMs).use {
                maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            }
        } catch (_: Exception) {
            -1
        }
    }

    private fun probeZ1Home(net: Network?, host: String, port: Int): Pair<Boolean, String> {
        val t0 = System.nanoTime()
        return try {
            openBoundSocket(net, host, port, 4000).use { s ->
                s.getOutputStream().write("Z1_PING\n".toByteArray(Charsets.US_ASCII))
                s.getOutputStream().flush()
                val buf = ByteArray(256)
                val n = s.getInputStream().read(buf)
                val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                if (n <= 0) return false to "TCP открылся, но ответ EOF (${ms}мс — возможен перехват/закрытый порт)"
                val resp = String(buf, 0, n, Charsets.US_ASCII).trim()
                if (resp.startsWith("Z1_OK|")) {
                    true to "${ms}мс · $resp"
                } else {
                    false to "${ms}мс · неожиданный ответ: ${resp.take(60)}"
                }
            }
        } catch (e: Exception) {
            false to "${e.javaClass.simpleName}: ${e.message}"
        }
    }

    private fun probeZ2EmptySni(net: Network?, host: String, port: Int): Pair<Boolean, String> {
        val t0 = System.nanoTime()
        var received = 0
        return try {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, trustAll, rng)

            openBoundSocket(net, host, port, 7000).use { raw ->
                // Передаём null как peerHost (если стек разрешает) + чистим serverNames, чтобы Conscrypt не слал SNI вообще
                val ssl = (try {
                    ctx.socketFactory.createSocket(raw, null, port, true)
                } catch (_: Exception) {
                    ctx.socketFactory.createSocket(raw, host, port, true)
                }) as SSLSocket
                ssl.soTimeout = 7000
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    runCatching {
                        val params = ssl.sslParameters
                        params.serverNames = emptyList()
                        ssl.sslParameters = params
                    }
                }
                ssl.startHandshake()

                val hsMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                ssl.outputStream.write("Z2_GET256K\n".toByteArray(Charsets.US_ASCII))
                ssl.outputStream.flush()

                val inp = ssl.inputStream
                val headerLine = readAsciiLine(inp, 512)
                if (!headerLine.startsWith("Z2_BEGIN|")) {
                    return false to "handshake ${hsMs}мс, но нет Z2_BEGIN (got: ${headerLine.take(50)})"
                }
                val expectedSha = headerLine.split('|').getOrNull(1).orEmpty()
                val md = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(16_384)
                val tData = System.nanoTime()
                while (received < PAYLOAD_256K) {
                    val n = inp.read(buf, 0, minOf(buf.size, PAYLOAD_256K - received))
                    if (n <= 0) break
                    md.update(buf, 0, n)
                    received += n
                }
                val dataMs = maxOf(1, ((System.nanoTime() - tData) / 1_000_000L).toInt())
                val actualSha = md.digest().joinToString("") { "%02x".format(it) }
                val mbps = (received * 8.0) / (dataMs * 1000.0)
                val ok = received == PAYLOAD_256K && actualSha.equals(expectedSha, ignoreCase = true)
                val extraMeta = headerLine.split('|').drop(2).joinToString(" ")
                ok to String.format(
                    Locale.US,
                    "hs=%dмс, скачано=%d/%dБ за %dмс (%.2f Мбит/с), sha=%s %s",
                    hsMs, received, PAYLOAD_256K, dataMs, mbps,
                    if (actualSha.equals(expectedSha, true)) "OK" else "MISMATCH",
                    extraMeta
                ).trim()
            }
        } catch (e: Exception) {
            false to "обрыв на $received Б (${e.javaClass.simpleName}: ${e.message})"
        }
    }

    private fun probeZ3PlainHttp(net: Network?, host: String, port: Int): Pair<Boolean, String> {
        val t0 = System.nanoTime()
        var received = 0
        return try {
            openBoundSocket(net, host, port, 7000).use { s ->
                val req = "GET /z3_probe_256k HTTP/1.1\r\n" +
                    "Host: yandex.ru\r\n" +
                    "User-Agent: Mozilla/5.0\r\n" +
                    "Connection: close\r\n\r\n"
                s.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                s.getOutputStream().flush()

                val inp = s.getInputStream()
                val hdrBuf = ByteArrayOutputStream()
                val one = ByteArray(1)
                var state = 0
                while (hdrBuf.size() < 8192) {
                    val n = inp.read(one)
                    if (n <= 0) break
                    val b = one[0].toInt() and 0xFF
                    hdrBuf.write(b)
                    state = when {
                        state == 0 && b == '\r'.code -> 1
                        state == 1 && b == '\n'.code -> 2
                        state == 2 && b == '\r'.code -> 3
                        state == 3 && b == '\n'.code -> 4
                        else -> 0
                    }
                    if (state == 4) break
                }
                val hdrText = hdrBuf.toString("ISO-8859-1")
                if (!hdrText.startsWith("HTTP/1.1 200")) {
                    return false to "нет HTTP 200 (got: ${hdrText.lineSequence().firstOrNull().orEmpty()})"
                }
                val expSha = Regex("(?im)^X-Probe-Sha256:\\s*([0-9a-fA-F]+)")
                    .find(hdrText)?.groupValues?.getOrNull(1).orEmpty()

                val md = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(16_384)
                val tData = System.nanoTime()
                while (received < PAYLOAD_256K) {
                    val n = inp.read(buf, 0, minOf(buf.size, PAYLOAD_256K - received))
                    if (n <= 0) break
                    md.update(buf, 0, n)
                    received += n
                }
                val totalMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                val dataMs = maxOf(1, ((System.nanoTime() - tData) / 1_000_000L).toInt())
                val actualSha = md.digest().joinToString("") { "%02x".format(it) }
                val mbps = (received * 8.0) / (dataMs * 1000.0)
                val ok = received == PAYLOAD_256K && actualSha.equals(expSha, ignoreCase = true)
                ok to String.format(
                    Locale.US,
                    "скачано=%d/%dБ за %dмс (%.2f Мбит/с), sha=%s",
                    received, PAYLOAD_256K, totalMs, mbps,
                    if (actualSha.equals(expSha, true)) "OK" else "MISMATCH"
                )
            }
        } catch (e: Exception) {
            false to "обрыв на $received Б (${e.javaClass.simpleName}: ${e.message})"
        }
    }

    private fun probeZ4RawBinary(net: Network?, host: String, port: Int): Pair<Boolean, String> {
        val t0 = System.nanoTime()
        var received = 0
        return try {
            openBoundSocket(net, host, port, 7000).use { s ->
                val noise = ByteArray(1024).also { rng.nextBytes(it) }
                val out = s.getOutputStream()
                out.write("MPRB4".toByteArray(Charsets.US_ASCII))
                out.write(noise)
                out.flush()

                val inp = DataInputStream(s.getInputStream())
                val magic = ByteArray(4)
                inp.readFully(magic)
                if (String(magic, Charsets.US_ASCII) != "MOK4") {
                    return false to "неверный маркер ответа"
                }
                val expShaBytes = ByteArray(32)
                inp.readFully(expShaBytes)
                val expSha = expShaBytes.joinToString("") { "%02x".format(it) }

                val md = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(16_384)
                val tData = System.nanoTime()
                while (received < PAYLOAD_256K) {
                    val n = inp.read(buf, 0, minOf(buf.size, PAYLOAD_256K - received))
                    if (n <= 0) break
                    md.update(buf, 0, n)
                    received += n
                }
                val totalMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                val dataMs = maxOf(1, ((System.nanoTime() - tData) / 1_000_000L).toInt())
                val actualSha = md.digest().joinToString("") { "%02x".format(it) }
                val mbps = (received * 8.0) / (dataMs * 1000.0)
                val ok = received == PAYLOAD_256K && actualSha.equals(expSha, ignoreCase = true)
                ok to String.format(
                    Locale.US,
                    "скачано=%d/%dБ за %dмс (%.2f Мбит/с), sha=%s",
                    received, PAYLOAD_256K, totalMs, mbps,
                    if (actualSha.equals(expSha, true)) "OK" else "MISMATCH"
                )
            }
        } catch (e: Exception) {
            false to "обрыв на $received Б (${e.javaClass.simpleName}: ${e.message})"
        }
    }

    private fun probeZ5Sub16kPaced(
        net: Network?,
        host: String,
        port: Int,
        cancelFlag: AtomicBoolean
    ): Pair<Int, String> {
        var passed = 0
        var sumMs = 0L
        var lastErr = ""
        for (i in 1..10) {
            if (cancelFlag.get()) break
            val t0 = System.nanoTime()
            try {
                openBoundSocket(net, host, port, 4000).use { s ->
                    val out = s.getOutputStream()
                    val noise = ByteArray(512).also { rng.nextBytes(it) }
                    out.write("MPRB5".toByteArray(Charsets.US_ASCII))
                    out.write(byteArrayOf(((i shr 8) and 0xFF).toByte(), (i and 0xFF).toByte()))
                    out.write(noise)
                    out.flush()

                    val inp = DataInputStream(s.getInputStream())
                    val magic = ByteArray(4)
                    inp.readFully(magic)
                    val seq = inp.readUnsignedShort()
                    val body = ByteArray(PAYLOAD_10K)
                    inp.readFully(body)
                    if (String(magic, Charsets.US_ASCII) == "MOK5" && seq == i) {
                        passed++
                        sumMs += maxOf(1L, (System.nanoTime() - t0) / 1_000_000L)
                    }
                }
            } catch (e: Exception) {
                lastErr = "${e.javaClass.simpleName}: ${e.message}"
            }
            if (i < 10 && !cancelFlag.get()) {
                try { Thread.sleep(500L) } catch (_: InterruptedException) { break }
            }
        }
        val avgMs = if (passed > 0) sumMs / passed else 0L
        val info = if (passed > 0) "avg=${avgMs}мс/чанк" + if (lastErr.isNotEmpty()) " (err=$lastErr)" else ""
        else "все не прошли ($lastErr)"
        return passed to info
    }

    private fun buildDirectOkHttp(net: Network?): OkHttpClient {
        val b = OkHttpClient.Builder()
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .followRedirects(true)
        if (net != null) {
            b.socketFactory(net.socketFactory)
            b.dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> = net.getAllByName(hostname).toList()
            })
        }
        return b.build()
    }

    private fun httpGetCode(client: OkHttpClient, url: String): Triple<Int, Int, String> {
        val t0 = System.nanoTime()
        return try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "Mozilla/5.0 (Linux; Android 12) Chrome/131.0.0.0 Mobile Safari/537.36")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                Triple(resp.code, ms, "")
            }
        } catch (e: Exception) {
            val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            Triple(-1, ms, "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private data class SpeedRes(val bytes: Int, val ms: Int, val mbps: Double, val err: String)

    private fun downloadSpeedProbe(client: OkHttpClient, url: String, maxBytes: Int): SpeedRes {
        return try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "Mozilla/5.0 (Linux; Android 12) Chrome/131.0.0.0 Mobile Safari/537.36")
                .header("Accept-Encoding", "identity")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return SpeedRes(-1, 0, 0.0, "HTTP ${resp.code}")
                val body = resp.body ?: return SpeedRes(-1, 0, 0.0, "empty body")
                val inp = body.byteStream()
                val buf = ByteArray(16_384)
                var total = 0
                val t0 = System.nanoTime()
                while (total < maxBytes) {
                    val n = inp.read(buf)
                    if (n <= 0) break
                    total += n
                }
                val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
                val mbps = (total * 8.0) / (ms * 1000.0)
                SpeedRes(total, ms, mbps, "")
            }
        } catch (e: Exception) {
            SpeedRes(-1, 0, 0.0, "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private data class DnsStat(val ok: Int, val total: Int, val avgMs: Int, val uncachedMs: Int, val maxBytes: Int)

    private fun probeDnsServer(net: Network?, dnsIp: String, port: Int): DnsStat {
        var ok = 0
        var sumMs = 0L
        var maxBytes = 0
        val randTag = Integer.toHexString(rng.nextInt(0xFFFFFF))
        val targets = listOf(
            "ya.ru" to 28,               // AAAA
            "yandex.ru" to 16,           // TXT
            "vk.com" to 28,              // AAAA
            "p$randTag.ya.ru" to 28      // Некэшируемый рекурсивный запрос
        )
        var uncachedMs = -1
        for ((idx, pair) in targets.withIndex()) {
            val (domain, qtype) = pair
            val pkt = buildDnsQueryWithEdns0(domain, qtype)
            val t0 = System.nanoTime()
            try {
                DatagramSocket().use { dg ->
                    try { net?.bindSocket(dg) } catch (_: Exception) {}
                    dg.soTimeout = 2000
                    val dst = InetAddress.getByName(dnsIp)
                    dg.send(DatagramPacket(pkt, pkt.size, dst, port))
                    val rx = ByteArray(1500)
                    val rp = DatagramPacket(rx, rx.size)
                    dg.receive(rp)
                    if (rp.length >= 12 && rx[0] == pkt[0] && rx[1] == pkt[1]) {
                        val ms = maxOf(1L, (System.nanoTime() - t0) / 1_000_000L)
                        ok++
                        sumMs += ms
                        if (idx == 3) uncachedMs = ms.toInt()
                        if (rp.length > maxBytes) maxBytes = rp.length
                    }
                }
            } catch (_: Exception) {
            }
        }
        val avg = if (ok > 0) (sumMs / ok).toInt() else 0
        return DnsStat(ok, targets.size, avg, uncachedMs, maxBytes)
    }

    private fun buildDnsQueryWithEdns0(domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream(96)
        val id = rng.nextInt(0xFFFF)
        out.write((id shr 8) and 0xFF); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00) // RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x01) // ARCOUNT=1 (EDNS0 OPT)
        for (lbl in domain.split('.')) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0x00)
        out.write((qtype shr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01) // CLASS IN
        // EDNS0 OPT RR: root(0), type=41(OPT), UDP payload=1232
        out.write(0x00)
        out.write(0x00); out.write(0x29)
        out.write(0x04); out.write(0xD0)
        out.write(0x00); out.write(0x00); out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        return out.toByteArray()
    }

    private fun probeZ8Udp(
        net: Network?,
        host: String,
        port: Int,
        cancelFlag: AtomicBoolean
    ): Pair<Int, String> {
        var passed200 = 0
        var passed1000 = 0
        var sumMs = 0L
        var natSeen = ""
        val dst = try {
            resolveIpv4(net, host)
        } catch (e: Exception) {
            return 0 to "DNS fail: ${e.message}"
        }
        val sizes = listOf(200, 200, 200, 200, 200, 1000, 1000, 1000, 1000, 1000)
        DatagramSocket().use { dg ->
            try { net?.bindSocket(dg) } catch (_: Exception) {}
            dg.soTimeout = 1800
            for ((idx, sz) in sizes.withIndex()) {
                if (cancelFlag.get()) break
                val seq = idx + 1
                val head = "YOTA_Z8|$seq\n".toByteArray(Charsets.US_ASCII)
                val pkt = ByteArray(sz) { 'X'.code.toByte() }
                System.arraycopy(head, 0, pkt, 0, minOf(head.size, sz))
                val t0 = System.nanoTime()
                try {
                    dg.send(DatagramPacket(pkt, pkt.size, dst, port))
                    val rx = ByteArray(2048)
                    val rp = DatagramPacket(rx, rx.size)
                    dg.receive(rp)
                    val respText = String(rx, 0, minOf(rp.length, 96), Charsets.US_ASCII)
                    if (respText.startsWith("Z8_OK|$seq|")) {
                        if (sz == 200) passed200++ else passed1000++
                        sumMs += maxOf(1L, (System.nanoTime() - t0) / 1_000_000L)
                        if (natSeen.isEmpty()) {
                            val parts = respText.substringBefore('\n').split('|')
                            if (parts.size >= 4) natSeen = "${parts[2]}:${parts[3]}"
                        }
                    }
                } catch (_: Exception) {
                }
            }
        }
        val totalOk = passed200 + passed1000
        val avg = if (totalOk > 0) sumMs / totalOk else 0L
        val detail = "200Б=$passed200/5, 1000Б=$passed1000/5, avg=${avg}мс" +
            if (natSeen.isNotEmpty()) ", внешний NAT Yota=$natSeen" else ""
        return totalOk to detail
    }

    private fun readAsciiLine(inp: java.io.InputStream, maxLen: Int): String {
        val sb = StringBuilder()
        while (sb.length < maxLen) {
            val b = inp.read()
            if (b == -1 || b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
        }
        return sb.toString()
    }

    private fun fmtMs(ms: Int): String = if (ms > 0) "${ms}мс ✓" else "FAIL ✖"
}
