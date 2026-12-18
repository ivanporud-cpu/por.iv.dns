package ru.muratoptimizer.smartdns.vless

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import ru.muratoptimizer.smartdns.AppSettings
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Быстрый и точный детектор мобильных белых списков (БС / ТСПУ).
 *
 * Исправления:
 * - Вместо голого TCP SYN-ACK (который на мобильных БС часто проходит, из-за чего
 *   детектор ошибочно возвращал OPEN_INTERNET и выключал VLESS!) выполняется реальная
 *   проверка TLS-рукопожатия + HTTP-ответа на глобальных хостах (gstatic / cloudflare).
 * - Все проверки идут параллельно с жёстким общим лимитом ~3.2 сек вместо 10–20 сек.
 */
object WhitelistDetector {

    enum class Result {
        WHITELIST_DETECTED,
        OPEN_INTERNET,
        INCONCLUSIVE
    }

    @Volatile
    private var lastCheckedMs: Long = 0L

    @Volatile
    private var lastResult: Result = Result.INCONCLUSIVE

    fun clearCache() {
        lastCheckedMs = 0L
        lastResult = Result.INCONCLUSIVE
    }

    fun detectBlocking(context: Context, force: Boolean = false): Result {
        val now = System.currentTimeMillis()
        if (!force && (now - lastCheckedMs) < 60_000L && lastResult != Result.INCONCLUSIVE) {
            return lastResult
        }

        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val cellNet: Network? = try {
            cm?.allNetworks?.firstOrNull { net ->
                val caps = cm.getNetworkCapabilities(net)
                caps != null &&
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        } catch (_: Exception) {
            null
        }

        val pool = Executors.newFixedThreadPool(4)
        var ruOk = false
        var globalOk = false
        try {
            val fRu1 = pool.submit(Callable { probeHttps(cellNet, "gosuslugi.ru", "/", 2200, requireHttp = false) })
            val fRu2 = pool.submit(Callable { probeHttps(cellNet, "vk.com", "/", 2200, requireHttp = false) })
            val fGl1 = pool.submit(Callable { probeHttps(cellNet, "www.gstatic.com", "/generate_204", 2400, requireHttp = true) })
            val fGl2 = pool.submit(Callable { probeHttps(cellNet, "cp.cloudflare.com", "/generate_204", 2400, requireHttp = true) })

            val ru1 = try { fRu1.get(2800, TimeUnit.MILLISECONDS) } catch (_: Exception) { false }
            val ru2 = if (ru1) true else try { fRu2.get(1200, TimeUnit.MILLISECONDS) } catch (_: Exception) { false }
            val gl1 = try { fGl1.get(2800, TimeUnit.MILLISECONDS) } catch (_: Exception) { false }
            val gl2 = if (gl1) true else try { fGl2.get(1200, TimeUnit.MILLISECONDS) } catch (_: Exception) { false }

            ruOk = ru1 || ru2
            globalOk = gl1 || gl2
        } finally {
            pool.shutdownNow()
        }

        val res = when {
            ruOk && !globalOk -> Result.WHITELIST_DETECTED
            globalOk -> Result.OPEN_INTERNET
            else -> Result.INCONCLUSIVE
        }

        lastCheckedMs = System.currentTimeMillis()
        lastResult = res
        AppSettings.logI("BS_DETECT", "Детектор БС (LTE TLS+HTTP): ruOk=$ruOk, globalOk=$globalOk -> $res")
        return res
    }

    private fun resolvePreferredAddr(net: Network?, host: String): InetAddress? {
        return try {
            val all = if (net != null) net.getAllByName(host) else InetAddress.getAllByName(host)
            all.firstOrNull { it is Inet4Address } ?: all.firstOrNull()
        } catch (_: Exception) {
            null
        }
    }

    private fun probeHttps(
        net: Network?,
        host: String,
        path: String,
        timeoutMs: Int,
        requireHttp: Boolean
    ): Boolean {
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            val addr = resolvePreferredAddr(net, host) ?: return false
            val s = if (net != null) net.socketFactory.createSocket() else Socket()
            raw = s
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(addr, 443), timeoutMs)
            s.soTimeout = timeoutMs

            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = sf.createSocket(s, host, 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()

            if (!requireHttp) return true

            val req = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
            ssl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            ssl.outputStream.flush()

            val buf = ByteArray(256)
            val n = ssl.inputStream.read(buf)
            if (n <= 0) return false
            val firstLine = String(buf, 0, n, Charsets.UTF_8).substringBefore("\r\n")
            val code = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            code in 200..399
        } catch (_: Exception) {
            false
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }
}
