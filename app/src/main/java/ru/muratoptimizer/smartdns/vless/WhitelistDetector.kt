package ru.muratoptimizer.smartdns.vless

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import ru.muratoptimizer.smartdns.AppSettings
import java.net.InetSocketAddress
import java.net.Socket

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
        if (!force && (now - lastCheckedMs) < 90_000L && lastResult != Result.INCONCLUSIVE) {
            return lastResult
        }

        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val cellNet = try {
            cm?.allNetworks?.firstOrNull { net ->
                val caps = cm.getNetworkCapabilities(net)
                caps != null &&
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        } catch (_: Exception) {
            null
        }

        val ruOk = probeTcp(cellNet, "gosuslugi.ru", 443, 2400) || probeTcp(cellNet, "vk.com", 443, 2200)
        val globalOk = probeTcp(cellNet, "www.gstatic.com", 443, 2400) || probeTcp(cellNet, "1.1.1.1", 443, 2000)

        val res = when {
            ruOk && !globalOk -> Result.WHITELIST_DETECTED
            globalOk -> Result.OPEN_INTERNET
            else -> Result.INCONCLUSIVE
        }

        lastCheckedMs = now
        lastResult = res
        AppSettings.logI("BS_DETECT", "Детектор БС (LTE): ruOk=$ruOk, globalOk=$globalOk -> $res")
        return res
    }

    private fun probeTcp(net: android.net.Network?, host: String, port: Int, timeoutMs: Int): Boolean {
        var sock: Socket? = null
        return try {
            val addr = if (net != null) net.getByName(host) else java.net.InetAddress.getByName(host)
            val s = if (net != null) net.socketFactory.createSocket() else Socket()
            sock = s
            s.connect(InetSocketAddress(addr, port), timeoutMs)
            true
        } catch (_: Exception) {
            false
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }
}
