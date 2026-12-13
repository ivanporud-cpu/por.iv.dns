package ru.muratoptimizer.smartdns

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import java.net.Inet4Address
import android.os.Build
import androidx.core.content.ContextCompat

enum class ActiveNetKind {
    WIFI,
    MOBILE,
    ETHERNET,
    NONE
}

data class ActiveNetworkIdentity(
    val kind: ActiveNetKind,
    val wifiSsid: String = ""
) {
    fun displayLabel(): String = when (kind) {
        ActiveNetKind.WIFI -> if (wifiSsid.isNotBlank()) "Wi-Fi: $wifiSsid" else "Wi-Fi (нужен доступ к имени сети)"
        ActiveNetKind.MOBILE -> "Мобильная сеть"
        ActiveNetKind.ETHERNET -> "Ethernet (кабель)"
        ActiveNetKind.NONE -> "Нет сети"
    }

    fun networkKey(): String = when (kind) {
        ActiveNetKind.WIFI -> if (wifiSsid.isNotBlank()) "WIFI:${wifiSsid.trim().lowercase()}" else ""
        ActiveNetKind.MOBILE -> "MOBILE"
        ActiveNetKind.ETHERNET -> "ETHERNET"
        ActiveNetKind.NONE -> ""
    }

    fun transportKey(): String = when (kind) {
        ActiveNetKind.WIFI, ActiveNetKind.ETHERNET -> "WIFI"
        ActiveNetKind.MOBILE -> "MOBILE"
        ActiveNetKind.NONE -> ""
    }
}

class WifiProfileMonitor(private val context: Context) {

    private var callback: ConnectivityManager.NetworkCallback? = null

    fun start(onChanged: (ActiveNetworkIdentity) -> Unit) {
        stop()
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) {
                    onChanged(queryCurrentNetwork(context, cm.getNetworkCapabilities(network)))
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        onChanged(extractIdentity(context, caps))
                    }
                }

                override fun onLost(network: Network) {
                    onChanged(queryCurrentNetwork(context, null))
                }
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    onChanged(queryCurrentNetwork(context, cm.getNetworkCapabilities(network)))
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        onChanged(extractIdentity(context, caps))
                    }
                }

                override fun onLost(network: Network) {
                    onChanged(queryCurrentNetwork(context, null))
                }
            }
        }

        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(req, cb)
            callback = cb
        } catch (e: Exception) {
            AppSettings.logW("WIFI", "Не удалось зарегистрировать WifiProfileMonitor: ${e.message}")
        }
        onChanged(queryCurrentNetwork(context, null))
    }

    fun stop() {
        val cb = callback ?: return
        callback = null
        try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    companion object {
        fun hasLocationPermission(context: Context): Boolean {
            return ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
                ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        }

        fun cleanSsid(raw: String?): String {
            val s = (raw ?: "").trim().trim('"').trim()
            if (s.isEmpty() || s.equals("<unknown ssid>", ignoreCase = true) || s == "0x") return ""
            return s
        }

        fun extractIdentity(context: Context, caps: NetworkCapabilities?): ActiveNetworkIdentity {
            if (caps == null) return ActiveNetworkIdentity(ActiveNetKind.NONE)
            return when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                    var ssid = ""
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        val info = caps.transportInfo as? WifiInfo
                        ssid = cleanSsid(info?.ssid)
                    }
                    if (ssid.isEmpty()) {
                        ssid = readWifiManagerSsid(context)
                    }
                    ActiveNetworkIdentity(ActiveNetKind.WIFI, ssid)
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> {
                    ActiveNetworkIdentity(ActiveNetKind.ETHERNET)
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                    ActiveNetworkIdentity(ActiveNetKind.MOBILE)
                }
                else -> ActiveNetworkIdentity(ActiveNetKind.NONE)
            }
        }

        @Suppress("DEPRECATION")
        private fun readWifiManagerSsid(context: Context): String {
            return try {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return ""
                cleanSsid(wm.connectionInfo?.ssid)
            } catch (_: Exception) {
                ""
            }
        }

        fun queryCurrentNetwork(context: Context, hintCaps: NetworkCapabilities? = null): ActiveNetworkIdentity {
            if (hintCaps != null && !hintCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                val id = extractIdentity(context, hintCaps)
                if (id.kind != ActiveNetKind.NONE) return id
            }
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return ActiveNetworkIdentity(ActiveNetKind.NONE)
            // Ищем сначала активную не-VPN сеть (приоритет Wi-Fi -> Ethernet -> Mobile)
            var foundMobile = false
            var foundEthernet = false
            try {
                for (net in cm.allNetworks) {
                    val caps = cm.getNetworkCapabilities(net) ?: continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        return extractIdentity(context, caps)
                    }
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                        foundEthernet = true
                    }
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                        foundMobile = true
                    }
                }
            } catch (_: Exception) {
            }
            return when {
                foundEthernet -> ActiveNetworkIdentity(ActiveNetKind.ETHERNET)
                foundMobile -> ActiveNetworkIdentity(ActiveNetKind.MOBILE)
                else -> ActiveNetworkIdentity(ActiveNetKind.NONE)
            }
        }

        /**
         * Читает реальные IPv4 DNS-серверы активной физической сети (мобильного оператора или Wi-Fi)
         * из LinkProperties, исключая наш виртуальный VPN DNS (10.215.0.2/3) и loopback.
         * Критично при мобильных «белых списках», когда 77.88.8.8 / 1.1.1.1 / 8.8.8.8 заблокированы,
         * а резолвит только собственный DNS оператора связи!
         */
        @Suppress("DEPRECATION")
        fun getUnderlyingIpv4DnsServers(context: Context): List<String> {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return emptyList()
            val wifiDns = LinkedHashSet<String>()
            val ethDns = LinkedHashSet<String>()
            val mobileDns = LinkedHashSet<String>()
            try {
                for (net in cm.allNetworks) {
                    val caps = cm.getNetworkCapabilities(net) ?: continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                    val lp = cm.getLinkProperties(net) ?: continue
                    val targetSet = when {
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> wifiDns
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> ethDns
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> mobileDns
                        else -> continue
                    }
                    for (addr in lp.dnsServers) {
                        if (addr !is Inet4Address) continue
                        val ip = addr.hostAddress?.trim().orEmpty()
                        if (ip.isEmpty() || ip.startsWith("127.") || ip == "0.0.0.0" ||
                            ip == "10.215.0.2" || ip == "10.215.0.3"
                        ) continue
                        targetSet.add(ip)
                    }
                }
            } catch (_: Exception) {
            }
            return when {
                wifiDns.isNotEmpty() -> wifiDns.toList()
                ethDns.isNotEmpty() -> ethDns.toList()
                mobileDns.isNotEmpty() -> mobileDns.toList()
                else -> emptyList()
            }
        }

        /**
         * Возвращает активную физическую не-VPN сеть (Wi-Fi / Ethernet / Mobile) для прямого
         * нативного резолва через Android netd (Network.getAllByName), работающего на IPv4, IPv6-only и 464XLAT.
         */
        @Suppress("DEPRECATION")
        fun getActiveUnderlyingNetwork(context: Context): Network? {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
            var ethNet: Network? = null
            var mobNet: Network? = null
            try {
                for (net in cm.allNetworks) {
                    val caps = cm.getNetworkCapabilities(net) ?: continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return net
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) ethNet = net
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) mobNet = net
                }
            } catch (_: Exception) {
            }
            return ethNet ?: mobNet
        }
    }
}
