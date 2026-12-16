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
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat
import java.net.Inet4Address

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
    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingEmitRunnable: Runnable? = null

    @Volatile
    private var lastEmittedIdentity: ActiveNetworkIdentity? = null

    @Volatile
    private var latestWifiHintCaps: NetworkCapabilities? = null

    @Volatile
    private var lastObservedCapsSig: String = ""

    fun start(debounceMs: Long = DEFAULT_SWITCH_DEBOUNCE_MS, onChanged: (ActiveNetworkIdentity) -> Unit) {
        stop()
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        lastObservedCapsSig = ""

        fun scheduleSettledCheck() {
            mainHandler.post {
                pendingEmitRunnable?.let { mainHandler.removeCallbacks(it) }
                val task = Runnable {
                    pendingEmitRunnable = null
                    if (callback == null) return@Runnable
                    val settled = queryCurrentNetwork(context, latestWifiHintCaps)
                    if (settled.kind != ActiveNetKind.WIFI) {
                        latestWifiHintCaps = null
                    }
                    if (settled != lastEmittedIdentity) {
                        lastEmittedIdentity = settled
                        onChanged(settled)
                    }
                }
                pendingEmitRunnable = task
                mainHandler.postDelayed(task, debounceMs.coerceAtLeast(300L))
            }
        }

        val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) {
                    val caps = try { cm.getNetworkCapabilities(network) } catch (_: Exception) { null }
                    if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        val sig = capsSignature(caps)
                        lastObservedCapsSig = sig
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                            latestWifiHintCaps = caps
                            rememberWifiSsidFromCaps(caps)
                        }
                    }
                    scheduleSettledCheck()
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                    val sig = capsSignature(caps)
                    if (sig.isNotEmpty() && sig == lastObservedCapsSig) return
                    lastObservedCapsSig = sig
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        latestWifiHintCaps = caps
                        rememberWifiSsidFromCaps(caps)
                    }
                    scheduleSettledCheck()
                }

                override fun onLost(network: Network) {
                    lastObservedCapsSig = ""
                    scheduleSettledCheck()
                }
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    val caps = try { cm.getNetworkCapabilities(network) } catch (_: Exception) { null }
                    if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        val sig = capsSignature(caps)
                        lastObservedCapsSig = sig
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                            latestWifiHintCaps = caps
                        }
                    }
                    scheduleSettledCheck()
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                    val sig = capsSignature(caps)
                    if (sig.isNotEmpty() && sig == lastObservedCapsSig) return
                    lastObservedCapsSig = sig
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        latestWifiHintCaps = caps
                    }
                    scheduleSettledCheck()
                }

                override fun onLost(network: Network) {
                    lastObservedCapsSig = ""
                    scheduleSettledCheck()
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

        // Начальное состояние отдаём сразу без задержки (запоминаем, чтобы не было дубля через 2.5с)
        val initial = queryCurrentNetwork(context, latestWifiHintCaps)
        lastEmittedIdentity = initial
        onChanged(initial)
    }

    fun stop() {
        pendingEmitRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingEmitRunnable = null
        val cb = callback ?: return
        callback = null
        try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    companion object {
        const val DEFAULT_SWITCH_DEBOUNCE_MS = 2500L

        @Volatile
        private var cachedWifiSsid: String = ""

        fun hasLocationPermission(context: Context): Boolean {
            return ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
                ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        }

        fun cleanSsid(raw: String?): String {
            val s = (raw ?: "").trim().trim('"').trim()
            if (s.isEmpty() || s.equals("<unknown ssid>", ignoreCase = true) || s == "0x") return ""
            return s
        }

        @Suppress("DEPRECATION")
        fun capsSignature(caps: NetworkCapabilities?): String {
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return ""
            return when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                    var ssid = ""
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        ssid = cleanSsid((caps.transportInfo as? WifiInfo)?.ssid)
                    }
                    if (ssid.isEmpty()) ssid = cachedWifiSsid
                    "WIFI:$ssid"
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETH"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELL"
                else -> ""
            }
        }

        fun rememberWifiSsidFromCaps(caps: NetworkCapabilities?) {
            if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val info = caps.transportInfo as? WifiInfo
                val ssid = cleanSsid(info?.ssid)
                if (ssid.isNotEmpty()) cachedWifiSsid = ssid
            }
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
                    if (ssid.isEmpty()) {
                        ssid = cachedWifiSsid
                    } else {
                        cachedWifiSsid = ssid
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

        /**
         * Всегда вычисляет приоритетную активную физическую сеть из cm.allNetworks
         * в строгом порядке: Wi-Fi -> Ethernet -> Mobile.
         * Это полностью исключает «дребезг», когда на активном Wi-Fi фоновый коллбек
         * от сотовой сети (Mobile data always active / смена вышки) ложно переключал профиль на Mobile!
         */
        @Suppress("DEPRECATION")
        fun queryCurrentNetwork(context: Context, hintCaps: NetworkCapabilities? = null): ActiveNetworkIdentity {
            if (hintCaps != null && !hintCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                hintCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            ) {
                rememberWifiSsidFromCaps(hintCaps)
            }
            val cm = context.getSystemService(ConnectivityManager::class.java)
                ?: return ActiveNetworkIdentity(ActiveNetKind.NONE)

            var wifiCaps: NetworkCapabilities? = null
            var foundEthernet = false
            var foundMobile = false
            try {
                for (net in cm.allNetworks) {
                    val caps = cm.getNetworkCapabilities(net) ?: continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        wifiCaps = caps
                        break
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

            if (wifiCaps != null) {
                // Если hintCaps тоже Wi-Fi (с FLAG_INCLUDE_LOCATION_INFO), сначала пробуем извлечь SSID оттуда
                val preferredWifiCaps = if (hintCaps != null &&
                    !hintCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    hintCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                ) hintCaps else wifiCaps
                return extractIdentity(context, preferredWifiCaps)
            }
            cachedWifiSsid = ""
            if (foundEthernet) return ActiveNetworkIdentity(ActiveNetKind.ETHERNET)
            if (foundMobile) return ActiveNetworkIdentity(ActiveNetKind.MOBILE)

            // Фолбэк на hintCaps, только если allNetworks оказался пустым
            if (hintCaps != null && !hintCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                val id = extractIdentity(context, hintCaps)
                if (id.kind != ActiveNetKind.NONE) return id
            }
            return ActiveNetworkIdentity(ActiveNetKind.NONE)
        }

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
