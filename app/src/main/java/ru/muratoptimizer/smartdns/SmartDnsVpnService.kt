package ru.muratoptimizer.smartdns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import ru.muratoptimizer.smartdns.dpi.DpiCatalog
import ru.muratoptimizer.smartdns.dpi.DpiNativeClient
import ru.muratoptimizer.smartdns.dpi.DpiNativeService
import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import ru.muratoptimizer.smartdns.telegram.TelegramLocalSocksRelay
import ru.muratoptimizer.smartdns.telegram.TelegramProxyCatalog
import ru.muratoptimizer.smartdns.telegram.TelegramProxyMode
import ru.muratoptimizer.smartdns.vless.VlessCatalog
import ru.muratoptimizer.smartdns.vless.VlessStateBus
import ru.muratoptimizer.smartdns.vless.VlessSubscriptionTester
import ru.muratoptimizer.smartdns.vless.MobileOperatorProfile
import ru.muratoptimizer.smartdns.vless.VlessXrayEngine
import ru.muratoptimizer.smartdns.vless.WhitelistCidrCache
import ru.muratoptimizer.smartdns.plus.RuAppBypassCatalog
import ru.muratoptimizer.smartdns.plus.PlusBlobAndFlowsealManager
import ru.muratoptimizer.smartdns.plus.TgWsPlusManager
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class SmartDnsVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var workerPool: ExecutorService? = null
    private var localDnsServer: SmartDnsLocalDnsServer? = null
    private var telegramRelay: TelegramLocalSocksRelay? = null
    private var dpiClient: DpiNativeClient? = null
    private var remoteServerBridge: RemoteServerTunnelBridge? = null
    private var vlessEngine: VlessXrayEngine? = null
    private val vlessBgSyncRunning = AtomicBoolean(false)
    private var vlessWifiSyncRunnable: Runnable? = null
    private var aiWatchdogRunnable: Runnable? = null
    private val aiWatchdog = AiAutoWatchdog()
    @Volatile private var activeExtensionSession: ExtensionSession? = null
    private var heartbeatRunnable: Runnable? = null
    private val running = AtomicBoolean(false)
    private val vpnGeneration = AtomicInteger(0)
    private val writeLock = Any()
    private var wakeReceiver: BroadcastReceiver? = null
    private var defaultNetCallback: ConnectivityManager.NetworkCallback? = null
    private var pendingBgNetChange: Runnable? = null
    @Volatile
    private var latestBgWifiCaps: NetworkCapabilities? = null
    @Volatile
    private var lastHandledBgNetIdentity: ActiveNetworkIdentity? = null
    @Volatile
    private var lastBgCapsSig: String = ""
    @Volatile
    private var lastWakeRefreshMs: Long = 0L

    @Volatile
    private var currentSettings: SettingsSnapshot? = null

    @Volatile
    private var activeTunnelFingerprint: String = ""
    private val reloadHandler = Handler(Looper.getMainLooper())
    private lateinit var vpnControlThread: HandlerThread
    private lateinit var vpnControlHandler: Handler
    private var pendingTunnelRestart: Runnable? = null

    private lateinit var resolver: SmartDnsResolver

    override fun onCreate() {
        super.onCreate()
        vpnControlThread = HandlerThread("VpnControlThread").apply { start() }
        vpnControlHandler = Handler(vpnControlThread.looper)
        resolver = SmartDnsResolver(
            protectSocket = { sock -> protect(sock) },
            protectDatagram = { dg -> protect(dg) }
        )
        resolver.setUnderlyingNetworkProvider { WifiProfileMonitor.getActiveUnderlyingNetwork(this) }
        WhitelistCidrCache.ensureLoaded(this)
        currentSettings = AppSettings.load(this)
        resolver.updatePinnedRoutes(AppSettings.loadRankedRoutes(this))
        resolver.setExtraFallbackProviders(AppSettings.loadImportedDnsStrategies(this))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                AppSettings.logI("VPN", "Команда ACTION_STOP")
                vpnControlHandler.post {
                    try {
                        stopVpn(stopServiceSelf = true)
                    } catch (t: Throwable) {
                        AppSettings.logE("VPN", "Ошибка ACTION_STOP: ${t.message}")
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                vpnControlHandler.post {
                    try {
                        val cfg = AppSettings.load(this)
                        val pins = AppSettings.loadRankedRoutes(this)
                        currentSettings = cfg
                        resolver.updatePinnedRoutes(pins)
                        resolver.updateSystemDirectDns(WifiProfileMonitor.getUnderlyingIpv4DnsServers(this))
                        resolver.clearCache()
                        val nextFp = cfg.tunnelFingerprint()
                        AppSettings.logI("VPN", "Перезагрузка настроек: engines=${cfg.activeEngineSummary()}, dnsStrat=${cfg.activeStrategyName.ifBlank { "auto" }}, pins=${pins.size}, wl=${cfg.useAppWhitelist}(${cfg.whitelistedApps.size})")
                        if (running.get()) {
                            if (nextFp != activeTunnelFingerprint) {
                                AppSettings.logI("VPN", "Изменились параметры DPI/Белого списка — планирую плавный перезапуск туннеля (600мс)")
                                scheduleDebouncedTunnelRestart()
                            } else {
                                cancelPendingTunnelRestart()
                                updateNotification()
                                SmartDnsTileService.requestTileRefresh(this)
                                PorivNetBsTileService.requestTileRefresh(this)
                                PorivNetWidgetProvider.requestUpdateAll(this)
                            }
                        }
                    } catch (t: Throwable) {
                        val msg = t.message ?: t.javaClass.simpleName
                        AppSettings.logE("VPN", "Ошибка ACTION_RELOAD: $msg")
                    }
                }
                return START_STICKY
            }
            ACTION_CLEAR_CACHE -> {
                AppSettings.logI("VPN", "Сброс кэша DNS-резолвера")
                vpnControlHandler.post { resolver.clearCache() }
                return START_STICKY
            }
            ACTION_UPDATE_TG_POOL -> {
                vpnControlHandler.post {
                    val freshPool = AppSettings.loadTelegramSocksPool(this)
                    AppSettings.logI("TG_RELAY", "Горячее обновление пула из UI (${freshPool.size} прокси)")
                    telegramRelay?.updatePool(freshPool, forceSwitchToBest = true, preVerified = true)
                }
                return START_STICKY
            }
            ACTION_TG_CHECK_NOW -> {
                telegramRelay?.triggerImmediateCheck(bypassCooldown = true)
                return START_STICKY
            }
            ACTION_VLESS_POOL_UPDATED -> {
                vpnControlHandler.post {
                    val fresh = AppSettings.loadVlessPool(this)
                    vlessEngine?.updatePool(fresh)
                    updateNotification()
                }
                return START_STICKY
            }
            ACTION_VLESS_SWITCH_NODE -> {
                val nodeId = intent.getStringExtra(EXTRA_VLESS_NODE_ID).orEmpty()
                vpnControlHandler.post {
                    val node = AppSettings.loadVlessPool(this).firstOrNull { it.id == nodeId }
                    if (node != null) {
                        vlessEngine?.switchToNodeAsync(node)
                        updateNotification()
                    }
                }
                return START_STICKY
            }
            ACTION_VLESS_NEXT_RESERVE -> {
                vlessEngine?.switchToNextReserveAsync("переключение по кнопке")
                return START_STICKY
            }
            ACTION_VLESS_CHECK_NOW -> {
                vlessEngine?.checkNowAsync()
                return START_STICKY
            }
            ACTION_AI_NEXT_DNS -> {
                runAiSwitchNextAsync("ручное переключение из уведомления")
                return START_STICKY
            }
            ACTION_AI_CHECK_NOW -> {
                runAiWatchdogTickAsync(manual = true)
                return START_STICKY
            }
            else -> {
                if (intent == null || intent.action == VpnService.SERVICE_INTERFACE) {
                    AppSettings.logI("VPN", "Старт VPN от системы (Always-on VPN / перезапуск сервиса)")
                }
                startForegroundSafe()
                vpnControlHandler.post {
                    try {
                        val cfg = AppSettings.load(this)
                        val pins = AppSettings.loadRankedRoutes(this)
                        currentSettings = cfg
                        resolver.updatePinnedRoutes(pins)
                        if (!running.get()) {
                            startVpn()
                        } else {
                            if (cfg.tunnelFingerprint() != activeTunnelFingerprint) {
                                scheduleDebouncedTunnelRestart()
                            } else {
                                resolver.clearCache()
                                updateNotification()
                            }
                        }
                    } catch (t: Throwable) {
                        val msg = t.message ?: t.javaClass.simpleName
                        AppSettings.logE("VPN", "Ошибка обработки команды старта: $msg")
                        VpnStateBus.setRunning(false, error = "Ошибка запуска VPN: $msg")
                        postAlertNotification("Ошибка запуска VPN", msg)
                        stopVpn(stopServiceSelf = true)
                    }
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        AppSettings.logW("VPN", "Система отозвала разрешение VPN (onRevoke)")
        vpnControlHandler.post { stopVpn(stopServiceSelf = true) }
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn(stopServiceSelf = false)
        try { vpnControlThread.quitSafely() } catch (_: Exception) {}
        super.onDestroy()
    }

    private fun applyAppWhitelistToBuilder(builder: Builder, cfg: SettingsSnapshot) {
        if (cfg.useAppWhitelist && cfg.whitelistedApps.isNotEmpty()) {
            var added = 0
            for (pkg in cfg.whitelistedApps) {
                if (pkg == packageName) continue
                try {
                    builder.addAllowedApplication(pkg)
                    added++
                } catch (e: Exception) {
                    AppSettings.logW("VPN", "Белый список: не найдено $pkg (${e.message})")
                }
            }
            if (added > 0) {
                AppSettings.logI("VPN", "Белый список АКТИВЕН: через VPN идут $added выбранных приложений")
                return
            }
            AppSettings.logW("VPN", "Белый список включён, но ни одного установленного приложения не найдено — пропускаю весь трафик")
        }
        if (cfg.plusBypassRuApps) {
            var ruBypassed = 0
            for (pkg in RuAppBypassCatalog.RU_BYPASS_PACKAGES) {
                if (pkg == packageName) continue
                try {
                    builder.addDisallowedApplication(pkg)
                    ruBypassed++
                } catch (_: Exception) {
                }
            }
            if (ruBypassed > 0) {
                AppSettings.logI("PLUS_RU", "Автообход РФ-банков/госсервисов: исключено $ruBypassed приложений")
            }
        }
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }
    }

    private fun startExtensionHeartbeatLoop(
        endpointsCsv: String,
        session: ExtensionSession,
        fallbackSrv: RemoteVpnServer,
        gen: Int
    ) {
        heartbeatRunnable?.let { reloadHandler.removeCallbacks(it) }
        val r = object : Runnable {
            override fun run() {
                if (!running.get() || vpnGeneration.get() != gen) return
                thread(name = "ExtHeartbeat", isDaemon = true) {
                    val cur = activeExtensionSession ?: return@thread
                    if (cur.sessionSecret.isBlank()) return@thread
                    val hb = ExtensionProtocolClient.heartbeatSession(
                        endpointsCsv = endpointsCsv,
                        sessionId = cur.sessionId,
                        sessionSecret = cur.sessionSecret,
                        fallbackServer = fallbackSrv
                    )
                    if (hb.isSuccess) {
                        activeExtensionSession = hb.getOrThrow()
                    }
                }
                if (running.get() && vpnGeneration.get() == gen) {
                    reloadHandler.postDelayed(this, 60_000L)
                }
            }
        }
        heartbeatRunnable = r
        reloadHandler.postDelayed(r, 60_000L)
    }

    private fun cancelPendingTunnelRestart() {
        pendingTunnelRestart?.let { vpnControlHandler.removeCallbacks(it) }
        pendingTunnelRestart = null
    }

    private fun scheduleDebouncedTunnelRestart() {
        vpnControlHandler.post {
            pendingTunnelRestart?.let { vpnControlHandler.removeCallbacks(it) }
            val task = Runnable {
                pendingTunnelRestart = null
                if (!running.get()) return@Runnable
                val cfg = AppSettings.load(this)
                currentSettings = cfg
                resolver.updatePinnedRoutes(AppSettings.loadRankedRoutes(this))
                if (cfg.tunnelFingerprint() == activeTunnelFingerprint) return@Runnable
                val nextEffectiveTg = effectiveTelegramModeFor(cfg)
                val keepRelay = nextEffectiveTg != TelegramProxyMode.OFF &&
                    telegramRelay?.isRunning() == true &&
                    telegramRelay?.activeMode() == nextEffectiveTg
                stopVpn(stopServiceSelf = false, preserveTelegramRelay = keepRelay)
                startVpn()
            }
            pendingTunnelRestart = task
            vpnControlHandler.postDelayed(task, 600L)
        }
    }

    private fun effectiveTelegramModeFor(cfg: SettingsSnapshot): TelegramProxyMode {
        val raw = cfg.tgProxyModeEnum()
        if (raw == TelegramProxyMode.OFF) return TelegramProxyMode.OFF
        return if (!cfg.dpiEnabled && raw == TelegramProxyMode.AUTO_VPN_TRANSPARENT) {
            TelegramProxyMode.LOCAL_BRIDGE
        } else {
            raw
        }
    }

    private fun startVpn() {
        try {
            if (tunInterface != null || localDnsServer != null || dpiClient != null || running.get()) {
                val prevCfg = currentSettings ?: AppSettings.load(this)
                val nextEffectiveTg = effectiveTelegramModeFor(prevCfg)
                val keepRelay = nextEffectiveTg != TelegramProxyMode.OFF &&
                    telegramRelay?.isRunning() == true &&
                    telegramRelay?.activeMode() == nextEffectiveTg
                stopVpn(stopServiceSelf = false, preserveTelegramRelay = keepRelay)
            }
            var cfg = currentSettings ?: AppSettings.load(this)
            val netId = WifiProfileMonitor.queryCurrentNetwork(this)
            lastHandledBgNetIdentity = netId
            val effectiveVless = AppSettings.resolveEffectiveVlessForNetwork(this, cfg, netId.kind)
            if (effectiveVless != cfg.vlessEnabled) {
                AppSettings.logI("VLESS_AUTO", "Авторежим БС при старте (${netId.displayLabel()}): vless=${effectiveVless}")
                cfg = cfg.copy(vlessEnabled = effectiveVless)
                currentSettings = cfg
                AppSettings.save(this, cfg)
            }

            resolver.updateSystemDirectDns(WifiProfileMonitor.getUnderlyingIpv4DnsServers(this))
            resolver.resetConnections()
            resolver.setExtraFallbackProviders(AppSettings.loadImportedDnsStrategies(this))
            val gen = vpnGeneration.incrementAndGet()
            startForegroundSafe()
            registerWakeAndNetworkWatchers()
            startHourlyWifiVlessSyncLoop()
            startAiWatchdogLoop()
            if (cfg.plusTgWsEnabled && !TgWsPlusManager.isRunning() && TgWsPlusManager.isAvailable()) {
                TgWsPlusManager.startAsync(this)
            }
            if (netId.kind == ActiveNetKind.WIFI || netId.kind == ActiveNetKind.ETHERNET) {
                maybeRunHourlyWifiVlessSync()
            }

            if (cfg.vlessEnabled || cfg.dpiEnabled) {
                startSimultaneousDpiAndDns(cfg, gen)
            } else {
                startDnsOnlyVpn(cfg, gen)
            }
        } catch (t: Throwable) {
            val msg = t.message ?: t.javaClass.simpleName
            AppSettings.logE("VPN", "Критическая ошибка startVpn: $msg")
            VpnStateBus.setRunning(false, error = "Ошибка запуска VPN: $msg")
            postAlertNotification("Ошибка запуска VPN", msg)
            stopVpn(stopServiceSelf = true)
        }
    }

    private fun registerWakeAndNetworkWatchers() {
        if (wakeReceiver == null) {
            val r = object : BroadcastReceiver() {
                override fun onReceive(context: Context?, intent: Intent?) {
                    val act = intent?.action ?: return
                    if (act == Intent.ACTION_SCREEN_ON || act == Intent.ACTION_USER_PRESENT) {
                        onDeviceWakeOrNetworkReturn(act)
                    }
                }
            }
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_USER_PRESENT)
            }
            try {
                ContextCompat.registerReceiver(this, r, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
                wakeReceiver = r
            } catch (_: Exception) {
            }
        }
        if (defaultNetCallback == null) {
            lastBgCapsSig = ""
            try {
                val cm = getSystemService(ConnectivityManager::class.java)
                val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                        override fun onAvailable(network: Network) {
                            val caps = try { cm?.getNetworkCapabilities(network) } catch (_: Exception) { null }
                            if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                                lastBgCapsSig = WifiProfileMonitor.capsSignature(caps)
                                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                                    latestBgWifiCaps = caps
                                    WifiProfileMonitor.rememberWifiSsidFromCaps(caps)
                                }
                            }
                            scheduleDebouncedBackgroundNetworkChange("NETWORK_AVAILABLE")
                        }

                        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                            val sig = WifiProfileMonitor.capsSignature(caps)
                            if (sig.isNotEmpty() && sig == lastBgCapsSig) return
                            lastBgCapsSig = sig
                            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                                latestBgWifiCaps = caps
                                WifiProfileMonitor.rememberWifiSsidFromCaps(caps)
                            }
                            scheduleDebouncedBackgroundNetworkChange("NETWORK_CAPS")
                        }

                        override fun onLost(network: Network) {
                            lastBgCapsSig = ""
                            scheduleDebouncedBackgroundNetworkChange("NETWORK_LOST")
                        }
                    }
                } else {
                    object : ConnectivityManager.NetworkCallback() {
                        override fun onAvailable(network: Network) {
                            val caps = try { cm?.getNetworkCapabilities(network) } catch (_: Exception) { null }
                            if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                                lastBgCapsSig = WifiProfileMonitor.capsSignature(caps)
                                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                                    latestBgWifiCaps = caps
                                }
                            }
                            scheduleDebouncedBackgroundNetworkChange("NETWORK_AVAILABLE")
                        }

                        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                            val sig = WifiProfileMonitor.capsSignature(caps)
                            if (sig.isNotEmpty() && sig == lastBgCapsSig) return
                            lastBgCapsSig = sig
                            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                                latestBgWifiCaps = caps
                            }
                            scheduleDebouncedBackgroundNetworkChange("NETWORK_CAPS")
                        }

                        override fun onLost(network: Network) {
                            lastBgCapsSig = ""
                            scheduleDebouncedBackgroundNetworkChange("NETWORK_LOST")
                        }
                    }
                }
                val req = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                cm?.registerNetworkCallback(req, cb)
                defaultNetCallback = cb
            } catch (_: Exception) {
            }
        }
    }

    private fun unregisterWakeAndNetworkWatchers() {
        pendingBgNetChange?.let { vpnControlHandler.removeCallbacks(it) }
        pendingBgNetChange = null
        latestBgWifiCaps = null
        lastBgCapsSig = ""
        wakeReceiver?.let {
            try { unregisterReceiver(it) } catch (_: Exception) {}
        }
        wakeReceiver = null
        defaultNetCallback?.let { cb ->
            try {
                val cm = getSystemService(ConnectivityManager::class.java)
                cm?.unregisterNetworkCallback(cb)
            } catch (_: Exception) {
            }
        }
        defaultNetCallback = null
    }

    /**
     * Антидребезг фоновой смены сети (2.5 секунды) на выделенном фоновом HandlerThread:
     * исключает ANR/зависание UI при Wi-Fi <-> 4G/5G и каскадные перезапуски туннеля.
     */
    private fun scheduleDebouncedBackgroundNetworkChange(reason: String) {
        if (!running.get()) return
        vpnControlHandler.post {
            pendingBgNetChange?.let { vpnControlHandler.removeCallbacks(it) }
            val task = Runnable {
                pendingBgNetChange = null
                applySettledBackgroundNetworkChange(reason)
            }
            pendingBgNetChange = task
            vpnControlHandler.postDelayed(task, WifiProfileMonitor.DEFAULT_SWITCH_DEBOUNCE_MS)
        }
    }

    private fun applySettledBackgroundNetworkChange(reason: String) {
        if (!running.get()) return
        try {
            val id = WifiProfileMonitor.queryCurrentNetwork(this, latestBgWifiCaps)
            if (id.kind != ActiveNetKind.WIFI) {
                latestBgWifiCaps = null
            }
            if (id.kind == ActiveNetKind.NONE) return

            val prevId = lastHandledBgNetIdentity
            val networkActuallyChanged = prevId == null || prevId != id
            lastHandledBgNetIdentity = id

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                try { setUnderlyingNetworks(null) } catch (_: Exception) {}
            }

            val netKey = id.networkKey()
            val autoSwitchBlocked = netKey.isNotEmpty() && AppSettings.isAutoSwitchBlockedForNetwork(this, netKey)

            // 1. Автопереключение профиля провайдера
            val matched = when (id.kind) {
                ActiveNetKind.WIFI -> if (id.wifiSsid.isNotBlank()) AppSettings.findProfileForWifi(this, id.wifiSsid) else null
                ActiveNetKind.MOBILE -> AppSettings.findMobileProfile(this)
                else -> null
            }
            val curId = AppSettings.getActiveProfileId(this)
            var needReload = false
            if (!autoSwitchBlocked && matched != null && matched.id != curId) {
                AppSettings.logI("WIFI", "Автопереключение профиля в фоне (${id.displayLabel()}) → ${matched.name}")
                AppSettings.switchProfile(this, matched.id)
                needReload = true
            }

            // 2. Автопереключение БС/VLESS: Wi-Fi = ВЫКЛ, Мобильная сеть = ВКЛ
            val freshCfg = AppSettings.load(this)
            var desiredVless = AppSettings.resolveEffectiveVlessForNetwork(this, freshCfg, id.kind)
            if (id.kind == ActiveNetKind.MOBILE && freshCfg.vlessAutoDetectWhitelist && AppSettings.getVlessManualOverrideTransport(this).isEmpty()) {
                val wlRes = ru.muratoptimizer.smartdns.vless.WhitelistDetector.detectBlocking(this)
                if (wlRes == ru.muratoptimizer.smartdns.vless.WhitelistDetector.Result.WHITELIST_DETECTED) {
                    desiredVless = true
                } else if (wlRes == ru.muratoptimizer.smartdns.vless.WhitelistDetector.Result.OPEN_INTERNET) {
                    desiredVless = false
                }
            }
            if (desiredVless != freshCfg.vlessEnabled) {
                AppSettings.logI(
                    "VLESS_AUTO",
                    "Смена сети (${id.displayLabel()}): автопереключение БС/VLESS -> ${if (desiredVless) "ВКЛ" else "ВЫКЛ"}"
                )
                val updated = freshCfg.copy(vlessEnabled = desiredVless)
                currentSettings = updated
                AppSettings.save(this, updated)
                needReload = true
            }

            // 3. На Wi-Fi проверяем часовое фоновое обновление списков БС (без переключения активного узла)
            if (id.kind == ActiveNetKind.WIFI || id.kind == ActiveNetKind.ETHERNET) {
                maybeRunHourlyWifiVlessSync()
            }

            if (needReload) {
                scheduleDebouncedTunnelRestart()
                return
            }
            if (!networkActuallyChanged) {
                return
            }
        } catch (_: Exception) {
        }
        onDeviceWakeOrNetworkReturn(reason)
    }

    private fun startAiWatchdogLoop() {
        stopAiWatchdogLoop()
        aiWatchdog.reset()
        val r = object : Runnable {
            override fun run() {
                if (!running.get()) return
                runAiWatchdogTickAsync(manual = false)
                reloadHandler.postDelayed(this, 60_000L)
            }
        }
        aiWatchdogRunnable = r
        reloadHandler.postDelayed(r, 60_000L)
    }

    private fun stopAiWatchdogLoop() {
        aiWatchdogRunnable?.let { reloadHandler.removeCallbacks(it) }
        aiWatchdogRunnable = null
        aiWatchdog.cancel()
    }

    private fun runAiWatchdogTickAsync(manual: Boolean) {
        if (!running.get()) return
        val cfg = currentSettings ?: AppSettings.load(this)
        if (!cfg.dnsEnabled || cfg.vlessEnabled) return
        val isDpiMode = cfg.dpiEnabled || cfg.vlessEnabled
        val activeLocalDnsPort = localDnsServer?.boundPort ?: DpiProtocol.LOCAL_SMARTDNS_PORT
        thread(name = "AiWatchdogTick", isDaemon = true) {
            aiWatchdog.runPeriodicCheck(
                context = this,
                resolver = resolver,
                isDpiMode = isDpiMode,
                healthCheck = { isHealthy() },
                onRestartTunnel = {
                    vpnControlHandler.post {
                        if (running.get()) {
                            stopVpn(stopServiceSelf = false, preserveTelegramRelay = true)
                            startVpn()
                        }
                    }
                },
                onStrategyApplied = { _, _ ->
                    currentSettings = AppSettings.load(this)
                    reloadHandler.post {
                        updateNotification()
                        SmartDnsTileService.requestTileRefresh(this)
                        PorivNetWidgetProvider.requestUpdateAll(this)
                    }
                },
                onNotify = { title, msg -> postAlertNotification(title, msg) },
                manual = manual,
                localDnsPort = activeLocalDnsPort
            )
        }
    }

    private fun runAiSwitchNextAsync(reason: String) {
        if (!running.get()) return
        val cfg = currentSettings ?: AppSettings.load(this)
        if (!cfg.dnsEnabled || cfg.vlessEnabled) return
        postAlertNotification("SmartDNS", "Переключаю на следующий рабочий DNS для Gemini…")
        thread(name = "AiSwitchNextDns", isDaemon = true) {
            aiWatchdog.switchToNextWorkingDns(
                context = this,
                reason = reason,
                resolver = resolver,
                onStrategyApplied = { _, _ ->
                    currentSettings = AppSettings.load(this)
                    reloadHandler.post {
                        updateNotification()
                        SmartDnsTileService.requestTileRefresh(this)
                        PorivNetWidgetProvider.requestUpdateAll(this)
                    }
                },
                onNotify = { title, msg -> postAlertNotification(title, msg) },
                autoRefetchIfExhausted = true
            )
        }
    }

    private fun postAlertNotification(title: String, message: String) {
        try {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val ch = NotificationChannel(
                    ALERT_CHANNEL_ID,
                    "Уведомления SmartDNS (автопереключение)",
                    NotificationManager.IMPORTANCE_DEFAULT
                )
                nm.createNotificationChannel(ch)
            }
            val openIntent = PendingIntent.getActivity(
                this, 10, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val n = NotificationCompat.Builder(this, ALERT_CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_tile_smartdns)
                .setContentTitle(title)
                .setContentText(message)
                .setStyle(NotificationCompat.BigTextStyle().bigText(message))
                .setAutoCancel(true)
                .setContentIntent(openIntent)
                .build()
            nm.notify(ALERT_NOTIF_ID, n)
        } catch (_: Exception) {
        }
    }

    private fun startHourlyWifiVlessSyncLoop() {
        stopHourlyWifiVlessSyncLoop()
        val r = object : Runnable {
            override fun run() {
                if (!running.get()) return
                maybeRunHourlyWifiVlessSync()
                // Проверяем раз в 15 минут; реальная загрузка идёт ровно раз в час и только на Wi-Fi
                reloadHandler.postDelayed(this, 15L * 60_000L)
            }
        }
        vlessWifiSyncRunnable = r
        reloadHandler.postDelayed(r, 15L * 60_000L)
    }

    private fun stopHourlyWifiVlessSyncLoop() {
        vlessWifiSyncRunnable?.let { reloadHandler.removeCallbacks(it) }
        vlessWifiSyncRunnable = null
    }

    private fun maybeRunHourlyWifiVlessSync() {
        val cfg = currentSettings ?: AppSettings.load(this)
        if (!cfg.vlessWifiHourlySync) return
        val net = WifiProfileMonitor.queryCurrentNetwork(this)
        if (net.kind != ActiveNetKind.WIFI && net.kind != ActiveNetKind.ETHERNET) return

        val lastMs = AppSettings.getVlessLastSyncMs(this)
        val elapsed = System.currentTimeMillis() - lastMs
        if (lastMs > 0L && elapsed < 3_600_000L) return
        if (!vlessBgSyncRunning.compareAndSet(false, true)) return

        thread(name = "VlessWifiHourlySync", isDaemon = true) {
            try {
                AppSettings.logI("VLESS_SYNC", "Запуск часового фонового обновления списков БС по Wi-Fi…")
                val sources = AppSettings.loadVlessSources(this)
                val op = MobileOperatorProfile.resolveEffective(this, cfg.vlessOperatorCode)
                val summary = VlessSubscriptionTester.downloadListsOnly(
                    context = this,
                    sources = sources,
                    excludeRuNodes = cfg.vlessExcludeRuNodes,
                    preferMobileReality = cfg.vlessPreferMobileReality,
                    operator = op
                )
                if (summary.deduplicated > 0) {
                    // Мягко обновляем резерв в движке БЕЗ переключения текущего активного узла!
                    vlessEngine?.updatePool(summary.reservePool)
                    AppSettings.logI(
                        "VLESS_SYNC",
                        "✓ Фоновое обновление Wi-Fi завершено: +${summary.deduplicated} узлов (кэш: ${summary.totalCached}, активный узел не менялся)"
                    )
                }
            } catch (e: Exception) {
                AppSettings.logW("VLESS_SYNC", "Ошибка часового обновления Wi-Fi: ${e.message}")
            } finally {
                vlessBgSyncRunning.set(false)
            }
        }
    }

    private fun onDeviceWakeOrNetworkReturn(reason: String) {
        if (!running.get()) return
        val now = System.currentTimeMillis()
        if (now - lastWakeRefreshMs < 10_000L) return
        lastWakeRefreshMs = now
        AppSettings.logI("VPN", "Пробуждение/сеть ($reason) — сбрасываю соединения DNS и проверяю Telegram-прокси")
        resolver.resetConnections()
        telegramRelay?.triggerImmediateCheck(bypassCooldown = false)
        vlessEngine?.checkNowAsync()
    }

    private fun transitionToDnsOnlyFallback(cfg: SettingsSnapshot, reason: String) {
        val fallbackCfg = cfg.copy(dpiEnabled = false, vlessEnabled = false)
        currentSettings = fallbackCfg
        stopVpn(stopServiceSelf = false, preserveTelegramRelay = true)
        try {
            Thread.sleep(200L)
        } catch (_: InterruptedException) {
        }
        val nextGen = vpnGeneration.incrementAndGet()
        startForegroundSafe()
        registerWakeAndNetworkWatchers()
        startHourlyWifiVlessSyncLoop()
        startAiWatchdogLoop()
        startDnsOnlyVpn(fallbackCfg, nextGen, fallbackNotice = reason)
    }

    /**
     * Режим 1: ОДНОВРЕМЕННАЯ работа SmartDNS + ByeDPI.
     * - Локальный UDP+TCP DNS-сервер 127.0.0.1:1053 (SmartDnsResolver)
     * - Нативный процесс :native с ByeDPI SOCKS5 (127.0.0.1:1080) + C-редиректом 10.215.0.2/3:53 -> 127.0.0.1:<actualDnsPort>
     * - hev-socks5-tunnel поверх TUN (0.0.0.0/0)
     */
    private fun startSimultaneousDpiAndDns(cfg: SettingsSnapshot, gen: Int) {
        val dnsSrv = SmartDnsLocalDnsServer(
            port = DpiProtocol.LOCAL_SMARTDNS_PORT,
            resolver = resolver,
            settingsProvider = { currentSettings ?: AppSettings.load(this) }
        )
        if (!dnsSrv.start()) {
            if (cfg.dnsEnabled) {
                AppSettings.logW("VPN", "Не удалось запустить локальный DNS 127.0.0.1:${DpiProtocol.LOCAL_SMARTDNS_PORT} — откат на прямой SmartDNS")
                val fallbackCfg = cfg.copy(dpiEnabled = false, vlessEnabled = false)
                currentSettings = fallbackCfg
                startDnsOnlyVpn(fallbackCfg, gen, fallbackNotice = "Локальный DNS-порт занят — включён прямой SmartDNS")
            } else {
                val msg = "Не удалось запустить локальный DNS 127.0.0.1:${DpiProtocol.LOCAL_SMARTDNS_PORT}"
                VpnStateBus.setRunning(false, error = msg)
                postAlertNotification("Ошибка запуска VPN", msg)
                stopVpn(stopServiceSelf = true)
            }
            return
        }
        val actualDnsPort = dnsSrv.boundPort

        var establishedMtu = if (cfg.vlessEnabled) 1500 else 8500
        fun establishWithMtu(mtu: Int): ParcelFileDescriptor? {
            val builder = Builder()
                .setSession(if (cfg.vlessEnabled) "PorivNet · VLESS БС" else "PorivNet")
                .setMtu(mtu)
                .addAddress(VIRTUAL_CLIENT_IP, 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(VIRTUAL_DNS_1)
                .addDnsServer(VIRTUAL_DNS_2)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            applyAppWhitelistToBuilder(builder, cfg)
            return builder.establish()
        }

        var lastEstablishErr = ""
        var pfd: ParcelFileDescriptor? = try {
            establishWithMtu(establishedMtu)
        } catch (exc: Exception) {
            lastEstablishErr = exc.message ?: exc.javaClass.simpleName
            AppSettings.logE("VPN", "builder.establish() (DPI+DNS, mtu=$establishedMtu) exception: $lastEstablishErr")
            null
        }
        if (pfd == null && establishedMtu != 1500) {
            AppSettings.logW("VPN", "builder.establish() с mtu=$establishedMtu не удался — пробую стандартный mtu=1500")
            try { Thread.sleep(200L) } catch (_: InterruptedException) {}
            establishedMtu = 1500
            pfd = try {
                establishWithMtu(1500)
            } catch (exc: Exception) {
                lastEstablishErr = exc.message ?: exc.javaClass.simpleName
                AppSettings.logE("VPN", "builder.establish() (DPI+DNS, mtu=1500) exception: $lastEstablishErr")
                null
            }
        }
        if (pfd == null) {
            try { Thread.sleep(250L) } catch (_: InterruptedException) {}
            pfd = try {
                establishWithMtu(establishedMtu)
            } catch (exc: Exception) {
                lastEstablishErr = exc.message ?: exc.javaClass.simpleName
                AppSettings.logE("VPN", "builder.establish() (DPI+DNS, retry) exception: $lastEstablishErr")
                null
            }
        }
        if (pfd == null) {
            try { dnsSrv.stop() } catch (_: Exception) {}
            val msg = if (lastEstablishErr.isNotBlank()) {
                "Не удалось поднять TUN-интерфейс VPN: $lastEstablishErr"
            } else {
                "Не удалось поднять TUN-интерфейс VPN (проверьте разрешение VPN и отключите другой VPN)"
            }
            VpnStateBus.setRunning(false, error = msg)
            postAlertNotification("Ошибка запуска VPN", msg)
            stopVpn(stopServiceSelf = true)
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
            try { setUnderlyingNetworks(null) } catch (_: Exception) {}
        }
        localDnsServer = dnsSrv
        tunInterface = pfd
        activeTunnelFingerprint = cfg.tunnelFingerprint()
        running.set(true)

        val tgMode = cfg.tgProxyModeEnum()
        var activeTgRelayPort = 0
        if (tgMode != TelegramProxyMode.OFF) {
            val existingRelay = telegramRelay
            if (existingRelay != null && existingRelay.isRunning() && existingRelay.activeMode() == tgMode) {
                if (tgMode == TelegramProxyMode.AUTO_VPN_TRANSPARENT) {
                    activeTgRelayPort = TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT
                }
            } else {
                try { existingRelay?.stop() } catch (_: Exception) {}
                val relay = TelegramLocalSocksRelay(this, protectSocket = { sock -> protect(sock) })
                if (relay.start(tgMode, AppSettings.loadTelegramSocksPool(this))) {
                    telegramRelay = relay
                    if (tgMode == TelegramProxyMode.AUTO_VPN_TRANSPARENT) {
                        activeTgRelayPort = TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT
                    }
                }
            }
        } else {
            try { telegramRelay?.stop() } catch (_: Exception) {}
            telegramRelay = null
        }

        val chosenRemoteServer = if (cfg.remoteServerVpnEnabled) {
            AppSettings.loadRemoteServers(this).firstOrNull { it.id == cfg.activeRemoteServerId }
        } else null

        var targetProxyHost = DpiProtocol.VPN_PROXY_HOST
        var targetProxyPort = DpiProtocol.VPN_PROXY_PORT
        var useRemoteBridge = false
        val wantVlessXray = cfg.vlessEnabled

        val effectiveMaxMin = cfg.sessionMaxMinutes.coerceIn(1, 1440)
        if (!wantVlessXray && chosenRemoteServer != null && chosenRemoteServer.host.isNotBlank() && chosenRemoteServer.port in 1..65535) {
            var negotiatedServer = chosenRemoteServer
            val sessRes = ExtensionProtocolClient.connectSession(
                endpointsCsv = cfg.remoteApiEndpoints,
                server = chosenRemoteServer,
                existingSessionSecret = activeExtensionSession?.sessionSecret
            )
            if (sessRes.isSuccess) {
                val sess = sessRes.getOrThrow()
                activeExtensionSession = sess
                negotiatedServer = sess.proxy.copy(
                    id = chosenRemoteServer.id,
                    name = if (chosenRemoteServer.isCustom) chosenRemoteServer.name else sess.proxy.name,
                    isCustom = chosenRemoteServer.isCustom
                )
                AppSettings.logI("EXT_PROTO", "Сессия получена: id=${sess.sessionId}, узел=${negotiatedServer.host}:${negotiatedServer.port} (${negotiatedServer.transport.label}), exp=${sess.expiresAt}")
                startExtensionHeartbeatLoop(cfg.remoteApiEndpoints, sess, negotiatedServer, gen)
            } else {
                AppSettings.logW("EXT_PROTO", "API сессии (${sessRes.exceptionOrNull()?.message}) — подключаюсь напрямую к ${chosenRemoteServer.host}:${chosenRemoteServer.port}")
            }

            val bridge = RemoteServerTunnelBridge(
                server = negotiatedServer,
                listenPort = 1091,
                maxSessionMinutes = effectiveMaxMin,
                protectSocket = { s -> protect(s) },
                onSessionLimitReached = { srv ->
                    if (running.get() && vpnGeneration.get() == gen && cfg.autoReconnectSameServer) {
                        AppSettings.logI("SRV_VPN", "Сессия ${effectiveMaxMin} мин завершена — переподключаюсь к тому же серверу ${srv.name} (${srv.host}:${srv.port})")
                        vpnControlHandler.postDelayed({
                            if (running.get() && vpnGeneration.get() == gen) {
                                stopVpn(stopServiceSelf = false, preserveTelegramRelay = true)
                                startVpn()
                            }
                        }, 300L)
                    }
                }
            )
            if (bridge.start()) {
                remoteServerBridge = bridge
                targetProxyHost = "127.0.0.1"
                targetProxyPort = 1091
                useRemoteBridge = true
                AppSettings.logI("SRV_VPN", "VPN-туннель направлен на сервер ${chosenRemoteServer.displayLabel()} (${chosenRemoteServer.host}:${chosenRemoteServer.port})")
            } else {
                AppSettings.logW("SRV_VPN", "Не удалось запустить мост к ${chosenRemoteServer.name} — fallback на локальный DPIOff")
            }
        }

        val tgIpsetPath = if (activeTgRelayPort > 0) ensureTelegramBypassIpsetFile() else null
        val hostCachePath = if (cfg.plusHostAutolearnEnabled && !wantVlessXray) {
            PlusBlobAndFlowsealManager.resolveHostCacheFilePath(this, cfg.activeProfileId, cfg.dpiCommand)
        } else null
        val argv = DpiCatalog.buildByeDpiArgv(
            command = cfg.dpiCommand,
            host = DpiProtocol.VPN_PROXY_HOST,
            port = DpiProtocol.VPN_PROXY_PORT,
            sni = cfg.dpiSni,
            skipDesyncIpsetPath = tgIpsetPath,
            context = this,
            hostCacheFilePath = hostCachePath
        )
        AppSettings.logI("VPN", "Запуск режима [${cfg.activeEngineSummary()}]: proxy=$targetProxyHost:$targetProxyPort (remote=$useRemoteBridge), dnsPort=$actualDnsPort, mtu=$establishedMtu, tgRelayPort=$activeTgRelayPort")
        AppSettings.logNet(this, "VPN_DPI_DNS_START")

        val client = DpiNativeClient(this, DpiNativeService::class.java, ":native")
        client.onUnexpectedExit = { err ->
            vpnControlHandler.post {
                if (running.get() && vpnGeneration.get() == gen) {
                    AppSettings.logE("DPI", "Нативный DPIOff остановился: $err")
                    if (cfg.dnsEnabled) {
                        postAlertNotification("DPIOff остановился — включён SmartDNS", err)
                        transitionToDnsOnlyFallback(cfg, "DPIOff остановился: $err")
                    } else {
                        VpnStateBus.setRunning(false, error = "DPIOff: $err")
                        postAlertNotification("DPIOff остановился", err)
                        stopVpn(stopServiceSelf = true)
                    }
                }
            }
        }
        dpiClient = client

        VpnStateBus.setRunning(
            running = true,
            dpiActive = true,
            banner = if (wantVlessXray) "Запуск VLESS (БС)…" else "Запуск ${cfg.activeEngineSummary()}…"
        )

        thread(name = "DpiVpnStarter", isDaemon = true) {
            try {
                var effProxyHost = targetProxyHost
                var effProxyPort = targetProxyPort
                var useVlessXray = false

                if (wantVlessXray) {
                    if (vpnGeneration.get() != gen || !running.get()) return@thread
                    var vPool = AppSettings.loadVlessPool(this)
                    if (vPool.isEmpty()) {
                        val cached = AppSettings.loadVlessDownloadedCache(this)
                        if (cached.isNotEmpty()) {
                            val effOp = MobileOperatorProfile.resolveEffective(this, cfg.vlessOperatorCode)
                            vPool = VlessCatalog.sortPool(
                                cached.take(400),
                                ru.muratoptimizer.smartdns.vless.VlessSortMode.BY_COVERAGE,
                                cfg.vlessPreferMobileReality,
                                effOp
                            )
                        }
                    }
                    if (vPool.isEmpty()) {
                        AppSettings.logW("VLESS", "Резерв и кэш VLESS пусты — запускаю SmartDNS + DPIOff до первой загрузки списков на Wi-Fi")
                    } else {
                        val engine = VlessXrayEngine(
                            context = this,
                            onActiveNodeChanged = { newNode ->
                                try {
                                    val latest = currentSettings ?: AppSettings.load(this)
                                    if (latest.vlessActiveNodeId != newNode.id) {
                                        val upd = latest.copy(vlessActiveNodeId = newNode.id)
                                        currentSettings = upd
                                        AppSettings.save(this, upd)
                                    }
                                    updateNotification()
                                } catch (_: Exception) {
                                }
                            }
                        )
                        vlessEngine = engine
                        val (vOk, vErr) = engine.start(
                            pool = vPool,
                            preferredNodeId = cfg.vlessActiveNodeId,
                            autoFailover = cfg.vlessAutoFailover,
                            bypassRu = cfg.vlessBypassRuDirect
                        )
                        if (vpnGeneration.get() != gen || !running.get()) {
                            try { engine.stop() } catch (_: Exception) {}
                            return@thread
                        }
                        if (vOk) {
                            effProxyHost = "127.0.0.1"
                            effProxyPort = VlessCatalog.LOCAL_VLESS_SOCKS_PORT
                            useVlessXray = true
                            AppSettings.logI("VLESS", "VPN-туннель направлен на Xray VLESS (127.0.0.1:${VlessCatalog.LOCAL_VLESS_SOCKS_PORT}, резерв ${vPool.size})")
                        } else {
                            vlessEngine = null
                            AppSettings.logE("VLESS", "Не удалось запустить Xray VLESS: $vErr — откат на SmartDNS + DPIOff")
                            if (!cfg.dpiEnabled) {
                                if (cfg.dnsEnabled) {
                                    AppSettings.logW("VLESS", "DPIOff выключен — переключаюсь на лёгкий режим Только SmartDNS")
                                    postAlertNotification("VLESS недоступен — включён SmartDNS", vErr)
                                    vpnControlHandler.post {
                                        if (running.get() && vpnGeneration.get() == gen) {
                                            transitionToDnsOnlyFallback(cfg, vErr)
                                        }
                                    }
                                } else {
                                    vpnControlHandler.post {
                                        if (running.get() && vpnGeneration.get() == gen) {
                                            VpnStateBus.setRunning(false, error = vErr)
                                            postAlertNotification("Ошибка VLESS", vErr)
                                            stopVpn(stopServiceSelf = true)
                                        }
                                    }
                                }
                                return@thread
                            }
                        }
                    }
                }

                val dupFd = try {
                    ParcelFileDescriptor.dup(pfd.fileDescriptor)
                } catch (e: Exception) {
                    AppSettings.logE("DPI", "ParcelFileDescriptor.dup error: ${e.message}")
                    null
                }
                if (dupFd == null) {
                    if (running.get() && vpnGeneration.get() == gen) {
                        val fdErr = "Ошибка передачи TUN fd в нативный процесс"
                        if (cfg.dnsEnabled) {
                            postAlertNotification("Переход на SmartDNS", fdErr)
                            vpnControlHandler.post {
                                if (running.get() && vpnGeneration.get() == gen) {
                                    transitionToDnsOnlyFallback(cfg, fdErr)
                                }
                            }
                        } else {
                            vpnControlHandler.post {
                                if (running.get() && vpnGeneration.get() == gen) {
                                    VpnStateBus.setRunning(false, error = fdErr)
                                    postAlertNotification("Ошибка запуска VPN", fdErr)
                                    stopVpn(stopServiceSelf = true)
                                }
                            }
                        }
                    }
                    return@thread
                }
                var (ok, err) = client.startBlocking(
                    args = argv,
                    host = effProxyHost,
                    port = effProxyPort,
                    dnsRedirectPort = actualDnsPort,
                    blockQuic = cfg.blockIpv6OnSmartDns,
                    tgRelayPort = if (useVlessXray) 0 else activeTgRelayPort,
                    tunFd = dupFd,
                    skipByeDpi = useVlessXray,
                    tunMtu = establishedMtu,
                    timeoutMs = 10_000L
                )
                try { dupFd.close() } catch (_: Exception) {}

                if (vpnGeneration.get() != gen) {
                    return@thread
                }

                if (!ok && running.get() && !useVlessXray &&
                    cfg.dpiCommand.trim() != DpiCatalog.DEFAULT_DPI_COMMAND &&
                    !err.contains("libhev-socks5-tunnel", ignoreCase = true)
                ) {
                    AppSettings.logW("DPI", "Старт с командой '${cfg.dpiCommand}' не удался ($err) — пробую стандартную команду DPIOff")
                    val retryFd = try {
                        ParcelFileDescriptor.dup(pfd.fileDescriptor)
                    } catch (_: Exception) {
                        null
                    }
                    if (retryFd != null) {
                        val defaultArgv = DpiCatalog.buildByeDpiArgv(
                            command = DpiCatalog.DEFAULT_DPI_COMMAND,
                            host = DpiProtocol.VPN_PROXY_HOST,
                            port = DpiProtocol.VPN_PROXY_PORT,
                            sni = cfg.dpiSni,
                            skipDesyncIpsetPath = tgIpsetPath,
                            context = this,
                            hostCacheFilePath = hostCachePath
                        )
                        val retryRes = client.startBlocking(
                            args = defaultArgv,
                            host = effProxyHost,
                            port = effProxyPort,
                            dnsRedirectPort = actualDnsPort,
                            blockQuic = cfg.blockIpv6OnSmartDns,
                            tgRelayPort = activeTgRelayPort,
                            tunFd = retryFd,
                            skipByeDpi = false,
                            tunMtu = establishedMtu,
                            timeoutMs = 10_000L
                        )
                        try { retryFd.close() } catch (_: Exception) {}
                        ok = retryRes.first
                        err = retryRes.second
                    }
                }

                if (vpnGeneration.get() != gen) {
                    return@thread
                }
                if (!ok || !running.get()) {
                    AppSettings.logE("DPI", "Ошибка старта DPIOff: $err")
                    if (running.get() && cfg.dnsEnabled) {
                        AppSettings.logW("VPN", "Нативный туннель недоступен ($err) — безопасный откат на режим Только SmartDNS")
                        postAlertNotification("DPIOff недоступен — включён SmartDNS", "Причина: $err")
                        vpnControlHandler.post {
                            if (running.get() && vpnGeneration.get() == gen) {
                                transitionToDnsOnlyFallback(cfg, err)
                            }
                        }
                    } else {
                        vpnControlHandler.post {
                            if (running.get() && vpnGeneration.get() == gen) {
                                VpnStateBus.setRunning(false, error = "Ошибка DPIOff: $err")
                                postAlertNotification("Ошибка запуска VPN", err)
                                stopVpn(stopServiceSelf = true)
                            }
                        }
                    }
                    return@thread
                }

                AppSettings.logI("VPN", "✓ Одновременный режим ${cfg.activeEngineSummary()} активен (SOCKS5:$effProxyPort + SmartDNS:$actualDnsPort)")
                VpnStateBus.setRunning(true, dpiActive = true, banner = cfg.activeEngineSummary())
                updateNotification()
                SmartDnsTileService.requestTileRefresh(this)
                PorivNetBsTileService.requestTileRefresh(this)
                PorivNetWidgetProvider.requestUpdateAll(this)
            } catch (t: Throwable) {
                val msg = t.message ?: t.javaClass.simpleName
                AppSettings.logE("VPN", "Исключение в DpiVpnStarter: $msg")
                if (running.get() && vpnGeneration.get() == gen) {
                    if (cfg.dnsEnabled) {
                        postAlertNotification("Сбой DPIOff — включён SmartDNS", msg)
                        vpnControlHandler.post {
                            if (running.get() && vpnGeneration.get() == gen) {
                                transitionToDnsOnlyFallback(cfg, "Сбой DPIOff: $msg")
                            }
                        }
                    } else {
                        vpnControlHandler.post {
                            if (running.get() && vpnGeneration.get() == gen) {
                                VpnStateBus.setRunning(false, error = "Ошибка запуска VPN: $msg")
                                postAlertNotification("Ошибка запуска VPN", msg)
                                stopVpn(stopServiceSelf = true)
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Режим 2: Только SmartDNS (лёгкий TUN только на 10.215.0.2/32 и 10.215.0.3/32 — нулевая нагрузка на видео/TCP).
     */
    private fun startDnsOnlyVpn(cfg: SettingsSnapshot, gen: Int, fallbackNotice: String = "") {
        val builder = Builder()
            .setSession("PorivNet")
            .setMtu(1500)
            .addAddress(VIRTUAL_CLIENT_IP, 32)
            .addDnsServer(VIRTUAL_DNS_1)
            .addDnsServer(VIRTUAL_DNS_2)
            .addRoute(VIRTUAL_DNS_1, 32)
            .addRoute(VIRTUAL_DNS_2, 32)

        applyAppWhitelistToBuilder(builder, cfg)

        var pfd: ParcelFileDescriptor? = null
        var lastEstablishErr = ""
        for (attempt in 1..3) {
            pfd = try {
                builder.establish()
            } catch (exc: Exception) {
                lastEstablishErr = exc.message ?: exc.javaClass.simpleName
                AppSettings.logE("VPN", "builder.establish() (DNS-only #$attempt) exception: $lastEstablishErr")
                null
            }
            if (pfd != null) break
            if (attempt < 3) {
                AppSettings.logW("VPN", "builder.establish() (DNS-only) вернул null — повтор через 250мс ($attempt/3)")
                try { Thread.sleep(250L) } catch (_: InterruptedException) { break }
            }
        }
        if (pfd == null) {
            val errText = if (lastEstablishErr.isNotBlank()) {
                "Не удалось поднять VPN-интерфейс: $lastEstablishErr"
            } else {
                "Не удалось поднять VPN-интерфейс (система вернула null — проверьте разрешение VPN и отключите другой VPN)"
            }
            VpnStateBus.setRunning(false, error = errText)
            postAlertNotification("Ошибка запуска VPN", errText)
            stopVpn(stopServiceSelf = true)
            return
        }

        AppSettings.logI("VPN", "TUN поднят (только SmartDNS): $VIRTUAL_CLIENT_IP/32, mode=${cfg.mode}, strat=${cfg.activeStrategyName.ifBlank { cfg.enabledProviderNames().joinToString(",") }}")
        AppSettings.logNet(this, "VPN_DNS_ONLY_START")

        tunInterface = pfd
        activeTunnelFingerprint = cfg.tunnelFingerprint()
        running.set(true)

        val tgMode = cfg.tgProxyModeEnum()
        if (tgMode != TelegramProxyMode.OFF) {
            val effectiveTgMode = if (tgMode == TelegramProxyMode.AUTO_VPN_TRANSPARENT) {
                AppSettings.logW("TG_RELAY", "DPIOff выключен: прозрачный перехват TCP недоступен, Telegram-релей запущен как локальный мост 127.0.0.1:${TelegramProxyCatalog.LOCAL_SOCKS5_BRIDGE_PORT}")
                TelegramProxyMode.LOCAL_BRIDGE
            } else {
                tgMode
            }
            val existingRelay = telegramRelay
            if (existingRelay == null || !existingRelay.isRunning() || existingRelay.activeMode() != effectiveTgMode) {
                try { existingRelay?.stop() } catch (_: Exception) {}
                val relay = TelegramLocalSocksRelay(this, protectSocket = { sock -> protect(sock) })
                if (relay.start(effectiveTgMode, AppSettings.loadTelegramSocksPool(this))) {
                    telegramRelay = relay
                }
            }
        } else {
            try { telegramRelay?.stop() } catch (_: Exception) {}
            telegramRelay = null
        }

        VpnStateBus.setRunning(
            running = true,
            dpiActive = false,
            banner = if (fallbackNotice.isNotBlank()) "SmartDNS (резервный режим)" else cfg.activeEngineSummary(),
            error = fallbackNotice
        )
        updateNotification()
        SmartDnsTileService.requestTileRefresh(this)
        PorivNetBsTileService.requestTileRefresh(this)
        PorivNetWidgetProvider.requestUpdateAll(this)

        val pool = Executors.newFixedThreadPool(16)
        workerPool = pool

        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)

        readerThread = Thread({
            val buf = ByteArray(2048)
            while (running.get() && vpnGeneration.get() == gen) {
                val len = try {
                    inputStream.read(buf)
                } catch (exc: Exception) {
                    if (running.get() && vpnGeneration.get() == gen) AppSettings.logW("TUN", "Ошибка чтения TUN: ${exc.message}")
                    -1
                }
                if (len <= 0) {
                    if (!running.get() || vpnGeneration.get() != gen) break
                    try { Thread.sleep(10) } catch (_: InterruptedException) { break }
                    continue
                }
                val parsed = Ipv4UdpPacket.parseUdpDns(buf, len) ?: continue
                pool.execute {
                    if (!running.get() || vpnGeneration.get() != gen) return@execute
                    val curCfg = currentSettings ?: AppSettings.load(this)
                    val dnsResp = resolver.resolvePacket(parsed.dnsPayload, curCfg)
                    val ipResp = Ipv4UdpPacket.buildUdpResponse(parsed, dnsResp)
                    synchronized(writeLock) {
                        if (running.get() && vpnGeneration.get() == gen) {
                            try { outputStream.write(ipResp) } catch (_: Exception) {}
                        }
                    }
                }
            }
        }, "SmartDnsTunReader").apply {
            isDaemon = true
            start()
        }
    }

    fun isHealthy(): Pair<Boolean, String> {
        if (!running.get() || !VpnStateBus.isRunning()) return false to "VPN остановлен"
        if (tunInterface == null) return false to "TUN-интерфейс отсутствует"
        val cfg = currentSettings ?: AppSettings.load(this)
        if ((cfg.dpiEnabled || cfg.vlessEnabled) && localDnsServer?.isAlive() != true) {
            return false to "локальный DNS :1053 не отвечает"
        }
        return true to "OK"
    }

    private fun stopVpn(stopServiceSelf: Boolean, preserveTelegramRelay: Boolean = false) {
        cancelPendingTunnelRestart()
        vpnGeneration.incrementAndGet()
        running.set(false)
        activeTunnelFingerprint = ""
        unregisterWakeAndNetworkWatchers()
        stopHourlyWifiVlessSyncLoop()
        stopAiWatchdogLoop()

        heartbeatRunnable?.let { reloadHandler.removeCallbacks(it) }
        heartbeatRunnable = null
        val prevSess = activeExtensionSession
        activeExtensionSession = null
        val srvBridge = remoteServerBridge
        remoteServerBridge = null
        try { srvBridge?.stop() } catch (_: Exception) {}

        val vEng = vlessEngine
        vlessEngine = null
        try { vEng?.stop() } catch (_: Exception) {}
        if (prevSess != null && prevSess.sessionSecret.isNotBlank()) {
            val ep = (currentSettings?.remoteApiEndpoints ?: ExtensionProtocolClient.PRIMARY_API_BASE)
            thread(name = "ExtDisconnect", isDaemon = true) {
                ExtensionProtocolClient.disconnectSession(ep, prevSess.sessionId, prevSess.sessionSecret)
            }
        }

        val c = dpiClient
        dpiClient = null
        if (c != null) {
            try { c.stopBlocking() } catch (_: Exception) {}
        }

        try { localDnsServer?.stop() } catch (_: Exception) {}
        localDnsServer = null

        if (!preserveTelegramRelay || stopServiceSelf) {
            try { telegramRelay?.stop() } catch (_: Exception) {}
            telegramRelay = null
        }

        try { tunInterface?.close() } catch (_: Exception) {}
        tunInterface = null

        try { workerPool?.shutdownNow() } catch (_: Exception) {}
        workerPool = null
        readerThread = null

        if (stopServiceSelf) {
            VpnStateBus.setRunning(false)
            SmartDnsTileService.requestTileRefresh(this)
        PorivNetBsTileService.requestTileRefresh(this)
        PorivNetWidgetProvider.requestUpdateAll(this)
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
            stopSelf()
        }
    }

    private fun ensureTelegramBypassIpsetFile(): String? {
        return try {
            val f = File(filesDir, "tg_bypass_ipset.txt")
            val content = DpiCatalog.TELEGRAM_BYPASS_CIDRS.joinToString("\n") + "\n"
            if (!f.exists() || f.readText() != content) {
                f.writeText(content)
            }
            f.absolutePath
        } catch (e: Exception) {
            AppSettings.logW("VPN", "Не удалось записать tg_bypass_ipset.txt: ${e.message}")
            null
        }
    }

    private fun startForegroundSafe() {
        try {
            val notif = buildNotification()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                try {
                    startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                } catch (t: Throwable) {
                    AppSettings.logW("VPN", "startForeground(SPECIAL_USE) fallback: ${t.message}")
                    startForeground(NOTIF_ID, notif)
                }
            } else {
                startForeground(NOTIF_ID, notif)
            }
        } catch (t: Throwable) {
            AppSettings.logE("VPN", "startForegroundSafe error: ${t.message ?: t.javaClass.simpleName}")
        }
    }

    private fun updateNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(NOTIF_ID, buildNotification())
    }

    private fun buildNotification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            nm?.createNotificationChannel(ch)
        }

        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, SmartDnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val nextDnsIntent = PendingIntent.getService(
            this, 2, Intent(this, SmartDnsVpnService::class.java).setAction(ACTION_AI_NEXT_DNS),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val cfg = currentSettings ?: AppSettings.load(this)
        val wlTag = if (cfg.useAppWhitelist) " · Белый список (${cfg.whitelistedApps.size})" else ""
        val sub = if (cfg.vlessEnabled) {
            val vs = VlessStateBus.snapshot
            val nodeLabel = vs.activeNode?.name?.take(22) ?: "VLESS"
            "$nodeLabel · резерв ${vs.reserveCount}$wlTag"
        } else {
            "${cfg.enabledProviderNames().firstOrNull() ?: "SmartDNS"}$wlTag"
        }

        val nb = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_smartdns)
            .setContentTitle("PorivNet · ${cfg.activeEngineSummary()}")
            .setContentText(sub)
            .setOngoing(true)
            .setContentIntent(openIntent)
        if (!cfg.vlessEnabled && cfg.dnsEnabled) {
            nb.addAction(0, "⏭ След. DNS", nextDnsIntent)
        }
        return nb.addAction(0, "Выключить", stopIntent).build()
    }

    companion object {
        const val ACTION_START = "ru.muratoptimizer.smartdns.START"
        const val ACTION_STOP = "ru.muratoptimizer.smartdns.STOP"
        const val ACTION_RELOAD = "ru.muratoptimizer.smartdns.RELOAD"
        const val ACTION_CLEAR_CACHE = "ru.muratoptimizer.smartdns.CLEAR_CACHE"
        const val ACTION_UPDATE_TG_POOL = "ru.muratoptimizer.smartdns.UPDATE_TG_POOL"
        const val ACTION_TG_CHECK_NOW = "ru.muratoptimizer.smartdns.TG_CHECK_NOW"

        private const val VIRTUAL_CLIENT_IP = "10.215.0.1"
        private const val VIRTUAL_DNS_1 = "10.215.0.2"
        private const val VIRTUAL_DNS_2 = "10.215.0.3"
        private const val CHANNEL_ID = "smartdns_vpn_channel"
        private const val ALERT_CHANNEL_ID = "smartdns_alert_channel"
        private const val NOTIF_ID = 1042
        private const val ALERT_NOTIF_ID = 1043

        private fun safeStartCommand(context: Context, intent: Intent) {
            try {
                context.startService(intent)
            } catch (e: Exception) {
                AppSettings.logW("VPN", "startService(${intent.action}): ${e.message}")
            }
        }

        fun startService(context: Context) {
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(i)
            } else {
                context.startService(i)
            }
        }

        fun stopService(context: Context) {
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_STOP)
            safeStartCommand(context, i)
        }

        fun reloadConfig(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_RELOAD)
            safeStartCommand(context, i)
        }

        fun clearCache(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_CLEAR_CACHE)
            safeStartCommand(context, i)
        }

        fun notifyTelegramPoolUpdated(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_UPDATE_TG_POOL)
            safeStartCommand(context, i)
        }

        const val ACTION_VLESS_POOL_UPDATED = "ru.muratoptimizer.smartdns.VLESS_POOL_UPDATED"
        const val ACTION_VLESS_SWITCH_NODE = "ru.muratoptimizer.smartdns.VLESS_SWITCH_NODE"
        const val ACTION_VLESS_NEXT_RESERVE = "ru.muratoptimizer.smartdns.VLESS_NEXT_RESERVE"
        const val ACTION_VLESS_CHECK_NOW = "ru.muratoptimizer.smartdns.VLESS_CHECK_NOW"
        const val ACTION_AI_NEXT_DNS = "ru.muratoptimizer.smartdns.AI_NEXT_DNS"
        const val ACTION_AI_CHECK_NOW = "ru.muratoptimizer.smartdns.AI_CHECK_NOW"
        const val EXTRA_VLESS_NODE_ID = "extra_vless_node_id"

        fun switchNextAiDns(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_AI_NEXT_DNS)
            safeStartCommand(context, i)
        }

        fun triggerAiCheckNow(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_AI_CHECK_NOW)
            safeStartCommand(context, i)
        }

        fun triggerTelegramCheckNow(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_TG_CHECK_NOW)
            safeStartCommand(context, i)
        }

        fun notifyVlessPoolUpdated(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_VLESS_POOL_UPDATED)
            safeStartCommand(context, i)
        }

        fun switchVlessNode(context: Context, nodeId: String) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java)
                .setAction(ACTION_VLESS_SWITCH_NODE)
                .putExtra(EXTRA_VLESS_NODE_ID, nodeId)
            safeStartCommand(context, i)
        }

        fun switchVlessNextReserve(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_VLESS_NEXT_RESERVE)
            safeStartCommand(context, i)
        }

        fun triggerVlessCheckNow(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_VLESS_CHECK_NOW)
            safeStartCommand(context, i)
        }
    }
}
