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
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import ru.muratoptimizer.smartdns.dpi.DpiCatalog
import ru.muratoptimizer.smartdns.dpi.DpiNativeClient
import ru.muratoptimizer.smartdns.dpi.DpiNativeService
import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import ru.muratoptimizer.smartdns.plus.PlusBlobAndFlowsealManager
import ru.muratoptimizer.smartdns.plus.RuAppBypassCatalog
import ru.muratoptimizer.smartdns.plus.TgWsPlusManager
import ru.muratoptimizer.smartdns.telegram.TelegramLocalSocksRelay
import ru.muratoptimizer.smartdns.telegram.TelegramProxyCatalog
import ru.muratoptimizer.smartdns.telegram.TelegramProxyMode
import ru.muratoptimizer.smartdns.vless.MobileOperatorProfile
import ru.muratoptimizer.smartdns.vless.VlessCatalog
import ru.muratoptimizer.smartdns.vless.VlessStateBus
import ru.muratoptimizer.smartdns.vless.VlessSubscriptionTester
import ru.muratoptimizer.smartdns.vless.VlessXrayEngine
import ru.muratoptimizer.smartdns.vless.WhitelistCidrCache
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.lang.ref.WeakReference
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Основная служба VPN (SmartDNS + DPIOff + VLESS/Xray).
 *
 * Исправления стабильности и производительности:
 * - Полностью сериализованный lifecycle (start/stop/restart) через выделенный vpnWorkExecutor:
 *   исключены гонки DpiVpnStarter и stopVpn() при быстром переключении Wi-Fi <-> Mobile.
 * - Отмена in-flight запуска (cancelPendingStart + vpnGeneration) срабатывает мгновенно.
 * - VLESS Xray запускается ДО поднятия TUN 0.0.0.0/0 — нет 30–60 сек «чёрной дыры» без интернета.
 * - WhitelistDetector и сетевые пробы вынесены с vpnControlHandler на отдельный netSwitchExecutor.
 * - В режиме VLESS не запускается фоновый 48-поточный TelegramLocalSocksRelay (AUTO_VPN_TRANSPARENT).
 * - При смене сети в setUnderlyingNetworks() передаются реальные валидированные физические сети.
 * - onDestroy() больше не блокирует главный поток (нет ANR при выгрузке сервиса).
 * - AiAutoWatchdog адаптирует интервал (90с при включённом экране, 5 мин при выключенном).
 */
class SmartDnsVpnService : VpnService() {

    @Volatile private var tunInterface: ParcelFileDescriptor? = null
    @Volatile private var readerThread: Thread? = null
    @Volatile private var workerPool: ExecutorService? = null
    @Volatile private var localDnsServer: SmartDnsLocalDnsServer? = null
    @Volatile private var telegramRelay: TelegramLocalSocksRelay? = null
    @Volatile private var dpiClient: DpiNativeClient? = null
    @Volatile private var remoteServerBridge: RemoteServerTunnelBridge? = null
    @Volatile private var vlessEngine: VlessXrayEngine? = null
    @Volatile private var mirageClient: ru.muratoptimizer.smartdns.mirage.MirageClient? = null
    @Volatile private var startedTgWsByService: Boolean = false

    private val vlessBgSyncRunning = AtomicBoolean(false)
    private var vlessWifiSyncRunnable: Runnable? = null
    private var aiWatchdogRunnable: Runnable? = null
    private val aiWatchdog = AiAutoWatchdog()
    @Volatile private var activeExtensionSession: ExtensionSession? = null
    private var heartbeatRunnable: Runnable? = null

    private val running = AtomicBoolean(false)
    @Volatile private var vkTurnWifiStandbyMode: Boolean = false
    @Volatile private var isStartingMirage: Boolean = false
    private val vpnGeneration = AtomicInteger(0)
    private val netChangeGeneration = AtomicInteger(0)
    private val writeLock = Any()

    private var wakeReceiver: BroadcastReceiver? = null
    private var defaultNetCallback: ConnectivityManager.NetworkCallback? = null
    private var pendingBgNetChange: Runnable? = null
    @Volatile private var latestBgWifiCaps: NetworkCapabilities? = null
    @Volatile private var lastHandledBgNetIdentity: ActiveNetworkIdentity? = null
    @Volatile private var lastBgCapsSig: String = ""
    @Volatile private var lastWakeRefreshMs: Long = 0L
    @Volatile private var lastTransportFlipAtMs: Long = 0L
    @Volatile private var lastAppliedTransportKind: ActiveNetKind = ActiveNetKind.NONE

    @Volatile private var currentSettings: SettingsSnapshot? = null
    @Volatile private var activeTunnelFingerprint: String = ""

    private val mainHandler = Handler(Looper.getMainLooper())
    private lateinit var vpnControlThread: HandlerThread
    private lateinit var vpnControlHandler: Handler
    private var pendingTunnelRestart: Runnable? = null

    // Сериализованный исполнитель жизненного цикла туннеля (start/stop/restart никогда не идут параллельно)
    private val vpnWorkExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "VpnLifecycleWorker").apply { isDaemon = true }
    }
    // Отдельный исполнитель для сетевых проб при смене сети (WhitelistDetector и т.д.)
    private val netSwitchExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "VpnNetSwitchWorker").apply { isDaemon = true }
    }

    private lateinit var resolver: SmartDnsResolver

    override fun onCreate() {
        super.onCreate()
        activeInstanceRef = WeakReference(this)
        vpnControlThread = HandlerThread("VpnControlThread").apply { start() }
        vpnControlHandler = Handler(vpnControlThread.looper)
        resolver = SmartDnsResolver(
            protectSocket = { sock -> protect(sock) },
            protectDatagram = { dg -> protect(dg) }
        )
        resolver.setUnderlyingNetworkProvider { WifiProfileMonitor.getActiveUnderlyingNetwork(this) }
        // Тяжёлую инициализацию кэшей и настроек выносим с Main Thread на vpnWorkExecutor
        vpnWorkExecutor.execute {
            try {
                WhitelistCidrCache.ensureLoaded(this)
                currentSettings = AppSettings.load(this)
                resolver.updatePinnedRoutes(AppSettings.loadRankedRoutes(this))
                resolver.setExtraFallbackProviders(AppSettings.loadImportedDnsStrategies(this))
            } catch (_: Exception) {
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_SYNC_INDEPENDENT -> {
                startForegroundSafe()
                val reqGen = vpnGeneration.incrementAndGet()
                vpnWorkExecutor.execute {
                    try {
                        if (vpnGeneration.get() != reqGen) return@execute
                        evaluateAndApplyIndependentState(reqGen, reason = "toggle")
                    } catch (t: Throwable) {
                        AppSettings.logE("VPN", "Ошибка ACTION_SYNC_INDEPENDENT: ${t.message}")
                    }
                }
                return START_STICKY
            }
            ACTION_STOP -> {
                AppSettings.logI("VPN", "Команда ACTION_STOP")
                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setMainPorivNetWanted(this, false)
                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setVkTurnArmed(this, false)
                vkTurnWifiStandbyMode = false
                abortInFlightStart()
                vpnWorkExecutor.execute {
                    try {
                        stopVpnInternal(stopServiceSelf = true)
                    } catch (t: Throwable) {
                        AppSettings.logE("VPN", "Ошибка ACTION_STOP: ${t.message}")
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                vpnWorkExecutor.execute {
                    try {
                        val cfg = AppSettings.load(this)
                        val pins = AppSettings.loadRankedRoutes(this)
                        currentSettings = cfg
                        resolver.updatePinnedRoutes(pins)
                        resolver.updateSystemDirectDns(WifiProfileMonitor.getUnderlyingIpv4DnsServers(this))
                        resolver.clearCache()
                        val nextFp = cfg.tunnelFingerprint()
                        AppSettings.logI(
                            "VPN",
                            "Перезагрузка настроек: engines=${cfg.activeEngineSummary()}, dnsStrat=${cfg.activeStrategyName.ifBlank { "auto" }}, pins=${pins.size}, wl=${cfg.useAppWhitelist}(${cfg.whitelistedApps.size})"
                        )
                        if (running.get()) {
                            if (nextFp != activeTunnelFingerprint) {
                                AppSettings.logI("VPN", "Изменились параметры туннеля — планирую плавный перезапуск (500мс)")
                                scheduleDebouncedTunnelRestart(500L)
                            } else {
                                cancelPendingTunnelRestart()
                                updateNotification()
                                SmartDnsTileService.requestTileRefresh(this)
                                PorivNetBsTileService.requestTileRefresh(this)
            PorivNetVkTurnTileService.requestTileRefresh(this)
                                PorivNetWidgetProvider.requestUpdateAll(this)
                            }
                        }
                    } catch (t: Throwable) {
                        AppSettings.logE("VPN", "Ошибка ACTION_RELOAD: ${t.message ?: t.javaClass.simpleName}")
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
                val reqGen = vpnGeneration.incrementAndGet()
                vpnWorkExecutor.execute {
                    try {
                        if (vpnGeneration.get() != reqGen) return@execute
                        val cfg = AppSettings.load(this)
                        val pins = AppSettings.loadRankedRoutes(this)
                        currentSettings = cfg
                        resolver.updatePinnedRoutes(pins)
                        if (!running.get()) {
                            startVpnInternal(reqGen)
                        } else {
                            if (cfg.tunnelFingerprint() != activeTunnelFingerprint) {
                                scheduleDebouncedTunnelRestart(400L)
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
                        stopVpnInternal(stopServiceSelf = true)
                    }
                }
                return START_STICKY
            }
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Удерживаем VPN-сервис в фоне даже при смахивании PorivNet из списка недавних (Android / HiOS)
        if (running.get() || VpnStateBus.isRunning() || vkTurnWifiStandbyMode) {
            AppSettings.logI("VPN", "onTaskRemoved: удерживаю активный туннель в фоне")
            try { updateNotification() } catch (_: Exception) {}
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onRevoke() {
        AppSettings.logW("VPN", "Система отозвала разрешение VPN (onRevoke)")
        abortInFlightStart()
        vpnWorkExecutor.execute { stopVpnInternal(stopServiceSelf = true) }
        super.onRevoke()
    }

    override fun onDestroy() {
        if (activeInstanceRef?.get() === this) {
            activeInstanceRef = null
        }
        // Неблокирующая очистка на Main Thread — полностью исключает ANR
        abortInFlightStart()
        unregisterWakeAndNetworkWatchers()
        stopHourlyWifiVlessSyncLoop()
        stopAiWatchdogLoop()
        heartbeatRunnable?.let { mainHandler.removeCallbacks(it) }
        heartbeatRunnable = null
        try { tunInterface?.close() } catch (_: Exception) {}
        tunInterface = null

        val snapDpi = dpiClient; dpiClient = null
        val snapVless = vlessEngine; vlessEngine = null
        val snapMirage = mirageClient; mirageClient = null
        val snapDns = localDnsServer; localDnsServer = null
        val snapTg = telegramRelay; telegramRelay = null
        val snapBridge = remoteServerBridge; remoteServerBridge = null
        val snapPool = workerPool; workerPool = null
        val stopTgWs = startedTgWsByService; startedTgWsByService = false

        vpnWorkExecutor.execute {
            try { snapBridge?.stop() } catch (_: Exception) {}
            try { snapVless?.stop() } catch (_: Exception) {}
            try { snapMirage?.stop() } catch (_: Exception) {}
            try { snapDpi?.stopBlocking() } catch (_: Exception) {}
            try { snapDns?.stop() } catch (_: Exception) {}
            try { snapTg?.stop() } catch (_: Exception) {}
            try { snapPool?.shutdownNow() } catch (_: Exception) {}
            if (stopTgWs) {
                try { TgWsPlusManager.stopBlocking() } catch (_: Exception) {}
            }
        }
        try { vpnWorkExecutor.shutdown() } catch (_: Exception) {}
        try { netSwitchExecutor.shutdownNow() } catch (_: Exception) {}
        try { vpnControlThread.quitSafely() } catch (_: Exception) {}
        super.onDestroy()
    }

    /**
     * Мгновенно отменяет любой активный/зависающий старт туннеля без блокировки вызывающего потока.
     */
    private fun abortInFlightStart() {
        cancelPendingTunnelRestart()
        vpnGeneration.incrementAndGet()
        netChangeGeneration.incrementAndGet()
        running.set(false)
        try { dpiClient?.cancelPendingStart() } catch (_: Exception) {}
        try { vlessEngine?.stop() } catch (_: Exception) {}
    }

    private fun applyUnderlyingNetworksSafe() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
            try {
                val nets = WifiProfileMonitor.getUnderlyingNetworksForVpn(this)
                setUnderlyingNetworks(nets)
            } catch (_: Exception) {
                try { setUnderlyingNetworks(null) } catch (_: Exception) {}
            }
        }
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
        val mirageAllApps = cfg.mirageEnabled && !cfg.vlessEnabled
        if (mirageAllApps) {
            AppSettings.logI("MIRAGE", "🌐 Режим Mirage (весь трафик): все приложения телефона идут через туннель без исключений")
        } else if (cfg.plusBypassRuApps) {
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
        heartbeatRunnable?.let { mainHandler.removeCallbacks(it) }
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
                    mainHandler.postDelayed(this, 60_000L)
                }
            }
        }
        heartbeatRunnable = r
        mainHandler.postDelayed(r, 60_000L)
    }

    private fun cancelPendingTunnelRestart() {
        vpnControlHandler.post {
            pendingTunnelRestart?.let { vpnControlHandler.removeCallbacks(it) }
            pendingTunnelRestart = null
        }
    }

    private fun scheduleDebouncedTunnelRestart(delayMs: Long = 500L) {
        vpnControlHandler.post {
            pendingTunnelRestart?.let { vpnControlHandler.removeCallbacks(it) }
            val task = Runnable {
                pendingTunnelRestart = null
                val nextGen = vpnGeneration.incrementAndGet()
                try { dpiClient?.cancelPendingStart() } catch (_: Exception) {}
                vpnWorkExecutor.execute {
                    if (vpnGeneration.get() != nextGen) return@execute
                    if (!VpnStateBus.isRunning() && !running.get()) return@execute
                    val cfg = AppSettings.load(this)
                    currentSettings = cfg
                    resolver.updatePinnedRoutes(AppSettings.loadRankedRoutes(this))
                    if (cfg.tunnelFingerprint() == activeTunnelFingerprint && running.get()) return@execute
                    val nextEffectiveTg = effectiveTelegramModeFor(cfg)
                    val keepRelay = !cfg.vlessEnabled &&
                        nextEffectiveTg != TelegramProxyMode.OFF &&
                        telegramRelay?.isRunning() == true &&
                        telegramRelay?.activeMode() == nextEffectiveTg
                    stopVpnInternal(stopServiceSelf = false, preserveTelegramRelay = keepRelay, bumpGen = false)
                    if (vpnGeneration.get() == nextGen) {
                        startVpnInternal(nextGen)
                    }
                }
            }
            pendingTunnelRestart = task
            vpnControlHandler.postDelayed(task, delayMs.coerceAtLeast(150L))
        }
    }

    private fun effectiveTelegramModeFor(cfg: SettingsSnapshot): TelegramProxyMode {
        val raw = cfg.tgProxyModeEnum()
        if (raw == TelegramProxyMode.OFF) return TelegramProxyMode.OFF
        // В режиме VLESS прозрачный перехват ByeDPI не активен — не запускаем тяжёлый 48-поточный релей впустую!
        if (cfg.vlessEnabled && raw == TelegramProxyMode.AUTO_VPN_TRANSPARENT) {
            return TelegramProxyMode.OFF
        }
        return if (!cfg.dpiEnabled && raw == TelegramProxyMode.AUTO_VPN_TRANSPARENT) {
            TelegramProxyMode.LOCAL_BRIDGE
        } else {
            raw
        }
    }

    /**
     * Всегда выполняется строго на vpnWorkExecutor (сериализовано с stopVpnInternal).
     */
    /** Прямая проверка транспорта через ConnectivityManager (без геолокации, SSID и привязки к профилям!). */
    private fun querySimpleTransportNoLocation(): ActiveNetKind {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return ActiveNetKind.NONE
            val activeNet = cm.activeNetwork
            val activeCaps = if (activeNet != null) cm.getNetworkCapabilities(activeNet) else null
            if (activeCaps != null && !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                if (activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return ActiveNetKind.WIFI
                if (activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return ActiveNetKind.ETHERNET
                if (activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return ActiveNetKind.MOBILE
            }
            var hasWifi = false
            var hasEth = false
            var hasCell = false
            for (net in cm.allNetworks) {
                val c = cm.getNetworkCapabilities(net) ?: continue
                if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) hasWifi = true
                if (c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) hasEth = true
                if (c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) hasCell = true
            }
            when {
                hasWifi -> ActiveNetKind.WIFI
                hasEth -> ActiveNetKind.ETHERNET
                hasCell -> ActiveNetKind.MOBILE
                else -> ActiveNetKind.NONE
            }
        } catch (_: Exception) {
            ActiveNetKind.NONE
        }
    }

    /**
     * Независимый автомат двух рубильников:
     * - vkTurnArmed (кнопка/плитка VK-TURN): на мобильной сети (или при forceWifi) включает VK-TURN; дома на Wi-Fi уходит в нативный Wi-Fi!
     * - mainPorivNetWanted (основная кнопка PorivNet): включает/выключает обычный PorivNet (SmartDNS+DPIOff/VLESS) независимо от VK-TURN!
     */
    private fun evaluateAndApplyIndependentState(gen: Int, reason: String) {
        if (vpnGeneration.get() != gen) return
        val vkArmed = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnArmed(this)
        val mainWanted = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isMainPorivNetWanted(this)
        val forceWifi = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnForceWifi(this)
        val kind = querySimpleTransportNoLocation()
        val onWifi = (kind == ActiveNetKind.WIFI || kind == ActiveNetKind.ETHERNET)
        val onMobile = (kind == ActiveNetKind.MOBILE)

        AppSettings.logI("VPN", "Автомат режимов ($reason): vkArmed=$vkArmed, mainWanted=$mainWanted, forceWifi=$forceWifi, net=$kind")

        if (vkArmed && (onMobile || forceWifi || (kind == ActiveNetKind.NONE && !mainWanted))) {
            // Запускаем Mirage VK-TURN (независимо от того, включён ли основной PorivNet!)
            vkTurnWifiStandbyMode = false
            val cur = AppSettings.load(this)
            val vkCfg = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.load(this)
            val tok = vkCfg.turnYadiskToken.trim().ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN }
            val path = vkCfg.turnYadiskPath.trim().ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.save(
                this,
                vkCfg.copy(
                    transport = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.TRANSPORT_VK_TURN,
                    turnYadiskToken = tok,
                    turnYadiskPath = path,
                    turnAutoSyncYadisk = true
                )
            )
            val next = cur.copy(mirageEnabled = true, vlessEnabled = false)
            currentSettings = next
            AppSettings.save(this, next)
            if (running.get() && mirageClient != null && activeTunnelFingerprint == next.tunnelFingerprint()) {
                updateNotification()
                PorivNetVkTurnTileService.requestTileRefresh(this)
                SmartDnsTileService.requestTileRefresh(this)
                return
            }
            startVpnInternal(gen)
            return
        }

        if (vkArmed && onWifi && !forceWifi) {
            if (mainWanted) {
                // Дома на Wi-Fi + включён основной PorivNet -> работает обычный SmartDNS + DPIOff, VK-TURN наготове!
                vkTurnWifiStandbyMode = false
                val cur = AppSettings.load(this)
                val next = cur.copy(mirageEnabled = false)
                currentSettings = next
                AppSettings.save(this, next)
                ru.muratoptimizer.smartdns.mirage.MirageStateBus.update(
                    ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot(
                        running = false,
                        statusText = "🏠 Дома Wi-Fi (включится сам на LTE)",
                        wifiStandby = true
                    )
                )
                if (running.get() && mirageClient == null && activeTunnelFingerprint == next.tunnelFingerprint()) {
                    updateNotification()
                    PorivNetVkTurnTileService.requestTileRefresh(this)
                    SmartDnsTileService.requestTileRefresh(this)
                    return
                }
                startVpnInternal(gen)
            } else {
                // Дома на Wi-Fi + основной PorivNet выключен -> полностью закрываем TUN, домашний Wi-Fi работает нативно, сервис ждёт LTE!
                enterVkTurnWifiStandby()
            }
            return
        }

        // vkArmed == false
        vkTurnWifiStandbyMode = false
        if (mainWanted) {
            val cur = AppSettings.load(this)
            val next = cur.copy(mirageEnabled = false)
            currentSettings = next
            AppSettings.save(this, next)
            if (running.get() && mirageClient == null && activeTunnelFingerprint == next.tunnelFingerprint()) {
                updateNotification()
                PorivNetVkTurnTileService.requestTileRefresh(this)
                SmartDnsTileService.requestTileRefresh(this)
                return
            }
            startVpnInternal(gen)
        } else {
            ru.muratoptimizer.smartdns.mirage.MirageStateBus.update(
                ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot(running = false, statusText = "Выключен", wifiStandby = false)
            )
            stopVpnInternal(stopServiceSelf = true)
        }
    }

    private fun enterVkTurnWifiStandby() {
        AppSettings.logI("MIRAGE_AUTO", "🏠 Дома Wi-Fi: закрываю TUN (Wi-Fi работает нативно), VK-TURN в дежурном ожидании LTE")
        stopVpnInternal(stopServiceSelf = false, preserveTelegramRelay = false, bumpGen = false)
        vkTurnWifiStandbyMode = true
        val cur = AppSettings.load(this).copy(mirageEnabled = false)
        currentSettings = cur
        AppSettings.save(this, cur)
        VpnStateBus.setRunning(false)
        ru.muratoptimizer.smartdns.mirage.MirageStateBus.update(
            ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot(
                running = false,
                statusText = "🏠 Дома Wi-Fi (автостарт при выходе на LTE)",
                activeSlotId = 0,
                waitingForPc = false,
                wifiStandby = true
            )
        )
        startForegroundSafe()
        registerWakeAndNetworkWatchers()
        SmartDnsTileService.requestTileRefresh(this)
        PorivNetVkTurnTileService.requestTileRefresh(this)
        PorivNetWidgetProvider.requestUpdateAll(this)
    }

    private fun startVpnInternal(gen: Int) {
        try {
            if (vpnGeneration.get() != gen) return
            if (tunInterface != null || localDnsServer != null || dpiClient != null || vlessEngine != null || running.get()) {
                val prevCfg = currentSettings ?: AppSettings.load(this)
                val nextEffectiveTg = effectiveTelegramModeFor(prevCfg)
                val keepRelay = !prevCfg.vlessEnabled &&
                    nextEffectiveTg != TelegramProxyMode.OFF &&
                    telegramRelay?.isRunning() == true &&
                    telegramRelay?.activeMode() == nextEffectiveTg
                stopVpnInternal(stopServiceSelf = false, preserveTelegramRelay = keepRelay, bumpGen = false)
            }
            if (vpnGeneration.get() != gen) return

            var cfg = currentSettings ?: AppSettings.load(this)
            val netId = WifiProfileMonitor.queryCurrentNetwork(this)
            lastHandledBgNetIdentity = netId
            val vkTurnAutoMobStart = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isAutoMobileEnabled(this)
            val effectiveVless = if (cfg.mirageEnabled || (vkTurnAutoMobStart && netId.kind == ActiveNetKind.MOBILE)) {
                false
            } else {
                AppSettings.resolveEffectiveVlessForNetwork(this, cfg, netId.kind)
            }
            if (effectiveVless != cfg.vlessEnabled) {
                AppSettings.logI("VLESS_AUTO", "Авторежим БС при старте (${netId.displayLabel()}): vless=$effectiveVless")
                cfg = cfg.copy(vlessEnabled = effectiveVless)
                currentSettings = cfg
                AppSettings.save(this, cfg)
            }

            resolver.updateSystemDirectDns(WifiProfileMonitor.getUnderlyingIpv4DnsServers(this))
            resolver.resetConnections()
            resolver.setExtraFallbackProviders(AppSettings.loadImportedDnsStrategies(this))
            startForegroundSafe()
            registerWakeAndNetworkWatchers()
            startHourlyWifiVlessSyncLoop()
            startAiWatchdogLoop()

            val skipExtrasForMirage = cfg.mirageEnabled && !cfg.vlessEnabled && cfg.mirageIsolatedTestMode
            if (!skipExtrasForMirage && cfg.plusTgWsEnabled && !TgWsPlusManager.isRunning() && TgWsPlusManager.isAvailable()) {
                startedTgWsByService = true
                TgWsPlusManager.startAsync(this)
            }
            if (netId.kind == ActiveNetKind.WIFI || netId.kind == ActiveNetKind.ETHERNET) {
                maybeRunHourlyWifiVlessSync()
            }

            if (vpnGeneration.get() != gen) return

            if (cfg.mirageEnabled || cfg.vlessEnabled || cfg.dpiEnabled) {
                startSimultaneousDpiAndDns(cfg, gen)
            } else {
                startDnsOnlyVpn(cfg, gen)
            }
        } catch (t: Throwable) {
            if (vpnGeneration.get() != gen) return
            val msg = t.message ?: t.javaClass.simpleName
            AppSettings.logE("VPN", "Критическая ошибка startVpn: $msg")
            VpnStateBus.setRunning(false, error = "Ошибка запуска VPN: $msg")
            postAlertNotification("Ошибка запуска VPN", msg)
            stopVpnInternal(stopServiceSelf = true)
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

    private fun scheduleDebouncedBackgroundNetworkChange(reason: String, overrideDelayMs: Long = -1L) {
        val vkArmedNow = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnArmed(this)
        if (!running.get() && !VpnStateBus.isRunning() && !vkTurnWifiStandbyMode && !vkArmedNow) return
        val delayMs = when {
            overrideDelayMs > 0L -> overrideDelayMs
            vkArmedNow -> 1_200L
            reason == "NETWORK_LOST" -> 4_500L
            else -> 3_200L
        }
        vpnControlHandler.post {
            pendingBgNetChange?.let { vpnControlHandler.removeCallbacks(it) }
            val task = Runnable {
                pendingBgNetChange = null
                val nGen = netChangeGeneration.incrementAndGet()
                netSwitchExecutor.execute {
                    applySettledBackgroundNetworkChange(reason, nGen)
                }
            }
            pendingBgNetChange = task
            vpnControlHandler.postDelayed(task, delayMs)
        }
    }

    private fun applySettledBackgroundNetworkChange(reason: String, nGen: Int) {
        val vkArmedNow = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnArmed(this)
        if ((!running.get() && !VpnStateBus.isRunning() && !vkTurnWifiStandbyMode && !vkArmedNow) || netChangeGeneration.get() != nGen) return
        try {
            if (vkArmedNow) {
                val simpleKind = querySimpleTransportNoLocation()
                val forceWifi = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnForceWifi(this)
                val wantMirageNow = (simpleKind == ActiveNetKind.MOBILE) || forceWifi
                val isMirageActiveNow = isStartingMirage || (mirageClient != null && (running.get() || activeTunnelFingerprint.isNotEmpty()))
                if ((wantMirageNow && !isMirageActiveNow) || (!wantMirageNow && (isMirageActiveNow || (!vkTurnWifiStandbyMode && !ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isMainPorivNetWanted(this))))) {
                    val reqGen = vpnGeneration.incrementAndGet()
                    vpnWorkExecutor.execute {
                        if (vpnGeneration.get() == reqGen) {
                            evaluateAndApplyIndependentState(reqGen, reason = "net:$simpleKind")
                        }
                    }
                    return
                }
                if (vkTurnWifiStandbyMode && simpleKind != ActiveNetKind.MOBILE) {
                    return
                }
            }
            val id = WifiProfileMonitor.queryCurrentNetwork(this, latestBgWifiCaps)
            if (id.kind != ActiveNetKind.WIFI) {
                latestBgWifiCaps = null
            }
            if (id.kind == ActiveNetKind.NONE) return

            val nowMs = System.currentTimeMillis()
            val isTransportFlip = lastAppliedTransportKind != ActiveNetKind.NONE &&
                id.kind != lastAppliedTransportKind &&
                (lastAppliedTransportKind == ActiveNetKind.WIFI || lastAppliedTransportKind == ActiveNetKind.MOBILE) &&
                (id.kind == ActiveNetKind.WIFI || id.kind == ActiveNetKind.MOBILE)
            val elapsedSinceFlip = nowMs - lastTransportFlipAtMs
            if (isTransportFlip && elapsedSinceFlip in 0L until 8_000L) {
                val waitMoreMs = (8_000L - elapsedSinceFlip).coerceAtLeast(1_500L)
                AppSettings.logI("VPN", "Гистерезис Wi-Fi↔LTE (${lastAppliedTransportKind}→${id.kind}): жду ${waitMoreMs}мс")
                scheduleDebouncedBackgroundNetworkChange(reason, overrideDelayMs = waitMoreMs)
                return
            }

            val prevId = lastHandledBgNetIdentity
            val networkActuallyChanged = prevId == null || prevId != id
            lastHandledBgNetIdentity = id
            if (isTransportFlip || lastAppliedTransportKind == ActiveNetKind.NONE) {
                lastAppliedTransportKind = id.kind
                lastTransportFlipAtMs = nowMs
            }

            // Мгновенно привязываем VPN к новой актуальной физической сети и обновляем её DNS
            applyUnderlyingNetworksSafe()
            resolver.updateSystemDirectDns(WifiProfileMonitor.getUnderlyingIpv4DnsServers(this))

            val netKey = id.networkKey()
            val autoSwitchBlocked = netKey.isNotEmpty() && AppSettings.isAutoSwitchBlockedForNetwork(this, netKey)

            // 1. Автопереключение профиля провайдера
            val curId = AppSettings.getActiveProfileId(this)
            val matched = when (id.kind) {
                ActiveNetKind.WIFI -> when {
                    id.wifiSsid.isNotBlank() -> AppSettings.findProfileForWifi(this, id.wifiSsid)
                    curId == "mobile" -> AppSettings.findDefaultWifiProfile(this)
                    else -> null
                }
                ActiveNetKind.MOBILE -> AppSettings.findMobileProfile(this)
                else -> null
            }
            var needReload = false
            if (!autoSwitchBlocked && matched != null && matched.id != curId) {
                val vkTurnRunningOnMobile = (id.kind == ActiveNetKind.MOBILE) &&
                    mirageClient != null &&
                    (currentSettings?.mirageEnabled == true) &&
                    (currentSettings?.vlessEnabled != true)
                AppSettings.logI("WIFI", "Автопереключение профиля (${id.displayLabel()}) → ${matched.name}")
                AppSettings.switchProfile(this, matched.id)
                if (vkTurnRunningOnMobile) {
                    val switchedCfg = AppSettings.load(this).copy(mirageEnabled = true, vlessEnabled = false)
                    currentSettings = switchedCfg
                    AppSettings.save(this, switchedCfg)
                    AppSettings.logI("MIRAGE", "✓ Профиль обновлён (${matched.name}) без разрыва активного VK-TURN")
                } else {
                    needReload = true
                }
            }

            // 2. Автопереключение БС/VLESS: если активен авто-VK-TURN на мобильной сети, пропускаем проверку блокировок БС!
            val freshCfg = AppSettings.load(this)
            val vkTurnAutoMob = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isAutoMobileEnabled(this)
            var desiredVless = if (freshCfg.mirageEnabled || (vkTurnAutoMob && id.kind == ActiveNetKind.MOBILE)) {
                false
            } else {
                AppSettings.resolveEffectiveVlessForNetwork(this, freshCfg, id.kind)
            }
            if (!freshCfg.mirageEnabled && !vkTurnAutoMob && id.kind == ActiveNetKind.MOBILE && freshCfg.vlessAutoDetectWhitelist && AppSettings.getVlessManualOverrideTransport(this).isEmpty()) {
                val wlRes = ru.muratoptimizer.smartdns.vless.WhitelistDetector.detectBlocking(this)
                if (netChangeGeneration.get() != nGen) return
                if (wlRes == ru.muratoptimizer.smartdns.vless.WhitelistDetector.Result.WHITELIST_DETECTED) {
                    desiredVless = true
                } else if (wlRes == ru.muratoptimizer.smartdns.vless.WhitelistDetector.Result.OPEN_INTERNET) {
                    desiredVless = false
                }
            }
            if (netChangeGeneration.get() != nGen) return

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

            // 2.5. Автопереключение VK-TURN: Мобильная сеть = ВКЛ (со свежим инвайтом Я.Диск), Wi-Fi = ВЫКЛ (если не включено вручную)
            if (isTransportFlip) {
                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.clearManualOverrideTransport(this)
            }
            if (ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isAutoMobileEnabled(this)) {
                val tKey = when (id.kind) {
                    ActiveNetKind.WIFI, ActiveNetKind.ETHERNET -> "WIFI"
                    ActiveNetKind.MOBILE -> "MOBILE"
                    ActiveNetKind.NONE -> ""
                }
                val manualOv = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getManualOverrideTransport(this)
                if (tKey.isNotEmpty() && manualOv != tKey) {
                    val curAfterVless = AppSettings.load(this)
                    if (id.kind == ActiveNetKind.MOBILE && !curAfterVless.mirageEnabled) {
                        AppSettings.logI("MIRAGE_AUTO", "Переход на мобильную сеть: подтягиваю инвайт Я.Диск и включаю VK-TURN")
                        val vkCfg = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.load(this)
                        val tok = vkCfg.turnYadiskToken.trim().ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN }
                        val path = vkCfg.turnYadiskPath.trim().ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }
                        var updatedVk = vkCfg.copy(
                            transport = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.TRANSPORT_VK_TURN,
                            turnYadiskToken = tok,
                            turnYadiskPath = path,
                            turnAutoSyncYadisk = true
                        )
                        try {
                            val devKey = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getOrCreateDeviceKey(this)
                            val prefSlot = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getPreferredSlotId(this)
                            val cands = ru.muratoptimizer.smartdns.mirage.MirageTurnInviteParser.fetchSlotCandidates(tok, path, preferredSlotId = prefSlot, deviceKey = devKey)
                            val top = cands.first()
                            updatedVk = updatedVk.copy(turnInvite = top.token)
                            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.saveCachedPoolCandidates(this, cands)
                            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.savePreferredSlotId(this, top.slotId)
                            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.markInviteSyncedNow(this)
                        } catch (e: Exception) {
                            AppSettings.logW("MIRAGE_AUTO", "Не удалось скачать инвайт с Я.Диска (${e.message}) — использую сохранённый")
                        }
                        ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.save(this, updatedVk)
                        val updated = curAfterVless.copy(mirageEnabled = true, vlessEnabled = false)
                        currentSettings = updated
                        AppSettings.save(this, updated)
                        needReload = true
                    } else if ((id.kind == ActiveNetKind.WIFI || id.kind == ActiveNetKind.ETHERNET) && curAfterVless.mirageEnabled) {
                        AppSettings.logI("MIRAGE_AUTO", "Переход на Wi-Fi: выключаю VK-TURN (можно включить вручную)")
                        val updated = curAfterVless.copy(mirageEnabled = false)
                        currentSettings = updated
                        AppSettings.save(this, updated)
                        needReload = true
                    }
                }
            }

            // 3. На Wi-Fi проверяем часовое фоновое обновление списков БС
            if (id.kind == ActiveNetKind.WIFI || id.kind == ActiveNetKind.ETHERNET) {
                maybeRunHourlyWifiVlessSync()
            }

            // Если Mirage VK-TURN был включён, но ранее не поднялся из-за ENETUNREACH (не было сети при старте),
            // автоматически поднимаем его сразу после появления сети!
            if (!needReload && id.kind != ActiveNetKind.NONE) {
                val curMirageCheck = AppSettings.load(this)
                if (curMirageCheck.mirageEnabled && !curMirageCheck.vlessEnabled && mirageClient == null) {
                    AppSettings.logI("MIRAGE_AUTO", "Сеть появилась (${id.displayLabel()}) — повторно поднимаю Mirage VK-TURN")
                    needReload = true
                }
            }

            if (needReload) {
                scheduleDebouncedTunnelRestart(250L)
                return
            }
            if (!networkActuallyChanged) {
                return
            }
        } catch (e: Exception) {
            AppSettings.logW("VPN", "Ошибка обработки смены сети: ${e.message}")
        }
        onDeviceWakeOrNetworkReturn(reason)
    }

    private fun startAiWatchdogLoop() {
        stopAiWatchdogLoop()
        aiWatchdog.reset()
        val r = object : Runnable {
            override fun run() {
                if (!running.get()) return
                val screenOn = try {
                    val pm = getSystemService(PowerManager::class.java)
                    pm?.isInteractive ?: true
                } catch (_: Exception) {
                    true
                }
                runAiWatchdogTickAsync(manual = false)
                val nextDelayMs = if (screenOn) 90_000L else 300_000L
                mainHandler.postDelayed(this, nextDelayMs)
            }
        }
        aiWatchdogRunnable = r
        mainHandler.postDelayed(r, 90_000L)
    }

    private fun stopAiWatchdogLoop() {
        aiWatchdogRunnable?.let { mainHandler.removeCallbacks(it) }
        aiWatchdogRunnable = null
        aiWatchdog.cancel()
    }

    private fun runAiWatchdogTickAsync(manual: Boolean) {
        if (!running.get()) return
        val cfg = currentSettings ?: AppSettings.load(this)
        if (!cfg.dnsEnabled || cfg.vlessEnabled || cfg.mirageEnabled) return
        val isDpiMode = cfg.dpiEnabled || cfg.vlessEnabled
        val activeLocalDnsPort = localDnsServer?.boundPort ?: DpiProtocol.LOCAL_SMARTDNS_PORT
        thread(name = "AiWatchdogTick", isDaemon = true) {
            aiWatchdog.runPeriodicCheck(
                context = this,
                resolver = resolver,
                isDpiMode = isDpiMode,
                healthCheck = { isHealthy() },
                onRestartTunnel = {
                    if (running.get()) {
                        scheduleDebouncedTunnelRestart(300L)
                    }
                },
                onStrategyApplied = { _, _ ->
                    currentSettings = AppSettings.load(this)
                    mainHandler.post {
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
        if (!cfg.dnsEnabled || cfg.vlessEnabled || cfg.mirageEnabled) return
        postAlertNotification("SmartDNS", "Переключаю на следующий рабочий DNS для Gemini…")
        thread(name = "AiSwitchNextDns", isDaemon = true) {
            aiWatchdog.switchToNextWorkingDns(
                context = this,
                reason = reason,
                resolver = resolver,
                onStrategyApplied = { _, _ ->
                    currentSettings = AppSettings.load(this)
                    mainHandler.post {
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
                mainHandler.postDelayed(this, 15L * 60_000L)
            }
        }
        vlessWifiSyncRunnable = r
        mainHandler.postDelayed(r, 15L * 60_000L)
    }

    private fun stopHourlyWifiVlessSyncLoop() {
        vlessWifiSyncRunnable?.let { mainHandler.removeCallbacks(it) }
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
                    vlessEngine?.updatePool(summary.reservePool)
                    AppSettings.logI(
                        "VLESS_SYNC",
                        "✓ Фоновое обновление Wi-Fi завершено: +${summary.deduplicated} узлов (кэш: ${summary.totalCached})"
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
        if (now - lastWakeRefreshMs < 8_000L) return
        lastWakeRefreshMs = now
        AppSettings.logI("VPN", "Обновление сети ($reason) — обновляю underlying network и соединения")
        applyUnderlyingNetworksSafe()
        resolver.updateSystemDirectDns(WifiProfileMonitor.getUnderlyingIpv4DnsServers(this))
        resolver.resetConnections()
        telegramRelay?.triggerImmediateCheck(bypassCooldown = false)
        vlessEngine?.checkNowAsync()
    }

    private fun transitionToDnsOnlyFallback(cfg: SettingsSnapshot, reason: String) {
        val fallbackCfg = cfg.copy(dpiEnabled = false, vlessEnabled = false)
        currentSettings = fallbackCfg
        val nextGen = vpnGeneration.incrementAndGet()
        stopVpnInternal(stopServiceSelf = false, preserveTelegramRelay = true, bumpGen = false)
        if (vpnGeneration.get() != nextGen) return
        try { Thread.sleep(150L) } catch (_: InterruptedException) { return }
        if (vpnGeneration.get() != nextGen) return
        startForegroundSafe()
        registerWakeAndNetworkWatchers()
        startHourlyWifiVlessSyncLoop()
        startAiWatchdogLoop()
        startDnsOnlyVpn(fallbackCfg, nextGen, fallbackNotice = reason)
    }

    /**
     * Режим 1: ОДНОВРЕМЕННАЯ работа SmartDNS + ByeDPI либо VLESS (Xray).
     * Выполняется строго последовательно на vpnWorkExecutor.
     * В режиме VLESS сначала поднимается Xray на :1095, и ТОЛЬКО ПОТОМ открывается TUN 0.0.0.0/0!
     */
    private fun startSimultaneousDpiAndDns(cfg: SettingsSnapshot, gen: Int) {
        if (vpnGeneration.get() != gen) return

        val dnsSrv = SmartDnsLocalDnsServer(
            port = DpiProtocol.LOCAL_SMARTDNS_PORT,
            resolver = resolver,
            settingsProvider = {
                val base = currentSettings ?: AppSettings.load(this)
                if (base.mirageEnabled && !base.vlessEnabled) base.copy(dnsEnabled = false) else base
            }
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
                stopVpnInternal(stopServiceSelf = true)
            }
            return
        }
        val actualDnsPort = dnsSrv.boundPort
        localDnsServer = dnsSrv

        VpnStateBus.setRunning(
            running = true,
            dpiActive = true,
            banner = if (cfg.vlessEnabled) "Запуск VLESS (БС)…" else "Запуск ${cfg.activeEngineSummary()}…"
        )

        var targetProxyHost = DpiProtocol.VPN_PROXY_HOST
        var targetProxyPort = DpiProtocol.VPN_PROXY_PORT
        var useRemoteBridge = false
        var useVlessXray = false
        val wantVlessXray = cfg.vlessEnabled

        var useMirageDisk = false
        if (cfg.mirageEnabled && !wantVlessXray) {
            isStartingMirage = true
            try {
                val mCli = ru.muratoptimizer.smartdns.mirage.MirageClient(
                    context = this,
                    protectSocket = { sock -> protect(sock) },
                    protectDatagram = { ds -> protect(ds) }
                )
                val (mOk, mErr) = mCli.start(cfg)
                if (mOk) {
                    mirageClient = mCli
                    targetProxyHost = "127.0.0.1"
                    targetProxyPort = ru.muratoptimizer.smartdns.mirage.MirageClient.LOCAL_MIRAGE_SOCKS_PORT
                    useMirageDisk = true
                    AppSettings.logI("MIRAGE", "Mirage Pure-Disk готов на 127.0.0.1:$targetProxyPort")
                } else {
                    AppSettings.logW("MIRAGE", "Не удалось запустить Mirage Pure-Disk: $mErr")
                }
            } finally {
                isStartingMirage = false
            }
        }

        // ШАГ 1: Если включён VLESS — гасим лишний Telegram-релей (чтобы не шёл фоновый TG_SCAN) и поднимаем Xray ДО открытия TUN 0.0.0.0/0
        if (wantVlessXray) {
            if (effectiveTelegramModeFor(cfg) == TelegramProxyMode.OFF) {
                try { telegramRelay?.stop() } catch (_: Exception) {}
                telegramRelay = null
            }
            if (vpnGeneration.get() != gen) {
                try { dnsSrv.stop() } catch (_: Exception) {}
                localDnsServer = null
                return
            }
            val rawPool = AppSettings.loadVlessPool(this)
            var vPool = rawPool.filter { it.isRealVerified() } + rawPool.filterNot { it.isRealVerified() }
            if (vPool.isEmpty()) {
                val cached = AppSettings.loadVlessDownloadedCache(this)
                if (cached.isNotEmpty()) {
                    val scoringOp = MobileOperatorProfile.resolveScoringProfile(this, cfg.vlessOperatorCode)
                    vPool = VlessCatalog.sortPool(
                        cached.filter { VlessCatalog.isValidForXray26(it) }.take(400),
                        ru.muratoptimizer.smartdns.vless.VlessSortMode.BY_COVERAGE,
                        cfg.vlessPreferMobileReality,
                        scoringOp
                    )
                }
            }
            if (vPool.isEmpty()) {
                AppSettings.logW("VLESS", "Резерв и кэш VLESS пусты — запускаю SmartDNS + DPIOff до первой загрузки списков")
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
                    bypassRu = cfg.vlessBypassRuDirect,
                    localNativeDnsPort = actualDnsPort
                )
                if (vpnGeneration.get() != gen) {
                    try { engine.stop() } catch (_: Exception) {}
                    vlessEngine = null
                    return
                }
                if (vOk) {
                    targetProxyHost = "127.0.0.1"
                    targetProxyPort = VlessCatalog.LOCAL_VLESS_SOCKS_PORT
                    useVlessXray = true
                    AppSettings.logI("VLESS", "Xray VLESS готов на 127.0.0.1:${VlessCatalog.LOCAL_VLESS_SOCKS_PORT} (резерв ${vPool.size})")
                } else {
                    vlessEngine = null
                    AppSettings.logE("VLESS", "Не удалось запустить Xray VLESS: $vErr — откат")
                    if (!cfg.dpiEnabled) {
                        if (cfg.dnsEnabled) {
                            postAlertNotification("VLESS недоступен — включён SmartDNS", vErr)
                            transitionToDnsOnlyFallback(cfg, vErr)
                        } else {
                            VpnStateBus.setRunning(false, error = vErr)
                            postAlertNotification("Ошибка VLESS", vErr)
                            stopVpnInternal(stopServiceSelf = true)
                        }
                        return
                    }
                }
            }
        }

        if (vpnGeneration.get() != gen) return

        // ШАГ 2: Удалённый VPN-сервер (если включён и VLESS не активен)
        val chosenRemoteServer = if (!useVlessXray && cfg.remoteServerVpnEnabled) {
            AppSettings.loadRemoteServers(this).firstOrNull { it.id == cfg.activeRemoteServerId }
        } else null

        val effectiveMaxMin = cfg.sessionMaxMinutes.coerceIn(1, 1440)
        if (!useVlessXray && chosenRemoteServer != null && chosenRemoteServer.host.isNotBlank() && chosenRemoteServer.port in 1..65535) {
            var negotiatedServer = chosenRemoteServer
            val sessRes = ExtensionProtocolClient.connectSession(
                endpointsCsv = cfg.remoteApiEndpoints,
                server = chosenRemoteServer,
                existingSessionSecret = activeExtensionSession?.sessionSecret
            )
            if (vpnGeneration.get() != gen) return
            if (sessRes.isSuccess) {
                val sess = sessRes.getOrThrow()
                activeExtensionSession = sess
                negotiatedServer = sess.proxy.copy(
                    id = chosenRemoteServer.id,
                    name = if (chosenRemoteServer.isCustom) chosenRemoteServer.name else sess.proxy.name,
                    isCustom = chosenRemoteServer.isCustom
                )
                AppSettings.logI("EXT_PROTO", "Сессия получена: id=${sess.sessionId}, узел=${negotiatedServer.host}:${negotiatedServer.port}")
                startExtensionHeartbeatLoop(cfg.remoteApiEndpoints, sess, negotiatedServer, gen)
            } else {
                AppSettings.logW("EXT_PROTO", "API сессии (${sessRes.exceptionOrNull()?.message}) — прямое подключение к ${chosenRemoteServer.host}:${chosenRemoteServer.port}")
            }

            val bridge = RemoteServerTunnelBridge(
                server = negotiatedServer,
                listenPort = 1091,
                maxSessionMinutes = effectiveMaxMin,
                protectSocket = { s -> protect(s) },
                onSessionLimitReached = { srv ->
                    if (running.get() && vpnGeneration.get() == gen && cfg.autoReconnectSameServer) {
                        AppSettings.logI("SRV_VPN", "Сессия $effectiveMaxMin мин завершена — переподключаюсь к ${srv.name}")
                        scheduleDebouncedTunnelRestart(300L)
                    }
                }
            )
            if (bridge.start()) {
                remoteServerBridge = bridge
                targetProxyHost = "127.0.0.1"
                targetProxyPort = 1091
                useRemoteBridge = true
            }
        }

        if (vpnGeneration.get() != gen) return

        // ШАГ 3: Telegram-релей (НЕ запускаем при режиме VLESS, в т.ч. при откате на БС-сети)
        val effTgMode = if (wantVlessXray || useMirageDisk) TelegramProxyMode.OFF else effectiveTelegramModeFor(cfg.copy(vlessEnabled = useVlessXray))
        var activeTgRelayPort = 0
        if (effTgMode != TelegramProxyMode.OFF) {
            val existingRelay = telegramRelay
            if (existingRelay != null && existingRelay.isRunning() && existingRelay.activeMode() == effTgMode) {
                if (effTgMode == TelegramProxyMode.AUTO_VPN_TRANSPARENT) {
                    activeTgRelayPort = TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT
                }
            } else {
                try { existingRelay?.stop() } catch (_: Exception) {}
                val relay = TelegramLocalSocksRelay(this, protectSocket = { sock -> protect(sock) })
                if (relay.start(effTgMode, AppSettings.loadTelegramSocksPool(this))) {
                    telegramRelay = relay
                    if (effTgMode == TelegramProxyMode.AUTO_VPN_TRANSPARENT) {
                        activeTgRelayPort = TelegramProxyCatalog.LOCAL_TRANSPARENT_ROUTER_PORT
                    }
                }
            }
        } else {
            try { telegramRelay?.stop() } catch (_: Exception) {}
            telegramRelay = null
        }

        if (vpnGeneration.get() != gen) return

        // ШАГ 4: Теперь поднимаем TUN (всё готово к приёму пакетов, без простоя)
        var establishedMtu = if (useVlessXray || useMirageDisk) 1420 else 8500
        fun establishWithMtu(mtu: Int): ParcelFileDescriptor? {
            val builder = Builder()
                .setSession(if (useVlessXray) "PorivNet · VLESS БС" else "PorivNet")
                .setMtu(mtu)
                .addAddress(VIRTUAL_CLIENT_IP, 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(VIRTUAL_DNS_1)
                .addDnsServer(VIRTUAL_DNS_2)

            if (useMirageDisk) {
                // Ловушка IPv6 для Mirage VK-TURN: перехватывает IPv6 в TUN (вместо зависания на IPv6 оператора)
                // и мгновенно отбивает их RST / QUIC Version Negotiation -> быстрый переход на IPv4 TCP!
                try {
                    builder.addAddress("fd00:10:215::2", 128)
                    builder.addRoute("::", 0)
                } catch (e: Exception) {
                    AppSettings.logW("VPN", "IPv6-ловушка пропущена: ${e.message}")
                }
            }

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
            AppSettings.logE("VPN", "builder.establish() (mtu=$establishedMtu) exception: $lastEstablishErr")
            null
        }
        if (pfd == null && establishedMtu != 1500) {
            try { Thread.sleep(150L) } catch (_: InterruptedException) { return }
            establishedMtu = 1500
            pfd = try {
                establishWithMtu(1500)
            } catch (exc: Exception) {
                lastEstablishErr = exc.message ?: exc.javaClass.simpleName
                null
            }
        }
        if (pfd == null) {
            try { Thread.sleep(200L) } catch (_: InterruptedException) { return }
            pfd = try {
                establishWithMtu(establishedMtu)
            } catch (exc: Exception) {
                lastEstablishErr = exc.message ?: exc.javaClass.simpleName
                null
            }
        }
        if (pfd == null) {
            val msg = if (lastEstablishErr.isNotBlank()) {
                "Не удалось поднять TUN-интерфейс VPN: $lastEstablishErr"
            } else {
                "Не удалось поднять TUN-интерфейс VPN (проверьте разрешение VPN и отключите другой VPN)"
            }
            VpnStateBus.setRunning(false, error = msg)
            postAlertNotification("Ошибка запуска VPN", msg)
            stopVpnInternal(stopServiceSelf = true)
            return
        }

        applyUnderlyingNetworksSafe()
        tunInterface = pfd
        activeTunnelFingerprint = cfg.tunnelFingerprint()
        running.set(true)

        val tgIpsetPath = if (activeTgRelayPort > 0) ensureTelegramBypassIpsetFile() else null
        val hostCachePath = if (cfg.plusHostAutolearnEnabled && !useVlessXray) {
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
        val effectiveBanner = if (useMirageDisk) {
            val mCfg = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.load(this)
            val mName = when {
                mCfg.isTurnMode -> "Mirage VK-TURN"
                mCfg.isVkMode -> "Mirage Quad-VK"
                else -> "Mirage Pure-Disk"
            }
            if (cfg.mirageIsolatedTestMode) "$mName (Тест)" else mName
        } else if (wantVlessXray && !useVlessXray) {
            "DPIOff (VLESS: нет живых)"
        } else {
            cfg.activeEngineSummary()
        }
        AppSettings.logI(
            "VPN",
            "Запуск [$effectiveBanner]: proxy=$targetProxyHost:$targetProxyPort (vless=$useVlessXray, remote=$useRemoteBridge), dnsPort=$actualDnsPort, mtu=$establishedMtu, tgRelay=$activeTgRelayPort"
        )
        if (cfg.loggingEnabled) {
            AppSettings.logNet(this, "VPN_DPI_DNS_START")
        }

        val client = DpiNativeClient(this, DpiNativeService::class.java, ":native")
        client.onUnexpectedExit = { err ->
            vpnWorkExecutor.execute {
                if (running.get() && vpnGeneration.get() == gen) {
                    AppSettings.logE("DPI", "Нативный туннель остановился: $err")
                    if (cfg.dnsEnabled) {
                        postAlertNotification("DPIOff остановился — включён SmartDNS", err)
                        transitionToDnsOnlyFallback(cfg, "DPIOff остановился: $err")
                    } else {
                        VpnStateBus.setRunning(false, error = "DPIOff: $err")
                        postAlertNotification("DPIOff остановился", err)
                        stopVpnInternal(stopServiceSelf = true)
                    }
                }
            }
        }
        dpiClient = client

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
                    transitionToDnsOnlyFallback(cfg, fdErr)
                } else {
                    VpnStateBus.setRunning(false, error = fdErr)
                    stopVpnInternal(stopServiceSelf = true)
                }
            }
            return
        }

        var (ok, err) = client.startBlocking(
            args = argv,
            host = targetProxyHost,
            port = targetProxyPort,
            dnsRedirectPort = actualDnsPort,
            blockQuic = if (useMirageDisk) false else cfg.blockIpv6OnSmartDns,
            tgRelayPort = if (useVlessXray) 0 else activeTgRelayPort,
            tunFd = dupFd,
            skipByeDpi = useVlessXray || useMirageDisk,
            tunMtu = establishedMtu,
            timeoutMs = 9_000L
        )
        try { dupFd.close() } catch (_: Exception) {}

        if (vpnGeneration.get() != gen) return

        if (!ok && running.get() && !useVlessXray && !useMirageDisk &&
            cfg.dpiCommand.trim() != DpiCatalog.DEFAULT_DPI_COMMAND &&
            !err.contains("libhev-socks5-tunnel", ignoreCase = true)
        ) {
            AppSettings.logW("DPI", "Старт с '${cfg.dpiCommand}' не удался ($err) — пробую стандартную команду")
            val retryFd = try { ParcelFileDescriptor.dup(pfd.fileDescriptor) } catch (_: Exception) { null }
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
                    host = targetProxyHost,
                    port = targetProxyPort,
                    dnsRedirectPort = actualDnsPort,
                    blockQuic = cfg.blockIpv6OnSmartDns,
                    tgRelayPort = activeTgRelayPort,
                    tunFd = retryFd,
                    skipByeDpi = false,
                    tunMtu = establishedMtu,
                    timeoutMs = 9_000L
                )
                try { retryFd.close() } catch (_: Exception) {}
                ok = retryRes.first
                err = retryRes.second
            }
        }

        if (vpnGeneration.get() != gen) return

        if (!ok || !running.get()) {
            AppSettings.logE("DPI", "Ошибка старта нативного туннеля: $err")
            if (running.get() && cfg.dnsEnabled) {
                postAlertNotification("DPIOff недоступен — включён SmartDNS", "Причина: $err")
                transitionToDnsOnlyFallback(cfg, err)
            } else {
                VpnStateBus.setRunning(false, error = "Ошибка DPIOff: $err")
                postAlertNotification("Ошибка запуска VPN", err)
                stopVpnInternal(stopServiceSelf = true)
            }
            return
        }

        AppSettings.logI("VPN", "✓ Режим $effectiveBanner активен (SOCKS5:$targetProxyPort + SmartDNS:$actualDnsPort)")
        VpnStateBus.setRunning(true, dpiActive = true, banner = effectiveBanner)
        updateNotification()
        SmartDnsTileService.requestTileRefresh(this)
        PorivNetBsTileService.requestTileRefresh(this)
            PorivNetVkTurnTileService.requestTileRefresh(this)
        PorivNetWidgetProvider.requestUpdateAll(this)
    }

    /**
     * Режим 2: Только SmartDNS (лёгкий TUN только на 10.215.0.2/32 и 10.215.0.3/32).
     */
    private fun startDnsOnlyVpn(cfg: SettingsSnapshot, gen: Int, fallbackNotice: String = "") {
        if (vpnGeneration.get() != gen) return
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
            if (vpnGeneration.get() != gen) return
            pfd = try {
                builder.establish()
            } catch (exc: Exception) {
                lastEstablishErr = exc.message ?: exc.javaClass.simpleName
                AppSettings.logE("VPN", "builder.establish() (DNS-only #$attempt) exception: $lastEstablishErr")
                null
            }
            if (pfd != null) break
            if (attempt < 3) {
                try { Thread.sleep(200L) } catch (_: InterruptedException) { break }
            }
        }
        if (pfd == null) {
            val errText = if (lastEstablishErr.isNotBlank()) {
                "Не удалось поднять VPN-интерфейс: $lastEstablishErr"
            } else {
                "Не удалось поднять VPN-интерфейс (проверьте разрешение VPN и отключите другой VPN)"
            }
            VpnStateBus.setRunning(false, error = errText)
            postAlertNotification("Ошибка запуска VPN", errText)
            stopVpnInternal(stopServiceSelf = true)
            return
        }

        applyUnderlyingNetworksSafe()
        AppSettings.logI("VPN", "TUN поднят (только SmartDNS): $VIRTUAL_CLIENT_IP/32, mode=${cfg.mode}")
        if (cfg.loggingEnabled) {
            AppSettings.logNet(this, "VPN_DNS_ONLY_START")
        }

        tunInterface = pfd
        activeTunnelFingerprint = cfg.tunnelFingerprint()
        running.set(true)

        val effTgMode = effectiveTelegramModeFor(cfg)
        if (effTgMode != TelegramProxyMode.OFF) {
            val existingRelay = telegramRelay
            if (existingRelay == null || !existingRelay.isRunning() || existingRelay.activeMode() != effTgMode) {
                try { existingRelay?.stop() } catch (_: Exception) {}
                val relay = TelegramLocalSocksRelay(this, protectSocket = { sock -> protect(sock) })
                if (relay.start(effTgMode, AppSettings.loadTelegramSocksPool(this))) {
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
            PorivNetVkTurnTileService.requestTileRefresh(this)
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
            return false to "локальный DNS не отвечает"
        }
        return true to "OK"
    }

    /**
     * Всегда выполняется строго на vpnWorkExecutor.
     */
    private fun stopVpnInternal(
        stopServiceSelf: Boolean,
        preserveTelegramRelay: Boolean = false,
        bumpGen: Boolean = true
    ) {
        cancelPendingTunnelRestart()
        if (bumpGen) {
            vpnGeneration.incrementAndGet()
        }
        running.set(false)
        activeTunnelFingerprint = ""
        unregisterWakeAndNetworkWatchers()
        stopHourlyWifiVlessSyncLoop()
        stopAiWatchdogLoop()

        heartbeatRunnable?.let { mainHandler.removeCallbacks(it) }
        heartbeatRunnable = null
        val prevSess = activeExtensionSession
        activeExtensionSession = null
        val srvBridge = remoteServerBridge
        remoteServerBridge = null
        try { srvBridge?.stop() } catch (_: Exception) {}

        val c = dpiClient
        dpiClient = null
        if (c != null) {
            try { c.stopBlocking() } catch (_: Exception) {}
        }

        val vEng = vlessEngine
        vlessEngine = null
        try { vEng?.stop() } catch (_: Exception) {}

        val mCliStop = mirageClient
        mirageClient = null
        try { mCliStop?.stop() } catch (_: Exception) {}

        if (prevSess != null && prevSess.sessionSecret.isNotBlank()) {
            val ep = (currentSettings?.remoteApiEndpoints ?: ExtensionProtocolClient.PRIMARY_API_BASE)
            thread(name = "ExtDisconnect", isDaemon = true) {
                ExtensionProtocolClient.disconnectSession(ep, prevSess.sessionId, prevSess.sessionSecret)
            }
        }

        try { localDnsServer?.stop() } catch (_: Exception) {}
        localDnsServer = null

        if (!preserveTelegramRelay || stopServiceSelf) {
            try { telegramRelay?.stop() } catch (_: Exception) {}
            telegramRelay = null
        }

        if (stopServiceSelf && startedTgWsByService) {
            startedTgWsByService = false
            try { TgWsPlusManager.stopBlocking() } catch (_: Exception) {}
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
            PorivNetVkTurnTileService.requestTileRefresh(this)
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
        val vlessFallbackActive = cfg.vlessEnabled && vlessEngine == null
        val engineTitle = when {
            vkTurnWifiStandbyMode -> "VK-TURN · Авто (дома Wi-Fi)"
            vlessFallbackActive -> "DPIOff (VLESS: нет живых)"
            else -> cfg.activeEngineSummary()
        }
        val wlTag = if (cfg.useAppWhitelist) " · Белый список (${cfg.whitelistedApps.size})" else ""
        val sub = if (cfg.vlessEnabled && !vlessFallbackActive) {
            val vs = VlessStateBus.snapshot
            val nodeLabel = vs.activeNode?.name?.take(22) ?: "VLESS"
            "$nodeLabel · резерв ${vs.reserveCount}$wlTag"
        } else if (vlessFallbackActive) {
            "Откат на DPIOff · обновите список БС$wlTag"
        } else {
            "${cfg.enabledProviderNames().firstOrNull() ?: "SmartDNS"}$wlTag"
        }

        val nb = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_smartdns)
            .setContentTitle("PorivNet · $engineTitle")
            .setContentText(sub)
            .setOngoing(true)
            .setContentIntent(openIntent)
        if (!cfg.vlessEnabled && !cfg.mirageEnabled && cfg.dnsEnabled) {
            nb.addAction(0, "⏭ След. DNS", nextDnsIntent)
        }
        return nb.addAction(0, "Выключить", stopIntent).build()
    }

    companion object {
        @Volatile
        private var activeInstanceRef: WeakReference<SmartDnsVpnService>? = null

        fun protectSocketIfRunning(socket: Socket): Boolean {
            return activeInstanceRef?.get()?.let {
                runCatching { it.protect(socket) }.getOrDefault(false)
            } ?: true
        }

        fun protectDatagramIfRunning(socket: DatagramSocket): Boolean {
            return activeInstanceRef?.get()?.let {
                runCatching { it.protect(socket) }.getOrDefault(false)
            } ?: true
        }

        const val ACTION_START = "ru.muratoptimizer.smartdns.START"
        const val ACTION_SYNC_INDEPENDENT = "ru.muratoptimizer.smartdns.SYNC_INDEPENDENT"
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

        fun syncIndependentState(context: Context) {
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_SYNC_INDEPENDENT)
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
