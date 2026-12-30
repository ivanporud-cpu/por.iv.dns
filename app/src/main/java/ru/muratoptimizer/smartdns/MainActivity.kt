package ru.muratoptimizer.smartdns

import android.Manifest
import android.app.Activity
import android.app.UiModeManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.content.DialogInterface
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.TrafficStats
import android.net.Uri
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ru.muratoptimizer.smartdns.dpi.DpiCatalog
import ru.muratoptimizer.smartdns.dpi.DpiStrategyResult
import ru.muratoptimizer.smartdns.dpi.DpiStrategyTester
import ru.muratoptimizer.smartdns.dpi.YoutubeVideoProber
import ru.muratoptimizer.smartdns.telegram.TelegramBotKind
import ru.muratoptimizer.smartdns.telegram.TelegramBotSource
import ru.muratoptimizer.smartdns.telegram.TelegramMtprotoProxy
import ru.muratoptimizer.smartdns.telegram.TelegramProxyCatalog
import ru.muratoptimizer.smartdns.telegram.TelegramProxyMode
import ru.muratoptimizer.smartdns.telegram.TelegramProxyTester
import ru.muratoptimizer.smartdns.telegram.TelegramRuntimeSnapshot
import ru.muratoptimizer.smartdns.telegram.TelegramSocksProxy
import ru.muratoptimizer.smartdns.telegram.TelegramStateBus
import ru.muratoptimizer.smartdns.vless.VlessCatalog
import ru.muratoptimizer.smartdns.vless.VlessNode
import ru.muratoptimizer.smartdns.vless.VlessRuntimeSnapshot
import ru.muratoptimizer.smartdns.vless.VlessSortMode
import ru.muratoptimizer.smartdns.vless.VlessStateBus
import ru.muratoptimizer.smartdns.vless.VlessSubSource
import ru.muratoptimizer.smartdns.vless.VlessSubscriptionTester
import ru.muratoptimizer.smartdns.vless.MobileOperatorProfile
import ru.muratoptimizer.smartdns.vless.VlessXrayEngine
import ru.muratoptimizer.smartdns.vless.WhitelistCidrCache
import ru.muratoptimizer.smartdns.plus.PlusBlobAndFlowsealManager
import ru.muratoptimizer.smartdns.plus.PlusDotResolver
import ru.muratoptimizer.smartdns.plus.RuAppBypassCatalog
import ru.muratoptimizer.smartdns.plus.TgWsPlusManager
import ru.muratoptimizer.smartdns.plus.TgWsPlusState
import java.io.File
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class MainActivity : AppCompatActivity() {

    private data class AppRow(val name: String, val pkg: String)
    private data class ServiceTileViews(
        val box: FrameLayout,
        val mark: TextView,
        val sub: TextView,
        val targetTab: Int,
        val redShimmer: CatafoteWaveView? = null
    )
    private data class InitialCachesBundle(
        val aiResults: List<StrategyEvalResult>,
        val webResults: List<StrategyEvalResult>,
        val dpiResults: List<DpiStrategyResult>,
        val tgBots: List<TelegramBotSource>,
        val tgSocksPool: List<TelegramSocksProxy>,
        val tgMtprotoPool: List<TelegramMtprotoProxy>,
        val vlessSources: List<VlessSubSource>,
        val vlessPool: List<VlessNode>,
        val remoteServers: List<RemoteVpnServer>,
        val hostCacheCount: Int
    )
    private data class ProfileCachesBundle(
        val aiResults: List<StrategyEvalResult>,
        val webResults: List<StrategyEvalResult>,
        val dpiResults: List<DpiStrategyResult>,
        val tgBots: List<TelegramBotSource>,
        val tgSocksPool: List<TelegramSocksProxy>,
        val tgMtprotoPool: List<TelegramMtprotoProxy>
    )

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val speedHandler = Handler(Looper.getMainLooper())
    private lateinit var settings: SettingsSnapshot

    private var activeTabIndex: Int = 0 // 0=Home, 1=AI, 2=Web, 3=DPI, 4=Telegram, 5=VLESS, 6=Settings, 7=Server
    private var lastNonSettingsTab: Int = 0
    private var serverOtaManager: ServerOtaManager? = null
    private var neuralBackdropView: NeuralBackdropView? = null
    private var mainNeuralStatusBar: NeuralStatusBarView? = null
    private var svDnsLogs: ScrollView? = null
    private var svDiagLogs: ScrollView? = null

    // --- Header & Tabs ---
    private lateinit var tabSwipePager: TabSwipePager
    private lateinit var tvHeaderStatus: TextView
    private lateinit var btnSettingsHeader: FrameLayout
    private lateinit var btnSettingsBack: TextView
    private lateinit var spinnerProviderProfile: Spinner
    private lateinit var btnManageProfiles: TextView
    private lateinit var tvWifiStatusLine: TextView
    private lateinit var cardAutoSetupBanner: LinearLayout
    private lateinit var tvAutoSetupTitle: TextView
    private lateinit var tvAutoSetupSub: TextView
    private lateinit var btnAutoSetupCancel: TextView
    private lateinit var pbAutoSetup: ProgressBar
    private lateinit var tabBtnHome: TextView
    private lateinit var tabBtnAi: TextView
    private lateinit var tabBtnWeb: TextView
    private lateinit var tabBtnDpi: TextView
    private lateinit var tabBtnTelegram: TextView
    private lateinit var tabBtnServer: TextView
    private lateinit var tabBtnVless: TextView

    private lateinit var panelHome: LinearLayout
    private lateinit var panelAi: LinearLayout
    private lateinit var panelWeb: LinearLayout
    private lateinit var panelDpi: LinearLayout
    private lateinit var panelTelegram: LinearLayout
    private lateinit var panelVless: LinearLayout
    private lateinit var panelSettings: LinearLayout

    // --- Tab 1: Home ---
    private lateinit var btnPower: FrameLayout
    private var btnPowerVkTurn: FrameLayout? = null
    private var tvPowerVkTurnTitle: TextView? = null
    private var tvPowerVkTurnSub: TextView? = null
    private var btnHomePcReharvest: TextView? = null
    private var btnHomePcHardReset: TextView? = null
    private var btnHomePcRestart: TextView? = null
    private var btnHomePcPing: TextView? = null
    private var btnHomePcUploadLog: TextView? = null
    private var btnHomeVkForceWifi: TextView? = null
    private var btnHomeServerPriority: TextView? = null
    private var vkTurnStarting = false
    private lateinit var viewPowerShimmer: CatafoteWaveView
    private lateinit var tvPowerTitle: TextView
    private lateinit var btnHomeVlessToggle: TextView
    private lateinit var btnHomeVlessNext: TextView
    private lateinit var tvHomeVlessNodeStatus: TextView
    private lateinit var tvSpeedDown: TextView
    private lateinit var tvSpeedUp: TextView
    private lateinit var tvDnsPing: TextView
    private lateinit var speedSparkline: SpeedSparklineView
    private lateinit var tvSessionBytes: TextView
    private lateinit var tvQpm: TextView
    private lateinit var tvSessionUptime: TextView
    private lateinit var tvStatSmart: TextView
    private lateinit var tvStatDirect: TextView
    private lateinit var tvStatCache: TextView
    private lateinit var tvStatErr: TextView
    private lateinit var btnToggleDns: TextView
    private lateinit var btnToggleDpi: TextView
    private lateinit var tvActiveDnsSummary: TextView
    private lateinit var tvActiveDpiSummary: TextView
    private lateinit var tvWhitelistBadge: TextView
    private lateinit var btnRefreshAllTiles: TextView
    private lateinit var serviceTiles: Map<String, ServiceTileViews>
    private lateinit var btnModeAll: TextView
    private lateinit var btnModeList: TextView
    private lateinit var rowExcludeGemini: LinearLayout
    private lateinit var cbExcludeGemini: CheckBox
    private lateinit var tvExcludeGeminiSub: TextView
    private lateinit var rowAiDomainsQuick: LinearLayout
    private lateinit var tvAiDomainsQuickSub: TextView
    private lateinit var btnClearCache: TextView
    private lateinit var tvHomeNotice: TextView

    // --- Tab 2: AI ---
    private lateinit var btnAiStartScan: TextView
    private lateinit var btnAiDownloadLog: TextView
    private lateinit var btnAiImportBots: TextView
    private lateinit var pbAiScan: ProgressBar
    private lateinit var tvAiScanStatus: TextView
    private lateinit var btnAiSortPing: TextView
    private lateinit var btnAiSortCoverage: TextView
    private lateinit var spinnerAiStrategies: Spinner
    private lateinit var tvAiSelectedSummary: TextView
    private lateinit var tvAiTargetsDetail: TextView

    // --- Tab 3: Web ---
    private lateinit var btnWebStartScan: TextView
    private lateinit var btnWebDownloadLog: TextView
    private lateinit var pbWebScan: ProgressBar
    private lateinit var tvWebScanStatus: TextView
    private lateinit var btnWebSortPing: TextView
    private lateinit var btnWebSortCoverage: TextView
    private lateinit var spinnerWebStrategies: Spinner
    private lateinit var tvWebSelectedSummary: TextView
    private lateinit var tvWebTargetsDetail: TextView

    // --- Tab 4: DPI ---
    private lateinit var spinnerDpiPack: Spinner
    private lateinit var btnDpiEditSni: TextView
    private lateinit var btnDpiStartScan: TextView
    private lateinit var btnDpiDownloadLog: TextView
    private lateinit var btnDpiTestSelected: TextView
    private lateinit var btnDpiCheckYtVideo: TextView
    private lateinit var btnDpiImportStrategies: TextView
    private lateinit var pbDpiScan: ProgressBar
    private lateinit var tvDpiScanStatus: TextView
    private lateinit var btnDpiSortPing: TextView
    private lateinit var btnDpiSortCoverage: TextView
    private lateinit var spinnerDpiStrategies: Spinner
    private lateinit var tvDpiActiveCmd: TextView
    private lateinit var tvDpiSitesDetail: TextView

    // --- Tab 5: Telegram Auto-Proxy ---
    private lateinit var tvTgLiveStatus: TextView
    private lateinit var btnTgModeVpn: TextView
    private lateinit var btnTgModeBridge: TextView
    private lateinit var btnTgModeOff: TextView
    private lateinit var btnTgOpenBridgeInApp: TextView
    private lateinit var btnTgOnlyWhitelist: TextView
    private lateinit var btnTgScanSocks: TextView
    private lateinit var btnTgCheckNow: TextView
    private lateinit var pbTgScan: ProgressBar
    private lateinit var tvTgScanStatus: TextView
    private lateinit var tvTgSocksPoolList: TextView
    private lateinit var btnTgScanMtproto: TextView
    private lateinit var btnTgConnectBestMtproto: TextView
    private lateinit var spinnerTgMtproto: Spinner
    // VLESS (Обход белых списков) tab views
    private lateinit var tvVlessLiveStatus: TextView
    private lateinit var btnVlessToggleMode: TextView
    private lateinit var btnVlessCheckNow: TextView
    private lateinit var btnVlessNextReserve: TextView
    private lateinit var btnVlessPreferReality: TextView
    private lateinit var btnVlessAutoFailover: TextView
    private lateinit var btnVlessBypassRu: TextView
    private lateinit var btnVlessExcludeRu: TextView
    private lateinit var btnVlessAutoNetSwitch: TextView
    private lateinit var btnVlessWifiHourlySync: TextView
    private lateinit var btnVlessDownloadLists: TextView
    private lateinit var btnVlessTestPool: TextView
    private lateinit var btnVlessClearCache: TextView
    private lateinit var btnVlessDownloadLog: TextView
    private lateinit var btnVlessMirageConfig: TextView
    private lateinit var pbVlessScan: ProgressBar
    private lateinit var tvVlessScanStatus: TextView
    private lateinit var btnVlessSortRating: TextView
    private lateinit var btnVlessSortPing: TextView
    private lateinit var btnVlessSortCoverage: TextView
    private lateinit var spinnerVlessOperator: Spinner
    private lateinit var tvVlessOperatorHint: TextView
    private lateinit var spinnerVlessNodes: Spinner
    private lateinit var tvVlessSelectedSummary: TextView
    private lateinit var tvVlessNodeDetail: TextView
    private lateinit var tvVlessSourcesSummary: TextView
    private lateinit var btnVlessManageSources: TextView
    private lateinit var btnVlessAddCustomUrl: TextView

    private var vlessSources: List<VlessSubSource> = emptyList()
    private var vlessPool: List<VlessNode> = emptyList()
    private var vlessSortMode: VlessSortMode = VlessSortMode.BY_COVERAGE
    private var lastVlessTileTriggerKey: String = ""
    private var vlessDownloadRunning: Boolean = false
    private var vlessScanRunning: Boolean = false
    private val vlessCancelFlag = java.util.concurrent.atomic.AtomicBoolean(false)
    private var suppressVlessSpinner: Boolean = false
    private var suppressVlessOperatorSpinner: Boolean = false

    private val mirageStateListener: (ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot) -> Unit = { mSnap ->
        runOnUiThread {
            if (!isFinishing && !isDestroyed) {
                renderVkTurnPowerButton(VpnStateBus.isRunning(), mSnap)
            }
        }
    }

    private fun renderHomeServerPriorityButton(
        mSnap: ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot = ru.muratoptimizer.smartdns.mirage.MirageStateBus.snapshot
    ) {
        val prio = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getPriorityServer(this)
        val actSrv = mSnap.activeServerName.trim()
        val slotId = mSnap.activeSlotId
        val slotSuffix = if (slotId > 0 && !mSnap.waitingForPc && mSnap.running) " · S$slotId" else ""
        btnHomeServerPriority?.apply {
            if (prio.isEmpty()) {
                val live = if (actSrv.isNotEmpty() && mSnap.running && !mSnap.waitingForPc) " → $actSrv$slotSuffix" else " (выбрать ▾)"
                text = "🎯 Сервер: АВТО$live"
                setTextColor(Color.parseColor("#93C5FD"))
                setBackgroundResource(R.drawable.bg_btn_graphite)
            } else {
                val onFallback = mSnap.running && !mSnap.waitingForPc && actSrv.isNotEmpty() && !actSrv.equals(prio, ignoreCase = true)
                text = when {
                    onFallback -> "⭐ Приоритет: $prio → резерв $actSrv$slotSuffix ▾"
                    mSnap.running && !mSnap.waitingForPc && actSrv.isNotEmpty() -> "⭐ Приоритет: $prio$slotSuffix (OK) ▾"
                    else -> "⭐ Приоритет: $prio (авторезерв ▾)"
                }
                setTextColor(Color.parseColor(if (onFallback) "#FBBF24" else "#34D399"))
                setBackgroundResource(R.drawable.bg_seg_selected)
            }
        }
    }

    private fun renderVkTurnForceWifiButton(
        mSnap: ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot = ru.muratoptimizer.smartdns.mirage.MirageStateBus.snapshot
    ) {
        val forceWifi = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnForceWifi(this)
        btnHomeVkForceWifi?.apply {
            text = if (forceWifi) "📶 Wi-Fi: Туннель ВКЛ" else "📶 Wi-Fi: Авто"
            setBackgroundResource(if (forceWifi) R.drawable.bg_btn_green else R.drawable.bg_btn_graphite)
            setTextColor(Color.parseColor(if (forceWifi) "#ECFDF5" else "#9CA3AF"))
        }
        renderHomeServerPriorityButton(mSnap)
    }

    private fun renderVkTurnPowerButton(
        vpnRunning: Boolean,
        mSnap: ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot = ru.muratoptimizer.smartdns.mirage.MirageStateBus.snapshot
    ) {
        renderVkTurnForceWifiButton(mSnap)
        val vkArmed = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnArmed(this)
        val forceWifi = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnForceWifi(this)
        val freshCfg = AppSettings.load(this)
        if (freshCfg.mirageEnabled != settings.mirageEnabled || freshCfg.vlessEnabled != settings.vlessEnabled) {
            settings = freshCfg
        }
        val vkRunning = vkArmed && (
            (mSnap.running && !mSnap.wifiStandby) ||
                (vpnRunning && freshCfg.mirageEnabled && !freshCfg.vlessEnabled)
            )
        val isOn = vkArmed
        if (vkTurnStarting) return
        btnPowerVkTurn?.setBackgroundResource(if (isOn) R.drawable.bg_power_on else R.drawable.bg_power_off)
        if (!isOn) {
            tvPowerVkTurnTitle?.text = "🚀 VK-TURN"
            tvPowerVkTurnSub?.text = if (forceWifi) {
                "Туннель по Wi-Fi и LTE · нажмите для старта"
            } else {
                "Вкл и забыл: дома Wi-Fi, на LTE сам туннель"
            }
            return
        }
        val slotId = mSnap.activeSlotId
        val srvName = mSnap.activeServerName.trim()
        val srvBadge = if (srvName.isNotEmpty()) "$srvName · " else ""
        tvPowerVkTurnTitle?.text = when {
            mSnap.wifiStandby && !vkRunning && !forceWifi -> "🏠 VK-TURN · АВТО (Wi-Fi)"
            slotId > 0 && !mSnap.waitingForPc && vkRunning -> "🚀 VK-TURN · ${srvBadge}S$slotId"
            mSnap.waitingForPc -> "⏳ VK-TURN · ЖДУ ПК…"
            vkRunning -> if (srvName.isNotEmpty()) "🚀 VK-TURN · $srvName" else "🚀 VK-TURN · АКТИВЕН"
            forceWifi -> "⟳ VK-TURN · ЗАПУСК (Wi-Fi)…"
            else -> "🏠 VK-TURN · АВТО (Wi-Fi)"
        }
        val mSt = mSnap.statusText
        tvPowerVkTurnSub?.text = mSt.ifBlank {
            when {
                mSnap.wifiStandby && !forceWifi -> "Дома нативный Wi-Fi · сам включится на LTE"
                slotId > 0 -> "Сервер: ${srvName.ifEmpty { "ПК" }} · Слот #$slotId · нажмите для выключения"
                forceWifi -> "Подключение туннеля через Wi-Fi…"
                else -> "Автоподхват при старте ПК…"
            }
        }
    }

    private val vlessStateListener: (VlessRuntimeSnapshot) -> Unit = { snap ->
        runOnUiThread {
            if (!isFinishing && !isDestroyed) {
                renderVlessRuntime(snap)
            }
        }
    }

    private lateinit var tvTgBotsSummary: TextView
    private lateinit var btnTgDiscoverBots: TextView
    private lateinit var btnTgManageBots: TextView

    // --- Tab 6: Settings ---
    private lateinit var rowWifiProfileBind: LinearLayout
    private lateinit var tvWifiBindSub: TextView
    private lateinit var tvWifiBindState: TextView
    private lateinit var rowRunFullAutoSetup: LinearLayout
    private lateinit var tvAutoSetupRowSub: TextView
    private lateinit var rowWhitelistToggle: LinearLayout
    private lateinit var tvWhitelistState: TextView
    private lateinit var rowWhitelistApps: LinearLayout
    private lateinit var tvWhitelistAppsSub: TextView
    private lateinit var rowGeohide: LinearLayout
    private lateinit var tvGeohideState: TextView
    private lateinit var rowBezmezhau: LinearLayout
    private lateinit var tvBezmezhauState: TextView
    private lateinit var rowDnsAi: LinearLayout
    private lateinit var tvDnsAiState: TextView
    private lateinit var rowCustomDoh: LinearLayout
    private lateinit var tvCustomDohVal: TextView
    private lateinit var btnResetStrategy: TextView
    // Plus sub-menu inside Settings (independent optional add-ons)
    private lateinit var rowPlusSubmenuHeader: View
    private lateinit var tvPlusSubmenuSub: TextView
    private lateinit var tvPlusSubmenuBadge: TextView
    private lateinit var layoutPlusSubmenuBody: LinearLayout
    private lateinit var rowPlusMalwDot: View
    private lateinit var tvPlusMalwDotSub: TextView
    private lateinit var tvPlusMalwDotState: TextView
    private lateinit var btnPlusCustomDot: TextView
    private lateinit var btnPlusTestDot: TextView
    private lateinit var rowPlusRuBypass: View
    private lateinit var tvPlusRuBypassSub: TextView
    private lateinit var tvPlusRuBypassState: TextView
    private lateinit var btnPlusRuBypassList: TextView
    private lateinit var rowPlusTgWs: View
    private lateinit var tvPlusTgWsSub: TextView
    private lateinit var tvPlusTgWsState: TextView
    private lateinit var btnPlusTgWsConnect: TextView
    private lateinit var btnPlusTgWsConfig: TextView
    private lateinit var rowPlusBlobs: View
    private lateinit var tvPlusBlobsSub: TextView
    private lateinit var tvPlusBlobsState: TextView
    private lateinit var btnPlusFlowsealUpdate: TextView
    private lateinit var rowPlusHostAutolearn: View
    private lateinit var tvPlusHostAutolearnSub: TextView
    private lateinit var tvPlusHostAutolearnState: TextView
    private lateinit var btnPlusApplyMaxStrategy: TextView
    private lateinit var btnPlusClearHostCache: TextView
    private var plusSubmenuExpanded: Boolean = false
    private var plusFlowsealUpdating: Boolean = false
    private var cachedInstalledRuAppsCount: Int = -1
    private var cachedHostCacheCount: Int = -1
    private var hostCacheRefreshInFlight: Boolean = false
    private var cachedTgWsAvailable: Boolean? = null
    private var tgWsAvailCheckInFlight: Boolean = false
    private var remoteServersLoaded: Boolean = false
    private var pendingTileBurstRunnable: Runnable? = null

    private val plusTgWsListener: (TgWsPlusState) -> Unit = { _ ->
        runOnUiThread {
            if (!isFinishing && !isDestroyed) {
                renderPlusSubmenu()
            }
        }
    }

    private lateinit var rowCustomDomains: LinearLayout
    private lateinit var tvDomainsSummary: TextView
    private lateinit var rowAutoBoot: LinearLayout
    private lateinit var tvAutoBootState: TextView
    private lateinit var rowAutoCloseGui: LinearLayout
    private lateinit var tvAutoCloseGuiSub: TextView
    private lateinit var tvAutoCloseGuiState: TextView
    private lateinit var tvRemoteServerVpnState: TextView
    private lateinit var tvRemoteServerStatus: TextView
    private lateinit var spinnerRemoteServers: Spinner
    private lateinit var btnRemoteServersFetch: TextView
    private lateinit var btnRemoteServersPing: TextView
    private lateinit var btnRemoteServerAdd: TextView
    private lateinit var btnRemoteServerApi: TextView
    private lateinit var btnRemoteServersImportFile: TextView
    private lateinit var btnRemoteSessionLimit: TextView
    private lateinit var btnRemoteAutoReconnectSame: TextView
    private lateinit var rowIpv6Block: LinearLayout
    private lateinit var tvIpv6State: TextView
    private lateinit var rowTgMediaGuard: LinearLayout
    private lateinit var tvTgMediaGuardSub: TextView
    private lateinit var tvTgMediaGuardState: TextView
    private lateinit var rowQuickTile: LinearLayout
    private lateinit var tvQuickTileSub: TextView
    private lateinit var rowUpdates: LinearLayout
    private lateinit var tvUpdateSub: TextView
    private lateinit var tvUpdateState: TextView
    private lateinit var cardPrivateDnsWarning: LinearLayout
    private lateinit var tvPrivateDnsWarnText: TextView
    private lateinit var btnOpenPrivateDnsSettings: TextView
    private lateinit var rowVlessAutoDetectWl: LinearLayout
    private lateinit var tvVlessAutoDetectWlState: TextView
    private lateinit var rowCatafoteAnim: LinearLayout
    private lateinit var tvCatafoteAnimState: TextView
    private lateinit var rowMirageTestMode: LinearLayout
    private lateinit var tvMirageTestModeState: TextView
    private lateinit var rowAnonymizeLogs: LinearLayout
    private lateinit var tvAnonymizeLogsState: TextView
    private lateinit var rowLoggingToggle: LinearLayout
    private lateinit var tvLoggingSub: TextView
    private lateinit var tvLoggingState: TextView
    private var btnUploadLogYadisk: TextView? = null
    private var tvLastYadiskLog: TextView? = null
    private lateinit var layoutLogsContainer: LinearLayout
    private lateinit var btnDownloadJournal: TextView
    private lateinit var btnDownloadLog: TextView
    private lateinit var btnClearLog: TextView
    private lateinit var tvDnsLogsHeader: TextView
    private lateinit var tvDnsLogs: TextView
    private lateinit var tvDiagLogsHeader: TextView
    private lateinit var tvDiagLogs: TextView

    // --- Profiles ---
    private var profiles: List<ProviderProfile> = emptyList()
    private var suppressProfileSpinner: Boolean = false

    // --- Scan States ---
    private var aiResults: List<StrategyEvalResult> = emptyList()
    private var aiSortMode: StrategySortMode = StrategySortMode.BY_COVERAGE
    private var aiScanRunning: Boolean = false
    private val aiCancelFlag = AtomicBoolean(false)
    private var suppressAiSpinner: Boolean = false

    private var webResults: List<StrategyEvalResult> = emptyList()
    private var webSortMode: StrategySortMode = StrategySortMode.BY_COVERAGE
    private var webScanRunning: Boolean = false
    private val webCancelFlag = AtomicBoolean(false)
    private var suppressWebSpinner: Boolean = false

    private var dpiResults: List<DpiStrategyResult> = emptyList()
    private var dpiSortMode: StrategySortMode = StrategySortMode.BY_COVERAGE
    private var dpiScanRunning: Boolean = false
    private val dpiCancelFlag = AtomicBoolean(false)
    private var dpiVideoScanRunning: Boolean = false
    private val dpiVideoCancelFlag = AtomicBoolean(false)
    private var suppressDpiSpinner: Boolean = false
    private var suppressDpiPackSpinner: Boolean = false

    // --- Telegram Auto-Proxy State ---
    private var tgBots: List<TelegramBotSource> = emptyList()
    private var tgSocksPool: List<TelegramSocksProxy> = emptyList()
    private var tgMtprotoPool: List<TelegramMtprotoProxy> = emptyList()
    private var tgScanRunning: Boolean = false
    private val tgCancelFlag = AtomicBoolean(false)
    private var lastRenderedTgCheckMs: Long = -1L

    private val tgStateListener: (TelegramRuntimeSnapshot) -> Unit = { snap ->
        runOnUiThread { renderTelegramRuntime(snap) }
    }

    // --- Traffic Speed Telemetry ---
    private var lastSampleRx: Long = -1L
    private var lastSampleTx: Long = -1L
    private var lastSampleTimeMs: Long = 0L
    private var sessionBaseRx: Long = -1L
    private var sessionBaseTx: Long = -1L
    private var wasVpnRunningForTraffic: Boolean = false
    private var wasVpnRunningForUpdate: Boolean = false
    private var lastPowerTapMs: Long = 0L
    private var lastShownVpnError: String = ""

    // --- Updates ---
    private var pendingInstallApk: File? = null
    private var updateBusy: Boolean = false

    // --- TV Auto-Start & Permission Wizard ---
    private var pendingAutoMinimize: Boolean = false
    private var autoStartWizardActive: Boolean = false
    private var autoStartVpnStepDone: Boolean = false
    private var autoStartBatteryStepDone: Boolean = false
    private var autoStartOverlayStepDone: Boolean = false

    // --- Full Auto-Setup & Wi-Fi Auto-Profile ---
    private var fullAutoSetupRunning: Boolean = false
    private var isActivityVisible: Boolean = false
    private var awaitingExternalResult: Boolean = false
    private var remoteServers: List<RemoteVpnServer> = emptyList()
    private var suppressRemoteServerSpinner: Boolean = false
    private var remoteServerBusy: Boolean = false
    private var scanWakeLock: PowerManager.WakeLock? = null
    private var scanWifiLock: WifiManager.WifiLock? = null
    private val guiCloseHandler = Handler(Looper.getMainLooper())
    private val autoCloseGuiRunnable = Runnable {
        if (!isActivityVisible && !isFinishing && !isDestroyed &&
            settings.autoCloseGuiOnMinimize && VpnStateBus.isRunning() &&
            !isAnyScanRunning() && !updateBusy && !awaitingExternalResult
        ) {
            ru.muratoptimizer.smartdns.mirage.MirageConfigDialog.dismissIfShowing()
            AppSettings.logI("APP", "Свёрнуто при активном VPN — выгружаю интерфейс (GUI) для экономии ОЗУ и батареи")
            finish()
        }
    }
    private val fullAutoSetupCancelFlag = AtomicBoolean(false)
    private var wifiMonitor: WifiProfileMonitor? = null
    private var activeNetToast: Toast? = null
    private var currentNetworkIdentity: ActiveNetworkIdentity = ActiveNetworkIdentity(ActiveNetKind.NONE)
    private val promptedUnknownSsids = HashSet<String>()
    private var unknownWifiDialogShowing: Boolean = false
    private var locationPermAskedThisSession: Boolean = false

    // --- Live Tile Ping Carousel ---
    private val liveTileOutcomes = ConcurrentHashMap<String, TileProbeOutcome>()
    private val manualProbingTiles = ConcurrentHashMap.newKeySet<String>()
    private val carouselProbingTiles = ConcurrentHashMap.newKeySet<String>()
    private val tileProbeGens = ConcurrentHashMap<String, AtomicLong>()
    private var tileCarouselIndex: Int = 0
    private var tileCarouselRunning: Boolean = false

    private val speedTickRunnable = object : Runnable {
        override fun run() {
            updateTrafficTelemetry()
            speedHandler.postDelayed(this, 1000L)
        }
    }

    private val tileCarouselRunnable = object : Runnable {
        override fun run() {
            if (!tileCarouselRunning) return
            val screenOn = try {
                val pm = getSystemService(android.content.Context.POWER_SERVICE) as? android.os.PowerManager
                pm?.isInteractive ?: true
            } catch (_: Exception) { true }
            if (screenOn && activeTabIndex == 0 && !isMirageIsolatedActive() && !fullAutoSetupRunning && !aiScanRunning && !webScanRunning && !dpiScanRunning) {
                val keys = if (VpnStateBus.isRunning() && settings.vlessEnabled) ServiceTileProber.VLESS_CAROUSEL_KEYS else ServiceTileProber.CAROUSEL_KEYS
                if (keys.isNotEmpty()) {
                    val key = keys[tileCarouselIndex % keys.size]
                    tileCarouselIndex = (tileCarouselIndex + 1) % keys.size
                    probeSingleTileAsync(key, isManualTap = false)
                }
            }
            speedHandler.postDelayed(this, 2500L)
        }
    }

    private fun launchVpnServiceSafely() {
        try {
            SmartDnsVpnService.startService(this)
        } catch (t: Throwable) {
            val msg = "Не удалось запустить службу VPN: ${t.message ?: t.javaClass.simpleName}"
            AppSettings.logE("VPN", msg)
            tvHeaderStatus.text = "✖ $msg"
            tvHeaderStatus.setTextColor(Color.parseColor("#F87171"))
            showNotice("✖ $msg", "#F87171")
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        }
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            launchVpnServiceSafely()
        } else {
            renderRuntime(VpnStateBus.snapshot())
            Toast.makeText(this, "Нужно разрешить локальный VPN для работы PorivNet", Toast.LENGTH_LONG).show()
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val wifiLocationPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { _ ->
        val id = WifiProfileMonitor.queryCurrentNetwork(this)
        onActiveNetworkChanged(id, fromUserAction = true)
    }

    private val autoStartVpnPermLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK && !VpnStateBus.isRunning()) {
            launchVpnServiceSafely()
        }
        renderSettings()
        if (autoStartWizardActive) {
            continueAutoStartPermissionWizard()
        }
    }

    private val autoStartSettingsLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        renderSettings()
        if (autoStartWizardActive) {
            continueAutoStartPermissionWizard()
        }
    }

    private val importDpiFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            importDpiStrategiesFromUri(uri)
        }
    }

    private val importServersFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            importRemoteServersFromUri(uri)
        }
    }

    private val pickServerFirmwareLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) {
            serverOtaManager?.onFirmwareUrisSelected(uris)
        }
    }

    private val unknownSourcesLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        val apk = pendingInstallApk
        if (apk != null && apk.exists()) {
            awaitingExternalResult = true
            val (status, err) = GithubUpdater.launchApkInstall(this, apk)
            if (status == InstallLaunchStatus.LAUNCHED) {
                pendingInstallApk = null
            } else if (status == InstallLaunchStatus.FAILED) {
                Toast.makeText(this, "Ошибка установки: $err", Toast.LENGTH_LONG).show()
            }
        }
    }

    private val stateListener: (VpnRuntimeSnapshot) -> Unit = { snap ->
        runOnUiThread { renderRuntime(snap) }
    }

    private val diagListener: (List<String>, Int) -> Unit = { recent, total ->
        runOnUiThread { renderDiagLogs(recent, total) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        UiMotionHelper.enforcePortraitOnPhone(this)
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        settings = AppSettings.load(this)
        if (!ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.hasAppliedOptimalDefaultsV1114c(this)) {
            val tuned = settings.copy(
                mirageBypassRu = false,
                mirageBlockTrackers = true,
                mirageIsolatedTestMode = true,
                vlessAutoDetectWhitelist = false,
                blockIpv6OnSmartDns = true,
                loggingEnabled = false
            )
            settings = tuned
            AppSettings.save(this, tuned)
            val vkCur = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.load(this)
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.save(
                this,
                vkCur.copy(
                    transport = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.TRANSPORT_VK_TURN,
                    turnYadiskToken = vkCur.turnYadiskToken.trim()
                        .ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN },
                    turnYadiskPath = vkCur.turnYadiskPath.trim()
                        .ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_PATH },
                    turnAutoSyncYadisk = true
                )
            )
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setAutoMobileEnabled(this, false)
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.markOptimalDefaultsV1114cApplied(this)
            AppSettings.logI("APP", "✓ Применены оптимальные настройки по умолчанию (v11.14c: сразу в туннель, AdBlock=ВКЛ, БС-детектор=ВЫКЛ, IPv6/QUIC-отбой=ВКЛ)")
        }
        if (!ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.hasAppliedOptimalDefaultsV1114f(this)) {
            if (settings.vlessAutoNetworkSwitch || settings.vlessAutoDetectWhitelist) {
                val fixed = settings.copy(
                    vlessAutoNetworkSwitch = false,
                    vlessAutoDetectWhitelist = false
                )
                settings = fixed
                AppSettings.save(this, fixed)
            }
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.markOptimalDefaultsV1114fApplied(this)
            AppSettings.logI("APP", "✓ Миграция v11.14f: отключён автоперехват БС/VLESS на LTE (приоритет VK-TURN)")
        }
        profiles = AppSettings.loadProfiles(this)
        // Тяжёлое чтение кэшей, списков сканов и CIDR-базы вынесено в Dispatchers.IO ниже,
        // чтобы первичный кадр UI отрисовался без задержек на главном потоке.

        AppSettings.logI(
            "APP",
            "Открыт главный экран PorivNet v${BuildConfig.VERSION_NAME} (TV=${isTelevision()}, engines=${settings.activeEngineSummary()}, wl=${settings.useAppWhitelist}(${settings.whitelistedApps.size}))"
        )
        AppSettings.logNet(this, "APP_OPEN")

        bindViews()
        setupTvRemoteFocusAnimations()

        setupSpinners()
        setupClicks()
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                when {
                    activeTabIndex == 6 -> selectTab(lastNonSettingsTab, animated = true)
                    activeTabIndex > 0 -> selectTab(0, animated = true)
                    else -> {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                    }
                }
            }
        })
        selectTab(0, animated = false)
        renderSettings()
        renderDnsScanTab(StrategyScope.AI, selectActive = true)
        renderDnsScanTab(StrategyScope.WEB, selectActive = true)
        renderDpiScanTab(selectActive = true)
        renderTelegramTab()
        renderVlessTab(selectActive = true)
        renderRuntime(VpnStateBus.snapshot())
        updateServiceStatusTiles()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                awaitingExternalResult = true; notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        if (!WifiProfileMonitor.hasLocationPermission(this) && !locationPermAskedThisSession) {
            locationPermAskedThisSession = true
            try {
                awaitingExternalResult = true; wifiLocationPermLauncher.launch(
                    arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
                )
            } catch (_: Exception) {
            }
        }

        btnPower.post { btnPower.requestFocus() }

        val launchIntentSnap = intent
        val curSettingsSnap = settings
        val curAiSort = aiSortMode
        val curWebSort = webSortMode
        val curDpiSortByPing = (dpiSortMode == StrategySortMode.BY_PING)
        val curVlessSort = vlessSortMode
        uiScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                WhitelistCidrCache.ensureLoaded(this@MainActivity)
                val scoringOp = MobileOperatorProfile.resolveScoringProfile(this@MainActivity, curSettingsSnap.vlessOperatorCode)
                val ai = RouteRanker.sortResults(AppSettings.loadScanResults(this@MainActivity, StrategyScope.AI), curAiSort)
                val web = RouteRanker.sortResults(AppSettings.loadScanResults(this@MainActivity, StrategyScope.WEB), curWebSort)
                val dpi = DpiCatalog.sortDpiResults(AppSettings.loadDpiScanResults(this@MainActivity), curDpiSortByPing)
                val bots = AppSettings.loadTelegramBots(this@MainActivity)
                val socks = AppSettings.loadTelegramSocksPool(this@MainActivity)
                val mtp = AppSettings.loadTelegramMtprotoPool(this@MainActivity)
                val vSources = AppSettings.loadVlessSources(this@MainActivity)
                val vPool = VlessCatalog.sortPool(
                    AppSettings.loadVlessPool(this@MainActivity),
                    curVlessSort,
                    curSettingsSnap.vlessPreferMobileReality,
                    scoringOp
                )
                val rServers = AppSettings.loadRemoteServers(this@MainActivity)
                val hcCnt = PlusBlobAndFlowsealManager.countHostCacheEntries(this@MainActivity)
                InitialCachesBundle(ai, web, dpi, bots, socks, mtp, vSources, vPool, rServers, hcCnt)
            }
            if (isFinishing || isDestroyed) return@launch
            aiResults = loaded.aiResults
            webResults = loaded.webResults
            dpiResults = loaded.dpiResults
            tgBots = loaded.tgBots
            tgSocksPool = loaded.tgSocksPool
            tgMtprotoPool = loaded.tgMtprotoPool
            vlessSources = loaded.vlessSources
            vlessPool = loaded.vlessPool
            remoteServers = loaded.remoteServers
            remoteServersLoaded = true
            cachedHostCacheCount = loaded.hostCacheCount

            renderDnsScanTab(StrategyScope.AI, selectActive = true)
            renderDnsScanTab(StrategyScope.WEB, selectActive = true)
            renderDpiScanTab(selectActive = true)
            renderTelegramTab()
            renderVlessTab(selectActive = true)
            renderRemoteServersSection()
            renderPlusSubmenu()
            updateServiceStatusTiles()

            val firstLaunchNeedsSetup = !AppSettings.isInitialAutoSetupDone(this@MainActivity) &&
                aiResults.isEmpty() && webResults.isEmpty() && dpiResults.none { it.totalCount > 0 }
            if (firstLaunchNeedsSetup) {
                AppSettings.logI("APP", "Первый запуск — автоматический подбор всех стратегий и автоподключение")
                btnPower.postDelayed({
                    if (!isFinishing && !isDestroyed && !fullAutoSetupRunning) {
                        startFullAutoSetup(autoConnectAtEnd = true, bindCurrentWifi = true)
                    }
                }, 600L)
            } else {
                handleAutoStartIntent(launchIntentSnap, allowFromSetting = true)
            }
        }

        maybeAutoCheckGithubUpdate()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleAutoStartIntent(intent, allowFromSetting = false)
    }

    override fun onResume() {
        super.onResume()
        neuralBackdropView?.setPaused(false)
        val prevStratId = settings.activeStrategyId
        settings = AppSettings.load(this)
        renderSettings()
        if (settings.activeStrategyId != prevStratId) {
            renderDnsScanTab(StrategyScope.AI, selectActive = true)
            updateServiceStatusTiles()
        }
        val sortModeSnap = aiSortMode
        uiScope.launch {
            val freshAi = withContext(Dispatchers.IO) {
                RouteRanker.sortResults(AppSettings.loadScanResults(this@MainActivity, StrategyScope.AI), sortModeSnap)
            }
            if (isFinishing || isDestroyed) return@launch
            if (freshAi.isNotEmpty() && freshAi != aiResults) {
                aiResults = freshAi
                renderDnsScanTab(StrategyScope.AI, selectActive = true)
                updateServiceStatusTiles()
            }
        }
    }

    private fun handleAutoStartIntent(launchIntent: Intent?, allowFromSetting: Boolean) {
        if (launchIntent?.getBooleanExtra("auto_start_vk_turn", false) == true) {
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setVkTurnArmed(this, true)
            SmartDnsTileService.requestTileRefresh(this)
            PorivNetVkTurnTileService.requestTileRefresh(this)
            val prep = try { VpnService.prepare(this) } catch (_: Exception) { null }
            if (prep != null) {
                requestStartVpn()
            } else {
                SmartDnsVpnService.syncIndependentState(this)
            }
            renderVkTurnPowerButton(VpnStateBus.isRunning())
            return
        }
        val explicitAutoStart = launchIntent?.getBooleanExtra("auto_start_vpn", false) == true
        if (launchIntent?.getBooleanExtra("auto_minimize", false) == true) {
            pendingAutoMinimize = true
        }
        val shouldConnect = explicitAutoStart || (allowFromSetting && settings.autoStartOnBoot)
        if (shouldConnect && (!VpnStateBus.isRunning() || explicitAutoStart)) {
            if (explicitAutoStart) {
                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setMainPorivNetWanted(this, true)
                SmartDnsTileService.requestTileRefresh(this)
                PorivNetVkTurnTileService.requestTileRefresh(this)
            }
            AppSettings.logI("APP", "Автоподключение при запуске (explicit=$explicitAutoStart, tv=${isTelevision()}, minimize=$pendingAutoMinimize)")
            requestStartVpn()
        } else if (pendingAutoMinimize && VpnStateBus.isRunning()) {
            pendingAutoMinimize = false
            btnPower.postDelayed({
                if (!isFinishing && !isDestroyed) moveTaskToBack(true)
            }, 400L)
        }
    }


    private fun toggleVkTurnQuickStart() {
        val now = System.currentTimeMillis()
        if (now - lastPowerTapMs < 600L || vkTurnStarting) return
        lastPowerTapMs = now

        val currentlyArmed = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnArmed(this)
        if (currentlyArmed) {
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setVkTurnArmed(this, false)
            tvPowerVkTurnTitle?.text = "🚀 VK-TURN"
            tvPowerVkTurnSub?.text = "Отключение VK-TURN…"
            SmartDnsVpnService.syncIndependentState(this)
            SmartDnsTileService.requestTileRefresh(this)
            PorivNetVkTurnTileService.requestTileRefresh(this)
            PorivNetWidgetProvider.requestUpdateAll(this)
            renderVkTurnPowerButton(VpnStateBus.isRunning())
            return
        }

        // Проверяем разрешение VPN до включения
        val prep = try { android.net.VpnService.prepare(this) } catch (_: Exception) { null }
        if (prep != null) {
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setVkTurnArmed(this, true)
            SmartDnsTileService.requestTileRefresh(this)
            PorivNetVkTurnTileService.requestTileRefresh(this)
            requestStartVpn()
            return
        }

        ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setVkTurnArmed(this, true)
        tvPowerVkTurnTitle?.text = "⟳ VK-TURN"
        tvPowerVkTurnSub?.text = "Проверка сети (Wi-Fi = нативно, LTE = туннель)…"
        SmartDnsVpnService.syncIndependentState(this)
        SmartDnsTileService.requestTileRefresh(this)
        PorivNetVkTurnTileService.requestTileRefresh(this)
        PorivNetWidgetProvider.requestUpdateAll(this)
        renderVkTurnPowerButton(VpnStateBus.isRunning())
    }


    private fun collectKnownServersForPicker(): List<Triple<String, String, Boolean>> {
        val merged = LinkedHashMap<String, Pair<String, Boolean>>()
        val nowSec = System.currentTimeMillis() / 1000L
        val mSnap = ru.muratoptimizer.smartdns.mirage.MirageStateBus.snapshot
        val actSrv = mSnap.activeServerName.trim()
        val aliases = HashMap<String, String>()

        try {
            val sp = getSharedPreferences("porivnet_server_ota_v1", MODE_PRIVATE)
            val rawAl = sp.getString("ota_pc_aliases_json", "").orEmpty()
            if (rawAl.isNotBlank()) {
                val jo = org.json.JSONObject(rawAl)
                val it = jo.keys()
                while (it.hasNext()) {
                    val k = it.next()
                    val v = jo.optString(k, "").trim()
                    if (k.isNotBlank() && v.isNotBlank()) aliases[k.lowercase()] = v
                }
            }
            val rawKnown = sp.getString("ota_known_servers_json", "").orEmpty()
            if (rawKnown.isNotBlank()) {
                val jk = org.json.JSONObject(rawKnown)
                val it = jk.keys()
                while (it.hasNext()) {
                    val pid = it.next().trim()
                    if (pid.isEmpty()) continue
                    val ts = jk.optLong(pid, 0L)
                    val isOn = ts > 0L && (nowSec - ts) <= 95L
                    merged[pid.lowercase()] = pid to isOn
                }
            }
        } catch (_: Exception) {}

        for (nm in ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.loadKnownPoolServers(this)) {
            if (nm.isNotBlank()) merged.putIfAbsent(nm.lowercase(), nm to false)
        }
        for (c in ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.loadCachedPoolCandidates(this)) {
            val nm = c.serverName.trim().ifBlank { c.pcId.trim() }
            if (nm.isNotEmpty()) merged[nm.lowercase()] = nm to true
        }
        if (actSrv.isNotEmpty() && mSnap.running && !mSnap.waitingForPc) {
            merged[actSrv.lowercase()] = actSrv to true
        }

        return merged.values.sortedBy { it.first.lowercase() }.map { (nm, isOn) ->
            val al = aliases[nm.lowercase()].orEmpty()
            val disp = if (al.isNotEmpty() && !al.equals(nm, ignoreCase = true)) "$al ($nm)" else nm
            val extra = when {
                actSrv.equals(nm, ignoreCase = true) && mSnap.running && !mSnap.waitingForPc -> " · подключён"
                isOn -> " · онлайн"
                else -> ""
            }
            Triple(nm, disp + extra, isOn)
        }
    }

    private fun showHomeServerPriorityDialog() {
        val curPrio = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getPriorityServer(this)
        val srvList = collectKnownServersForPicker()
        val items = ArrayList<String>()
        items.add((if (curPrio.isEmpty()) "✓ " else "") + "🤖 АВТО (любой свободный сервер)")
        for ((nm, disp, isOn) in srvList) {
            val mark = if (curPrio.equals(nm, ignoreCase = true)) "⭐✓ " else if (isOn) "🟢 " else "⚪ "
            items.add(mark + disp)
        }
        val refreshIdx = items.size
        items.add("🔄 Обновить список серверов (VK + Я.Диск)")
        val manualIdx = items.size
        items.add("✏ Ввести имя сервера вручную…")

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🎯 Приоритет сервера VK-TURN")
            .setItems(items.toTypedArray()) { _, which ->
                when (which) {
                    0 -> applyPriorityServerSelection("")
                    refreshIdx -> refreshServersForPriorityPicker()
                    manualIdx -> showManualPriorityServerDialog()
                    else -> {
                        val picked = srvList.getOrNull(which - 1)?.first.orEmpty()
                        if (picked.isNotEmpty()) applyPriorityServerSelection(picked)
                    }
                }
            }
            .setNegativeButton("Закрыть", null)
            .show()
    }

    private fun applyPriorityServerSelection(serverName: String) {
        val clean = serverName.trim()
        ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setPriorityServer(this, clean)
        if (clean.isNotEmpty()) {
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.recordKnownPoolServers(this, listOf(clean))
        }
        renderHomeServerPriorityButton()
        val active = ru.muratoptimizer.smartdns.mirage.MirageClient.isVkTurnRunning()
        if (clean.isEmpty()) {
            Toast.makeText(this, "Выбор сервера: АВТО", Toast.LENGTH_SHORT).show()
            showNotice("🤖 Сервер VK-TURN: АВТО (выберет лучший свободный)", "#93C5FD")
            if (active) ru.muratoptimizer.smartdns.mirage.MirageClient.requestPriorityServerSwitch("АВТО")
        } else {
            Toast.makeText(
                this,
                if (active) "Приоритет: $clean — переподключаюсь…" else "Приоритет сохранён: $clean (резерв — любой онлайн)",
                Toast.LENGTH_SHORT
            ).show()
            showNotice("⭐ Приоритет VK-TURN: $clean (при недоступности — автопереход на резерв)", "#34D399")
            if (active) ru.muratoptimizer.smartdns.mirage.MirageClient.requestPriorityServerSwitch(clean)
        }
    }

    private fun showManualPriorityServerDialog() {
        val et = EditText(this).apply {
            setText(ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getPriorityServer(this@MainActivity))
            hint = "Например: HOME-PC или POZ038"
            setTextColor(Color.parseColor("#F4F6FA"))
            setHintTextColor(Color.parseColor("#6B7280"))
            setBackgroundResource(R.drawable.bg_tv_dialog_input)
            val p = (10 * resources.displayMetrics.density).toInt()
            setPadding(p, p, p, p)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("✏ Имя приоритетного сервера")
            .setMessage("Введите имя (alias) или PC_ID. Пустое поле вернёт режим АВТО.")
            .setView(et)
            .setPositiveButton("Сохранить") { _, _ -> applyPriorityServerSelection(et.text.toString()) }
            .setNeutralButton("АВТО") { _, _ -> applyPriorityServerSelection("") }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun refreshServersForPriorityPicker() {
        showNotice("⟳ Обновляю список доступных серверов (VK + Я.Диск)…", "#38BDF8")
        uiScope.launch {
            val foundNames = withContext(Dispatchers.IO) {
                val names = LinkedHashSet<String>()
                try {
                    val vkCfg = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.load(this@MainActivity)
                    val tok = vkCfg.turnYadiskToken.trim().ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN }
                    val path = vkCfg.turnYadiskPath.trim().ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }
                    val pool = ru.muratoptimizer.smartdns.mirage.MirageTurnInviteParser.downloadPool(tok, path)
                    pool?.slots?.forEach { s ->
                        val n = s.serverName.trim().ifBlank { s.pcId.trim() }
                        if (n.isNotEmpty()) names.add(n)
                    }
                    if (tok.isNotBlank()) {
                        val base = path.substringBeforeLast('/', "/PorivNet").ifBlank { "/PorivNet" }
                        val srvDir = "$base/ota/servers"
                        val enc = java.net.URLEncoder.encode(srvDir, "UTF-8")
                        val req = okhttp3.Request.Builder()
                            .url("https://cloud-api.yandex.net/v1/disk/resources?path=$enc&limit=30&fields=_embedded.items.name,_embedded.items.type")
                            .header("Authorization", if (tok.lowercase().startsWith("oauth ")) tok else "OAuth $tok")
                            .header("Accept", "application/json")
                            .get()
                            .build()
                        okhttp3.OkHttpClient().newCall(req).execute().use { resp ->
                            if (resp.isSuccessful) {
                                val arr = org.json.JSONObject(resp.body?.string().orEmpty())
                                    .optJSONObject("_embedded")
                                    ?.optJSONArray("items")
                                if (arr != null) {
                                    for (i in 0 until arr.length()) {
                                        val it = arr.optJSONObject(i) ?: continue
                                        if (it.optString("type") == "dir") {
                                            val nm = it.optString("name", "").trim()
                                            if (nm.isNotEmpty()) names.add(nm)
                                        }
                                    }
                                }
                            }
                        }
                    }
                } catch (_: Exception) {}
                names.toList()
            }
            if (isFinishing || isDestroyed) return@launch
            if (foundNames.isNotEmpty()) {
                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.recordKnownPoolServers(this@MainActivity, foundNames)
                showNotice("✓ Найдено серверов: ${foundNames.joinToString(", ")}", "#34D399")
            } else {
                showNotice("⚠ Новых серверов не найдено — проверьте связь или введите имя вручную", "#FBBF24")
            }
            showHomeServerPriorityDialog()
        }
    }

    private fun showVkTurnRemoteDialog() {
        val forceWifi = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnForceWifi(this)
        val items = arrayOf(
            "🔄 Перехват ключей на ПК (Chrome CDP)",
            "⚡ Хард-ресет программы на ПК (перезапуск + дозвон)",
            "↻ Перезапустить каналы на ПК",
            "📡 Проверить связь с ПК (Ping)",
            "☁ Отправить полный лог на Я.Диск",
            "📶 Режим на Wi-Fi: ${if (forceWifi) "Туннель и на Wi-Fi (тест)" else "Дома Wi-Fi нативно, на LTE туннель"}"
        )
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Управление ПК-мостом (VK боты / Я.Диск)")
            .setItems(items) { _, which ->
                when (which) {
                    0 -> sendPcRemoteCommand("reharvest", waitAndConnect = true, timeoutSec = 55)
                    1 -> sendPcRemoteCommand("hard_reset", waitAndConnect = true, timeoutSec = 75)
                    2 -> sendPcRemoteCommand("restart", waitAndConnect = true, timeoutSec = 45)
                    3 -> sendPcRemoteCommand("ping", waitAndConnect = false, timeoutSec = 22)
                    4 -> {
                        val btn = btnUploadLogYadisk ?: btnDownloadLog
                        exportReport(
                            isFullDiagLog = true,
                            triggerBtn = btn,
                            origLabel = "☁ Отправить полный лог на Я.Диск",
                            cloudOnlyPrompt = true
                        )
                    }
                    5 -> {
                        val next = !forceWifi
                        ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setVkTurnForceWifi(this, next)
                        Toast.makeText(
                            this,
                            if (next) "VK-TURN разрешён также и на Wi-Fi" else "Дома Wi-Fi работает нативно, VK-TURN только на LTE",
                            Toast.LENGTH_SHORT
                        ).show()
                        if (ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnArmed(this)) {
                            SmartDnsVpnService.syncIndependentState(this)
                        }
                    }
                }
            }
            .setNegativeButton("Закрыть", null)
            .showTv()
    }

    private fun showPcPingPopup(title: String, message: String) {
        if (isFinishing || isDestroyed) return
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton("OK", null)
            .showTv()
    }

    private fun sendPcRemoteCommand(cmd: String, waitAndConnect: Boolean, timeoutSec: Int = 50) {
        val waitLabel = when (cmd) {
            "hard_reset" -> "⚡ Отправляю хард-ресет на ПК (перезапуск + автодозвон, жду до ${timeoutSec}с)…"
            "reharvest" -> "🔄 Отправляю перехват ключей на ПК (жду до ${timeoutSec}с)…"
            "ping" -> "📡 Проверяю связь с ПК через Яндекс Диск…"
            else -> "📡 Отправляю команду «$cmd» на ПК через Яндекс Диск…"
        }
        showNotice(waitLabel, "#38BDF8")
        Toast.makeText(this, waitLabel, Toast.LENGTH_SHORT).show()
        val startedAtMs = System.currentTimeMillis()
        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                try {
                    val vkCfg = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.load(this@MainActivity)
                    val tok = vkCfg.turnYadiskToken.trim()
                        .ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN }
                    val path = vkCfg.turnYadiskPath.trim()
                        .ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }

                    val devKey = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getOrCreateDeviceKey(this@MainActivity)
                    val prefSlot = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getPreferredSlotId(this@MainActivity)
                    val prioSrvCmd = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getPriorityServer(this@MainActivity)
                    val prevTs = if (cmd == "ping") 0L else try {
                        ru.muratoptimizer.smartdns.mirage.MirageTurnInviteParser
                            .fetchSlotCandidates(tok, path, preferredSlotId = prefSlot, deviceKey = devKey, priorityServer = prioSrvCmd)
                            .first().poolTs
                    } catch (_: Exception) { 0L }

                    val (cmdId, cmdVia) = ru.muratoptimizer.smartdns.mirage.MirageTurnInviteParser
                        .sendPcCommandWithSource(tok, path, cmd, slotId = 0, targetServer = prioSrvCmd)
                    AppSettings.logI("MIRAGE", "📡 Команда «$cmd» (id=$cmdId) отправлена через $cmdVia")
                    val dl = System.currentTimeMillis() + (timeoutSec * 1000L)

                    if (cmd == "ping") {
                        while (System.currentTimeMillis() < dl) {
                            try { Thread.sleep(1000L) } catch (_: InterruptedException) { break }
                            try {
                                val pong = ru.muratoptimizer.smartdns.mirage.MirageTurnInviteParser
                                    .downloadPcPong(tok, path, minCmdId = cmdId)
                                if (pong != null && pong.optLong("id", 0L) >= cmdId) {
                                    val run = pong.optBoolean("bridge_running", false)
                                    val slAlive = pong.optInt("slots_alive", if (run) 1 else 0)
                                    val slTot = pong.optInt("slots_total", if (slAlive > 0) slAlive else 1)
                                    val ch = pong.optInt("channels", 0)
                                    val cl = pong.optInt("clients", 0)
                                    val ver = pong.optString("version", "").trim()
                                    val lastErr = pong.optString("last_error", "").trim()
                                    val pongVia = pong.optString("_via", cmdVia).trim()
                                    val verTxt = if (ver.isNotEmpty()) "v$ver" else "не указана"
                                    val st = if (run) "слотов $slAlive/$slTot, $ch кан., клиентов: $cl" else "мост остановлен"
                                    val elapsedSec = ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(1L)
                                    val noticeLine = "ПК онлайн ($verTxt · $st · $pongVia)"
                                    val popupBody = buildString {
                                        append("Версия ПК-моста: ").append(verTxt).append('\n')
                                        append("Статус: ").append(if (run) "Пул активен ✓" else "Мост остановлен ✖").append('\n')
                                        if (run) {
                                            append("Слоты: ").append(slAlive).append('/').append(slTot)
                                                .append(" · Каналов: ").append(ch)
                                                .append(" · Клиентов: ").append(cl).append('\n')
                                        }
                                        append("Канал связи: ").append(cmdVia).append(" → ").append(pongVia).append('\n')
                                        if (lastErr.isNotEmpty()) {
                                            append("Последняя ошибка: ").append(lastErr).append('\n')
                                        }
                                        append("Ответ получен за ").append(elapsedSec).append(" с")
                                    }
                                    return@withContext "PING_OK:$noticeLine\u0000$popupBody"
                                }
                            } catch (_: Exception) {}
                        }
                        return@withContext "PING_TIMEOUT"
                    }

                    if (!waitAndConnect) {
                        return@withContext "OK:Команда «$cmd» отправлена через $cmdVia"
                    }

                    while (System.currentTimeMillis() < dl) {
                        try { Thread.sleep(1800L) } catch (_: InterruptedException) { break }
                        try {
                            val cands = ru.muratoptimizer.smartdns.mirage.MirageTurnInviteParser
                                .fetchSlotCandidates(tok, path, preferredSlotId = prefSlot, deviceKey = devKey)
                            val top = cands.firstOrNull() ?: continue
                            val isNewer = (prevTs > 0L && top.poolTs > prevTs) ||
                                (prevTs == 0L && top.poolTs >= cmdId - 20L) ||
                                (top.cfg.timestamp >= cmdId - 15L)
                            if (isNewer) {
                                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.saveCachedPoolCandidates(this@MainActivity, cands)
                                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.savePreferredSlotId(this@MainActivity, top.slotId)
                                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.markInviteSyncedNow(this@MainActivity)
                                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.save(
                                    this@MainActivity,
                                    vkCfg.copy(
                                        transport = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.TRANSPORT_VK_TURN,
                                        turnInvite = top.token,
                                        turnYadiskToken = tok,
                                        turnYadiskPath = path,
                                        turnAutoSyncYadisk = true
                                    )
                                )
                                return@withContext "FRESH:S${top.slotId} ${top.cfg.host}:${top.cfg.port} (${top.source})"
                            }
                        } catch (_: Exception) {}
                    }
                    "TIMEOUT:$timeoutSec"
                } catch (e: Exception) {
                    "ERR:${e.message ?: e.javaClass.simpleName}"
                }
            }
            if (isFinishing || isDestroyed) return@launch
            when {
                res.startsWith("PING_OK:") -> {
                    val payload = res.removePrefix("PING_OK:")
                    val parts = payload.split("\u0000", limit = 2)
                    val noticeLine = parts[0]
                    val popupBody = parts.getOrElse(1) { noticeLine }
                    showNotice("✓ $noticeLine", "#34D399")
                    showPcPingPopup("📡 ПК-мост онлайн", popupBody)
                }
                res.startsWith("FRESH:") -> {
                    val msg = "✓ ПК обновил инвайт (${res.removePrefix("FRESH:")}) — подключаюсь…"
                    showNotice(msg, "#34D399")
                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                    val next = settings.copy(mirageEnabled = true, vlessEnabled = false)
                    if (VpnStateBus.isRunning()) {
                        updateSettings(next, reloadVpn = true)
                    } else {
                        updateSettings(next, reloadVpn = false)
                        requestStartVpn()
                    }
                }
                res.startsWith("OK:") -> {
                    val msg = "✓ ${res.removePrefix("OK:")}"
                    showNotice(msg, "#34D399")
                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                }
                res == "PING_TIMEOUT" -> {
                    showNotice("⚠ ПК не ответил на Ping за ${timeoutSec}с (проверьте ПК-мост и Я.Диск)", "#FBBF24")
                    showPcPingPopup(
                        "⚠ ПК не ответил на Ping",
                        "Ответ от ПК-моста не пришёл за ${timeoutSec} с.\nПроверьте, запущен ли ПК-мост и включена ли автовыгрузка на Яндекс Диск."
                    )
                }
                res.startsWith("TIMEOUT:") -> {
                    val msg = "⚠ Команда отправлена, но ПК не обновил инвайт за ${res.removePrefix("TIMEOUT:")}с"
                    showNotice(msg, "#FBBF24")
                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                }
                else -> {
                    val errText = res.removePrefix("ERR:")
                    showNotice("✖ $errText", "#F87171")
                    if (cmd == "ping") {
                        showPcPingPopup("✖ Ошибка Ping", errText)
                    } else {
                        Toast.makeText(this@MainActivity, "✖ $errText", Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        isActivityVisible = true
        awaitingExternalResult = false
        guiCloseHandler.removeCallbacks(autoCloseGuiRunnable)
        VpnStateBus.addListener(stateListener)
        if (settings.loggingEnabled) {
            DiagLogger.addListener(diagListener)
        }
        TelegramStateBus.addListener(tgStateListener)
        VlessStateBus.addListener(vlessStateListener)
        ru.muratoptimizer.smartdns.mirage.MirageStateBus.addListener(mirageStateListener)
        TgWsPlusManager.addListener(plusTgWsListener)
        renderVkTurnPowerButton(VpnStateBus.isRunning())
        renderVlessRuntime(VlessStateBus.snapshot)
        if (wifiMonitor == null) {
            wifiMonitor = WifiProfileMonitor(this)
        }
        wifiMonitor?.start { netId ->
            runOnUiThread { onActiveNetworkChanged(netId, fromUserAction = false) }
        }
        lastSampleRx = TrafficStats.getTotalRxBytes()
        lastSampleTx = TrafficStats.getTotalTxBytes()
        lastSampleTimeMs = System.currentTimeMillis()
        syncHomeTabActiveState()
        updatePrivateDnsWarning()
        updateScanWakeLockState()
    }

    override fun onPause() {
        neuralBackdropView?.setPaused(true)
        super.onPause()
    }

    override fun onStop() {
        super.onStop()
        isActivityVisible = false
        pendingTileBurstRunnable?.let { speedHandler.removeCallbacks(it) }
        pendingTileBurstRunnable = null
        stopTileCarousel()
        if (::speedSparkline.isInitialized) speedSparkline.setPaused(true)
        if (::viewPowerShimmer.isInitialized) viewPowerShimmer.setAnimating(false)
        if (::serviceTiles.isInitialized) {
            for (tv in serviceTiles.values) tv.redShimmer?.setAnimating(false)
        }
        speedHandler.removeCallbacks(speedTickRunnable)
        wifiMonitor?.stop()
        VpnStateBus.removeListener(stateListener)
        DiagLogger.removeListener(diagListener)
        TelegramStateBus.removeListener(tgStateListener)
        VlessStateBus.removeListener(vlessStateListener)
        ru.muratoptimizer.smartdns.mirage.MirageStateBus.removeListener(mirageStateListener)
        TgWsPlusManager.removeListener(plusTgWsListener)
        serverOtaManager?.setTabVisible(false)
        scheduleAutoCloseGuiIfNeeded()
    }

    override fun onDestroy() {
        ru.muratoptimizer.smartdns.mirage.MirageConfigDialog.dismissIfShowing()
        guiCloseHandler.removeCallbacks(autoCloseGuiRunnable)
        pendingTileBurstRunnable?.let { speedHandler.removeCallbacks(it) }
        pendingTileBurstRunnable = null
        releaseScanWakeLocks()
        fullAutoSetupCancelFlag.set(true)
        aiCancelFlag.set(true)
        webCancelFlag.set(true)
        dpiCancelFlag.set(true)
        dpiVideoCancelFlag.set(true)
        tgCancelFlag.set(true)
        vlessCancelFlag.set(true)
        wifiMonitor?.stop()
        serverOtaManager?.destroy()
        serverOtaManager = null
        uiScope.cancel()
        super.onDestroy()
    }

    private fun isAnyScanRunning(): Boolean =
        fullAutoSetupRunning || aiScanRunning || webScanRunning ||
            dpiScanRunning || dpiVideoScanRunning || tgScanRunning || vlessScanRunning || vlessDownloadRunning

    private fun scheduleAutoCloseGuiIfNeeded() {
        guiCloseHandler.removeCallbacks(autoCloseGuiRunnable)
        if (!settings.autoCloseGuiOnMinimize) return
        if (isChangingConfigurations || isFinishing || isDestroyed) return
        if (isAnyScanRunning() || updateBusy || awaitingExternalResult) return
        if (!VpnStateBus.isRunning()) return
        guiCloseHandler.postDelayed(autoCloseGuiRunnable, 5_000L)
    }

    private fun updateScanWakeLockState() {
        val active = isAnyScanRunning()
        if (active) {
            guiCloseHandler.removeCallbacks(autoCloseGuiRunnable)
            try {
                window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            } catch (_: Exception) {
            }
            acquireScanWakeLocks()
        } else {
            try {
                window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            } catch (_: Exception) {
            }
            releaseScanWakeLocks()
            if (!isActivityVisible) {
                scheduleAutoCloseGuiIfNeeded()
            }
        }
    }

    private fun acquireScanWakeLocks() {
        try {
            if (scanWakeLock == null) {
                val pm = getSystemService(PowerManager::class.java)
                scanWakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "SmartDNS:StrategyScan")?.apply {
                    setReferenceCounted(false)
                }
            }
            if (scanWakeLock?.isHeld != true) {
                // Страховочный таймаут 15 минут, чтобы WakeLock никогда не завис навсегда
                scanWakeLock?.acquire(15L * 60L * 1000L)
            }
        } catch (_: Exception) {
        }
        try {
            if (scanWifiLock == null) {
                val wm = applicationContext.getSystemService(WifiManager::class.java)
                @Suppress("DEPRECATION")
                val lockType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                scanWifiLock = wm?.createWifiLock(lockType, "SmartDNS:ScanWifiLock")?.apply {
                    setReferenceCounted(false)
                }
            }
            if (scanWifiLock?.isHeld != true) {
                scanWifiLock?.acquire()
            }
        } catch (_: Exception) {
        }
    }

    private fun releaseScanWakeLocks() {
        try {
            if (scanWakeLock?.isHeld == true) scanWakeLock?.release()
        } catch (_: Exception) {
        }
        try {
            if (scanWifiLock?.isHeld == true) scanWifiLock?.release()
        } catch (_: Exception) {
        }
    }

    private fun isTelevision(): Boolean {
        val uiModeMgr = getSystemService(UiModeManager::class.java)
        return uiModeMgr?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
    }

    private fun bindViews() {
        tabSwipePager = findViewById(R.id.tabSwipePager)
        tvHeaderStatus = findViewById(R.id.tvHeaderStatus)
        btnSettingsHeader = findViewById(R.id.btnSettingsHeader)
        btnSettingsBack = findViewById(R.id.btnSettingsBack)
        spinnerProviderProfile = findViewById(R.id.spinnerProviderProfile)
        btnManageProfiles = findViewById(R.id.btnManageProfiles)
        tvWifiStatusLine = findViewById(R.id.tvWifiStatusLine)
        cardAutoSetupBanner = findViewById(R.id.cardAutoSetupBanner)
        tvAutoSetupTitle = findViewById(R.id.tvAutoSetupTitle)
        tvAutoSetupSub = findViewById(R.id.tvAutoSetupSub)
        btnAutoSetupCancel = findViewById(R.id.btnAutoSetupCancel)
        pbAutoSetup = findViewById(R.id.pbAutoSetup)
        tabBtnHome = findViewById(R.id.tabBtnHome)
        tabBtnAi = findViewById(R.id.tabBtnAi)
        tabBtnWeb = findViewById(R.id.tabBtnWeb)
        tabBtnDpi = findViewById(R.id.tabBtnDpi)
        tabBtnTelegram = findViewById(R.id.tabBtnTelegram)
        tabBtnServer = findViewById(R.id.tabBtnServer)
        tabBtnVless = findViewById(R.id.tabBtnVless)

        panelHome = findViewById(R.id.panelHome)
        panelAi = findViewById(R.id.panelAi)
        panelWeb = findViewById(R.id.panelWeb)
        panelDpi = findViewById(R.id.panelDpi)
        panelTelegram = findViewById(R.id.panelTelegram)
        panelVless = findViewById(R.id.panelVless)
        panelSettings = findViewById(R.id.panelSettings)

        // Home
        btnPower = findViewById(R.id.btnPower)
        btnPowerVkTurn = findViewById(R.id.btnPowerVkTurn)
        tvPowerVkTurnTitle = findViewById(R.id.tvPowerVkTurnTitle)
        tvPowerVkTurnSub = findViewById(R.id.tvPowerVkTurnSub)
        btnHomePcReharvest = findViewById(R.id.btnHomePcReharvest)
        btnHomePcHardReset = findViewById(R.id.btnHomePcHardReset)
        btnHomePcRestart = findViewById(R.id.btnHomePcRestart)
        btnHomePcPing = findViewById(R.id.btnHomePcPing)
        btnHomePcUploadLog = findViewById(R.id.btnHomePcUploadLog)
        btnHomeVkForceWifi = findViewById(R.id.btnHomeVkForceWifi)
        btnHomeServerPriority = findViewById(R.id.btnHomeServerPriority)
        tabBtnVless.visibility = View.GONE
        findViewById<View>(R.id.cardHomeVlessQuick)?.visibility = View.GONE
        viewPowerShimmer = findViewById(R.id.viewPowerShimmer)
        viewPowerShimmer.isPowerButton = true
        viewPowerShimmer.cornerRadiusDp = 20f
        btnPower.setOnTouchListener { _, ev ->
            if (ev.action == android.view.MotionEvent.ACTION_DOWN) {
                viewPowerShimmer.triggerRipple(ev.x, ev.y, 1.25f)
            }
            false
        }
        tvPowerTitle = findViewById(R.id.tvPowerTitle)
        btnHomeVlessToggle = findViewById(R.id.btnHomeVlessToggle)
        btnHomeVlessNext = findViewById(R.id.btnHomeVlessNext)
        tvHomeVlessNodeStatus = findViewById(R.id.tvHomeVlessNodeStatus)
        tvSpeedDown = findViewById(R.id.tvSpeedDown)
        tvSpeedUp = findViewById(R.id.tvSpeedUp)
        tvDnsPing = findViewById(R.id.tvDnsPing)
        speedSparkline = findViewById(R.id.speedSparkline)
        tvSessionBytes = findViewById(R.id.tvSessionBytes)
        tvQpm = findViewById(R.id.tvQpm)
        tvSessionUptime = findViewById(R.id.tvSessionUptime)
        tvStatSmart = findViewById(R.id.tvStatSmart)
        tvStatDirect = findViewById(R.id.tvStatDirect)
        tvStatCache = findViewById(R.id.tvStatCache)
        tvStatErr = findViewById(R.id.tvStatErr)
        btnToggleDns = findViewById(R.id.btnToggleDns)
        btnToggleDpi = findViewById(R.id.btnToggleDpi)
        tvActiveDnsSummary = findViewById(R.id.tvActiveDnsSummary)
        tvActiveDpiSummary = findViewById(R.id.tvActiveDpiSummary)
        tvWhitelistBadge = findViewById(R.id.tvWhitelistBadge)
        btnRefreshAllTiles = findViewById(R.id.btnRefreshAllTiles)
        serviceTiles = linkedMapOf(
            "youtube" to ServiceTileViews(findViewById(R.id.tileYoutube), findViewById(R.id.tvTileYoutubeMark), findViewById(R.id.tvTileYoutubeSub), 3, findViewById(R.id.viewShimmerYoutube)),
            "telegram" to ServiceTileViews(findViewById(R.id.tileTelegram), findViewById(R.id.tvTileTelegramMark), findViewById(R.id.tvTileTelegramSub), 4, findViewById(R.id.viewShimmerTelegram)),
            "gemini" to ServiceTileViews(findViewById(R.id.tileGemini), findViewById(R.id.tvTileGeminiMark), findViewById(R.id.tvTileGeminiSub), 1, findViewById(R.id.viewShimmerGemini)),
            "chatgpt" to ServiceTileViews(findViewById(R.id.tileChatgpt), findViewById(R.id.tvTileChatgptMark), findViewById(R.id.tvTileChatgptSub), 1, findViewById(R.id.viewShimmerChatgpt)),
            "claude" to ServiceTileViews(findViewById(R.id.tileClaude), findViewById(R.id.tvTileClaudeMark), findViewById(R.id.tvTileClaudeSub), 1, findViewById(R.id.viewShimmerClaude)),
            "grok" to ServiceTileViews(findViewById(R.id.tileGrok), findViewById(R.id.tvTileGrokMark), findViewById(R.id.tvTileGrokSub), 1, findViewById(R.id.viewShimmerGrok)),
            "cursor" to ServiceTileViews(findViewById(R.id.tileCursor), findViewById(R.id.tvTileCursorMark), findViewById(R.id.tvTileCursorSub), 1, findViewById(R.id.viewShimmerCursor)),
            "copilot" to ServiceTileViews(findViewById(R.id.tileCopilot), findViewById(R.id.tvTileCopilotMark), findViewById(R.id.tvTileCopilotSub), 1, findViewById(R.id.viewShimmerCopilot)),
            "elevenlabs" to ServiceTileViews(findViewById(R.id.tileElevenlabs), findViewById(R.id.tvTileElevenlabsMark), findViewById(R.id.tvTileElevenlabsSub), 1, findViewById(R.id.viewShimmerElevenlabs)),
            "perplexity" to ServiceTileViews(findViewById(R.id.tilePerplexity), findViewById(R.id.tvTilePerplexityMark), findViewById(R.id.tvTilePerplexitySub), 3, findViewById(R.id.viewShimmerPerplexity))
        )
        serviceTiles.values.forEachIndexed { idx, tv ->
            tv.redShimmer?.apply {
                cornerRadiusDp = 11f
                phaseOffset = idx * 0.85f
            }
            tv.box.setOnTouchListener { _, ev ->
                if (ev.action == android.view.MotionEvent.ACTION_DOWN) {
                    tv.redShimmer?.triggerRipple(ev.x, ev.y, 1.25f)
                }
                false
            }
        }
        btnModeAll = findViewById(R.id.btnModeAll)
        btnModeList = findViewById(R.id.btnModeList)
        rowExcludeGemini = findViewById(R.id.rowExcludeGemini)
        cbExcludeGemini = findViewById(R.id.cbExcludeGemini)
        tvExcludeGeminiSub = findViewById(R.id.tvExcludeGeminiSub)
        rowAiDomainsQuick = findViewById(R.id.rowAiDomainsQuick)
        tvAiDomainsQuickSub = findViewById(R.id.tvAiDomainsQuickSub)
        btnClearCache = findViewById(R.id.btnClearCache)
        tvHomeNotice = findViewById(R.id.tvHomeNotice)

        // AI
        btnAiStartScan = findViewById(R.id.btnAiStartScan)
        btnAiDownloadLog = findViewById(R.id.btnAiDownloadLog)
        btnAiImportBots = findViewById(R.id.btnAiImportBots)
        pbAiScan = findViewById(R.id.pbAiScan)
        tvAiScanStatus = findViewById(R.id.tvAiScanStatus)
        btnAiSortPing = findViewById(R.id.btnAiSortPing)
        btnAiSortCoverage = findViewById(R.id.btnAiSortCoverage)
        spinnerAiStrategies = findViewById(R.id.spinnerAiStrategies)
        tvAiSelectedSummary = findViewById(R.id.tvAiSelectedSummary)
        tvAiTargetsDetail = findViewById(R.id.tvAiTargetsDetail)

        // Web
        btnWebStartScan = findViewById(R.id.btnWebStartScan)
        btnWebDownloadLog = findViewById(R.id.btnWebDownloadLog)
        pbWebScan = findViewById(R.id.pbWebScan)
        tvWebScanStatus = findViewById(R.id.tvWebScanStatus)
        btnWebSortPing = findViewById(R.id.btnWebSortPing)
        btnWebSortCoverage = findViewById(R.id.btnWebSortCoverage)
        spinnerWebStrategies = findViewById(R.id.spinnerWebStrategies)
        tvWebSelectedSummary = findViewById(R.id.tvWebSelectedSummary)
        tvWebTargetsDetail = findViewById(R.id.tvWebTargetsDetail)

        // DPI
        spinnerDpiPack = findViewById(R.id.spinnerDpiPack)
        btnDpiEditSni = findViewById(R.id.btnDpiEditSni)
        btnDpiStartScan = findViewById(R.id.btnDpiStartScan)
        btnDpiDownloadLog = findViewById(R.id.btnDpiDownloadLog)
        btnDpiTestSelected = findViewById(R.id.btnDpiTestSelected)
        btnDpiCheckYtVideo = findViewById(R.id.btnDpiCheckYtVideo)
        btnDpiImportStrategies = findViewById(R.id.btnDpiImportStrategies)
        pbDpiScan = findViewById(R.id.pbDpiScan)
        tvDpiScanStatus = findViewById(R.id.tvDpiScanStatus)
        btnDpiSortPing = findViewById(R.id.btnDpiSortPing)
        btnDpiSortCoverage = findViewById(R.id.btnDpiSortCoverage)
        spinnerDpiStrategies = findViewById(R.id.spinnerDpiStrategies)
        tvDpiActiveCmd = findViewById(R.id.tvDpiActiveCmd)
        tvDpiSitesDetail = findViewById(R.id.tvDpiSitesDetail)

        // Telegram
        tvTgLiveStatus = findViewById(R.id.tvTgLiveStatus)
        btnTgModeVpn = findViewById(R.id.btnTgModeVpn)
        btnTgModeBridge = findViewById(R.id.btnTgModeBridge)
        btnTgModeOff = findViewById(R.id.btnTgModeOff)
        btnTgOpenBridgeInApp = findViewById(R.id.btnTgOpenBridgeInApp)
        btnTgOnlyWhitelist = findViewById(R.id.btnTgOnlyWhitelist)
        btnTgScanSocks = findViewById(R.id.btnTgScanSocks)
        btnTgCheckNow = findViewById(R.id.btnTgCheckNow)
        pbTgScan = findViewById(R.id.pbTgScan)
        tvTgScanStatus = findViewById(R.id.tvTgScanStatus)
        tvTgSocksPoolList = findViewById(R.id.tvTgSocksPoolList)
        btnTgScanMtproto = findViewById(R.id.btnTgScanMtproto)
        btnTgConnectBestMtproto = findViewById(R.id.btnTgConnectBestMtproto)
        spinnerTgMtproto = findViewById(R.id.spinnerTgMtproto)
        // VLESS (Обход БС)
        tvVlessLiveStatus = findViewById(R.id.tvVlessLiveStatus)
        btnVlessToggleMode = findViewById(R.id.btnVlessToggleMode)
        btnVlessCheckNow = findViewById(R.id.btnVlessCheckNow)
        btnVlessNextReserve = findViewById(R.id.btnVlessNextReserve)
        btnVlessPreferReality = findViewById(R.id.btnVlessPreferReality)
        btnVlessAutoFailover = findViewById(R.id.btnVlessAutoFailover)
        btnVlessBypassRu = findViewById(R.id.btnVlessBypassRu)
        btnVlessExcludeRu = findViewById(R.id.btnVlessExcludeRu)
        btnVlessAutoNetSwitch = findViewById(R.id.btnVlessAutoNetSwitch)
        btnVlessWifiHourlySync = findViewById(R.id.btnVlessWifiHourlySync)
        btnVlessDownloadLists = findViewById(R.id.btnVlessDownloadLists)
        btnVlessTestPool = findViewById(R.id.btnVlessTestPool)
        btnVlessClearCache = findViewById(R.id.btnVlessClearCache)
        btnVlessDownloadLog = findViewById(R.id.btnVlessDownloadLog)
        btnVlessMirageConfig = findViewById(R.id.btnVlessMirageConfig)
        pbVlessScan = findViewById(R.id.pbVlessScan)
        tvVlessScanStatus = findViewById(R.id.tvVlessScanStatus)
        btnVlessSortRating = findViewById(R.id.btnVlessSortRating)
        btnVlessSortPing = findViewById(R.id.btnVlessSortPing)
        btnVlessSortCoverage = findViewById(R.id.btnVlessSortCoverage)
        spinnerVlessOperator = findViewById(R.id.spinnerVlessOperator)
        tvVlessOperatorHint = findViewById(R.id.tvVlessOperatorHint)
        spinnerVlessNodes = findViewById(R.id.spinnerVlessNodes)
        tvVlessSelectedSummary = findViewById(R.id.tvVlessSelectedSummary)
        tvVlessNodeDetail = findViewById(R.id.tvVlessNodeDetail)
        tvVlessSourcesSummary = findViewById(R.id.tvVlessSourcesSummary)
        btnVlessManageSources = findViewById(R.id.btnVlessManageSources)
        btnVlessAddCustomUrl = findViewById(R.id.btnVlessAddCustomUrl)
        tvTgBotsSummary = findViewById(R.id.tvTgBotsSummary)
        btnTgDiscoverBots = findViewById(R.id.btnTgDiscoverBots)
        btnTgManageBots = findViewById(R.id.btnTgManageBots)

        // Settings
        rowWifiProfileBind = findViewById(R.id.rowWifiProfileBind)
        tvWifiBindSub = findViewById(R.id.tvWifiBindSub)
        tvWifiBindState = findViewById(R.id.tvWifiBindState)
        rowRunFullAutoSetup = findViewById(R.id.rowRunFullAutoSetup)
        tvAutoSetupRowSub = findViewById(R.id.tvAutoSetupRowSub)
        rowWhitelistToggle = findViewById(R.id.rowWhitelistToggle)
        tvWhitelistState = findViewById(R.id.tvWhitelistState)
        rowWhitelistApps = findViewById(R.id.rowWhitelistApps)
        tvWhitelistAppsSub = findViewById(R.id.tvWhitelistAppsSub)
        rowGeohide = findViewById(R.id.rowGeohide)
        tvGeohideState = findViewById(R.id.tvGeohideState)
        rowBezmezhau = findViewById(R.id.rowBezmezhau)
        tvBezmezhauState = findViewById(R.id.tvBezmezhauState)
        rowDnsAi = findViewById(R.id.rowDnsAi)
        tvDnsAiState = findViewById(R.id.tvDnsAiState)
        rowCustomDoh = findViewById(R.id.rowCustomDoh)
        tvCustomDohVal = findViewById(R.id.tvCustomDohVal)
        btnResetStrategy = findViewById(R.id.btnResetStrategy)
        // Plus sub-menu in Settings
        rowPlusSubmenuHeader = findViewById(R.id.rowPlusSubmenuHeader)
        tvPlusSubmenuSub = findViewById(R.id.tvPlusSubmenuSub)
        tvPlusSubmenuBadge = findViewById(R.id.tvPlusSubmenuBadge)
        layoutPlusSubmenuBody = findViewById(R.id.layoutPlusSubmenuBody)
        rowPlusMalwDot = findViewById(R.id.rowPlusMalwDot)
        tvPlusMalwDotSub = findViewById(R.id.tvPlusMalwDotSub)
        tvPlusMalwDotState = findViewById(R.id.tvPlusMalwDotState)
        btnPlusCustomDot = findViewById(R.id.btnPlusCustomDot)
        btnPlusTestDot = findViewById(R.id.btnPlusTestDot)
        rowPlusRuBypass = findViewById(R.id.rowPlusRuBypass)
        tvPlusRuBypassSub = findViewById(R.id.tvPlusRuBypassSub)
        tvPlusRuBypassState = findViewById(R.id.tvPlusRuBypassState)
        btnPlusRuBypassList = findViewById(R.id.btnPlusRuBypassList)
        rowPlusTgWs = findViewById(R.id.rowPlusTgWs)
        tvPlusTgWsSub = findViewById(R.id.tvPlusTgWsSub)
        tvPlusTgWsState = findViewById(R.id.tvPlusTgWsState)
        btnPlusTgWsConnect = findViewById(R.id.btnPlusTgWsConnect)
        btnPlusTgWsConfig = findViewById(R.id.btnPlusTgWsConfig)
        rowPlusBlobs = findViewById(R.id.rowPlusBlobs)
        tvPlusBlobsSub = findViewById(R.id.tvPlusBlobsSub)
        tvPlusBlobsState = findViewById(R.id.tvPlusBlobsState)
        btnPlusFlowsealUpdate = findViewById(R.id.btnPlusFlowsealUpdate)
        rowPlusHostAutolearn = findViewById(R.id.rowPlusHostAutolearn)
        tvPlusHostAutolearnSub = findViewById(R.id.tvPlusHostAutolearnSub)
        tvPlusHostAutolearnState = findViewById(R.id.tvPlusHostAutolearnState)
        btnPlusApplyMaxStrategy = findViewById(R.id.btnPlusApplyMaxStrategy)
        btnPlusClearHostCache = findViewById(R.id.btnPlusClearHostCache)
        rowCustomDomains = findViewById(R.id.rowCustomDomains)
        tvDomainsSummary = findViewById(R.id.tvDomainsSummary)
        rowAutoBoot = findViewById(R.id.rowAutoBoot)
        tvAutoBootState = findViewById(R.id.tvAutoBootState)
        rowAutoCloseGui = findViewById(R.id.rowAutoCloseGui)
        tvAutoCloseGuiSub = findViewById(R.id.tvAutoCloseGuiSub)
        tvAutoCloseGuiState = findViewById(R.id.tvAutoCloseGuiState)
        tvRemoteServerVpnState = findViewById(R.id.tvRemoteServerVpnState)
        tvRemoteServerStatus = findViewById(R.id.tvRemoteServerStatus)
        spinnerRemoteServers = findViewById(R.id.spinnerRemoteServers)
        btnRemoteServersFetch = findViewById(R.id.btnRemoteServersFetch)
        btnRemoteServersPing = findViewById(R.id.btnRemoteServersPing)
        btnRemoteServerAdd = findViewById(R.id.btnRemoteServerAdd)
        btnRemoteServerApi = findViewById(R.id.btnRemoteServerApi)
        btnRemoteServersImportFile = findViewById(R.id.btnRemoteServersImportFile)
        btnRemoteSessionLimit = findViewById(R.id.btnRemoteSessionLimit)
        btnRemoteAutoReconnectSame = findViewById(R.id.btnRemoteAutoReconnectSame)
        rowIpv6Block = findViewById(R.id.rowIpv6Block)
        tvIpv6State = findViewById(R.id.tvIpv6State)
        rowTgMediaGuard = findViewById(R.id.rowTgMediaGuard)
        tvTgMediaGuardSub = findViewById(R.id.tvTgMediaGuardSub)
        tvTgMediaGuardState = findViewById(R.id.tvTgMediaGuardState)
        rowQuickTile = findViewById(R.id.rowQuickTile)
        tvQuickTileSub = findViewById(R.id.tvQuickTileSub)
        rowUpdates = findViewById(R.id.rowUpdates)
        tvUpdateSub = findViewById(R.id.tvUpdateSub)
        tvUpdateState = findViewById(R.id.tvUpdateState)
        cardPrivateDnsWarning = findViewById(R.id.cardPrivateDnsWarning)
        tvPrivateDnsWarnText = findViewById(R.id.tvPrivateDnsWarnText)
        btnOpenPrivateDnsSettings = findViewById(R.id.btnOpenPrivateDnsSettings)
        rowVlessAutoDetectWl = findViewById(R.id.rowVlessAutoDetectWl)
        tvVlessAutoDetectWlState = findViewById(R.id.tvVlessAutoDetectWlState)
        rowCatafoteAnim = findViewById(R.id.rowCatafoteAnim)
        tvCatafoteAnimState = findViewById(R.id.tvCatafoteAnimState)
        rowMirageTestMode = findViewById(R.id.rowMirageTestMode)
        tvMirageTestModeState = findViewById(R.id.tvMirageTestModeState)
        rowAnonymizeLogs = findViewById(R.id.rowAnonymizeLogs)
        tvAnonymizeLogsState = findViewById(R.id.tvAnonymizeLogsState)
        rowLoggingToggle = findViewById(R.id.rowLoggingToggle)
        tvLoggingSub = findViewById(R.id.tvLoggingSub)
        tvLoggingState = findViewById(R.id.tvLoggingState)
        btnUploadLogYadisk = findViewById(R.id.btnUploadLogYadisk)
        tvLastYadiskLog = findViewById(R.id.tvLastYadiskLog)
        layoutLogsContainer = findViewById(R.id.layoutLogsContainer)
        btnDownloadJournal = findViewById(R.id.btnDownloadJournal)
        btnDownloadLog = findViewById(R.id.btnDownloadLog)
        btnClearLog = findViewById(R.id.btnClearLog)
        tvDnsLogsHeader = findViewById(R.id.tvDnsLogsHeader)
        neuralBackdropView = findViewById(R.id.neuralBackdropView)
        mainNeuralStatusBar = findViewById(R.id.mainNeuralStatusBar)
        svDnsLogs = findViewById(R.id.svDnsLogs)
        svDiagLogs = findViewById(R.id.svDiagLogs)
        svDnsLogs?.let { UiMotionHelper.enableSmoothNestedScroll(it) }
        svDiagLogs?.let { UiMotionHelper.enableSmoothNestedScroll(it) }
        tvDnsLogs = findViewById(R.id.tvDnsLogs)
        tvDiagLogsHeader = findViewById(R.id.tvDiagLogsHeader)
        tvDiagLogs = findViewById(R.id.tvDiagLogs)
        findViewById<View>(R.id.panelServerOta)?.let { srvPanel ->
            serverOtaManager = ServerOtaManager(this, srvPanel) {
                awaitingExternalResult = true
                try {
                    pickServerFirmwareLauncher.launch(arrayOf("*/*"))
                } catch (e: Exception) {
                    awaitingExternalResult = false
                    Toast.makeText(this, "Не удалось открыть выбор файла: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun setupTvRemoteFocusAnimations() {
        val focusables: List<View> = buildList {
            addAll(listOf(
                tabBtnHome, tabBtnAi, tabBtnWeb, tabBtnDpi, tabBtnTelegram, tabBtnServer, tabBtnVless, btnSettingsHeader, btnSettingsBack,
                btnVlessToggleMode, btnVlessCheckNow, btnVlessNextReserve, btnVlessPreferReality, btnVlessAutoFailover,
                btnVlessBypassRu, btnVlessExcludeRu, btnVlessAutoNetSwitch, btnVlessWifiHourlySync,
                btnVlessDownloadLists, btnVlessTestPool, btnVlessClearCache, btnVlessDownloadLog, btnVlessMirageConfig,
                btnVlessSortRating, btnVlessSortPing, btnVlessSortCoverage, btnVlessManageSources, btnVlessAddCustomUrl,
                btnManageProfiles, tvWifiStatusLine, btnAutoSetupCancel,
                btnPower, btnHomeVlessToggle, btnHomeVlessNext, tvHomeVlessNodeStatus,
                btnToggleDns, btnToggleDpi, tvWhitelistBadge,
                btnModeAll, btnModeList, rowExcludeGemini, rowAiDomainsQuick,
                btnRefreshAllTiles, btnClearCache,
                btnAiStartScan, btnAiDownloadLog, btnAiImportBots, btnAiSortPing, btnAiSortCoverage,
                btnWebStartScan, btnWebDownloadLog, btnWebSortPing, btnWebSortCoverage,
                btnDpiEditSni, btnDpiStartScan, btnDpiDownloadLog, btnDpiTestSelected, btnDpiCheckYtVideo, btnDpiImportStrategies, btnDpiSortPing, btnDpiSortCoverage, tvDpiActiveCmd,
                rowWifiProfileBind, rowRunFullAutoSetup,
                rowWhitelistToggle, rowWhitelistApps, rowGeohide, rowBezmezhau, rowDnsAi, rowCustomDoh,
                rowPlusSubmenuHeader, rowPlusMalwDot, btnPlusCustomDot, btnPlusTestDot,
                rowPlusRuBypass, btnPlusRuBypassList, rowPlusTgWs, btnPlusTgWsConnect, btnPlusTgWsConfig,
                rowPlusBlobs, btnPlusFlowsealUpdate,
                rowPlusHostAutolearn, btnPlusApplyMaxStrategy, btnPlusClearHostCache,
                btnResetStrategy, rowCustomDomains, rowAutoBoot, rowAutoCloseGui, btnRemoteServersFetch, btnRemoteServersPing, btnRemoteServersImportFile, btnRemoteServerAdd, btnRemoteServerApi, btnRemoteSessionLimit, btnRemoteAutoReconnectSame, rowIpv6Block, rowTgMediaGuard, rowQuickTile, rowUpdates,
                rowLoggingToggle, rowMirageTestMode, btnDownloadJournal, btnDownloadLog, btnClearLog
            ))
            btnUploadLogYadisk?.let { add(it) }
            btnHomeServerPriority?.let { add(it) }
            btnHomeVkForceWifi?.let { add(it) }
            btnPowerVkTurn?.let { add(it) }
            addAll(serviceTiles.values.map { it.box })
        }
        for (v in focusables) {
            v.setOnFocusChangeListener { view, hasFocus ->
                val scale = if (hasFocus) 1.02f else 1.0f
                view.animate().scaleX(scale).scaleY(scale).setDuration(100).start()
                view.elevation = if (hasFocus) 8f else 0f
            }
            v.setOnKeyListener { view, keyCode, event ->
                if (event.action == KeyEvent.ACTION_UP &&
                    (keyCode == KeyEvent.KEYCODE_DPAD_CENTER || keyCode == KeyEvent.KEYCODE_ENTER || keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER)
                ) {
                    view.performClick()
                    true
                } else false
            }
        }
    }

    private fun setupSpinners() {
        renderProfileSpinner()
        spinnerProviderProfile.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressProfileSpinner) return
                val chosen = profiles.getOrNull(position) ?: return
                if (chosen.id != settings.activeProfileId) {
                    switchToProfile(chosen.id, silentToast = false, isManual = true)
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        // AI strategies spinner -> auto-apply on user selection (строго при активной вкладке AI)
        spinnerAiStrategies.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressAiSpinner || aiScanRunning || activeTabIndex != 1) return
                val ev = aiResults.getOrNull(position) ?: return
                if (ev.strategy.id == settings.activeStrategyId) return
                applyDnsStrategy(ev, notifyUser = true)
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        // Web strategies spinner -> auto-apply on user selection (строго при активной вкладке Web)
        spinnerWebStrategies.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressWebSpinner || webScanRunning || activeTabIndex != 2) return
                val ev = webResults.getOrNull(position) ?: return
                if (ev.strategy.id == settings.activeStrategyId) return
                applyDnsStrategy(ev, notifyUser = true)
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        // DPI site packs spinner
        val dpiPackLabels = DpiCatalog.SITE_PACKS.map { it.title }
        val packAdapter = ArrayAdapter(this, R.layout.item_spinner_dark, dpiPackLabels).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
        }
        suppressDpiPackSpinner = true
        spinnerDpiPack.adapter = packAdapter
        val curPackIdx = DpiCatalog.SITE_PACKS.indexOfFirst { it.id == settings.dpiSitePackId }.coerceAtLeast(0)
        spinnerDpiPack.setSelection(curPackIdx, false)
        suppressDpiPackSpinner = false
        spinnerDpiPack.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressDpiPackSpinner) return
                val pack = DpiCatalog.SITE_PACKS.getOrNull(position) ?: return
                if (pack.id != settings.dpiSitePackId) {
                    updateSettings(settings.copy(dpiSitePackId = pack.id), reloadVpn = false)
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        // DPI strategies spinner -> auto-apply on user selection
        spinnerDpiStrategies.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressDpiSpinner || dpiScanRunning || dpiVideoScanRunning) return
                val ev = dpiResults.getOrNull(position) ?: return
                applyDpiStrategy(ev, notifyUser = true)
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        // Поддержка пульта Android TV для всех выпадающих списков:
        // явное выделение активной строки рамкой #38BDF8 + фокус сразу на выбранном пункте
        attachTvSpinnerRemoteSupport(spinnerProviderProfile, "Выбор профиля провайдера")
        attachTvSpinnerRemoteSupport(spinnerAiStrategies, "DNS-стратегия для нейросетей")
        attachTvSpinnerRemoteSupport(spinnerWebStrategies, "DNS-стратегия для интернета")
        attachTvSpinnerRemoteSupport(spinnerDpiPack, "Набор сайтов для проверки DPIOff")
        attachTvSpinnerRemoteSupport(spinnerDpiStrategies, "DPI-стратегия DPIOff")
        attachTvSpinnerRemoteSupport(spinnerTgMtproto, "MTProto-прокси для Telegram")
        attachTvSpinnerRemoteSupport(spinnerRemoteServers, "Удалённый VPN-сервер")
        attachTvSpinnerRemoteSupport(spinnerVlessOperator, "Мобильный оператор (профиль обхода БС)")
        renderVlessOperatorSpinner()
        spinnerVlessOperator.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressVlessOperatorSpinner) return
                val chosen = MobileOperatorProfile.values().getOrNull(position) ?: return
                if (chosen.code != settings.vlessOperatorCode) {
                    val effOp = MobileOperatorProfile.resolveEffective(this@MainActivity, chosen.code)
                    val scoringOp = MobileOperatorProfile.resolveScoringProfile(this@MainActivity, chosen.code)
                    updateSettings(settings.copy(vlessOperatorCode = chosen.code), reloadVpn = false)
                    vlessPool = VlessCatalog.sortPool(vlessPool, vlessSortMode, settings.vlessPreferMobileReality, scoringOp)
                    AppSettings.saveVlessPool(this@MainActivity, vlessPool)
                    SmartDnsVpnService.notifyVlessPoolUpdated(this@MainActivity)
                    renderVlessTab(selectActive = true)
                    Toast.makeText(
                        this@MainActivity,
                        "📡 Оператор БС: ${chosen.title} (активно ${VlessCatalog.sourcesForOperator(vlessSources, effOp).size} ист.)",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        attachTvSpinnerRemoteSupport(spinnerVlessNodes, "VLESS-узел (полный резерв БС)")
        spinnerVlessNodes.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressVlessSpinner || vlessScanRunning) return
                val chosen = vlessPool.getOrNull(position) ?: return
                applySelectedVlessNode(chosen, notifyUser = true)
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    private fun renderProfileSpinner() {
        profiles = AppSettings.loadProfiles(this)
        val labels = profiles.map { pr ->
            if (pr.wifiSsids.isNotEmpty()) {
                val firstSsid = pr.wifiSsids.first()
                val more = if (pr.wifiSsids.size > 1) " +${pr.wifiSsids.size - 1}" else ""
                "${pr.name} · $firstSsid$more"
            } else {
                pr.name
            }
        }
        val adapter = ArrayAdapter(this, R.layout.item_spinner_dark, labels).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
        }
        val selIdx = profiles.indexOfFirst { it.id == settings.activeProfileId }.coerceAtLeast(0)
        suppressProfileSpinner = true
        spinnerProviderProfile.adapter = adapter
        spinnerProviderProfile.setSelection(selIdx, false)
        spinnerProviderProfile.post { suppressProfileSpinner = false }
        renderWifiStatusLine()
    }

    private fun switchToProfile(profileId: String, silentToast: Boolean = false, isManual: Boolean = false) {
        if (aiScanRunning || webScanRunning || dpiScanRunning || dpiVideoScanRunning || fullAutoSetupRunning) {
            Toast.makeText(this, "Сначала остановите текущий подбор стратегий", Toast.LENGTH_SHORT).show()
            renderProfileSpinner()
            return
        }
        if (isManual) {
            val curNetKey = currentNetworkIdentity.networkKey()
                .ifEmpty { WifiProfileMonitor.queryCurrentNetwork(this).networkKey() }
            if (curNetKey.isNotEmpty()) {
                AppSettings.setManualOverrideNetworkKey(this, curNetKey)
                AppSettings.logI("WIFI", "Ручной выбор профиля (удержание на сети $curNetKey)")
            }
        }
        settings = AppSettings.switchProfile(this, profileId)
        profiles = AppSettings.loadProfiles(this)
        aiResults = RouteRanker.sortResults(AppSettings.loadScanResults(this, StrategyScope.AI), aiSortMode)
        webResults = RouteRanker.sortResults(AppSettings.loadScanResults(this, StrategyScope.WEB), webSortMode)
        dpiResults = DpiCatalog.sortDpiResults(AppSettings.loadDpiScanResults(this), dpiSortMode == StrategySortMode.BY_PING)
        tgBots = AppSettings.loadTelegramBots(this)
        tgSocksPool = AppSettings.loadTelegramSocksPool(this)
        tgMtprotoPool = AppSettings.loadTelegramMtprotoPool(this)

        val curPackIdx = DpiCatalog.SITE_PACKS.indexOfFirst { it.id == settings.dpiSitePackId }.coerceAtLeast(0)
        suppressDpiPackSpinner = true
        spinnerDpiPack.setSelection(curPackIdx, false)
        spinnerDpiPack.post { suppressDpiPackSpinner = false }

        renderProfileSpinner()
        renderSettings()
        renderDnsScanTab(StrategyScope.AI, selectActive = true)
        renderDnsScanTab(StrategyScope.WEB, selectActive = true)
        renderDpiScanTab(selectActive = true)
        renderTelegramTab()
        renderVlessTab(selectActive = true)
        clearLiveTileProbes()
        updateServiceStatusTiles()
        SmartDnsVpnService.reloadConfig(this)

        val profName = profiles.firstOrNull { it.id == settings.activeProfileId }?.name ?: profileId
        AppSettings.logI("APP", "Переключён профиль: $profName (dns=${settings.activeStrategyName.ifBlank { "auto" }}, dpi=${settings.dpiCommand})")
        if (!silentToast) {
            Toast.makeText(this, "Профиль: $profName", Toast.LENGTH_SHORT).show()
        }
    }

    private fun showManageProfilesDialog() {
        val curProfile = profiles.firstOrNull { it.id == settings.activeProfileId } ?: profiles.firstOrNull()
        val curName = curProfile?.name ?: "Дом"
        val items = mutableListOf(
            "➕ Создать новый профиль",
            "📶 Привязать Wi-Fi к «$curName»",
            "⚡ Автонастройка всех вкладок для «$curName»",
            "✎ Переименовать «$curName»"
        )
        if (profiles.size > 1) {
            items.add("🗑 Удалить «$curName»")
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Управление профилями")
            .setTvItems(items.toTypedArray()) { which ->
                when (which) {
                    0 -> showAddOrRenameProfileDialog(editProfile = null)
                    1 -> showWifiBindingDialog()
                    2 -> confirmAndStartFullAutoSetup(autoConnectAtEnd = true, bindCurrentWifi = false)
                    3 -> if (curProfile != null) showAddOrRenameProfileDialog(editProfile = curProfile)
                    4 -> if (curProfile != null && profiles.size > 1) {
                        AlertDialog.Builder(this, R.style.TvDarkDialog)
                            .setTitle("Удалить профиль «${curProfile.name}»?")
                            .setMessage("Сохранённые стратегии, пины и привязки Wi-Fi этого профиля будут удалены.")
                            .setPositiveButton("Удалить") { _, _ ->
                                settings = AppSettings.deleteProfile(this, curProfile.id)
                                switchToProfile(settings.activeProfileId)
                            }
                            .setNegativeButton("Отмена", null)
                            .showTv()
                    }
                }
            }
            .setNegativeButton("Закрыть", null)
            .showTv()
    }

    private fun showAddOrRenameProfileDialog(editProfile: ProviderProfile?) {
        val input = EditText(this).apply {
            hint = "Например: Дом (Ростелеком), Работа, МТС"
            setText(editProfile?.name ?: "")
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#94A3B8"))
            setPadding(36, 28, 36, 28)
            setSingleLine(true)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle(if (editProfile == null) "Новая группа провайдера" else "Переименовать группу")
            .setView(input)
            .setPositiveButton("Сохранить") { _, _ ->
                val name = input.text.toString().trim()
                if (name.isEmpty()) return@setPositiveButton
                if (editProfile == null) {
                    val created = AppSettings.addProfile(this, name)
                    switchToProfile(created.id)
                } else {
                    AppSettings.renameProfile(this, editProfile.id, name)
                    renderProfileSpinner()
                    Toast.makeText(this, "Переименовано: $name", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun setupClicks() {
        tabSwipePager.onPageSelected = { idx ->
            onPagerPageChanged(idx)
        }
        tabSwipePager.onPageChanged = { idx ->
            activeTabIndex = idx.coerceIn(0, 7)
            syncHomeTabActiveState()
        }
        tabSwipePager.onScrollStateChanged = { state ->
            if (state == TabSwipePager.SCROLL_STATE_IDLE) {
                syncHomeTabActiveState()
            }
        }
        btnSettingsHeader.setOnClickListener {
            if (activeTabIndex == 6) {
                selectTab(lastNonSettingsTab, animated = true)
            } else {
                lastNonSettingsTab = if (activeTabIndex == 5 || activeTabIndex == 6) 0 else activeTabIndex.coerceIn(0, 7)
                selectTab(6, animated = true)
            }
        }
        btnSettingsBack.setOnClickListener {
            selectTab(lastNonSettingsTab, animated = true)
        }

        btnManageProfiles.setOnClickListener { showManageProfilesDialog() }
        tvWifiStatusLine.setOnClickListener {
            if (currentNetworkIdentity.kind == ActiveNetKind.WIFI && currentNetworkIdentity.wifiSsid.isBlank() &&
                !WifiProfileMonitor.hasLocationPermission(this)
            ) {
                try {
                    awaitingExternalResult = true; wifiLocationPermLauncher.launch(
                        arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
                    )
                } catch (_: Exception) {
                    showWifiBindingDialog()
                }
            } else {
                showWifiBindingDialog()
            }
        }
        btnAutoSetupCancel.setOnClickListener {
            fullAutoSetupCancelFlag.set(true)
            aiCancelFlag.set(true)
            webCancelFlag.set(true)
            dpiCancelFlag.set(true)
            tgCancelFlag.set(true)
        vlessCancelFlag.set(true)
            tvAutoSetupSub.text = "Останавливаю автонастройку…"
        }

        tabBtnHome.setOnClickListener { selectTab(0, animated = true) }
        tabBtnAi.setOnClickListener { selectTab(1, animated = true) }
        tabBtnWeb.setOnClickListener { selectTab(2, animated = true) }
        tabBtnDpi.setOnClickListener { selectTab(3, animated = true) }
        tabBtnTelegram.setOnClickListener { selectTab(4, animated = true) }
        tabBtnServer.setOnClickListener { selectTab(7, animated = true) }
        tabBtnVless.setOnClickListener { selectTab(5, animated = true) }

        for ((key, tile) in serviceTiles) {
            tile.box.setOnClickListener {
                probeSingleTileAsync(key, isManualTap = true)
            }
        }
        btnRefreshAllTiles.setOnClickListener {
            probeAllTilesNow()
        }

        btnTgModeVpn.setOnClickListener {
            updateSettings(settings.copy(tgProxyMode = TelegramProxyMode.AUTO_VPN_TRANSPARENT.code), reloadVpn = true)
            renderTelegramTab()
        }
        btnTgModeBridge.setOnClickListener {
            updateSettings(settings.copy(tgProxyMode = TelegramProxyMode.LOCAL_BRIDGE.code), reloadVpn = true)
            renderTelegramTab()
        }
        btnTgModeOff.setOnClickListener {
            updateSettings(settings.copy(tgProxyMode = TelegramProxyMode.OFF.code), reloadVpn = true)
            renderTelegramTab()
        }
        btnTgOpenBridgeInApp.setOnClickListener {
            openTelegramUri("tg://socks?server=127.0.0.1&port=${TelegramProxyCatalog.LOCAL_SOCKS5_BRIDGE_PORT}")
        }
        btnTgOnlyWhitelist.setOnClickListener { applyOnlyTelegramWhitelist() }
        btnTgScanSocks.setOnClickListener { toggleTgSocksScan() }
        btnTgCheckNow.setOnClickListener {
            if (VpnStateBus.isRunning()) {
                SmartDnsVpnService.triggerTelegramCheckNow(this)
                Toast.makeText(this, "Запущена проверка активного прокси Telegram…", Toast.LENGTH_SHORT).show()
            } else {
                toggleTgSocksScan()
            }
        }
        btnTgScanMtproto.setOnClickListener { runTgMtprotoScan() }
        btnTgConnectBestMtproto.setOnClickListener {
            val idx = spinnerTgMtproto.selectedItemPosition
            val chosen = tgMtprotoPool.getOrNull(idx) ?: tgMtprotoPool.firstOrNull()
            if (chosen == null) {
                Toast.makeText(this, "Сначала нажмите «Подобрать MTProto»", Toast.LENGTH_SHORT).show()
            } else {
                openTelegramUri(chosen.toTgUri())
            }
        }
        btnTgDiscoverBots.setOnClickListener { runDiscoverTgBots() }
        btnTgManageBots.setOnClickListener { showManageTgBotsDialog() }

        btnPower.setOnClickListener {
            val now = System.currentTimeMillis()
            if (now - lastPowerTapMs < 600L) return@setOnClickListener
            lastPowerTapMs = now
            val mainCur = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isMainPorivNetWanted(this)
            if (mainCur) {
                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setMainPorivNetWanted(this, false)
                tvHeaderStatus.text = "Отключение PorivNet…"
                tvHeaderStatus.setTextColor(Color.parseColor("#93A7C6"))
                SmartDnsVpnService.syncIndependentState(this)
                SmartDnsTileService.requestTileRefresh(this)
                PorivNetVkTurnTileService.requestTileRefresh(this)
                PorivNetWidgetProvider.requestUpdateAll(this)
                renderRuntime(VpnStateBus.snapshot())
            } else {
                lastShownVpnError = ""
                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setMainPorivNetWanted(this, true)
                tvHeaderStatus.text = "Подключение PorivNet…"
                tvHeaderStatus.setTextColor(Color.parseColor("#38BDF8"))
                val prep = try { android.net.VpnService.prepare(this) } catch (_: Exception) { null }
                if (prep != null) {
                    requestStartVpn()
                } else {
                    SmartDnsVpnService.syncIndependentState(this)
                }
                SmartDnsTileService.requestTileRefresh(this)
                PorivNetVkTurnTileService.requestTileRefresh(this)
                PorivNetWidgetProvider.requestUpdateAll(this)
                renderRuntime(VpnStateBus.snapshot())
            }
        }

        btnPowerVkTurn?.setOnClickListener { toggleVkTurnQuickStart() }
        btnHomePcReharvest?.setOnClickListener {
            sendPcRemoteCommand("reharvest", waitAndConnect = true, timeoutSec = 55)
        }
        btnHomePcHardReset?.setOnClickListener {
            sendPcRemoteCommand("hard_reset", waitAndConnect = true, timeoutSec = 75)
        }
        btnHomePcRestart?.setOnClickListener {
            sendPcRemoteCommand("restart", waitAndConnect = true, timeoutSec = 45)
        }
        btnHomePcPing?.setOnClickListener {
            sendPcRemoteCommand("ping", waitAndConnect = false, timeoutSec = 22)
        }
        btnHomePcUploadLog?.setOnClickListener {
            val btn = btnHomePcUploadLog ?: btnUploadLogYadisk ?: btnDownloadLog
            exportReport(
                isFullDiagLog = true,
                triggerBtn = btn,
                origLabel = "☁ Лог Я.Диск",
                cloudOnlyPrompt = true
            )
        }
        btnHomeVkForceWifi?.setOnClickListener {
            val next = !ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnForceWifi(this)
            ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setVkTurnForceWifi(this, next)
            if (next) {
                // Включаем туннель через Wi-Fi сразу в один тап!
                val prep = try { android.net.VpnService.prepare(this) } catch (_: Exception) { null }
                ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.setVkTurnArmed(this, true)
                renderVkTurnPowerButton(VpnStateBus.isRunning())
                Toast.makeText(this, "Туннель VK-TURN по Wi-Fi: ВКЛ — запускаю…", Toast.LENGTH_SHORT).show()
                showNotice("⟳ Запуск туннеля VK-TURN через Wi-Fi…", "#38BDF8")
                if (prep != null) {
                    requestStartVpn()
                } else {
                    SmartDnsVpnService.syncIndependentState(this)
                }
                SmartDnsTileService.requestTileRefresh(this)
                PorivNetVkTurnTileService.requestTileRefresh(this)
                PorivNetWidgetProvider.requestUpdateAll(this)
            } else {
                renderVkTurnPowerButton(VpnStateBus.isRunning())
                Toast.makeText(this, "Дома Wi-Fi нативно, VK-TURN только на LTE", Toast.LENGTH_SHORT).show()
                if (ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isVkTurnArmed(this)) {
                    SmartDnsVpnService.syncIndependentState(this)
                }
            }
        }
        btnHomeServerPriority?.setOnClickListener { showHomeServerPriorityDialog() }
        renderVkTurnForceWifiButton()
        btnHomeVlessToggle.setOnClickListener { toggleVlessMode() }
        btnHomeVlessNext.setOnClickListener {
            if (!VpnStateBus.isRunning() || !settings.vlessEnabled) {
                selectTab(5, animated = true)
            } else if (vlessPool.size < 2) {
                Toast.makeText(this, "В резерве меньше 2 узлов — откройте «БС/VLESS» и проверьте пинг", Toast.LENGTH_SHORT).show()
            } else {
                tvHomeVlessNodeStatus.text = "⏭ Переключение на следующий резервный узел…"
                tvVlessLiveStatus.text = "⏭ Переключение на следующий резервный узел…"
                SmartDnsVpnService.switchVlessNextReserve(this)
            }
        }
        tvHomeVlessNodeStatus.setOnClickListener {
            selectTab(5, animated = true)
        }

        btnToggleDns.setOnClickListener {
            val next = !settings.dnsEnabled
            if (!next && !settings.dpiEnabled) {
                Toast.makeText(this, "Должен быть включён хотя бы SmartDNS или DPIOff", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            updateSettings(settings.copy(dnsEnabled = next))
        }

        btnToggleDpi.setOnClickListener {
            val next = !settings.dpiEnabled
            if (!next && !settings.dnsEnabled) {
                Toast.makeText(this, "Должен быть включён хотя бы SmartDNS или DPIOff", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            updateSettings(settings.copy(dpiEnabled = next))
        }

        tvWhitelistBadge.setOnClickListener {
            showAppWhitelistPickerDialog()
        }

        btnModeAll.setOnClickListener { updateSettings(settings.copy(mode = AppSettings.MODE_ALL_EXCEPT_RU)) }
        btnModeList.setOnClickListener { updateSettings(settings.copy(mode = AppSettings.MODE_SMART_LIST)) }
        rowExcludeGemini.setOnClickListener {
            updateSettings(settings.copy(excludeGeminiInAllMode = !settings.excludeGeminiInAllMode))
        }

        btnClearCache.setOnClickListener {
            SmartDnsVpnService.clearCache(this)
            VpnStateBus.resetStats()
            speedSparkline.reset()
            AppSettings.logI("APP", "Пользователь сбросил кэш и статистику")
            showNotice("✓ Кэш SmartDNS и счётчики сброшены.", "#34D399")
        }

        rowAiDomainsQuick.setOnClickListener { showDomainsAndPacksDialog() }
        rowWifiProfileBind.setOnClickListener { showWifiBindingDialog() }
        rowRunFullAutoSetup.setOnClickListener { confirmAndStartFullAutoSetup(autoConnectAtEnd = true, bindCurrentWifi = false) }

        // AI tab
        btnAiStartScan.setOnClickListener { toggleDnsScan(StrategyScope.AI) }
        btnAiDownloadLog.setOnClickListener { exportReport(isFullDiagLog = true, triggerBtn = btnAiDownloadLog, origLabel = "⬇ Лог") }
        btnAiImportBots.setOnClickListener { showAiBotImportMenu() }
        btnAiSortPing.setOnClickListener {
            aiSortMode = StrategySortMode.BY_PING
            aiResults = RouteRanker.sortResults(aiResults, aiSortMode)
            renderDnsScanTab(StrategyScope.AI, selectActive = true)
        }
        btnAiSortCoverage.setOnClickListener {
            aiSortMode = StrategySortMode.BY_COVERAGE
            aiResults = RouteRanker.sortResults(aiResults, aiSortMode)
            renderDnsScanTab(StrategyScope.AI, selectActive = true)
        }

        // Web tab
        btnWebStartScan.setOnClickListener { toggleDnsScan(StrategyScope.WEB) }
        btnWebDownloadLog.setOnClickListener { exportReport(isFullDiagLog = true, triggerBtn = btnWebDownloadLog, origLabel = "⬇ Лог") }
        btnWebSortPing.setOnClickListener {
            webSortMode = StrategySortMode.BY_PING
            webResults = RouteRanker.sortResults(webResults, webSortMode)
            renderDnsScanTab(StrategyScope.WEB, selectActive = true)
        }
        btnWebSortCoverage.setOnClickListener {
            webSortMode = StrategySortMode.BY_COVERAGE
            webResults = RouteRanker.sortResults(webResults, webSortMode)
            renderDnsScanTab(StrategyScope.WEB, selectActive = true)
        }

        // DPI tab
        btnDpiEditSni.setOnClickListener { showEditDpiSniDialog() }
        btnDpiStartScan.setOnClickListener { toggleDpiScan() }
        btnDpiDownloadLog.setOnClickListener { exportReport(isFullDiagLog = true, triggerBtn = btnDpiDownloadLog, origLabel = "⬇ Лог") }
        btnDpiTestSelected.setOnClickListener { toggleTestSelectedDpiStrategy() }
        btnDpiCheckYtVideo.setOnClickListener { toggleDpiYoutubeVideoCheck() }
        btnDpiImportStrategies.setOnClickListener { showImportDpiStrategiesMenu() }
        btnDpiSortPing.setOnClickListener {
            dpiSortMode = StrategySortMode.BY_PING
            dpiResults = DpiCatalog.sortDpiResults(dpiResults, byPing = true)
            renderDpiScanTab(selectActive = true)
        }
        btnDpiSortCoverage.setOnClickListener {
            dpiSortMode = StrategySortMode.BY_COVERAGE
            dpiResults = DpiCatalog.sortDpiResults(dpiResults, byPing = false)
            renderDpiScanTab(selectActive = true)
        }
        tvDpiActiveCmd.setOnClickListener { showEditDpiCommandDialog() }

        // Settings tab
        rowWhitelistToggle.setOnClickListener {
            val next = !settings.useAppWhitelist
            updateSettings(settings.copy(useAppWhitelist = next))
            if (next && settings.whitelistedApps.isEmpty()) {
                Toast.makeText(this, "Выберите приложения для белого списка", Toast.LENGTH_SHORT).show()
                showAppWhitelistPickerDialog()
            }
        }
        rowWhitelistApps.setOnClickListener { showAppWhitelistPickerDialog() }

        rowGeohide.setOnClickListener {
            val next = !settings.useGeohide
            if (!next && !settings.useBezmezhau && !settings.useDnsAi && settings.customDohUrl.isBlank()) {
                Toast.makeText(this, "Должен остаться хотя бы один DoH-провайдер", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            updateSettings(settings.copy(useGeohide = next))
        }
        rowBezmezhau.setOnClickListener {
            val next = !settings.useBezmezhau
            if (!next && !settings.useGeohide && !settings.useDnsAi && settings.customDohUrl.isBlank()) {
                Toast.makeText(this, "Должен остаться хотя бы один DoH-провайдер", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            updateSettings(settings.copy(useBezmezhau = next))
        }
        rowDnsAi.setOnClickListener {
            val next = !settings.useDnsAi
            if (!next && !settings.useGeohide && !settings.useBezmezhau && settings.customDohUrl.isBlank()) {
                Toast.makeText(this, "Должен остаться хотя бы один DoH-провайдер", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            updateSettings(settings.copy(useDnsAi = next))
        }
        rowCustomDoh.setOnClickListener { showCustomDohDialog() }
        btnResetStrategy.setOnClickListener {
            AppSettings.clearRankedRoutes(this)
            clearLiveTileProbes()
            updateSettings(
                settings.copy(
                    activeStrategyId = "",
                    activeStrategyName = "",
                    activeStrategyTransport = "",
                    activeStrategyEndpoint = "",
                    activeStrategyHost = "",
                    activeStrategyBootstrap = emptyList(),
                    activeStrategyPingMs = 0
                )
            )
            Toast.makeText(this, "DNS-стратегия и пины сброшены на авто-DoH", Toast.LENGTH_SHORT).show()
        }
        rowCustomDomains.setOnClickListener { showDomainsAndPacksDialog() }
        rowAutoBoot.setOnClickListener { onAutoBootRowClicked() }
        tvRemoteServerVpnState.setOnClickListener { toggleRemoteServerVpnMode() }
        btnRemoteServersFetch.setOnClickListener { fetchRemoteServersFromApi() }
        btnRemoteServersPing.setOnClickListener { pingAllRemoteServers() }
        btnRemoteServerAdd.setOnClickListener { showAddCustomRemoteServerDialog() }
        btnRemoteServerApi.setOnClickListener { showEditRemoteApiDialog() }
        btnRemoteServersImportFile.setOnClickListener {
            awaitingExternalResult = true
            try {
                importServersFileLauncher.launch(arrayOf("application/json", "text/*", "*/*"))
            } catch (_: Exception) {
                awaitingExternalResult = false
                Toast.makeText(this, "Не удалось открыть выбор файла — используйте «➕ Свой» или «🔄 Загрузить»", Toast.LENGTH_LONG).show()
            }
        }
        btnRemoteSessionLimit.setOnClickListener { showSessionLimitDialog() }
        btnRemoteAutoReconnectSame.setOnClickListener {
            val next = !settings.autoReconnectSameServer
            updateSettings(settings.copy(autoReconnectSameServer = next), reloadVpn = VpnStateBus.isRunning())
            Toast.makeText(
                this,
                if (next) "✓ Автопереподключение к тому же серверу после ${settings.sessionMaxMinutes} мин ВКЛ"
                else "Автопереподключение после лимита сессии ВЫКЛ",
                Toast.LENGTH_SHORT
            ).show()
        }

        rowAutoCloseGui.setOnClickListener {
            val next = !settings.autoCloseGuiOnMinimize
            updateSettings(settings.copy(autoCloseGuiOnMinimize = next), reloadVpn = false)
            Toast.makeText(
                this,
                if (next) "✓ Интерфейс будет выгружаться через 5с после сворачивания (VPN и Telegram работают)"
                else "Выгрузка интерфейса при сворачивании выключена",
                Toast.LENGTH_SHORT
            ).show()
        }
        rowIpv6Block.setOnClickListener { updateSettings(settings.copy(blockIpv6OnSmartDns = !settings.blockIpv6OnSmartDns)) }
        rowTgMediaGuard.setOnClickListener {
            val next = !settings.tgMediaGuardEnabled
            updateSettings(settings.copy(tgMediaGuardEnabled = next), reloadVpn = false)
            Toast.makeText(
                this,
                if (next) "✓ Контроль медиа Telegram включён (смена SOCKS5 при зависании 10с)"
                else "Контроль медиа Telegram выключен",
                Toast.LENGTH_SHORT
            ).show()
        }
        rowQuickTile.setOnClickListener { onQuickTileRowClicked() }
        rowUpdates.setOnClickListener { showUpdateMenuDialog() }
        btnOpenPrivateDnsSettings.setOnClickListener {
            try {
                awaitingExternalResult = true
                startActivity(Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS))
            } catch (_: Exception) {
                try {
                    awaitingExternalResult = true
                    startActivity(Intent(android.provider.Settings.ACTION_SETTINGS))
                } catch (_: Exception) {}
            }
        }
        rowVlessAutoDetectWl.setOnClickListener {
            val next = !settings.vlessAutoDetectWhitelist
            updateSettings(settings.copy(vlessAutoDetectWhitelist = next), reloadVpn = false)
            renderSettings()
            Toast.makeText(
                this,
                if (next) "Авто-детектор БС на LTE включён" else "Авто-детектор БС на LTE выключен",
                Toast.LENGTH_SHORT
            ).show()
        }
        rowCatafoteAnim.setOnClickListener {
            val next = !settings.catafoteAnimEnabled
            updateSettings(settings.copy(catafoteAnimEnabled = next), reloadVpn = false)
            renderSettings()
            applyCatafoteAnimPreference()
            Toast.makeText(
                this,
                if (next) "Анимация катафотов включена" else "Статичный режим (экономия батареи)",
                Toast.LENGTH_SHORT
            ).show()
        }
        rowMirageTestMode.setOnClickListener {
            val next = !settings.mirageIsolatedTestMode
            updateSettings(settings.copy(mirageIsolatedTestMode = next), reloadVpn = VpnStateBus.isRunning() && settings.mirageEnabled)
            if (next && settings.mirageEnabled) {
                clearLiveTileProbes()
                updateServiceStatusTiles()
            }
            Toast.makeText(
                this,
                if (next) "🧪 Чистый тест Mirage ВКЛ (плитки, DNS AI/Web, DPIOff на паузе)" else "Чистый тест Mirage ВЫКЛ",
                Toast.LENGTH_SHORT
            ).show()
        }
        rowAnonymizeLogs.setOnClickListener {
            val next = !settings.anonymizeLogs
            updateSettings(settings.copy(anonymizeLogs = next), reloadVpn = false)
            renderSettings()
        }
        rowLoggingToggle.setOnClickListener {
            val next = !settings.loggingEnabled
            if (next) {
                updateSettings(settings.copy(loggingEnabled = true), reloadVpn = true)
                DiagLogger.addListener(diagListener)
                Toast.makeText(this, "Журнал DNS и диагностический лог включены", Toast.LENGTH_SHORT).show()
            } else {
                DiagLogger.removeListener(diagListener)
                VpnStateBus.resetStats()
                updateSettings(settings.copy(loggingEnabled = false), reloadVpn = true)
                Toast.makeText(this, "Логирование и журнал отключены (штатный режим)", Toast.LENGTH_SHORT).show()
            }
        }
        // VLESS (Обход БС) tab clicks
        btnVlessToggleMode.setOnClickListener { toggleVlessMode() }
        btnVlessCheckNow.setOnClickListener {
            if (!VpnStateBus.isRunning() || !settings.vlessEnabled) {
                Toast.makeText(this, "Сначала включите режим БС/VLESS и VPN", Toast.LENGTH_SHORT).show()
            } else {
                tvVlessLiveStatus.text = "⟳ Проверка реальной связи через VLESS…"
                SmartDnsVpnService.triggerVlessCheckNow(this)
            }
        }
        btnVlessNextReserve.setOnClickListener {
            if (!VpnStateBus.isRunning() || !settings.vlessEnabled) {
                Toast.makeText(this, "Сначала включите режим БС/VLESS и VPN", Toast.LENGTH_SHORT).show()
            } else if (vlessPool.size < 2) {
                Toast.makeText(this, "В резерве меньше 2 узлов — обновите список БС", Toast.LENGTH_SHORT).show()
            } else {
                tvVlessLiveStatus.text = "⏭ Переключение на следующий резервный узел…"
                SmartDnsVpnService.switchVlessNextReserve(this)
            }
        }
        btnVlessPreferReality.setOnClickListener {
            val next = !settings.vlessPreferMobileReality
            updateSettings(settings.copy(vlessPreferMobileReality = next), reloadVpn = false)
            vlessPool = VlessCatalog.sortPool(vlessPool, vlessSortMode, next, MobileOperatorProfile.resolveScoringProfile(this, settings.vlessOperatorCode))
            AppSettings.saveVlessPool(this, vlessPool)
            SmartDnsVpnService.notifyVlessPoolUpdated(this)
            renderVlessTab(selectActive = true)
        }
        btnVlessAutoFailover.setOnClickListener {
            val next = !settings.vlessAutoFailover
            updateSettings(settings.copy(vlessAutoFailover = next), reloadVpn = VpnStateBus.isRunning() && settings.vlessEnabled)
            renderVlessTab(selectActive = true)
        }
        btnVlessBypassRu.setOnClickListener {
            val next = !settings.vlessBypassRuDirect
            updateSettings(settings.copy(vlessBypassRuDirect = next), reloadVpn = VpnStateBus.isRunning() && settings.vlessEnabled)
            renderVlessTab(selectActive = true)
        }
        btnVlessExcludeRu.setOnClickListener {
            val next = !settings.vlessExcludeRuNodes
            updateSettings(settings.copy(vlessExcludeRuNodes = next), reloadVpn = false)
            renderVlessTab(selectActive = true)
        }
        btnVlessAutoNetSwitch.setOnClickListener {
            val next = !settings.vlessAutoNetworkSwitch
            AppSettings.clearVlessManualOverride(this)
            var updated = settings.copy(vlessAutoNetworkSwitch = next)
            if (next) {
                val net = WifiProfileMonitor.queryCurrentNetwork(this)
                val eff = AppSettings.resolveEffectiveVlessForNetwork(this, updated, net.kind)
                updated = updated.copy(vlessEnabled = eff)
            }
            updateSettings(updated, reloadVpn = VpnStateBus.isRunning())
            renderVlessTab(selectActive = true)
        }
        btnVlessWifiHourlySync.setOnClickListener {
            val next = !settings.vlessWifiHourlySync
            updateSettings(settings.copy(vlessWifiHourlySync = next), reloadVpn = false)
            renderVlessTab(selectActive = true)
            if (next) maybeQuietWifiHourlyDownloadInUi()
        }
        btnVlessDownloadLists.setOnClickListener { toggleVlessDownloadLists(silentBackground = false) }
        btnVlessTestPool.setOnClickListener { toggleVlessTestLocalPool() }
        btnVlessClearCache.setOnClickListener { confirmClearVlessCache() }
        btnVlessDownloadLog.setOnClickListener { exportReport(isFullDiagLog = true, triggerBtn = btnVlessDownloadLog, origLabel = "⬇ Лог") }
        btnVlessMirageConfig.setOnClickListener {
            ru.muratoptimizer.smartdns.mirage.MirageConfigDialog.show(this) {
                settings = AppSettings.load(this)
                renderSettings()
                renderVlessTab(selectActive = true)
                updateServiceStatusTiles()
            }
        }
        btnVlessSortRating.setOnClickListener {
            vlessSortMode = VlessSortMode.BY_RATING
            vlessPool = VlessCatalog.sortPool(vlessPool, vlessSortMode, settings.vlessPreferMobileReality, MobileOperatorProfile.resolveScoringProfile(this, settings.vlessOperatorCode))
            AppSettings.saveVlessPool(this, vlessPool)
            SmartDnsVpnService.notifyVlessPoolUpdated(this)
            renderVlessTab(selectActive = true)
        }
        btnVlessSortPing.setOnClickListener {
            vlessSortMode = VlessSortMode.BY_PING
            vlessPool = VlessCatalog.sortPool(vlessPool, vlessSortMode, settings.vlessPreferMobileReality, MobileOperatorProfile.resolveScoringProfile(this, settings.vlessOperatorCode))
            AppSettings.saveVlessPool(this, vlessPool)
            SmartDnsVpnService.notifyVlessPoolUpdated(this)
            renderVlessTab(selectActive = true)
        }
        btnVlessSortCoverage.setOnClickListener {
            vlessSortMode = VlessSortMode.BY_COVERAGE
            vlessPool = VlessCatalog.sortPool(vlessPool, vlessSortMode, settings.vlessPreferMobileReality, MobileOperatorProfile.resolveScoringProfile(this, settings.vlessOperatorCode))
            AppSettings.saveVlessPool(this, vlessPool)
            SmartDnsVpnService.notifyVlessPoolUpdated(this)
            renderVlessTab(selectActive = true)
        }
        btnVlessManageSources.setOnClickListener { showVlessSourcesManagerDialog() }
        btnVlessAddCustomUrl.setOnClickListener { showAddCustomVlessUrlDialog() }

        // Plus sub-menu clicks (Настройки -> Доп. функции Plus)
        rowPlusSubmenuHeader.setOnClickListener {
            UiMotionHelper.animateLayoutChange(panelSettings)
            plusSubmenuExpanded = !plusSubmenuExpanded
            layoutPlusSubmenuBody.visibility = if (plusSubmenuExpanded) View.VISIBLE else View.GONE
            if (plusSubmenuExpanded && cachedInstalledRuAppsCount < 0) {
                uiScope.launch {
                    val cnt = withContext(Dispatchers.IO) { RuAppBypassCatalog.findInstalledRuApps(this@MainActivity).size }
                    cachedInstalledRuAppsCount = cnt
                    renderPlusSubmenu()
                }
            }
            renderPlusSubmenu()
        }
        rowPlusMalwDot.setOnClickListener {
            val next = !settings.plusAiMalwDotEnabled
            updateSettings(settings.copy(plusAiMalwDotEnabled = next), reloadVpn = VpnStateBus.isRunning())
            if (VpnStateBus.isRunning()) SmartDnsVpnService.clearCache(this)
            renderPlusSubmenu()
            Toast.makeText(
                this,
                if (next) "✓ Plus AI DoT (malw.link:853) включён (с авто-откатом на основной SmartDNS)"
                else "Plus AI DoT выключен (работает стандартный SmartDNS)",
                Toast.LENGTH_SHORT
            ).show()
        }
        btnPlusCustomDot.setOnClickListener { showPlusCustomDotDialog() }
        btnPlusTestDot.setOnClickListener { runPlusDotLiveProbe() }
        rowPlusRuBypass.setOnClickListener {
            val next = !settings.plusBypassRuApps
            updateSettings(settings.copy(plusBypassRuApps = next), reloadVpn = VpnStateBus.isRunning())
            renderPlusSubmenu()
            val msg = when {
                next && settings.useAppWhitelist -> "Включено, но сработает после отключения «Белого списка» приложений"
                next -> "✓ Автообход РФ-банков и Госуслуг включён"
                else -> "Автообход РФ-банков выключен"
            }
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        }
        btnPlusRuBypassList.setOnClickListener { showPlusInstalledRuAppsDialog() }
        rowPlusTgWs.setOnClickListener { togglePlusTgWsProxy() }
        btnPlusTgWsConnect.setOnClickListener {
            if (!TgWsPlusManager.isRunning()) {
                Toast.makeText(this, "Сначала включите Telegram WS-прокси выше", Toast.LENGTH_SHORT).show()
            } else {
                TgWsPlusManager.openInTelegram(this)
            }
        }
        btnPlusTgWsConfig.setOnClickListener { showPlusTgWsConfigDialog() }
        rowPlusBlobs.setOnClickListener {
            val next = !settings.plusBlobsEnabled
            updateSettings(settings.copy(plusBlobsEnabled = next), reloadVpn = false)
            if (next) {
                uiScope.launch {
                    val cnt = withContext(Dispatchers.IO) { PlusBlobAndFlowsealManager.ensureBlobsExtracted(this@MainActivity) }
                    renderDpiScanTab(selectActive = true)
                    renderPlusSubmenu()
                    Toast.makeText(this@MainActivity, "✓ Блобы .bin и 24 стратегии ciadpi 17.3-max активированы ($cnt блобов)", Toast.LENGTH_LONG).show()
                }
            } else {
                renderDpiScanTab(selectActive = true)
                renderPlusSubmenu()
                Toast.makeText(this, "Блобы .bin отключены (работают стандартные стратегии DPIOff)", Toast.LENGTH_SHORT).show()
            }
        }
        btnPlusFlowsealUpdate.setOnClickListener { runPlusFlowsealUpdate() }
        rowPlusHostAutolearn.setOnClickListener {
            val next = !settings.plusHostAutolearnEnabled
            updateSettings(settings.copy(plusHostAutolearnEnabled = next), reloadVpn = VpnStateBus.isRunning() && !settings.vlessEnabled)
            renderPlusSubmenu()
            Toast.makeText(
                this,
                if (next) "✓ Host Autolearn (ciadpi 17.3-max) включён"
                else "Host Autolearn выключен",
                Toast.LENGTH_SHORT
            ).show()
        }
        btnPlusApplyMaxStrategy.setOnClickListener { applyRecommendedCiadpiMaxMode() }
        btnPlusClearHostCache.setOnClickListener {
            uiScope.launch {
                val removed = withContext(Dispatchers.IO) {
                    PlusBlobAndFlowsealManager.clearHostCache(this@MainActivity)
                }
                cachedHostCacheCount = 0
                if (isFinishing || isDestroyed) return@launch
                renderPlusSubmenu()
                Toast.makeText(
                    this@MainActivity,
                    if (removed > 0) "✓ Кэш автообучения очищен ($removed файл.)" else "Кэш автообучения уже пуст",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }

        btnDownloadJournal.setOnClickListener { exportReport(isFullDiagLog = false, triggerBtn = btnDownloadJournal, origLabel = "⬇ Журнал DNS") }
        btnDownloadLog.setOnClickListener { exportReport(isFullDiagLog = true, triggerBtn = btnDownloadLog, origLabel = "⬇ Полный лог") }
        btnUploadLogYadisk?.setOnClickListener {
            exportReport(
                isFullDiagLog = true,
                triggerBtn = btnUploadLogYadisk ?: btnDownloadLog,
                origLabel = "☁ Отправить полный лог на Я.Диск",
                cloudOnlyPrompt = true
            )
        }
        btnClearLog.setOnClickListener {
            DiagLogger.clearAll()
            tvDnsLogs.text = "Журнал очищен…"
            tvDiagLogs.text = "Лог очищен…"
            Toast.makeText(this, "✓ Лог и журнал DNS очищены", Toast.LENGTH_SHORT).show()
        }
    }

    private fun selectTab(idx: Int, animated: Boolean = true) {
        var target = idx.coerceIn(0, 7)
        if (target == 5) {
            target = if (activeTabIndex >= 6) 4 else 6
        }
        if (target != 5 && target != 6) {
            lastNonSettingsTab = target
        }
        activeTabIndex = target
        updateTabIndicators(target)
        tabSwipePager.setCurrentPage(target, smooth = animated, notify = false)
        syncHomeTabActiveState()
    }

    private fun onPagerPageChanged(idx: Int) {
        val raw = idx.coerceIn(0, 7)
        if (raw == 5) {
            val skip = if (activeTabIndex >= 6) 4 else 6
            selectTab(skip, animated = false)
            return
        }
        if (raw != 5 && raw != 6) {
            lastNonSettingsTab = raw
        }
        activeTabIndex = raw
        updateTabIndicators(raw)
        syncHomeTabActiveState()
    }

    private fun syncHomeTabActiveState() {
        val homeActive = isActivityVisible && activeTabIndex == 0
        if (homeActive) {
            if (::speedSparkline.isInitialized) speedSparkline.setPaused(false)
            lastSampleRx = TrafficStats.getTotalRxBytes()
            lastSampleTx = TrafficStats.getTotalTxBytes()
            lastSampleTimeMs = System.currentTimeMillis()
            speedHandler.removeCallbacks(speedTickRunnable)
            speedHandler.postDelayed(speedTickRunnable, 1000L)
            startTileCarousel()
            applyCatafoteAnimPreference()
        } else {
            if (::speedSparkline.isInitialized) speedSparkline.setPaused(true)
            speedHandler.removeCallbacks(speedTickRunnable)
            stopTileCarousel()
            if (::viewPowerShimmer.isInitialized) viewPowerShimmer.setAnimating(false)
            if (::serviceTiles.isInitialized) {
                for (tv in serviceTiles.values) tv.redShimmer?.setAnimating(false)
            }
        }
        serverOtaManager?.setTabVisible(isActivityVisible && activeTabIndex == 7)
    }

    private fun updateTabIndicators(target: Int) {
        val tabs = listOf(tabBtnHome, tabBtnAi, tabBtnWeb, tabBtnDpi, tabBtnTelegram, tabBtnVless)
        for (i in tabs.indices) {
            tabs[i].setBackgroundResource(if (i == target) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        }
        tabBtnServer.setBackgroundResource(if (target == 7) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnSettingsHeader.setBackgroundResource(if (target == 6) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
    }

    private val hideMainStatusBarRunnable = Runnable { mainNeuralStatusBar?.hideBar() }

    private fun showNotice(text: String, hexColor: String) {
        tvHomeNotice.setTextColor(Color.parseColor(hexColor))
        tvHomeNotice.text = text
        val bar = mainNeuralStatusBar ?: return
        bar.removeCallbacks(hideMainStatusBarRunnable)
        val low = text.lowercase()
        val isBusyMsg = text.startsWith("⟳") || text.startsWith("⏳") ||
            low.contains("запуск") || low.contains("проверя") || low.contains("сканир") ||
            low.contains("подключ") || low.contains("загруз") || low.contains("считыв") ||
            low.contains("подбор") || low.contains("ожидани")
        if (isBusyMsg) {
            bar.showBusy(text, NeuralStatusBarView.Mode.LOADING)
        } else if (text.startsWith("✖")) {
            bar.showResult(text, ok = false)
            bar.postDelayed(hideMainStatusBarRunnable, 4500L)
        } else if (text.startsWith("✓")) {
            bar.showResult(text, ok = true)
            bar.postDelayed(hideMainStatusBarRunnable, 2200L)
        } else {
            bar.hideBar()
        }
    }

    private fun requestStartVpn() {
        val prepareIntent = try {
            VpnService.prepare(this)
        } catch (exc: Exception) {
            val msg = "Прошивка не поддерживает стандартный VpnService: ${exc.message}"
            tvHeaderStatus.text = "✖ $msg"
            tvHeaderStatus.setTextColor(Color.parseColor("#F87171"))
            showNotice("✖ $msg", "#F87171")
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            return
        }
        if (prepareIntent != null) {
            awaitingExternalResult = true; vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnServiceSafely()
        }
    }

    private fun updateSettings(next: SettingsSnapshot, reloadVpn: Boolean = true) {
        settings = next
        AppSettings.save(this, next)
        renderSettings()
        if (reloadVpn) {
            SmartDnsVpnService.reloadConfig(this)
        }
    }

    // ==================== УДАЛЁННЫЕ VPN-СЕРВЕРЫ (SOCKS5 / HTTP / HTTPS) ====================

    private fun renderRemoteServersSection() {
        val activeSrv = remoteServers.firstOrNull { it.id == settings.activeRemoteServerId } ?: remoteServers.firstOrNull()
        if (activeSrv != null && settings.activeRemoteServerId != activeSrv.id) {
            settings = settings.copy(activeRemoteServerId = activeSrv.id)
        }

        val effectiveEnabled = settings.remoteServerVpnEnabled && activeSrv != null
        tvRemoteServerVpnState.text = if (effectiveEnabled) "ВКЛ (ТУННЕЛЬ)" else "ВЫКЛ"
        tvRemoteServerVpnState.setTextColor(Color.parseColor(if (effectiveEnabled) "#34D399" else "#667B9C"))

        tvRemoteServerStatus.text = when {
            activeSrv != null ->
                "${if (effectiveEnabled) "Активен туннель на сервер" else "Выбран узел"}: ${activeSrv.detailSummary()} · лимит ${settings.sessionMaxMinutes}м"
            !remoteServersLoaded ->
                "Загрузка списка серверов…"
            else ->
                "Список серверов пуст — нажмите «🔄 Загрузить», «📂 Файл» или «➕ Свой»"
        }
        btnRemoteSessionLimit.text = "⏱ Лимит: ${settings.sessionMaxMinutes} мин"
        btnRemoteAutoReconnectSame.text = if (settings.autoReconnectSameServer) "🔁 Авто-реконнект: ВКЛ" else "🔁 Авто-реконнект: ВЫКЛ"
        btnRemoteAutoReconnectSame.setTextColor(Color.parseColor(if (settings.autoReconnectSameServer) "#34D399" else "#94A3B8"))

        val labels = remoteServers.mapIndexed { idx, s -> s.displayLabel(idx + 1) }
        val adapter = ArrayAdapter(this, R.layout.item_spinner_dark, labels).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
        }
        val selIdx = remoteServers.indexOfFirst { it.id == activeSrv?.id }.coerceAtLeast(0)
        suppressRemoteServerSpinner = true
        spinnerRemoteServers.adapter = adapter
        spinnerRemoteServers.setSelection(selIdx, false)
        spinnerRemoteServers.post { suppressRemoteServerSpinner = false }

        spinnerRemoteServers.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressRemoteServerSpinner) return
                val picked = remoteServers.getOrNull(position) ?: return
                if (picked.id != settings.activeRemoteServerId) {
                    val enableNow = settings.remoteServerVpnEnabled || VpnStateBus.isRunning()
                    updateSettings(
                        settings.copy(activeRemoteServerId = picked.id, remoteServerVpnEnabled = enableNow),
                        reloadVpn = VpnStateBus.isRunning()
                    )
                    if (!VpnStateBus.isRunning()) {
                        requestStartVpn()
                    }
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    private fun toggleRemoteServerVpnMode() {
        val next = !settings.remoteServerVpnEnabled
        if (next && remoteServers.isEmpty()) {
            remoteServers = AppSettings.loadRemoteServers(this)
        }
        val srv = remoteServers.firstOrNull { it.id == settings.activeRemoteServerId } ?: remoteServers.firstOrNull()
        if (next && srv == null) {
            Toast.makeText(this, "Сначала выберите или добавьте VPN-сервер", Toast.LENGTH_SHORT).show()
            return
        }
        updateSettings(
            settings.copy(
                remoteServerVpnEnabled = next,
                activeRemoteServerId = srv?.id ?: settings.activeRemoteServerId,
                dpiEnabled = if (next) true else settings.dpiEnabled
            ),
            reloadVpn = VpnStateBus.isRunning()
        )
        if (next && !VpnStateBus.isRunning()) {
            requestStartVpn()
        } else {
            Toast.makeText(
                this,
                if (next) "✓ VPN направлен на сервер ${srv?.name}" else "Режим удалённого VPN-сервера выключен",
                Toast.LENGTH_SHORT
            ).show()
        }
    }

    private fun fetchRemoteServersFromApi() {
        if (remoteServerBusy) return
        remoteServerBusy = true
        tvRemoteServerStatus.text = "🔄 Загружаю список VPN-серверов…"
        val epCsv = settings.remoteApiEndpoints
        val existingCustom = remoteServers.filter { it.isCustom }

        uiScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                ExtensionProtocolClient.fetchServersFromExtensionApi(epCsv)
            }
            remoteServerBusy = false
            if (outcome.ok && outcome.servers.isNotEmpty()) {
                val merged = (existingCustom + outcome.servers).distinctBy { "${it.host}:${it.port}:${it.transport.wireName}" }
                remoteServers = merged
                AppSettings.saveRemoteServers(this@MainActivity, merged)
                val nextId = settings.activeRemoteServerId.takeIf { id -> merged.any { it.id == id } } ?: merged.first().id
                settings = settings.copy(activeRemoteServerId = nextId)
                AppSettings.save(this@MainActivity, settings)
                renderRemoteServersSection()
                val msg = "✓ Загружено ${outcome.servers.size} серверов (${outcome.sourceUsed})"
                tvRemoteServerStatus.text = msg
                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            } else {
                val msg = "✖ ${outcome.error} — добавьте свой сервер кнопкой «➕ Свой»"
                tvRemoteServerStatus.text = msg
                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun pingAllRemoteServers() {
        if (remoteServerBusy) return
        if (remoteServers.isEmpty()) remoteServers = AppSettings.loadRemoteServers(this)
        remoteServerBusy = true
        tvRemoteServerStatus.text = "📡 Проверяю пинг ${remoteServers.size} серверов…"
        val snapshot = remoteServers.toList()

        uiScope.launch {
            val measured = withContext(Dispatchers.IO) {
                snapshot.map { srv ->
                    val ms = RemoteVpnServerCatalog.measureServerTcpPingMs(srv.host, srv.port, timeoutMs = 2200)
                    srv.copy(pingMs = ms)
                }.sortedWith(
                    compareBy<RemoteVpnServer>(
                        { if (it.pingMs in 1..15_000) 0 else 1 },
                        { if (it.pingMs in 1..15_000) it.pingMs else Int.MAX_VALUE }
                    )
                )
            }
            remoteServerBusy = false
            remoteServers = measured
            AppSettings.saveRemoteServers(this@MainActivity, measured)
            val best = measured.firstOrNull { it.pingMs in 1..15_000 }
            if (best != null && settings.activeRemoteServerId.isBlank()) {
                settings = settings.copy(activeRemoteServerId = best.id)
                AppSettings.save(this@MainActivity, settings)
            }
            renderRemoteServersSection()
            val aliveCount = measured.count { it.pingMs in 1..15_000 }
            val msg = if (best != null) {
                "✓ Доступно $aliveCount/${measured.size} серверов · лучший: ${best.name} (${best.pingMs} мс)"
            } else {
                "✖ Ни один сервер не ответил по TCP"
            }
            tvRemoteServerStatus.text = msg
            Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
        }
    }

    private fun showAddCustomRemoteServerDialog() {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 20, 36, 10)
        }
        val etName = EditText(this).apply {
            hint = "Название (например: Мой VPS Нидерланды)"
            setSingleLine(true)
        }
        val etHost = EditText(this).apply {
            hint = "IP или домен (например: 185.x.x.x или vpn.example.com)"
            setSingleLine(true)
        }
        val etPort = EditText(this).apply {
            hint = "Порт (например: 1080 или 8080)"
            setText("1080")
            setSingleLine(true)
        }
        val etUser = EditText(this).apply {
            hint = "Логин (если требуется, иначе пусто)"
            setSingleLine(true)
        }
        val etPass = EditText(this).apply {
            hint = "Пароль (если требуется, иначе пусто)"
            setSingleLine(true)
        }
        val transports = RemoteServerTransport.values()
        var chosenTransportIdx = 0
        val btnTr = TextView(this).apply {
            text = "Протокол: ${transports[0].label} (нажмите для смены)"
            textSize = 14f
            setTextColor(Color.parseColor("#38BDF8"))
            setBackgroundResource(R.drawable.bg_tv_dialog_item)
            setPadding(20, 22, 20, 22)
            isFocusable = true
            isClickable = true
            setOnClickListener {
                chosenTransportIdx = (chosenTransportIdx + 1) % transports.size
                text = "Протокол: ${transports[chosenTransportIdx].label} (нажмите для смены)"
            }
        }
        box.addView(etName)
        box.addView(etHost)
        box.addView(etPort)
        box.addView(btnTr)
        box.addView(etUser)
        box.addView(etPass)

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Добавить VPN / прокси-сервер")
            .setView(box)
            .setPositiveButton("Сохранить и выбрать") { _, _ ->
                val host = etHost.text.toString().trim()
                val port = etPort.text.toString().trim().toIntOrNull() ?: 0
                if (host.isEmpty() || port !in 1..65535) {
                    Toast.makeText(this, "Укажите корректный адрес и порт (1..65535)", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                val tr = transports[chosenTransportIdx]
                val title = etName.text.toString().trim().ifEmpty { "${tr.label} $host:$port" }
                val newSrv = RemoteVpnServer(
                    id = "custom_${System.currentTimeMillis()}",
                    name = title,
                    country = "Custom",
                    countryCode = "UN",
                    host = host,
                    port = port,
                    transport = tr,
                    username = etUser.text.toString().trim(),
                    password = etPass.text.toString(),
                    isCustom = true
                )
                remoteServers = listOf(newSrv) + remoteServers
                AppSettings.saveRemoteServers(this, remoteServers)
                updateSettings(
                    settings.copy(activeRemoteServerId = newSrv.id, remoteServerVpnEnabled = true),
                    reloadVpn = VpnStateBus.isRunning()
                )
                if (!VpnStateBus.isRunning()) {
                    requestStartVpn()
                }
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun importRemoteServersFromUri(uri: Uri) {
        uiScope.launch {
            val imported = withContext(Dispatchers.IO) {
                try {
                    val raw = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
                    RemoteVpnServerCatalog.parseImportedServersFromText(raw)
                } catch (_: Exception) {
                    emptyList()
                }
            }
            if (imported.isEmpty()) {
                Toast.makeText(this@MainActivity, "В файле не найдено серверов (JSON, socks5:// / http:// или host:port)", Toast.LENGTH_LONG).show()
                return@launch
            }
            val merged = (imported + remoteServers).distinctBy { "${it.transport.wireName}://${it.host.lowercase(Locale.ROOT)}:${it.port}" }
            remoteServers = merged
            AppSettings.saveRemoteServers(this@MainActivity, merged)
            val firstNew = imported.first()
            updateSettings(
                settings.copy(activeRemoteServerId = firstNew.id, remoteServerVpnEnabled = true),
                reloadVpn = VpnStateBus.isRunning()
            )
            renderRemoteServersSection()
            val msg = "✓ Импортировано серверов: ${imported.size} · выбран ${firstNew.name}"
            tvRemoteServerStatus.text = msg
            Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            if (!VpnStateBus.isRunning()) {
                requestStartVpn()
            }
        }
    }

    private fun showSessionLimitDialog() {
        val presets = arrayOf(
            "59 минут (рекомендуемый лимит)",
            "15 минут",
            "30 минут",
            "120 минут (2 часа)",
            "✎ Своё количество минут"
        )
        val values = listOf(59, 15, 30, 120)
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Максимальное время сессии сервера")
            .setTvItems(presets) { which ->
                if (which < values.size) {
                    updateSettings(settings.copy(sessionMaxMinutes = values[which]), reloadVpn = VpnStateBus.isRunning())
                    renderRemoteServersSection()
                } else {
                    val et = EditText(this).apply {
                        setText(settings.sessionMaxMinutes.toString())
                        setSingleLine(true)
                    }
                    AlertDialog.Builder(this, R.style.TvDarkDialog)
                        .setTitle("Минут до автопереподключения (1..1440)")
                        .setView(et)
                        .setPositiveButton("Сохранить") { _, _ ->
                            val mins = et.text.toString().trim().toIntOrNull()?.coerceIn(1, 1440) ?: 59
                            updateSettings(settings.copy(sessionMaxMinutes = mins), reloadVpn = VpnStateBus.isRunning())
                            renderRemoteServersSection()
                        }
                        .setNegativeButton("Отмена", null)
                        .showTv()
                }
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun showEditRemoteApiDialog() {
        val input = EditText(this).apply {
            setText(settings.remoteApiEndpoints)
            hint = RemoteVpnServerCatalog.DEFAULT_API_ENDPOINTS_CSV
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#94A3B8"))
            setPadding(36, 28, 36, 28)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("API-адреса списков серверов")
            .setMessage("Укажите один или несколько базовых URL через запятую (запрашивается /proxy/servers):")
            .setView(input)
            .setPositiveButton("Сохранить и загрузить") { _, _ ->
                val clean = input.text.toString().trim().ifEmpty { RemoteVpnServerCatalog.DEFAULT_API_ENDPOINTS_CSV }
                updateSettings(settings.copy(remoteApiEndpoints = clean), reloadVpn = false)
                fetchRemoteServersFromApi()
            }
            .setNeutralButton("По умолчанию") { _, _ ->
                updateSettings(settings.copy(remoteApiEndpoints = RemoteVpnServerCatalog.DEFAULT_API_ENDPOINTS_CSV), reloadVpn = false)
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun renderSettings() {
        btnToggleDns.setBackgroundResource(if (settings.dnsEnabled) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnToggleDns.text = if (settings.dnsEnabled) "SmartDNS: ВКЛ" else "SmartDNS: ВЫКЛ"
        btnToggleDpi.setBackgroundResource(if (settings.dpiEnabled) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnToggleDpi.text = if (settings.dpiEnabled) "DPIOff: ВКЛ" else "DPIOff: ВЫКЛ"

        val mirageIso = isMirageIsolatedActive()
        val dnsStrat = settings.activeStrategyOrNull()
        tvActiveDnsSummary.text = if (mirageIso) {
            "DNS: пауза (🧪 чистый тест Mirage · прямой DNS)"
        } else if (!settings.dnsEnabled) {
            "DNS: выключен (прямой системный DNS)"
        } else if (dnsStrat != null) {
            val pingTxt = if (settings.activeStrategyPingMs in 1..8999) " · ${settings.activeStrategyPingMs} мс" else ""
            "DNS: ${dnsStrat.name}$pingTxt"
        } else {
            "DNS: авто (${settings.enabledProviderNames().joinToString(" + ")})"
        }
        tvActiveDnsSummary.setTextColor(Color.parseColor(if (settings.dnsEnabled) "#34D399" else "#667B9C"))

        val dpiPingTxt = if (settings.dpiActivePingMs in 1..8999) " (${settings.dpiActivePingMs} мс)" else ""
        tvActiveDpiSummary.text = if (mirageIso) {
            "DPIOff: пауза (🧪 чистый тест Mirage :1097)"
        } else if (settings.dpiEnabled) {
            "DPIOff$dpiPingTxt: ${settings.dpiCommand}"
        } else {
            "DPIOff: выключен (только перехват DNS)"
        }
        updateTgYtAccessBadge()
        tvActiveDpiSummary.setTextColor(Color.parseColor(if (settings.dpiEnabled) "#38BDF8" else "#667B9C"))

        tvWhitelistBadge.text = if (settings.useAppWhitelist) {
            "Белый список: ВКЛ (${settings.whitelistedApps.size} прил.) · Изменить →"
        } else {
            "Белый список: ВЫКЛ (весь трафик устройства) · Настроить →"
        }
        tvWhitelistBadge.setTextColor(Color.parseColor(if (settings.useAppWhitelist) "#FBBF24" else "#93A7C6"))

        val isAll = settings.mode == AppSettings.MODE_ALL_EXCEPT_RU
        btnModeAll.setBackgroundResource(if (isAll) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnModeList.setBackgroundResource(if (!isAll) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)

        cbExcludeGemini.isChecked = settings.excludeGeminiInAllMode
        rowExcludeGemini.alpha = if (isAll) 1.0f else 0.65f
        tvExcludeGeminiSub.text = when {
            isAll && settings.excludeGeminiInAllMode -> "Активно: Gemini идёт в обход SmartDNS (DIRECT), защита от бана"
            isAll && !settings.excludeGeminiInAllMode -> "Выключено: Gemini идёт через SmartDNS вместе с остальными сайтами"
            else -> "Сработает при выборе «Все зарубежные» (сейчас выбран «По списку»)"
        }

        btnDpiEditSni.text = "SNI: ${settings.dpiSni}"
        tvDpiActiveCmd.text = "Активная команда (нажмите для правки): ${settings.dpiCommand}"

        setToggleLabel(tvWhitelistState, settings.useAppWhitelist)
        tvWhitelistAppsSub.text = if (settings.whitelistedApps.isEmpty()) {
            "Выбрано приложений: 0 (нажмите, чтобы добавить)"
        } else {
            "Выбрано приложений: ${settings.whitelistedApps.size} (${settings.whitelistedApps.take(3).joinToString(", ")}${if (settings.whitelistedApps.size > 3) "…" else ""})"
        }

        setToggleLabel(tvGeohideState, settings.useGeohide)
        setToggleLabel(tvBezmezhauState, settings.useBezmezhau)
        setToggleLabel(tvDnsAiState, settings.useDnsAi)
        if (!settings.autoStartOnBoot) {
            tvAutoBootState.text = "ВЫКЛ"
            tvAutoBootState.setTextColor(Color.parseColor("#667B9C"))
        } else {
            val perm = AutoStartHelper.checkPermissions(this)
            if (perm.isFullyReady()) {
                tvAutoBootState.text = "ВКЛ · ГОТОВО"
                tvAutoBootState.setTextColor(Color.parseColor("#34D399"))
            } else {
                tvAutoBootState.text = "ВКЛ · НУЖНЫ ПРАВА"
                tvAutoBootState.setTextColor(Color.parseColor("#FBBF24"))
            }
        }
        setToggleLabel(tvIpv6State, settings.blockIpv6OnSmartDns)
        setToggleLabel(tvAutoCloseGuiState, settings.autoCloseGuiOnMinimize)
        tvAutoCloseGuiSub.text = if (settings.autoCloseGuiOnMinimize) {
            "ВКЛ — через 5с после сворачивания закрывает GUI (VPN и Telegram работают в фоне)"
        } else {
            "ВЫКЛ — интерфейс остаётся в памяти после сворачивания"
        }
        renderRemoteServersSection()
        setToggleLabel(tvTgMediaGuardState, settings.tgMediaGuardEnabled)
        tvTgMediaGuardSub.text = if (settings.tgMediaGuardEnabled) {
            "ВКЛ — тест фото/видео при переключении и автосмена SOCKS5 при зависании 10с"
        } else {
            "ВЫКЛ — только базовая проверка TLS (без автосмены по зависанию медиа)"
        }
        setToggleLabel(tvLoggingState, settings.loggingEnabled)
        if (::tvVlessAutoDetectWlState.isInitialized) setToggleLabel(tvVlessAutoDetectWlState, settings.vlessAutoDetectWhitelist)
        if (::tvCatafoteAnimState.isInitialized) setToggleLabel(tvCatafoteAnimState, settings.catafoteAnimEnabled)
        if (::tvMirageTestModeState.isInitialized) setToggleLabel(tvMirageTestModeState, settings.mirageIsolatedTestMode)
        if (::tvAnonymizeLogsState.isInitialized) setToggleLabel(tvAnonymizeLogsState, settings.anonymizeLogs)
        tvLoggingSub.text = if (settings.loggingEnabled) {
            "ВКЛ — запись DNS-запросов и событий для диагностики"
        } else {
            "ВЫКЛ в штатном режиме — не нагружает память и интерфейс"
        }
        layoutLogsContainer.visibility = if (settings.loggingEnabled) View.VISIBLE else View.GONE
        renderLastYadiskLogLabel()

        tvCustomDohVal.text = settings.customDohUrl.ifBlank { "Не задан (нажмите, чтобы указать)" }

        val activePacks = mutableListOf<String>()
        if (settings.packGoogleAi) activePacks.add("Google AI")
        if (settings.packOpenAi) activePacks.add("ChatGPT")
        if (settings.packClaude) activePacks.add("Claude")
        if (settings.packDevAi) activePacks.add("Другие AI")
        if (settings.packGeoWeb) activePacks.add("Гео-сайты РФ")
        val packsStr = if (activePacks.isEmpty()) "наборы выкл." else activePacks.joinToString(", ")
        val domSummaryText = "$packsStr · своих: ${settings.customDomains.size}"
        tvDomainsSummary.text = domSummaryText
        tvAiDomainsQuickSub.text = domSummaryText
        renderVkTurnPowerButton(VpnStateBus.isRunning())
        renderHomeVlessWidget(VlessStateBus.snapshot)
        renderPlusSubmenu()
        renderWifiStatusLine()

        rowQuickTile.visibility = if (isTelevision()) View.GONE else View.VISIBLE
        if (!isTelevision()) {
            tvQuickTileSub.text = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                "Нажмите, чтобы добавить плитку PorivNet в шторку в 1 клик"
            } else {
                "Плитка «PorivNet» готова — нажмите для инструкции"
            }
        }

        val autoUpdTag = if (settings.autoInstallUpdates) "автообновление ВКЛ" else "вручную"
        tvUpdateSub.text = if (settings.githubRepo.isBlank()) {
            "v${BuildConfig.VERSION_NAME} · укажите GitHub owner/repo"
        } else {
            "v${BuildConfig.VERSION_NAME} · ${settings.githubRepo} ($autoUpdTag)"
        }
    }

    private fun updateTgYtAccessBadge() {
        updateServiceStatusTiles()
    }

    private fun applyTileVisual(key: String, state: Int, mark: String, sub: String) {
        val tile = serviceTiles[key] ?: return
        val bgRes = when (state) {
            1 -> R.drawable.bg_tile_ok
            -1 -> R.drawable.bg_tile_fail
            2 -> R.drawable.bg_tile_warn
            else -> R.drawable.bg_tile_idle
        }
        val markColor = when (state) {
            1 -> "#34D399"
            -1 -> "#F87171"
            2 -> "#FBBF24"
            else -> "#667B9C"
        }
        tile.box.setBackgroundResource(bgRes)
        val showSpinnerOnly = (state == 2 || mark == "⟳")
        if (showSpinnerOnly) {
            tile.mark.visibility = View.VISIBLE
            tile.mark.text = "⟳"
            tile.mark.setTextColor(Color.parseColor("#38BDF8"))
        } else {
            tile.mark.text = ""
            tile.mark.visibility = View.GONE
        }
        tile.sub.text = sub
        val isTvMode = packageManager.hasSystemFeature(android.content.pm.PackageManager.FEATURE_LEANBACK) ||
            resources.configuration.orientation == android.content.res.Configuration.ORIENTATION_LANDSCAPE
        val allowAnim = isActivityVisible && activeTabIndex == 0
        tile.redShimmer?.let { sh ->
            if (isTvMode || !settings.catafoteAnimEnabled) {
                sh.setAnimating(false)
                sh.visibility = View.GONE
            } else {
                sh.visibility = View.VISIBLE
                sh.mode = when (state) {
                    1 -> CatafoteWaveView.Mode.OK
                    -1 -> CatafoteWaveView.Mode.FAIL
                    2 -> CatafoteWaveView.Mode.LOADING
                    else -> CatafoteWaveView.Mode.IDLE
                }
                sh.setAnimating(allowAnim)
            }
        }
        PorivNetWidgetProvider.updateTileStatus(this, key, state, sub)
    }

    private fun startTileCarousel() {
        if (tileCarouselRunning) return
        tileCarouselRunning = true
        speedHandler.removeCallbacks(tileCarouselRunnable)
        speedHandler.postDelayed(tileCarouselRunnable, 2200L)
    }

    private fun stopTileCarousel() {
        tileCarouselRunning = false
        speedHandler.removeCallbacks(tileCarouselRunnable)
    }

    private fun clearLiveTileProbes() {
        liveTileOutcomes.clear()
        manualProbingTiles.clear()
        carouselProbingTiles.clear()
        ServiceTileProber.clearCache()
    }

    private fun isMirageIsolatedActive(): Boolean =
        settings.mirageEnabled && !settings.vlessEnabled && settings.mirageIsolatedTestMode

    private fun probeAllTilesNow(silentToast: Boolean = false) {
        if (isMirageIsolatedActive()) {
            if (!silentToast) Toast.makeText(this, "Плитки отключены в режиме чистого теста Mirage", Toast.LENGTH_SHORT).show()
            updateServiceStatusTiles()
            return
        }
        if (fullAutoSetupRunning) {
            if (!silentToast) Toast.makeText(this, "Дождитесь завершения автонастройки", Toast.LENGTH_SHORT).show()
            return
        }
        if (!silentToast) {
            Toast.makeText(this, "Проверяю пинг всех сервисов…", Toast.LENGTH_SHORT).show()
        }
        for (key in serviceTiles.keys) {
            probeSingleTileAsync(key, isManualTap = !silentToast)
        }
    }

    private fun nextTileProbeGen(key: String): Long {
        val counter = tileProbeGens.computeIfAbsent(key) { AtomicLong(0L) }
        return counter.incrementAndGet()
    }

    private fun currentTileProbeGen(key: String): Long {
        return tileProbeGens[key]?.get() ?: 0L
    }

    private fun pulseTileTap(key: String) {
        val box = serviceTiles[key]?.box ?: return
        box.animate().cancel()
        box.scaleX = 0.95f
        box.scaleY = 0.95f
        box.animate().scaleX(1f).scaleY(1f).setDuration(140L).start()
    }

    private fun probeSingleTileAsync(key: String, isManualTap: Boolean) {
        if (isMirageIsolatedActive()) {
            if (isManualTap) Toast.makeText(this, "Плитки на паузе (режим теста Mirage)", Toast.LENGTH_SHORT).show()
            return
        }
        val gen: Long
        if (isManualTap) {
            pulseTileTap(key)
            // Ручное нажатие всегда имеет приоритет: увеличиваем поколение и запускаем свежий замер сразу
            gen = nextTileProbeGen(key)
            carouselProbingTiles.remove(key)
            manualProbingTiles.add(key)
            if (key == "telegram" && VpnStateBus.isRunning() && settings.tgProxyModeEnum() != TelegramProxyMode.OFF) {
                SmartDnsVpnService.triggerTelegramCheckNow(this)
            }
        } else {
            if (manualProbingTiles.contains(key) || !carouselProbingTiles.add(key)) return
            gen = nextTileProbeGen(key)
        }
        updateServiceStatusTiles()

        val cfgSnap = settings
        val vpnRunning = VpnStateBus.isRunning()
        val aiSnap = aiResults
        val tgSnap = tgSocksPool
        val activeTgSocks = TelegramStateBus.snapshot().activeSocks

        uiScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                ServiceTileProber.probeTile(
                    context = this@MainActivity,
                    key = key,
                    settings = cfgSnap,
                    vpnRunning = vpnRunning,
                    aiResults = aiSnap,
                    tgSocksPool = tgSnap,
                    activeTgSocks = activeTgSocks,
                    forceFresh = isManualTap
                )
            }
            // Фиксируем результат только если это самое свежее поколение замера по данной плитке
            if (currentTileProbeGen(key) == gen) {
                liveTileOutcomes[key] = outcome
                manualProbingTiles.remove(key)
                carouselProbingTiles.remove(key)
                if (!isFinishing && !isDestroyed) {
                    updateServiceStatusTiles()
                }
            }
        }
    }

    private fun updateServiceStatusTiles() {
        if (isMirageIsolatedActive()) {
            for (key in serviceTiles.keys) {
                applyTileVisual(key, 0, "🧪", "Mirage-тест")
            }
            return
        }
        val activeDpi = if (settings.dpiEnabled) {
            dpiResults.firstOrNull { it.command == settings.dpiCommand && it.siteResults.isNotEmpty() }
                ?: dpiResults.firstOrNull { it.siteResults.isNotEmpty() }
        } else null
        val activeWeb = if (settings.dnsEnabled) {
            webResults.firstOrNull { it.strategy.id == settings.activeStrategyId && it.targetResults.isNotEmpty() }
                ?: webResults.firstOrNull { it.targetResults.isNotEmpty() }
        } else null
        val activeAi = if (settings.dnsEnabled) {
            aiResults.firstOrNull { it.strategy.id == settings.activeStrategyId && it.targetResults.isNotEmpty() }
                ?: aiResults.firstOrNull { it.targetResults.isNotEmpty() }
        } else null

        val vpnRunning = VpnStateBus.isRunning()

        // 1. YouTube (ByeDPI)
        renderProbedOrCachedTile(
            key = "youtube",
            fallback = {
                if (vpnRunning) applyTileVisual("youtube", 2, "⟳", "проверка…")
                else applyTileVisual("youtube", 0, "—", "выкл. · тап — пинг")
            }
        )

        // 2. Telegram (в режиме БС/VLESS пингуется через Xray :1095; на Wi-Fi — через Watchdog/прокси)
        if (vpnRunning && settings.vlessEnabled) {
            renderProbedOrCachedTile(
                key = "telegram",
                fallback = { applyTileVisual("telegram", 0, "—", "VLESS · тап") }
            )
        } else {
        val tgSnap = TelegramStateBus.snapshot()
        val tgMode = settings.tgProxyModeEnum()
        val tgTransparentReady = tgMode != TelegramProxyMode.AUTO_VPN_TRANSPARENT || settings.dpiEnabled
        val tgAutoConfirmed = vpnRunning &&
            tgMode != TelegramProxyMode.OFF &&
            tgTransparentReady &&
            tgSnap.relayRunning &&
            tgSnap.activeSocks != null &&
            tgSnap.isConfirmed
        val tgAutoChecking = vpnRunning &&
            tgMode != TelegramProxyMode.OFF &&
            tgTransparentReady &&
            tgSnap.relayRunning &&
            (tgSnap.isChecking || (tgSnap.activeSocks != null && !tgSnap.isConfirmed))
        val tgDpiRes = activeDpi?.siteResults?.firstOrNull {
            it.ok && (it.host.contains("telegram.org") || it.host.contains("t.me"))
        }
        val tgWebRes = activeWeb?.targetResults?.firstOrNull {
            it.ok && (it.host.contains("telegram.org") || it.host.contains("t.me"))
        }
        val tgManualLive = liveTileOutcomes["telegram"]
        val tgFresh = tgManualLive != null && (System.currentTimeMillis() - tgManualLive.checkedAtMs) <= 120_000L
        val preferManualTg = tgFresh && tgManualLive != null && tgManualLive.checkedAtMs >= tgSnap.lastCheckMs
        when {
            manualProbingTiles.contains("telegram") -> applyTileVisual("telegram", 2, "⟳", "пинг…")
            preferManualTg && tgManualLive != null -> {
                if (tgManualLive.ok) applyTileVisual("telegram", 1, "✓", tgManualLive.sub)
                else applyTileVisual("telegram", -1, "✖", tgManualLive.sub)
            }
            tgAutoConfirmed -> {
                val p = tgSnap.activeSocks?.pingMs ?: 0
                val pTxt = if (p in 1..8999) "${p} мс" else "OK"
                applyTileVisual("telegram", 1, "✓", "Прокси · $pTxt")
            }
            tgAutoChecking -> applyTileVisual("telegram", 2, "⟳", "подбор прокси…")
            vpnRunning -> applyTileVisual("telegram", 2, "⟳", "проверка…")
            tgMode != TelegramProxyMode.OFF && tgSocksPool.isNotEmpty() ->
                applyTileVisual("telegram", 0, "—", "резерв ${tgSocksPool.size} · выкл.")
            else -> applyTileVisual("telegram", 0, "—", "выкл. · тап — пинг")
        }
        }

        // 3. Perplexity (работает через прямой DNS + ByeDPI, независимо от SmartDNS)
        renderProbedOrCachedTile(
            key = "perplexity",
            fallback = {
                if (vpnRunning) applyTileVisual("perplexity", 2, "⟳", "проверка…")
                else applyTileVisual("perplexity", 0, "—", "выкл. · тап — пинг")
            }
        )

        // 4..10. Нейросети через SmartDNS (не показываем старые зелёные статусы из кэша/пинов!)
        val aiKeys = listOf("gemini", "chatgpt", "claude", "grok", "cursor", "copilot", "elevenlabs")
        for (key in aiKeys) {
            if (!settings.dnsEnabled && !(vpnRunning && settings.vlessEnabled)) {
                applyTileVisual(key, 0, "—", "SmartDNS выкл.")
                continue
            }
            renderProbedOrCachedTile(
                key = key,
                fallback = {
                    if (vpnRunning) applyTileVisual(key, 2, "⟳", "проверка…")
                    else applyTileVisual(key, 0, "—", "выкл. · тап — пинг")
                }
            )
        }
    }

    private fun renderProbedOrCachedTile(key: String, fallback: () -> Unit) {
        if (manualProbingTiles.contains(key)) {
            applyTileVisual(key, 2, "⟳", "пинг…")
            return
        }
        val live = liveTileOutcomes[key]
        val isBgChecking = carouselProbingTiles.contains(key)
        if (live != null && (System.currentTimeMillis() - live.checkedAtMs) <= 120_000L) {
            val state = if (live.ok) 1 else -1
            val mark = if (isBgChecking) "⟳" else if (live.ok) "✓" else "✖"
            applyTileVisual(key, state, mark, live.sub)
            return
        }
        fallback()
        if (isBgChecking) {
            serviceTiles[key]?.mark?.text = "⟳"
        }
    }

    // ==================== ПРИВЯЗКА WI-FI К ПРОФИЛЯМ ====================

    private fun renderWifiStatusLine() {
        val curProfile = profiles.firstOrNull { it.id == settings.activeProfileId }
        val boundList = curProfile?.wifiSsids?.joinToString(", ").orEmpty()
        val netText = currentNetworkIdentity.displayLabel()
        val boundPart = if (boundList.isNotEmpty()) " · привязан: $boundList" else " · нажмите, чтобы привязать"
        tvWifiStatusLine.text = "📶 $netText$boundPart"
        val color = when {
            currentNetworkIdentity.kind == ActiveNetKind.WIFI && currentNetworkIdentity.wifiSsid.isNotBlank() -> "#34D399"
            currentNetworkIdentity.kind == ActiveNetKind.WIFI -> "#FBBF24"
            else -> "#93A7C6"
        }
        tvWifiStatusLine.setTextColor(Color.parseColor(color))

        val totalBound = profiles.sumOf { it.wifiSsids.size }
        tvWifiBindSub.text = if (boundList.isNotEmpty()) {
            "Текущий профиль: $boundList (всего привязок: $totalBound)"
        } else {
            "Сейчас: $netText (всего привязок: $totalBound)"
        }
        tvWifiBindState.text = if (totalBound > 0) "Wi-Fi: $totalBound ›" else "НАСТРОИТЬ ›"
    }

    private fun showNetSwitchToast(text: String, duration: Int = Toast.LENGTH_SHORT) {
        try { activeNetToast?.cancel() } catch (_: Exception) {}
        val t = Toast.makeText(this, text, duration)
        activeNetToast = t
        t.show()
    }

    private fun onActiveNetworkChanged(netId: ActiveNetworkIdentity, fromUserAction: Boolean) {
        currentNetworkIdentity = netId

        // Источник правды по сети и автопереключению профиля/БС — SmartDnsVpnService.
        // В MainActivity выполняем только синхронизацию UI с AppSettings / VpnStateBus / VlessStateBus.
        val diskSettings = AppSettings.load(this)
        val bgChangedProfile = diskSettings.activeProfileId != settings.activeProfileId
        val bgChangedVless = diskSettings.vlessEnabled != settings.vlessEnabled
        if (bgChangedProfile || bgChangedVless || diskSettings != settings) {
            settings = diskSettings
            profiles = AppSettings.loadProfiles(this)
            if (bgChangedProfile) {
                val targetProfileId = diskSettings.activeProfileId
                val aiSortSnap = aiSortMode
                val webSortSnap = webSortMode
                val dpiSortByPing = (dpiSortMode == StrategySortMode.BY_PING)
                uiScope.launch {
                    val reloaded = withContext(Dispatchers.IO) {
                        val ai = RouteRanker.sortResults(AppSettings.loadScanResults(this@MainActivity, StrategyScope.AI), aiSortSnap)
                        val web = RouteRanker.sortResults(AppSettings.loadScanResults(this@MainActivity, StrategyScope.WEB), webSortSnap)
                        val dpi = DpiCatalog.sortDpiResults(AppSettings.loadDpiScanResults(this@MainActivity), dpiSortByPing)
                        val bots = AppSettings.loadTelegramBots(this@MainActivity)
                        val socks = AppSettings.loadTelegramSocksPool(this@MainActivity)
                        val mtp = AppSettings.loadTelegramMtprotoPool(this@MainActivity)
                        ProfileCachesBundle(ai, web, dpi, bots, socks, mtp)
                    }
                    if (isFinishing || isDestroyed || settings.activeProfileId != targetProfileId) return@launch
                    aiResults = reloaded.aiResults
                    webResults = reloaded.webResults
                    dpiResults = reloaded.dpiResults
                    tgBots = reloaded.tgBots
                    tgSocksPool = reloaded.tgSocksPool
                    tgMtprotoPool = reloaded.tgMtprotoPool
                    renderProfileSpinner()
                    renderDnsScanTab(StrategyScope.AI, selectActive = true)
                    renderDnsScanTab(StrategyScope.WEB, selectActive = true)
                    renderDpiScanTab(selectActive = true)
                    renderTelegramTab()
                    updateServiceStatusTiles()
                }
            }
        }
        renderSettings()
        renderVlessTab(selectActive = true)
        renderRuntime(VpnStateBus.snapshot())
        renderVlessRuntime(VlessStateBus.snapshot)
        updateServiceStatusTiles()
        renderWifiStatusLine()
        updatePrivateDnsWarning()

        if (netId.kind == ActiveNetKind.WIFI || netId.kind == ActiveNetKind.ETHERNET) {
            maybeQuietWifiHourlyDownloadInUi()
        }

        val netKey = netId.networkKey()
        if (netKey.isEmpty()) return

        if (netId.kind == ActiveNetKind.WIFI && netId.wifiSsid.isNotBlank()) {
            val ssid = netId.wifiSsid
            val matched = AppSettings.findProfileForWifi(this, ssid)
            if (matched != null) {
                if (bgChangedProfile && matched.id == settings.activeProfileId) {
                    showNetSwitchToast("📶 Wi-Fi «$ssid» → профиль «${matched.name}»", Toast.LENGTH_SHORT)
                }
            } else if (!fullAutoSetupRunning && !aiScanRunning && !webScanRunning && !dpiScanRunning && !dpiVideoScanRunning &&
                !unknownWifiDialogShowing && AppSettings.isInitialAutoSetupDone(this)
            ) {
                // Показываем предложение о создании нового профиля СТРОГО ОДИН РАЗ для данной сети (сохраняется между перезапусками!)
                val key = ssid.lowercase(Locale.ROOT)
                if (!AppSettings.hasPromptedUnknownWifi(this, ssid) && promptedUnknownSsids.add(key)) {
                    showNewWifiProfileDialog(ssid)
                }
            }
        } else if (netId.kind == ActiveNetKind.MOBILE) {
            val mob = AppSettings.findMobileProfile(this)
            if (bgChangedProfile && mob != null && mob.id == settings.activeProfileId) {
                showNetSwitchToast("📱 Мобильная сеть → профиль «${mob.name}»", Toast.LENGTH_SHORT)
            }
        }
    }

    private fun showNewWifiProfileDialog(ssid: String) {
        if (isFinishing || isDestroyed || unknownWifiDialogShowing) return
        unknownWifiDialogShowing = true
        AppSettings.markUnknownWifiPrompted(this, ssid)
        val curName = profiles.firstOrNull { it.id == settings.activeProfileId }?.name ?: "текущий"
        showTvDialog(
            AlertDialog.Builder(this, R.style.TvDarkDialog)
                .setTitle("Новая сеть Wi-Fi: «$ssid»")
                .setMessage("Эта сеть Wi-Fi ещё не привязана ни к одному профилю.\n\nСоздать новый профиль для «$ssid» и автоматически проверить все стратегии (Нейросети, Интернет, DPIOff, Telegram)?")
                .setPositiveButton("Создать и подобрать") { _, _ ->
                    unknownWifiDialogShowing = false
                    AppSettings.clearManualOverride(this)
                    val created = AppSettings.addProfile(this, "📶 $ssid", initialWifiSsid = ssid)
                    switchToProfile(created.id, silentToast = true, isManual = false)
                    Toast.makeText(this, "Создан профиль «${created.name}» — запускаю подбор…", Toast.LENGTH_SHORT).show()
                    startFullAutoSetup(autoConnectAtEnd = true, bindCurrentWifi = true)
                }
                .setNeutralButton("Привязать к «$curName»") { _, _ ->
                    unknownWifiDialogShowing = false
                    AppSettings.bindWifiToProfile(this, settings.activeProfileId, ssid)
                    AppSettings.clearManualOverride(this)
                    renderProfileSpinner()
                    Toast.makeText(this, "✓ Wi-Fi «$ssid» привязан к «$curName»", Toast.LENGTH_LONG).show()
                }
                .setNegativeButton("Не создавать") { _, _ ->
                    unknownWifiDialogShowing = false
                }
                .setOnDismissListener { unknownWifiDialogShowing = false }
        )
    }

    private fun showWifiBindingDialog() {
        val curProfile = profiles.firstOrNull { it.id == settings.activeProfileId } ?: return
        val curSsid = currentNetworkIdentity.wifiSsid
        val items = mutableListOf<Pair<String, () -> Unit>>()

        if (curSsid.isNotBlank()) {
            val alreadyHere = curProfile.wifiSsids.any { it.equals(curSsid, ignoreCase = true) }
            if (alreadyHere) {
                items.add("✖ Отвязать «$curSsid» от «${curProfile.name}»" to {
                    AppSettings.unbindWifiFromProfile(this, curProfile.id, curSsid)
                    renderProfileSpinner()
                    Toast.makeText(this, "Wi-Fi «$curSsid» отвязан", Toast.LENGTH_SHORT).show()
                })
            } else {
                items.add("✓ Привязать текущий Wi-Fi «$curSsid» к «${curProfile.name}»" to {
                    AppSettings.bindWifiToProfile(this, curProfile.id, curSsid)
                    AppSettings.clearManualOverride(this)
                    renderProfileSpinner()
                    Toast.makeText(this, "✓ «$curSsid» → «${curProfile.name}»", Toast.LENGTH_LONG).show()
                })
                items.add("➕ Создать новый профиль для «$curSsid» и подобрать всё" to {
                    val created = AppSettings.addProfile(this, "📶 $curSsid", initialWifiSsid = curSsid)
                    switchToProfile(created.id, silentToast = true)
                    startFullAutoSetup(autoConnectAtEnd = true, bindCurrentWifi = true)
                })
            }
        } else if (!WifiProfileMonitor.hasLocationPermission(this)) {
            items.add("📍 Выдать доступ к геолокации (Android требует для имени Wi-Fi)" to {
                try {
                    awaitingExternalResult = true; wifiLocationPermLauncher.launch(
                        arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
                    )
                } catch (_: Exception) {
                }
            })
        }

        items.add("✎ Ввести имя Wi-Fi (SSID) вручную для «${curProfile.name}»" to {
            val input = EditText(this).apply {
                hint = "Точное имя Wi-Fi сети (например: Keenetic-Home)"
                setText(curSsid)
                setTextColor(Color.WHITE)
                setHintTextColor(Color.parseColor("#667B9C"))
                setSingleLine(true)
            }
            AlertDialog.Builder(this, R.style.TvDarkDialog)
                .setTitle("Привязать Wi-Fi к «${curProfile.name}»")
                .setView(input)
                .setPositiveButton("Привязать") { _, _ ->
                    val s = AppSettings.normalizeSsid(input.text.toString())
                    if (s.isNotEmpty()) {
                        AppSettings.bindWifiToProfile(this, curProfile.id, s)
                        AppSettings.clearManualOverride(this)
                        renderProfileSpinner()
                        Toast.makeText(this, "✓ Wi-Fi «$s» привязан к «${curProfile.name}»", Toast.LENGTH_LONG).show()
                    }
                }
                .setNegativeButton("Отмена", null)
                .showTv()
        })

        for (savedSsid in curProfile.wifiSsids) {
            if (!savedSsid.equals(curSsid, ignoreCase = true)) {
                items.add("🗑 Отвязать «$savedSsid»" to {
                    AppSettings.unbindWifiFromProfile(this, curProfile.id, savedSsid)
                    renderProfileSpinner()
                    Toast.makeText(this, "Отвязано: $savedSsid", Toast.LENGTH_SHORT).show()
                })
            }
        }

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Wi-Fi привязка · ${curProfile.name}")
            .setTvItems(items.map { it.first }.toTypedArray()) { which ->
                items.getOrNull(which)?.second?.invoke()
            }
            .setNegativeButton("Закрыть", null)
            .showTv()
    }

    // ==================== ПОЛНАЯ АВТОНАСТРОЙКА ВСЕХ ВКЛАДОК ====================

    private fun confirmAndStartFullAutoSetup(autoConnectAtEnd: Boolean, bindCurrentWifi: Boolean) {
        if (fullAutoSetupRunning || aiScanRunning || webScanRunning || dpiScanRunning || dpiVideoScanRunning || tgScanRunning) {
            Toast.makeText(this, "Подбор стратегий уже выполняется", Toast.LENGTH_SHORT).show()
            return
        }
        val curProfName = profiles.firstOrNull { it.id == settings.activeProfileId }?.name ?: "Текущий"
        val dpiCnt = DpiCatalog.loadAllStrategies(this, settings.dpiSni).size
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Перебрать все вкладки заново?")
            .setMessage(
                "Для профиля «$curProfName» будет запущен полный перебор ВСЕХ вкладок:\n" +
                    "• Нейросети (DNS)\n" +
                    "• Интернет (DNS)\n" +
                    "• Модуль DPIOff (все $dpiCnt стратегий)\n" +
                    "• Telegram (прокси)\n\n" +
                    "Текущие выбранные стратегии и списки этого профиля будут перезаписаны. Продолжить?"
            )
            .setPositiveButton("Запустить перебор") { _, _ ->
                startFullAutoSetup(autoConnectAtEnd = autoConnectAtEnd, bindCurrentWifi = bindCurrentWifi)
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun startFullAutoSetup(autoConnectAtEnd: Boolean, bindCurrentWifi: Boolean) {
        if (fullAutoSetupRunning || aiScanRunning || webScanRunning || dpiScanRunning || dpiVideoScanRunning || tgScanRunning) {
            Toast.makeText(this, "Подбор стратегий уже выполняется", Toast.LENGTH_SHORT).show()
            return
        }

        fullAutoSetupRunning = true
        updateScanWakeLockState()
        fullAutoSetupCancelFlag.set(false)
        aiCancelFlag.set(false)
        webCancelFlag.set(false)
        dpiCancelFlag.set(false)
        tgCancelFlag.set(false)

        if (bindCurrentWifi) {
            val netNow = WifiProfileMonitor.queryCurrentNetwork(this)
            currentNetworkIdentity = netNow
            if (netNow.kind == ActiveNetKind.WIFI && netNow.wifiSsid.isNotBlank()) {
                val existing = AppSettings.findProfileForWifi(this, netNow.wifiSsid)
                if (existing == null) {
                    AppSettings.bindWifiToProfile(this, settings.activeProfileId, netNow.wifiSsid)
                    renderProfileSpinner()
                }
            }
        }

        val curProfName = profiles.firstOrNull { it.id == settings.activeProfileId }?.name ?: "Профиль"
        cardAutoSetupBanner.visibility = View.VISIBLE
        tvAutoSetupTitle.text = "⚡ Автонастройка всех вкладок ($curProfName)"
        tvAutoSetupSub.text = "Шаг 1/4: Подбор DNS для нейросетей…"
        pbAutoSetup.progress = 2
        showNotice("⚡ Запущена автоматическая настройка всех стратегий (Нейросети → Интернет → DPIOff → Telegram)…", "#FBBF24")

        val cfgSnap = settings
        val botsSnap = tgBots

        uiScope.launch {
            try {
                // --- ШАГ 1/4: НЕЙРОСЕТИ (AI DNS) ---
                val aiReport = withContext(Dispatchers.IO) {
                    val r = createProtectedScanResolver()
                    RouteRanker.runExhaustiveStrategyScan(
                        scope = StrategyScope.AI,
                        resolver = r,
                        settings = cfgSnap,
                        cancelFlag = fullAutoSetupCancelFlag,
                        onProgress = { done, total, msg ->
                            runOnUiThread {
                                val pct = if (total > 0) (done * 25 / total).coerceIn(1, 25) else 5
                                pbAutoSetup.progress = pct
                                tvAutoSetupSub.text = "Шаг 1/4 (Нейросети): $msg"
                                pbAiScan.progress = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                                tvAiScanStatus.text = msg
                            }
                        }
                    )
                }
                aiResults = RouteRanker.sortResults(aiReport.results, aiSortMode)
                AppSettings.saveScanResults(this@MainActivity, StrategyScope.AI, aiResults)
                val bestAi = aiResults.firstOrNull { it.passedCount > 0 }
                if (bestAi != null) {
                    applyDnsStrategy(bestAi, notifyUser = false)
                }
                renderDnsScanTab(StrategyScope.AI, selectActive = true)
                updateServiceStatusTiles()

                // --- ШАГ 2/4: ВЕСЬ ИНТЕРНЕТ (WEB DNS) ---
                if (!fullAutoSetupCancelFlag.get()) {
                    tvAutoSetupSub.text = "Шаг 2/4: Подбор DNS для всего интернета…"
                    val webReport = withContext(Dispatchers.IO) {
                        val r = createProtectedScanResolver()
                        RouteRanker.runExhaustiveStrategyScan(
                            scope = StrategyScope.WEB,
                            resolver = r,
                            settings = cfgSnap,
                            cancelFlag = fullAutoSetupCancelFlag,
                            onProgress = { done, total, msg ->
                                runOnUiThread {
                                    val pct = 25 + if (total > 0) (done * 25 / total).coerceIn(0, 25) else 0
                                    pbAutoSetup.progress = pct
                                    tvAutoSetupSub.text = "Шаг 2/4 (Интернет): $msg"
                                    pbWebScan.progress = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                                    tvWebScanStatus.text = msg
                                }
                            }
                        )
                    }
                    webResults = RouteRanker.sortResults(webReport.results, webSortMode)
                    AppSettings.saveScanResults(this@MainActivity, StrategyScope.WEB, webResults)
                    val bestWeb = webResults.firstOrNull { it.passedCount > 0 }
                    if (bestWeb != null) {
                        // Применяем пины интернета, а базой оставляем лучшую AI-стратегию (если найдена), чтобы обе вкладки работали вместе
                        applyDnsStrategy(bestWeb, notifyUser = false)
                        if (bestAi != null) {
                            applyDnsStrategy(bestAi, notifyUser = false)
                        }
                    }
                    renderDnsScanTab(StrategyScope.WEB, selectActive = true)
                    updateServiceStatusTiles()
                }

                // --- ШАГ 3/4: BYEDPI (60 СТРАТЕГИЙ) ---
                if (!fullAutoSetupCancelFlag.get()) {
                    tvAutoSetupSub.text = "Шаг 3/4: Подбор лучшей стратегии DPIOff…"
                    val dpiReport = withContext(Dispatchers.IO) {
                        DpiStrategyTester.runAllStrategiesScan(
                            context = this@MainActivity,
                            packId = cfgSnap.dpiSitePackId,
                            sni = cfgSnap.dpiSni,
                            cancelFlag = fullAutoSetupCancelFlag,
                            onProgress = { done, total, msg, partial ->
                                runOnUiThread {
                                    val pct = 50 + if (total > 0) (done * 35 / total).coerceIn(0, 35) else 0
                                    pbAutoSetup.progress = pct
                                    tvAutoSetupSub.text = "Шаг 3/4 (DPIOff): $msg"
                                    pbDpiScan.progress = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                                    tvDpiScanStatus.text = msg
                                    if (partial.isNotEmpty() && (done % 5 == 0 || done == total)) {
                                        dpiResults = DpiCatalog.sortDpiResults(partial, dpiSortMode == StrategySortMode.BY_PING)
                                        renderDpiScanTab(selectActive = false)
                                        updateServiceStatusTiles()
                                    }
                                }
                            }
                        )
                    }
                    dpiResults = DpiCatalog.sortDpiResults(dpiReport.results, dpiSortMode == StrategySortMode.BY_PING)
                    AppSettings.saveDpiScanResults(this@MainActivity, dpiResults)
                    val bestDpi = dpiResults.firstOrNull { it.passedCount > 0 }
                    if (bestDpi != null) {
                        applyDpiStrategy(bestDpi, notifyUser = false)
                    }
                    renderDpiScanTab(selectActive = true)
                    updateServiceStatusTiles()
                }

                // --- ШАГ 4/4: TELEGRAM SOCKS5 ---
                if (!fullAutoSetupCancelFlag.get()) {
                    tvAutoSetupSub.text = "Шаг 4/4: Подбор быстрых SOCKS5-прокси для Telegram…"
                    val foundTg = withContext(Dispatchers.IO) {
                        TelegramProxyTester.scanSocks5FromBots(
                            bots = botsSnap,
                            cancelFlag = fullAutoSetupCancelFlag,
                            maxCandidates = 350,
                            targetWorkingCount = 15,
                            onProgress = { done, total, msg ->
                                runOnUiThread {
                                    val pct = 85 + if (total > 0) (done * 15 / total).coerceIn(0, 15) else 0
                                    pbAutoSetup.progress = pct
                                    tvAutoSetupSub.text = "Шаг 4/4 (Telegram): $msg"
                                    pbTgScan.progress = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                                    tvTgScanStatus.text = msg
                                }
                            }
                        )
                    }
                    if (foundTg.isNotEmpty()) {
                        tgSocksPool = foundTg
                        AppSettings.saveTelegramSocksPool(this@MainActivity, foundTg)
                        SmartDnsVpnService.notifyTelegramPoolUpdated(this@MainActivity)
                        tvTgScanStatus.text = "✓ Найдено ${foundTg.size} рабочих SOCKS5 (лучший: ${foundTg.first().pingMs} мс)"
                    }
                    renderTelegramTab()
                    updateServiceStatusTiles()
                }

                AppSettings.setInitialAutoSetupDone(this@MainActivity, true)
                pbAutoSetup.progress = 100
                val cancelled = fullAutoSetupCancelFlag.get()
                if (!cancelled) {
                    val msg = "✓ Автонастройка завершена: все вкладки настроены, запускаю подключение!"
                    showNotice(msg, "#34D399")
                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                    if (autoConnectAtEnd) {
                        if (VpnStateBus.isRunning()) {
                            SmartDnsVpnService.reloadConfig(this@MainActivity)
                        } else {
                            requestStartVpn()
                        }
                    }
                } else {
                    showNotice("Автонастройка остановлена пользователем (найденные стратегии сохранены).", "#FBBF24")
                }
            } catch (e: Exception) {
                AppSettings.logE("APP", "Ошибка полной автонастройки: ${e.message}")
                showNotice("✖ Ошибка автонастройки: ${e.message}", "#F87171")
            } finally {
                fullAutoSetupRunning = false
                updateScanWakeLockState()
                cardAutoSetupBanner.visibility = View.GONE
                renderSettings()
                updateServiceStatusTiles()
            }
        }
    }

    private fun setToggleLabel(tv: TextView, enabled: Boolean) {
        tv.text = if (enabled) "ВКЛ" else "ВЫКЛ"
        tv.setTextColor(Color.parseColor(if (enabled) "#34D399" else "#667B9C"))
    }

    private fun createProtectedScanResolver(): SmartDnsResolver {
        return SmartDnsResolver(
            protectSocket = { sock -> SmartDnsVpnService.protectSocketIfRunning(sock) },
            protectDatagram = { dg -> SmartDnsVpnService.protectDatagramIfRunning(dg) }
        ).apply {
            setUnderlyingNetworkProvider { WifiProfileMonitor.getActiveUnderlyingNetwork(this@MainActivity) }
        }
    }

    private fun scheduleTileProbeBurst(delayMs: Long, requireVlessRunning: Boolean = false) {
        pendingTileBurstRunnable?.let { speedHandler.removeCallbacks(it) }
        if (isMirageIsolatedActive()) return
        val task = Runnable {
            pendingTileBurstRunnable = null
            if (!isFinishing && !isDestroyed && isActivityVisible && activeTabIndex == 0 &&
                VpnStateBus.isRunning() && (!requireVlessRunning || VlessStateBus.snapshot.running)
            ) {
                probeAllTilesNow(silentToast = true)
            }
        }
        pendingTileBurstRunnable = task
        speedHandler.postDelayed(task, delayMs)
    }

    private fun applyPowerShimmer(isRunning: Boolean) {
        if (!::viewPowerShimmer.isInitialized) return
        if (!settings.catafoteAnimEnabled) {
            viewPowerShimmer.setAnimating(false)
            viewPowerShimmer.visibility = View.GONE
        } else {
            viewPowerShimmer.visibility = View.VISIBLE
            viewPowerShimmer.mode = if (isRunning) CatafoteWaveView.Mode.POWER_ON else CatafoteWaveView.Mode.POWER_OFF
            viewPowerShimmer.setAnimating(isActivityVisible && activeTabIndex == 0)
        }
        PorivNetBsTileService.requestTileRefresh(this)
    }

    private fun applyCatafoteAnimPreference() {
        val enabled = settings.catafoteAnimEnabled
        val allowAnim = enabled && isActivityVisible && activeTabIndex == 0
        if (::viewPowerShimmer.isInitialized) {
            if (enabled) {
                viewPowerShimmer.visibility = View.VISIBLE
                viewPowerShimmer.setAnimating(allowAnim)
            } else {
                viewPowerShimmer.setAnimating(false)
                viewPowerShimmer.visibility = View.GONE
            }
        }
        val isTv = packageManager.hasSystemFeature(android.content.pm.PackageManager.FEATURE_LEANBACK) ||
            resources.configuration.orientation == android.content.res.Configuration.ORIENTATION_LANDSCAPE
        if (::serviceTiles.isInitialized) {
            for (tv in serviceTiles.values) {
                if (!enabled || isTv) {
                    tv.redShimmer?.setAnimating(false)
                    tv.redShimmer?.visibility = View.GONE
                } else {
                    tv.redShimmer?.visibility = View.VISIBLE
                    tv.redShimmer?.setAnimating(allowAnim)
                }
            }
        }
    }

    private fun updatePrivateDnsWarning() {
        if (!::cardPrivateDnsWarning.isInitialized) return
        val mode = try {
            android.provider.Settings.Global.getString(contentResolver, "private_dns_mode").orEmpty().trim()
        } catch (_: Exception) { "" }
        val host = try {
            android.provider.Settings.Global.getString(contentResolver, "private_dns_specifier").orEmpty().trim()
        } catch (_: Exception) { "" }
        if (mode.equals("hostname", ignoreCase = true) && host.isNotEmpty()) {
            tvPrivateDnsWarnText.text = "⚠ Включён системный «Частный DNS» ($host) — может мешать локальному TUN"
            cardPrivateDnsWarning.visibility = View.VISIBLE
        } else {
            cardPrivateDnsWarning.visibility = View.GONE
        }
    }

    private fun renderRuntime(snap: VpnRuntimeSnapshot) {
        val engines = settings.activeEngineSummary()
        val wlShort = if (settings.useAppWhitelist) " · Белый список (${settings.whitelistedApps.size})" else ""
        if (snap.running) {
            if (!wasVpnRunningForTraffic) {
                wasVpnRunningForTraffic = true
                sessionBaseRx = TrafficStats.getTotalRxBytes()
                sessionBaseTx = TrafficStats.getTotalTxBytes()
            }
            if (!wasVpnRunningForUpdate) {
                wasVpnRunningForUpdate = true
                speedHandler.postDelayed({
                    if (!isFinishing && !isDestroyed) maybeAutoCheckGithubUpdate()
                }, 3000L)
                scheduleTileProbeBurst(if (settings.vlessEnabled) 2500L else 1200L)
            }
            if (pendingAutoMinimize) {
                pendingAutoMinimize = false
                btnPower.postDelayed({
                    if (!isFinishing && !isDestroyed && VpnStateBus.isRunning()) {
                        moveTaskToBack(true)
                    }
                }, 600L)
            }
            val mainOnUi = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.isMainPorivNetWanted(this)
            btnPower.setBackgroundResource(if (mainOnUi) R.drawable.bg_power_on else R.drawable.bg_power_off)
            applyPowerShimmer(isRunning = mainOnUi)
            tvPowerTitle.text = if (settings.vlessEnabled) "PORIVNET · БС" else "PORIVNET"
            tvHeaderStatus.text = "● Активен · ${snap.activeModeBanner}$wlShort"
            tvHeaderStatus.setTextColor(Color.parseColor("#34D399"))
        } else {
            wasVpnRunningForTraffic = false
            wasVpnRunningForUpdate = false
            btnPower.setBackgroundResource(R.drawable.bg_power_off)
            applyPowerShimmer(isRunning = false)
            tvPowerTitle.text = if (settings.vlessEnabled) "PORIVNET · БС" else "PORIVNET"
            if (snap.lastError.isNotBlank()) {
                tvHeaderStatus.text = "✖ ${snap.lastError}"
                tvHeaderStatus.setTextColor(Color.parseColor("#F87171"))
            } else {
                tvHeaderStatus.text = "Выключен · $engines"
                tvHeaderStatus.setTextColor(Color.parseColor("#93A7C6"))
            }
        }
        renderVkTurnPowerButton(snap.running)
        renderHomeVlessWidget(VlessStateBus.snapshot)

        if (snap.lastError.isNotBlank() && !snap.running) {
            showNotice("✖ ${snap.lastError}", "#F87171")
            if (snap.lastError != lastShownVpnError) {
                lastShownVpnError = snap.lastError
                Toast.makeText(this, "PorivNet: ${snap.lastError}", Toast.LENGTH_LONG).show()
            }
        } else if (snap.lastError.isNotBlank() && snap.running) {
            showNotice("⚠ ${snap.lastError}", "#FBBF24")
            if (snap.lastError != lastShownVpnError) {
                lastShownVpnError = snap.lastError
                Toast.makeText(this, "PorivNet: ${snap.lastError}", Toast.LENGTH_LONG).show()
            }
        } else if (snap.running) {
            lastShownVpnError = ""
        }
        updateTgYtAccessBadge()

        tvStatSmart.text = snap.smartDnsHits.toString()
        tvStatDirect.text = snap.directHits.toString()
        tvStatCache.text = snap.cacheHits.toString()
        tvStatErr.text = snap.errors.toString()
        tvDnsPing.text = if (snap.avgDnsMs > 0) "${snap.avgDnsMs} мс" else "— мс"
        tvQpm.text = "${snap.queriesPerMin} зап/мин"
        if (!settings.loggingEnabled) {
            tvDnsLogsHeader.text = "ПОСЛЕДНИЕ DNS-ЗАПРОСЫ (журнал выключен)"
            tvDnsLogs.text = "Выключено в штатном режиме."
        } else {
            tvDnsLogsHeader.text = "ПОСЛЕДНИЕ DNS-ЗАПРОСЫ (в журнале: ${snap.totalJournalCount})"
            if (snap.logs.isEmpty()) {
                tvDnsLogs.text = if (snap.running) "Активно. Откройте браузер или приложение — запросы появятся здесь." else "Ожидание включения…"
            } else {
                val sb = StringBuilder()
                for (item in snap.logs.take(12)) {
                    val mark = if (item.ok) "✓" else "✖"
                    sb.append("${item.ts} $mark ${item.host} [${item.qType}] → ${item.route} (${item.ip}, ${item.ms}мс)\n")
                }
                tvDnsLogs.text = sb.toString().trimEnd()
            }
        }
    }

    private fun updateTrafficTelemetry() {
        val now = System.currentTimeMillis()
        val rx = TrafficStats.getTotalRxBytes()
        val tx = TrafficStats.getTotalTxBytes()
        if (rx >= 0 && tx >= 0 && lastSampleRx >= 0 && lastSampleTx >= 0 && now > lastSampleTimeMs) {
            val dtSec = maxOf(0.2, (now - lastSampleTimeMs) / 1000.0)
            val rxBps = maxOf(0L, rx - lastSampleRx) / dtSec
            val txBps = maxOf(0L, tx - lastSampleTx) / dtSec
            tvSpeedDown.text = formatRate(rxBps)
            tvSpeedUp.text = formatRate(txBps)
            speedSparkline.pushSample((rxBps / 1024.0).toFloat(), (txBps / 1024.0).toFloat())

            if (wasVpnRunningForTraffic && sessionBaseRx >= 0 && sessionBaseTx >= 0) {
                val sessRx = maxOf(0L, rx - sessionBaseRx)
                val sessTx = maxOf(0L, tx - sessionBaseTx)
                tvSessionBytes.text = "Трафик: ↓ ${formatBytes(sessRx)} · ↑ ${formatBytes(sessTx)}"
            }
        }
        lastSampleRx = rx
        lastSampleTx = tx
        lastSampleTimeMs = now

        val snap = VpnStateBus.snapshot()
        if (snap.running && snap.sessionStartedAtMs > 0L) {
            val sec = maxOf(0L, (now - snap.sessionStartedAtMs) / 1000L)
            val h = sec / 3600L
            val m = (sec % 3600L) / 60L
            val s = sec % 60L
            tvSessionUptime.text = String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
        } else {
            tvSessionUptime.text = "00:00:00"
        }
    }

    private fun formatRate(bytesPerSec: Double): String {
        return when {
            bytesPerSec >= 1024.0 * 1024.0 -> String.format(Locale.US, "%.2f МБ/с", bytesPerSec / (1024.0 * 1024.0))
            bytesPerSec >= 1024.0 -> String.format(Locale.US, "%.1f КБ/с", bytesPerSec / 1024.0)
            else -> String.format(Locale.US, "%.0f Б/с", bytesPerSec)
        }
    }

    private fun formatBytes(bytes: Long): String {
        return when {
            bytes >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f ГБ", bytes / (1024.0 * 1024.0 * 1024.0))
            bytes >= 1024L * 1024L -> String.format(Locale.US, "%.1f МБ", bytes / (1024.0 * 1024.0))
            bytes >= 1024L -> String.format(Locale.US, "%.0f КБ", bytes / 1024.0)
            else -> "$bytes Б"
        }
    }

    // ==================== АВТОПОДБОР DNS (НЕЙРОСЕТИ / ВЕСЬ ИНТЕРНЕТ) ====================
    private fun toggleDnsScan(scope: StrategyScope) {
        val isAi = scope == StrategyScope.AI
        val isRunning = if (isAi) aiScanRunning else webScanRunning
        if (isRunning) {
            (if (isAi) aiCancelFlag else webCancelFlag).set(true)
            (if (isAi) tvAiScanStatus else tvWebScanStatus).text = "Останавливаю подбор…"
            return
        }

        if (isAi) {
            aiScanRunning = true
            updateScanWakeLockState()
            aiCancelFlag.set(false)
            btnAiStartScan.text = "■ Остановить"
            pbAiScan.progress = 0
            tvAiScanStatus.text = "Запуск полного перебора всех DNS (Нейросети)…"
        } else {
            webScanRunning = true
            updateScanWakeLockState()
            webCancelFlag.set(false)
            btnWebStartScan.text = "■ Остановить"
            pbWebScan.progress = 0
            tvWebScanStatus.text = "Запуск полного перебора всех DNS (Весь интернет)…"
        }

        val cfgSnap = settings
        val cancelFlag = if (isAi) aiCancelFlag else webCancelFlag

        uiScope.launch {
            val report = withContext(Dispatchers.IO) {
                val r = createProtectedScanResolver()
                RouteRanker.runExhaustiveStrategyScan(
                    scope = scope,
                    resolver = r,
                    settings = cfgSnap,
                    cancelFlag = cancelFlag,
                    onProgress = { done, total, msg ->
                        runOnUiThread {
                            val pct = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                            if (isAi) {
                                pbAiScan.progress = pct
                                tvAiScanStatus.text = msg
                            } else {
                                pbWebScan.progress = pct
                                tvWebScanStatus.text = msg
                            }
                        }
                    }
                )
            }

            if (isAi) {
                aiScanRunning = false
                updateScanWakeLockState()
                btnAiStartScan.text = "▶ Подобрать все DNS"
                pbAiScan.progress = 100
                aiResults = RouteRanker.sortResults(report.results, aiSortMode)
                AppSettings.saveScanResults(this@MainActivity, StrategyScope.AI, aiResults)
            } else {
                webScanRunning = false
                updateScanWakeLockState()
                btnWebStartScan.text = "▶ Подобрать для интернета"
                pbWebScan.progress = 100
                webResults = RouteRanker.sortResults(report.results, webSortMode)
                AppSettings.saveScanResults(this@MainActivity, StrategyScope.WEB, webResults)
            }

            val list = if (isAi) aiResults else webResults
            val workingCnt = list.count { it.passedCount > 0 }
            val sec = String.format(Locale.US, "%.1f", report.elapsedMs / 1000.0)
            val statusTxt = "✓ Готово за ${sec}с · проверено ${report.totalStrategiesTested} стратегий (${report.uniqueIpsProbed} IP) · рабочих: $workingCnt"
            if (isAi) tvAiScanStatus.text = statusTxt else tvWebScanStatus.text = statusTxt

            // Автоматически применяем лучшую рабочую стратегию #1
            val best = list.firstOrNull { it.passedCount > 0 }
            if (best != null) {
                applyDnsStrategy(best, notifyUser = false)
                Toast.makeText(this@MainActivity, "Применена лучшая DNS-стратегия: ${best.strategy.name}", Toast.LENGTH_SHORT).show()
            }
            renderDnsScanTab(scope, selectActive = true)
        }
    }

    private fun renderDnsScanTab(scope: StrategyScope, selectActive: Boolean) {
        val isAi = scope == StrategyScope.AI
        val list = if (isAi) aiResults else webResults
        val sortMode = if (isAi) aiSortMode else webSortMode
        val spinner = if (isAi) spinnerAiStrategies else spinnerWebStrategies
        val btnPing = if (isAi) btnAiSortPing else btnWebSortPing
        val btnCov = if (isAi) btnAiSortCoverage else btnWebSortCoverage
        val tvSummary = if (isAi) tvAiSelectedSummary else tvWebSelectedSummary
        val tvDetail = if (isAi) tvAiTargetsDetail else tvWebTargetsDetail

        btnPing.setBackgroundResource(if (sortMode == StrategySortMode.BY_PING) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnCov.setBackgroundResource(if (sortMode == StrategySortMode.BY_COVERAGE) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)

        if (isAi) {
            val botDomCnt = AppSettings.importedAiDomainsCached.size
            val botDnsCnt = AppSettings.importedDnsStrategiesCached.size
            btnAiImportBots.text = if (botDomCnt > 0 || botDnsCnt > 0) {
                "🤖 Боты: +$botDomCnt дом. · +$botDnsCnt DNS (обновить)"
            } else {
                "🤖 Боты: загрузить домены и стратегии (GitHub)"
            }
        }

        if (list.isEmpty()) {
            val emptyAdapter = ArrayAdapter(this, R.layout.item_spinner_dark, listOf("— Запустите автоподбор выше —")).apply {
                setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
            }
            if (isAi) suppressAiSpinner = true else suppressWebSpinner = true
            spinner.adapter = emptyAdapter
            if (isAi) suppressAiSpinner = false else suppressWebSpinner = false
            tvSummary.text = "Список стратегий пока пуст."
            tvDetail.text = "Нажмите кнопку подбора, чтобы проверить все DNS-серверы и релеи."
            return
        }

        val labels = list.mapIndexed { idx, ev -> "${idx + 1}. ${ev.shortSpinnerLabel()}" }
        val adapter = ArrayAdapter(this, R.layout.item_spinner_dark, labels).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
        }
        val selIdx = if (selectActive && settings.activeStrategyId.isNotBlank()) {
            list.indexOfFirst { it.strategy.id == settings.activeStrategyId }.let { if (it >= 0) it else 0 }
        } else 0

        if (isAi) suppressAiSpinner = true else suppressWebSpinner = true
        spinner.adapter = adapter
        spinner.setSelection(selIdx, false)
        spinner.post {
            if (isAi) suppressAiSpinner = false else suppressWebSpinner = false
        }

        renderDnsStrategyDetail(list[selIdx], tvSummary, tvDetail)
    }

    private fun applyDnsStrategy(ev: StrategyEvalResult, notifyUser: Boolean) {
        val s = ev.strategy
        val prevPins = LinkedHashMap<String, RankedHost>(AppSettings.loadRankedRoutes(this))
        // Удаляем устаревшие пины по доменам, которые не прошли текущий скан
        val passedHosts = ev.rankedHosts.map { it.host.lowercase() }.toSet()
        for (tr in ev.targetResults) {
            if (!tr.ok && !passedHosts.contains(tr.host.lowercase())) {
                prevPins.remove(tr.host.lowercase())
            }
        }
        for (rh in ev.rankedHosts) {
            prevPins[rh.host] = rh
        }
        AppSettings.saveRankedRoutes(this, prevPins.values.toList())

        val nextCfg = settings.copy(
            dnsEnabled = true,
            activeStrategyId = s.id,
            activeStrategyName = s.name,
            activeStrategyTransport = s.transport.code,
            activeStrategyEndpoint = s.endpoint,
            activeStrategyHost = s.host,
            activeStrategyBootstrap = s.bootstrapIps,
            activeStrategyPingMs = if (ev.avgPingMs < 9000) ev.avgPingMs else 0
        )
        updateSettings(nextCfg, reloadVpn = true)

        val isAi = ev.scope == StrategyScope.AI
        renderDnsStrategyDetail(
            ev,
            if (isAi) tvAiSelectedSummary else tvWebSelectedSummary,
            if (isAi) tvAiTargetsDetail else tvWebTargetsDetail
        )
        clearLiveTileProbes()
        AppSettings.logI("APP", "Применена DNS-стратегия: ${s.name} [${s.transport.label} -> ${s.endpoint}] (${ev.passedCount}/${ev.totalCount}, ${ev.avgPingMs}мс)")
        if (notifyUser) {
            Toast.makeText(this, "✓ Применена: ${s.name}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun renderDnsStrategyDetail(ev: StrategyEvalResult, tvSummary: TextView, tvDetail: TextView) {
        val pingStr = if (ev.passedCount > 0 && ev.avgPingMs < 9000) "${ev.avgPingMs} мс (мин. ${ev.bestPingMs} мс)" else "нет ответа"
        val appliedTag = if (settings.activeStrategyId == ev.strategy.id) " [АКТИВНА ✓]" else ""
        tvSummary.text = "${ev.strategy.name}$appliedTag\n${ev.strategy.transport.label}: ${ev.strategy.endpoint} · Прошло: ${ev.passedCount}/${ev.totalCount} · Пинг: $pingStr"
        tvSummary.setTextColor(Color.parseColor(if (ev.passedCount > 0) "#34D399" else "#F87171"))

        val sb = StringBuilder()
        for (tr in ev.targetResults) {
            val mark = if (tr.ok) "✓" else "✖"
            val subTag = if (tr.substituted) "SDNS" else "DIR "
            val ms = if (tr.ok) "${tr.tlsMs}мс" else (tr.stage?.label ?: "сбой")
            sb.append("$mark ${tr.label} (${tr.host})\n")
            sb.append("   [$subTag] ${tr.ip.ifEmpty { "—" }} · $ms · ${tr.detail}\n")
        }
        tvDetail.text = sb.toString().trimEnd()
    }

    // ==================== АВТОПОДБОР BYEDPI (60 СТРАТЕГИЙ) ====================
    private fun toggleDpiScan() {
        if (dpiVideoScanRunning) {
            Toast.makeText(this, "Сначала остановите проверку видео YouTube", Toast.LENGTH_SHORT).show()
            return
        }
        if (dpiScanRunning) {
            dpiCancelFlag.set(true)
            tvDpiScanStatus.text = "Останавливаю подбор DPIOff…"
            return
        }
        val totalCnt = DpiCatalog.loadAllStrategies(this, settings.dpiSni).size
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Перебрать все стратегии DPIOff заново?")
            .setMessage("Будут заново проверены все $totalCnt стратегий DPIOff. Текущие результаты и порядок в списке обновятся.\n\nЗапустить полный перебор?")
            .setPositiveButton("Запустить перебор") { _, _ ->
                startDpiScanConfirmed(totalCnt)
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun startDpiScanConfirmed(totalCnt: Int) {
        if (dpiScanRunning || dpiVideoScanRunning) return
        dpiScanRunning = true
        updateScanWakeLockState()
        dpiCancelFlag.set(false)
        btnDpiStartScan.text = "■ Остановить"
        pbDpiScan.progress = 0
        tvDpiScanStatus.text = "Запуск теста всех $totalCnt стратегий DPIOff…"

        val packId = settings.dpiSitePackId
        val sni = settings.dpiSni

        uiScope.launch {
            val report = withContext(Dispatchers.IO) {
                DpiStrategyTester.runAllStrategiesScan(
                    context = this@MainActivity,
                    packId = packId,
                    sni = sni,
                    cancelFlag = dpiCancelFlag,
                    onProgress = { done, total, msg, partial ->
                        runOnUiThread {
                            pbDpiScan.progress = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                            tvDpiScanStatus.text = msg
                            if (partial.isNotEmpty() && (done % 4 == 0 || done == total)) {
                                dpiResults = DpiCatalog.sortDpiResults(partial, dpiSortMode == StrategySortMode.BY_PING)
                                renderDpiScanTab(selectActive = false)
                            }
                        }
                    }
                )
            }

            dpiScanRunning = false
            updateScanWakeLockState()
            btnDpiStartScan.text = "▶ Подбор DPIOff (${DpiCatalog.loadAllStrategies(this@MainActivity, settings.dpiSni).size} стратегий)"
            pbDpiScan.progress = 100
            dpiResults = DpiCatalog.sortDpiResults(report.results, dpiSortMode == StrategySortMode.BY_PING)
            AppSettings.saveDpiScanResults(this@MainActivity, dpiResults)

            val workingCnt = dpiResults.count { it.passedCount > 0 }
            val sec = String.format(Locale.US, "%.1f", report.elapsedMs / 1000.0)
            tvDpiScanStatus.text = "✓ Готово за ${sec}с · проверено ${dpiResults.size} стратегий DPIOff · рабочих: $workingCnt"

            val best = dpiResults.firstOrNull { it.passedCount > 0 }
            if (best != null) {
                applyDpiStrategy(best, notifyUser = false)
                Toast.makeText(this@MainActivity, "Применена лучшая стратегия DPIOff (${best.passedCount}/${best.totalCount}, ${best.avgPingMs} мс)", Toast.LENGTH_SHORT).show()
            }
            renderDpiScanTab(selectActive = true)
        }
    }

    private fun toggleTestSelectedDpiStrategy() {
        if (dpiScanRunning || fullAutoSetupRunning) {
            Toast.makeText(this, "Дождитесь завершения текущего подбора DPIOff", Toast.LENGTH_SHORT).show()
            return
        }
        if (dpiVideoScanRunning) {
            dpiVideoCancelFlag.set(true)
            tvDpiScanStatus.text = "Останавливаю проверку выбранной стратегии…"
            return
        }
        if (dpiResults.isEmpty()) {
            renderDpiScanTab(selectActive = true)
        }

        val selPos = spinnerDpiStrategies.selectedItemPosition.coerceIn(0, (dpiResults.size - 1).coerceAtLeast(0))
        val targetEv = dpiResults.getOrNull(selPos)
        val cmdToTest = targetEv?.command?.ifBlank { settings.dpiCommand } ?: settings.dpiCommand
        val presetIdx = targetEv?.index ?: (selPos + 1)
        val rankNum = selPos + 1
        val packId = settings.dpiSitePackId
        val sni = settings.dpiSni

        dpiVideoScanRunning = true
        updateScanWakeLockState()
        dpiVideoCancelFlag.set(false)
        btnDpiTestSelected.text = "■ Стоп"
        btnDpiTestSelected.setTextColor(Color.parseColor("#F87171"))
        pbDpiScan.progress = 15
        tvDpiScanStatus.text = "▶ Проверяю выбранную стратегию №$rankNum (сайты + видео YouTube)…"

        uiScope.launch {
            val tested = withContext(Dispatchers.IO) {
                YoutubeVideoProber.testSingleDpiStrategyFull(
                    context = this@MainActivity,
                    command = cmdToTest,
                    packId = packId,
                    sni = sni,
                    presetIndex = presetIdx,
                    cancelFlag = dpiVideoCancelFlag,
                    onStatus = { st ->
                        runOnUiThread {
                            pbDpiScan.progress = if (st.contains("видео")) 70 else 40
                            tvDpiScanStatus.text = "№$rankNum · $st"
                        }
                    }
                )
            }

            dpiVideoScanRunning = false
            updateScanWakeLockState()
            btnDpiTestSelected.text = "▶ Проверить стратегию"
            btnDpiTestSelected.setTextColor(Color.parseColor("#38BDF8"))
            pbDpiScan.progress = 100

            if (!dpiVideoCancelFlag.get()) {
                val updated = dpiResults.toMutableList()
                val matchIdx = updated.indexOfFirst { it.command == cmdToTest }
                if (matchIdx >= 0) {
                    updated[matchIdx] = tested
                } else {
                    updated.add(0, tested)
                }
                dpiResults = updated
                AppSettings.saveDpiScanResults(this@MainActivity, dpiResults)

                val vidTxt = when (tested.ytVideoStatus) {
                    1 -> "🎬 Видео OK (${tested.ytVideoSpeedKbps} КБ/с)"
                    -1 -> "✖ Видео: ${tested.ytVideoDetail}"
                    else -> ""
                }
                val pingTxt = if (tested.avgPingMs in 1..8999) "${tested.avgPingMs} мс" else "—"
                val msg = "✓ №$rankNum: сайты ${tested.passedCount}/${tested.totalCount} ($pingTxt) · $vidTxt"
                tvDpiScanStatus.text = msg
                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()

                if (settings.dpiCommand == cmdToTest) {
                    updateSettings(
                        settings.copy(dpiActivePingMs = if (tested.avgPingMs < 9000) tested.avgPingMs else 0),
                        reloadVpn = false
                    )
                }
                renderDpiScanTab(selectActive = true)
                val newSel = dpiResults.indexOfFirst { it.command == cmdToTest }.coerceAtLeast(0)
                renderDpiDetail(tested, rankNumber = newSel + 1)
                updateServiceStatusTiles()
            } else {
                tvDpiScanStatus.text = "Проверка выбранной стратегии остановлена."
            }
        }
    }

    private fun toggleDpiYoutubeVideoCheck() {
        if (dpiScanRunning || fullAutoSetupRunning) {
            Toast.makeText(this, "Дождитесь завершения текущего подбора DPIOff", Toast.LENGTH_SHORT).show()
            return
        }
        if (dpiVideoScanRunning) {
            dpiVideoCancelFlag.set(true)
            tvDpiScanStatus.text = "Останавливаю проверку загрузки видео YouTube…"
            return
        }
        if (dpiResults.isEmpty()) {
            renderDpiScanTab(selectActive = true)
        }
        val hasScan = dpiResults.any { it.totalCount > 0 }
        val toCheckCnt = dpiResults.count { !hasScan || it.passedCount > 0 }.coerceAtMost(25)
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Перебрать видео YouTube по списку?")
            .setMessage("Будет проверена реальная загрузка видео YouTube для $toCheckCnt стратегий по порядку. Это займёт 1–2 минуты.\n\nЗапустить проверку?")
            .setPositiveButton("Запустить") { _, _ ->
                startDpiYoutubeVideoCheckConfirmed()
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun startDpiYoutubeVideoCheckConfirmed() {
        if (dpiVideoScanRunning || dpiScanRunning || fullAutoSetupRunning) return
        dpiVideoScanRunning = true
        updateScanWakeLockState()
        dpiVideoCancelFlag.set(false)
        btnDpiCheckYtVideo.text = "■ Остановить проверку видео"
        btnDpiCheckYtVideo.setTextColor(Color.parseColor("#F87171"))
        pbDpiScan.progress = 0
        tvDpiScanStatus.text = "🎬 Запуск проверки реальной загрузки видео YouTube по отсортированным стратегиям…"

        val snapshotList = dpiResults.toList()
        val sni = settings.dpiSni

        uiScope.launch {
            val updated = withContext(Dispatchers.IO) {
                YoutubeVideoProber.verifySortedStrategiesForYoutubeVideo(
                    context = this@MainActivity,
                    sortedStrategies = snapshotList,
                    sni = sni,
                    cancelFlag = dpiVideoCancelFlag,
                    maxToCheck = 25,
                    onStrategyChecked = { done, total, curList, statusLine ->
                        runOnUiThread {
                            pbDpiScan.progress = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                            tvDpiScanStatus.text = statusLine
                            dpiResults = curList
                            renderDpiScanTab(selectActive = true)
                        }
                    }
                )
            }

            dpiVideoScanRunning = false
            updateScanWakeLockState()
            btnDpiCheckYtVideo.text = "🎬 Видео YouTube (список)"
            btnDpiCheckYtVideo.setTextColor(Color.parseColor("#34D399"))
            pbDpiScan.progress = 100

            dpiResults = DpiCatalog.sortDpiResults(updated, byPing = (dpiSortMode == StrategySortMode.BY_PING))
            AppSettings.saveDpiScanResults(this@MainActivity, dpiResults)

            val okList = dpiResults.filter { it.ytVideoStatus == 1 }
            val checkedCnt = dpiResults.count { it.ytVideoStatus != 0 }
            val bestVideo = okList.firstOrNull()
            if (bestVideo != null) {
                applyDpiStrategy(bestVideo, notifyUser = false)
                val spdTxt = if (bestVideo.ytVideoSpeedKbps > 0) "${bestVideo.ytVideoSpeedKbps} КБ/с" else "OK"
                val msg = "✓ Видео YouTube грузится на ${okList.size} из $checkedCnt · применена №1 (🎬 $spdTxt)"
                tvDpiScanStatus.text = msg
                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            } else {
                val msg = "✖ Ни одна из $checkedCnt проверенных стратегий не загрузила видеопоток YouTube"
                tvDpiScanStatus.text = msg
                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            }
            renderDpiScanTab(selectActive = true)
        }
    }


    // ==================== ЗАГРУЗКА ДОМЕНОВ И СТРАТЕГИЙ ИЗ БОТОВ (GITHUB) ====================

    private fun showAiBotImportMenu() {
        if (aiScanRunning || webScanRunning || dpiScanRunning || fullAutoSetupRunning) {
            Toast.makeText(this, "Сначала остановите текущий подбор стратегий", Toast.LENGTH_SHORT).show()
            return
        }
        val domCnt = AppSettings.loadImportedAiDomains(this).size
        val dnsCnt = AppSettings.loadImportedDnsStrategies(this).size
        val hasImported = domCnt > 0 || dnsCnt > 0

        val items = mutableListOf<Pair<String, () -> Unit>>(
            "⚡ Загрузить ВСЁ сразу (Домены Gemini/ИИ + SmartDNS + DPIOff)" to {
                downloadAllFromOnlineBots()
            },
            "🌐 Только домены Gemini / Antigravity / ИИ (v2fly + itdoginfo + GeoHide)" to {
                downloadAiDomainsFromBots(customUrl = null)
            },
            "🛰 Только новые SmartDNS / DoH стратегии (GitHub боты)" to {
                downloadSmartDnsFromBots(customUrl = null)
            },
            "🔎 Найти новые DNS-списки на GitHub (автопоиск)" to {
                discoverSmartDnsFromGithub()
            },
            "🛡 Только новые стратегии DPIOff (GitHub боты)" to {
                showImportDpiStrategiesMenu()
            },
            "🔗 Загрузить домены или DNS по своей ссылке URL…" to {
                showCustomBotUrlDialog()
            }
        )
        if (hasImported) {
            items.add("📋 Показать загруженные базы (+$domCnt дом. · +$dnsCnt DNS)" to {
                showImportedBotBasesInfo()
            })
            items.add("♻ Сбросить загруженные из ботов домены и DNS" to {
                AppSettings.clearImportedAiDomains(this)
                AppSettings.clearImportedDnsStrategies(this)
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.clearCache(this)
                    SmartDnsVpnService.reloadConfig(this)
                }
                renderDnsScanTab(StrategyScope.AI, selectActive = true)
                renderSettings()
                tvAiScanStatus.text = "Загруженные из ботов базы сброшены (работают встроенные)."
                Toast.makeText(this, "Загруженные базы ботов сброшены", Toast.LENGTH_SHORT).show()
            })
        }

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🤖 Боты: актуальные домены и стратегии")
            .setTvItems(items.map { it.first }.toTypedArray()) { which ->
                items.getOrNull(which)?.second?.invoke()
            }
            .setNegativeButton("Закрыть", null)
            .showTv()
    }

    private fun showCustomBotUrlDialog() {
        val input = EditText(this).apply {
            hint = "https://raw.githubusercontent.com/.../google_ai.lst"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#94A3B8"))
            setPadding(36, 28, 36, 28)
            setSingleLine(true)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Своя ссылка на домены или DoH (GitHub / raw)")
            .setMessage("Вставьте ссылку на список доменов (.lst / .txt / v2fly) или файл со SmartDNS DoH URL:")
            .setView(input)
            .setPositiveButton("Как домены ИИ") { _, _ ->
                val u = input.text.toString().trim()
                if (u.startsWith("http://") || u.startsWith("https://")) {
                    downloadAiDomainsFromBots(customUrl = u)
                } else {
                    Toast.makeText(this, "Укажите корректную http(s):// ссылку", Toast.LENGTH_SHORT).show()
                }
            }
            .setNeutralButton("Как SmartDNS/DoH") { _, _ ->
                val u = input.text.toString().trim()
                if (u.startsWith("http://") || u.startsWith("https://")) {
                    downloadSmartDnsFromBots(customUrl = u)
                } else {
                    Toast.makeText(this, "Укажите корректную http(s):// ссылку", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun showImportedBotBasesInfo() {
        val doms = AppSettings.loadImportedAiDomains(this).sorted()
        val domSrc = AppSettings.getImportedAiDomainsSource(this).ifBlank { "не загружались" }
        val strats = AppSettings.loadImportedDnsStrategies(this)
        val dnsSrc = AppSettings.getImportedDnsStrategiesSource(this).ifBlank { "не загружались" }

        val sb = StringBuilder()
        sb.appendLine("🌐 Домены ИИ из ботов (${doms.size}): $domSrc")
        if (doms.isNotEmpty()) {
            sb.appendLine(doms.take(18).joinToString(", "))
            if (doms.size > 18) sb.appendLine("… и ещё ${doms.size - 18}")
        }
        sb.appendLine()
        sb.appendLine("🛰 SmartDNS-стратегии из ботов (${strats.size}): $dnsSrc")
        for (st in strats.take(12)) {
            sb.appendLine("• ${st.name}: ${st.endpoint}")
        }
        if (strats.size > 12) sb.appendLine("… и ещё ${strats.size - 12}")

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Загруженные из ботов базы")
            .setMessage(sb.toString().trim())
            .setPositiveButton("ОК", null)
            .showTv()
    }

    private fun downloadAiDomainsFromBots(customUrl: String?) {
        btnAiImportBots.isEnabled = false
        pbAiScan.progress = 35
        tvAiScanStatus.text = "🤖 Загрузка актуальных доменов Gemini / ИИ из ботов…"

        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                OnlineBotUpdater.downloadAiDomains(customUrl = customUrl)
            }
            btnAiImportBots.isEnabled = true
            pbAiScan.progress = 100

            if (!res.ok || res.domains.isEmpty()) {
                val err = res.error.ifBlank { "Не удалось скачать домены" }
                tvAiScanStatus.text = "✖ $err"
                Toast.makeText(this@MainActivity, err, Toast.LENGTH_LONG).show()
                return@launch
            }

            AppSettings.saveImportedAiDomains(this@MainActivity, res.domains, res.sourceLabel, mergeWithExisting = true)
            if (VpnStateBus.isRunning()) {
                SmartDnsVpnService.clearCache(this@MainActivity)
                SmartDnsVpnService.reloadConfig(this@MainActivity)
            }
            renderDnsScanTab(StrategyScope.AI, selectActive = true)
            renderSettings()
            val totalNow = AppSettings.importedAiDomainsCached.size
            val msg = "✓ Домены ИИ обновлены (+${res.domains.size}, всего из ботов: $totalNow) · кэш DNS сброшен"
            tvAiScanStatus.text = msg
            Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
        }
    }

    private fun downloadSmartDnsFromBots(customUrl: String?) {
        btnAiImportBots.isEnabled = false
        pbAiScan.progress = 35
        tvAiScanStatus.text = "🤖 Поиск новых SmartDNS / DoH стратегий в GitHub-ботах…"

        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                OnlineBotUpdater.downloadSmartDnsStrategies(customUrl = customUrl)
            }
            btnAiImportBots.isEnabled = true
            pbAiScan.progress = 100

            if (!res.ok || res.strategies.isEmpty()) {
                val err = res.error.ifBlank { "Новых SmartDNS-стратегий не найдено" }
                tvAiScanStatus.text = "✖ $err"
                Toast.makeText(this@MainActivity, err, Toast.LENGTH_LONG).show()
                return@launch
            }

            AppSettings.saveImportedDnsStrategies(this@MainActivity, res.strategies, res.sourceLabel, mergeWithExisting = true)
            if (VpnStateBus.isRunning()) {
                SmartDnsVpnService.reloadConfig(this@MainActivity)
            }
            renderDnsScanTab(StrategyScope.AI, selectActive = true)
            val totalStrats = DnsCatalog.buildAllStrategies(settings).size
            val msg = "✓ Загружено +${res.strategies.size} SmartDNS/DoH (всего в каталоге: $totalStrats). Запустить подбор?"
            tvAiScanStatus.text = "✓ Загружено +${res.strategies.size} новых SmartDNS стратегий · ${res.sourceLabel}"

            AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                .setTitle("Новые SmartDNS загружены")
                .setMessage(msg)
                .setPositiveButton("▶ Запустить подбор AI DNS") { _, _ ->
                    toggleDnsScan(StrategyScope.AI)
                }
                .setNegativeButton("Позже", null)
                .showTv()
        }
    }

    private fun discoverSmartDnsFromGithub() {
        btnAiImportBots.isEnabled = false
        pbAiScan.progress = 30
        tvAiScanStatus.text = "🔎 Автопоиск новых репозиториев SmartDNS / DoH на GitHub…"

        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                OnlineBotUpdater.discoverNewDnsBotSources()
            }
            btnAiImportBots.isEnabled = true
            pbAiScan.progress = 100

            if (!res.ok || res.strategies.isEmpty()) {
                val err = res.error.ifBlank { "Новых DNS-списков на GitHub не найдено" }
                tvAiScanStatus.text = "✖ $err"
                Toast.makeText(this@MainActivity, err, Toast.LENGTH_LONG).show()
                return@launch
            }

            AppSettings.saveImportedDnsStrategies(this@MainActivity, res.strategies, res.sourceLabel, mergeWithExisting = true)
            if (VpnStateBus.isRunning()) {
                SmartDnsVpnService.reloadConfig(this@MainActivity)
            }
            renderDnsScanTab(StrategyScope.AI, selectActive = true)
            val totalStrats = DnsCatalog.buildAllStrategies(settings).size
            tvAiScanStatus.text = "✓ ${res.sourceLabel} (всего в каталоге: $totalStrats)"

            AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                .setTitle("Новые DNS-списки найдены")
                .setMessage("Найдено и добавлено +${res.strategies.size} серверов (${res.sourceLabel}).\nВсего в каталоге: $totalStrats.\n\nЗапустить подбор AI DNS?")
                .setPositiveButton("▶ Запустить подбор AI DNS") { _, _ ->
                    toggleDnsScan(StrategyScope.AI)
                }
                .setNegativeButton("Позже", null)
                .showTv()
        }
    }

    private fun downloadAllFromOnlineBots() {
        btnAiImportBots.isEnabled = false
        pbAiScan.progress = 20
        tvAiScanStatus.text = "⚡ Загрузка из ботов: домены Gemini/ИИ → SmartDNS → DPIOff…"

        uiScope.launch {
            val full = withContext(Dispatchers.IO) {
                OnlineBotUpdater.downloadAllFromBots()
            }
            btnAiImportBots.isEnabled = true
            pbAiScan.progress = 100

            val summaryParts = mutableListOf<String>()
            if (full.domainsResult.ok && full.domainsResult.domains.isNotEmpty()) {
                AppSettings.saveImportedAiDomains(this@MainActivity, full.domainsResult.domains, full.domainsResult.sourceLabel, mergeWithExisting = true)
                summaryParts.add("• Домены ИИ: +${full.domainsResult.domains.size} (${full.domainsResult.sourceLabel})")
            } else {
                summaryParts.add("• Домены ИИ: ${full.domainsResult.error.ifBlank { "нет данных" }}")
            }

            if (full.dnsResult.ok && full.dnsResult.strategies.isNotEmpty()) {
                AppSettings.saveImportedDnsStrategies(this@MainActivity, full.dnsResult.strategies, full.dnsResult.sourceLabel, mergeWithExisting = true)
                summaryParts.add("• SmartDNS/DoH: +${full.dnsResult.strategies.size} (${full.dnsResult.sourceLabel})")
            } else {
                summaryParts.add("• SmartDNS/DoH: ${full.dnsResult.error.ifBlank { "новых нет" }}")
            }

            if (full.dpiStrategies.isNotEmpty()) {
                AppSettings.saveImportedDpiStrategies(this@MainActivity, full.dpiStrategies, replaceBuiltin = false, sourceLabel = full.dpiSourceLabel)
                rebuildDpiListAfterImport("✓ Стратегии DPIOff обновлены из ботов (${full.dpiStrategies.size})")
                summaryParts.add("• Стратегии DPIOff: +${full.dpiStrategies.size} (${full.dpiSourceLabel})")
            } else {
                summaryParts.add("• Стратегии DPIOff: ${full.dpiError.ifBlank { "не загружены" }}")
            }

            if (VpnStateBus.isRunning()) {
                SmartDnsVpnService.clearCache(this@MainActivity)
                SmartDnsVpnService.reloadConfig(this@MainActivity)
            }
            renderDnsScanTab(StrategyScope.AI, selectActive = true)
            renderSettings()

            val reportMsg = summaryParts.joinToString("\n")
            tvAiScanStatus.text = "✓ Синхронизация с ботами завершена (кэш DNS обновлён)"

            AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                .setTitle("🤖 Обновление из ботов завершено")
                .setMessage("$reportMsg\n\nЗапустить подбор лучших AI DNS-стратегий с учётом новых доменов и серверов?")
                .setPositiveButton("▶ Подобрать AI DNS") { _, _ ->
                    toggleDnsScan(StrategyScope.AI)
                }
                .setNegativeButton("Готово", null)
                .showTv()
        }
    }

    // ==================== ЗАГРУЗКА СТРАТЕГИЙ DPI (ФАЙЛ / GITHUB, ПРИОРИТЕТ YOUTUBE) ====================

    private fun showImportDpiStrategiesMenu() {
        if (dpiScanRunning || dpiVideoScanRunning || fullAutoSetupRunning) {
            Toast.makeText(this, "Сначала остановите текущий подбор стратегий", Toast.LENGTH_SHORT).show()
            return
        }
        val hasImported = AppSettings.loadImportedDpiStrategies(this).isNotEmpty()
        val items = mutableListOf<Pair<String, () -> Unit>>(
            "🌐 GitHub: Все источники сразу (YouTube приоритет)" to {
                downloadGithubDpiStrategies(DpiCatalog.GITHUB_STRATEGY_SOURCES, customUrl = null)
            },
            "🌐 GitHub: romanvht/ByeByeDPI (официальный каталог)" to {
                downloadGithubDpiStrategies(listOf(DpiCatalog.GITHUB_STRATEGY_SOURCES[0]), customUrl = null)
            },
            "🌐 GitHub: EwenLoy/ByeByeDPI-x-tg (свежий форк РФ)" to {
                downloadGithubDpiStrategies(listOf(DpiCatalog.GITHUB_STRATEGY_SOURCES[1]), customUrl = null)
            },
            "🌐 GitHub: zhoel-sherk/blockcheckS (обход ТСПУ)" to {
                downloadGithubDpiStrategies(listOf(DpiCatalog.GITHUB_STRATEGY_SOURCES[2]), customUrl = null)
            },
            "🔗 Загрузить по своей ссылке GitHub / URL…" to {
                showCustomGithubStrategiesUrlDialog()
            },
            "📂 Загрузить из файла (.txt / .list) с устройства" to {
                try {
                    awaitingExternalResult = true; importDpiFileLauncher.launch(arrayOf("text/*", "*/*"))
                } catch (_: Exception) {
                    Toast.makeText(this, "На этом ТВ нет системного выбора файлов — используйте загрузку с GitHub!", Toast.LENGTH_LONG).show()
                }
            }
        )
        if (hasImported) {
            items.add("♻ Сбросить список на встроенные (60)" to {
                AppSettings.clearImportedDpiStrategies(this)
                rebuildDpiListAfterImport("Сброшено на встроенные стратегии (60)")
            })
        }

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Источники стратегий DPIOff (приоритет YouTube)")
            .setTvItems(items.map { it.first }.toTypedArray()) { which ->
                items.getOrNull(which)?.second?.invoke()
            }
            .setNegativeButton("Закрыть", null)
            .showTv()
    }

    private fun showCustomGithubStrategiesUrlDialog() {
        val input = EditText(this).apply {
            hint = "https://github.com/.../blob/.../strategies.list"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#94A3B8"))
            setPadding(36, 28, 36, 28)
            setSingleLine(true)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Ссылка на список стратегий (GitHub / raw)")
            .setMessage("Вставьте ссылку на .txt / .list файл с командами DPIOff (ссылки github.com/blob преобразуются в raw автоматически).")
            .setView(input)
            .setPositiveButton("Загрузить") { _, _ ->
                val url = input.text.toString().trim()
                if (url.startsWith("http://") || url.startsWith("https://")) {
                    downloadGithubDpiStrategies(emptyList(), customUrl = url)
                } else {
                    Toast.makeText(this, "Укажите корректную http(s):// ссылку", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun downloadGithubDpiStrategies(
        sources: List<DpiCatalog.GithubStrategySource>,
        customUrl: String?
    ) {
        pbDpiScan.progress = 30
        tvDpiScanStatus.text = "🌐 Загрузка актуальных стратегий с GitHub…"
        btnDpiImportStrategies.isEnabled = false

        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                YoutubeVideoProber.downloadStrategiesFromGithub(sources, customUrl)
            }
            btnDpiImportStrategies.isEnabled = true
            pbDpiScan.progress = 100

            if (!res.ok || res.strategies.isEmpty()) {
                val err = res.error.ifBlank { "Не удалось скачать стратегии с GitHub" }
                tvDpiScanStatus.text = "✖ $err"
                Toast.makeText(this@MainActivity, err, Toast.LENGTH_LONG).show()
                return@launch
            }
            askHowToApplyImportedStrategies(res.strategies, res.sourceLabel)
        }
    }

    private fun importDpiStrategiesFromUri(uri: Uri) {
        uiScope.launch {
            val parsedPair = withContext(Dispatchers.IO) {
                try {
                    val raw = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
                    val list = DpiCatalog.prioritizeForYoutube(DpiCatalog.parseStrategiesText(raw))
                    val name = uri.lastPathSegment?.substringAfterLast('/')?.take(24)?.ifBlank { "файл" } ?: "файл"
                    list to "Файл: $name (${list.size})"
                } catch (e: Exception) {
                    emptyList<String>() to "Ошибка чтения файла: ${e.message}"
                }
            }
            val (list, label) = parsedPair
            if (list.isEmpty()) {
                tvDpiScanStatus.text = "✖ В файле не найдено валидных команд DPIOff"
                Toast.makeText(this@MainActivity, "В файле не найдено валидных стратегий DPIOff (1 команда с флагами на строку)", Toast.LENGTH_LONG).show()
                return@launch
            }
            askHowToApplyImportedStrategies(list, label)
        }
    }

    private fun askHowToApplyImportedStrategies(strategies: List<String>, sourceLabel: String) {
        val preview = strategies.take(3).joinToString("\n") { "• ${it.take(48)}" }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Загружено ${strategies.size} стратегий")
            .setMessage("Источник: $sourceLabel\nОтсортированы с приоритетом под YouTube.\n\nПримеры:\n$preview\n\nКак применить список?")
            .setPositiveButton("Добавить в начало (приоритет)") { _, _ ->
                AppSettings.saveImportedDpiStrategies(this, strategies, replaceBuiltin = false, sourceLabel = sourceLabel)
                rebuildDpiListAfterImport("✓ Добавлено ${strategies.size} стратегий (приоритет YouTube) · $sourceLabel")
            }
            .setNeutralButton("Заменить весь список") { _, _ ->
                AppSettings.saveImportedDpiStrategies(this, strategies, replaceBuiltin = true, sourceLabel = sourceLabel)
                rebuildDpiListAfterImport("✓ Список заменён на ${strategies.size} стратегий · $sourceLabel")
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun rebuildDpiListAfterImport(statusMsg: String) {
        val allCmds = DpiCatalog.loadAllStrategies(this, settings.dpiSni)
        val existingByCmd = dpiResults.associateBy { it.command }
        dpiResults = allCmds.mapIndexed { idx, cmd ->
            existingByCmd[cmd]?.copy(index = idx + 1)
                ?: DpiStrategyResult(idx + 1, cmd, 0, 0, 9999, 9999, emptyList())
        }
        AppSettings.saveDpiScanResults(this, dpiResults)
        tvDpiScanStatus.text = statusMsg
        renderDpiScanTab(selectActive = true)
        Toast.makeText(this, statusMsg, Toast.LENGTH_LONG).show()
    }

    private fun renderDpiScanTab(selectActive: Boolean) {
        btnDpiSortPing.setBackgroundResource(if (dpiSortMode == StrategySortMode.BY_PING) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnDpiSortCoverage.setBackgroundResource(if (dpiSortMode == StrategySortMode.BY_COVERAGE) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)

        val allStratsCount = DpiCatalog.loadAllStrategies(this, settings.dpiSni).size
        if (!dpiScanRunning) {
            btnDpiStartScan.text = "▶ Подбор DPIOff ($allStratsCount стратегий)"
        }
        val impLabel = AppSettings.getImportedDpiSourceLabel(this)
        btnDpiImportStrategies.text = if (impLabel.isNotBlank()) {
            "📥 Стратегии: $impLabel (изменить / обновить)"
        } else {
            "📥 Загрузить стратегии (Файл / GitHub · YouTube приоритет)"
        }

        if (dpiResults.isEmpty()) {
            val presets = DpiCatalog.loadAllStrategies(this, settings.dpiSni)
            dpiResults = presets.mapIndexed { idx, cmd ->
                DpiStrategyResult(idx + 1, cmd, 0, 0, 9999, 9999, emptyList())
            }
        }

        val labels = dpiResults.mapIndexed { idx, ev ->
            ev.shortSpinnerLabel(rankNumber = idx + 1)
        }
        val adapter = ArrayAdapter(this, R.layout.item_spinner_dark, labels).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
        }
        val selIdx = if (selectActive) {
            dpiResults.indexOfFirst { it.command == settings.dpiCommand }.let { if (it >= 0) it else 0 }
        } else 0

        suppressDpiSpinner = true
        spinnerDpiStrategies.adapter = adapter
        spinnerDpiStrategies.setSelection(selIdx, false)
        spinnerDpiStrategies.post { suppressDpiSpinner = false }

        renderDpiDetail(dpiResults[selIdx], rankNumber = selIdx + 1)
    }

    private fun applyDpiStrategy(ev: DpiStrategyResult, notifyUser: Boolean) {
        updateSettings(
            settings.copy(
                dpiEnabled = true,
                dpiCommand = ev.command,
                dpiActivePingMs = if (ev.avgPingMs < 9000) ev.avgPingMs else 0
            ),
            reloadVpn = true
        )
        val curRank = dpiResults.indexOfFirst { it.command == ev.command }.let { if (it >= 0) it + 1 else 0 }
        renderDpiDetail(ev, rankNumber = curRank)
        liveTileOutcomes.remove("youtube")
        liveTileOutcomes.remove("perplexity")
        ServiceTileProber.clearCache()
        AppSettings.logI("APP", "Применена стратегия DPIOff: ${ev.command} (${ev.passedCount}/${ev.totalCount}, ${ev.avgPingMs}мс)")
        if (notifyUser) {
            Toast.makeText(this, "✓ Применена стратегия DPIOff", Toast.LENGTH_SHORT).show()
        }
    }

    private fun renderDpiDetail(ev: DpiStrategyResult, rankNumber: Int = 0) {
        tvDpiActiveCmd.text = "Активная команда (нажмите для правки): ${settings.dpiCommand}"
        val sb = StringBuilder()
        if (rankNumber > 0) {
            sb.append("Позиция в списке: №$rankNumber (базовый пресет #${ev.index})\n")
        }
        when (ev.ytVideoStatus) {
            1 -> sb.append("🎬 Видео YouTube: ✓ ГРУЗИТСЯ (${ev.ytVideoDetail.ifBlank { "${ev.ytVideoSpeedKbps} КБ/с" }})\n")
            -1 -> sb.append("🎬 Видео YouTube: ✖ НЕ ГРУЗИТСЯ (${ev.ytVideoDetail.ifBlank { "обрыв потока" }})\n")
        }
        if (ev.siteResults.isEmpty()) {
            if (sb.isEmpty()) {
                tvDpiSitesDetail.text = "Запустите «Подбор DPIOff» или «Проверить видео YouTube», чтобы увидеть статус по сайтам."
            } else {
                sb.append("Нажмите «Подбор DPIOff» для полной проверки всех сайтов.")
                tvDpiSitesDetail.text = sb.toString().trimEnd()
            }
            return
        }
        val tgOk = ev.hasTelegramAccess()
        val ytOk = ev.hasYoutubeAccess()
        val accessLine = when {
            tgOk && ytOk -> "✓ Доступ к Telegram и YouTube есть"
            tgOk -> "Telegram: ✓ есть · YouTube: ✖ нет"
            ytOk -> "Telegram: ✖ нет · YouTube: ✓ есть"
            else -> "Telegram: ✖ нет · YouTube: ✖ нет"
        }
        sb.append("$accessLine\n")
        sb.append("Прошло сайтов: ${ev.passedCount}/${ev.totalCount}, средний пинг ${if (ev.avgPingMs < 9000) "${ev.avgPingMs} мс" else "—"}\n")
        for (sr in ev.siteResults) {
            val mark = if (sr.ok) "✓" else "✖"
            val p = if (sr.ok) "${sr.pingMs}мс" else "сбой"
            sb.append("$mark ${sr.host} · $p · ${sr.detail}\n")
        }
        tvDpiSitesDetail.text = sb.toString().trimEnd()
    }

    // ==================== БЕЛЫЙ СПИСОК ПРИЛОЖЕНИЙ (ДИАЛОГ С ПОИСКОМ) ====================
    private fun showAppWhitelistPickerDialog() {
        val progress = AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Белый список приложений")
            .setMessage("Загрузка списка установленных приложений…")
            .setCancelable(false)
            .showTv()

        uiScope.launch {
            val allApps = withContext(Dispatchers.IO) {
                val pm = packageManager
                val installed = try {
                    pm.getInstalledApplications(PackageManager.GET_META_DATA)
                } catch (_: Exception) {
                    pm.getInstalledApplications(0)
                }
                installed
                    .filter { it.packageName != packageName }
                    .map { ai ->
                        val label = try { pm.getApplicationLabel(ai).toString().trim() } catch (_: Exception) { ai.packageName }
                        AppRow(label.ifEmpty { ai.packageName }, ai.packageName)
                    }
                    .sortedWith(compareBy({ !settings.whitelistedApps.contains(it.pkg) }, { it.name.lowercase(Locale.ROOT) }))
            }
            progress.dismiss()

            val selected = LinkedHashSet<String>(settings.whitelistedApps)
            val filtered = mutableListOf<AppRow>().apply { addAll(allApps) }

            val container = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(24, 16, 24, 8)
            }
            val searchEdit = EditText(this@MainActivity).apply {
                hint = "Поиск приложения (Chrome, YouTube, Gemini, Discord…)"
                setTextColor(Color.WHITE)
                setHintTextColor(Color.parseColor("#667B9C"))
                setSingleLine(true)
            }
            val listView = ListView(this@MainActivity).apply {
                choiceMode = ListView.CHOICE_MODE_MULTIPLE
                selector = ContextCompat.getDrawable(this@MainActivity, R.drawable.bg_tv_list_selector)
                divider = ColorDrawable(Color.parseColor("#1E293B"))
                dividerHeight = 1
                isFocusable = true
                isFocusableInTouchMode = false
                setPadding(10, 6, 10, 6)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    (resources.displayMetrics.heightPixels * 0.48).toInt().coerceAtLeast(360)
                )
            }
            val wlHighlight = attachTvListViewHighlighter(listView, initialFocusPos = 0, activePos = -1)

            fun refreshAdapter() {
                val labels = filtered.map { "${it.name}\n${it.pkg}" }
                val ad = TvHighlightArrayAdapter(
                    this@MainActivity,
                    R.layout.item_tv_dialog_multichoice,
                    labels,
                    focusedPosProvider = { wlHighlight.focusedPos },
                    activePos = -1
                )
                listView.adapter = ad
                for (i in filtered.indices) {
                    listView.setItemChecked(i, selected.contains(filtered[i].pkg))
                }
                wlHighlight.syncNow()
            }
            refreshAdapter()

            listView.setOnItemClickListener { _, _, position, _ ->
                val row = filtered.getOrNull(position) ?: return@setOnItemClickListener
                if (listView.isItemChecked(position)) selected.add(row.pkg) else selected.remove(row.pkg)
            }

            searchEdit.addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
                override fun afterTextChanged(s: Editable?) {
                    val q = (s?.toString() ?: "").trim().lowercase(Locale.ROOT)
                    filtered.clear()
                    if (q.isEmpty()) {
                        filtered.addAll(allApps)
                    } else {
                        for (a in allApps) {
                            if (a.name.lowercase(Locale.ROOT).contains(q) || a.pkg.lowercase(Locale.ROOT).contains(q)) {
                                filtered.add(a)
                            }
                        }
                    }
                    refreshAdapter()
                }
            })

            container.addView(searchEdit)
            container.addView(listView)

            AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                .setTitle("Белый список (${selected.size} выбрано)")
                .setView(container)
                .setPositiveButton("Сохранить") { _, _ ->
                    updateSettings(settings.copy(whitelistedApps = selected.toSet()))
                    Toast.makeText(
                        this@MainActivity,
                        if (settings.useAppWhitelist) "✓ Белый список обновлён (${selected.size} прил.)"
                        else "✓ Сохранено (${selected.size} прил.). Включите переключатель «Белый список» для активации.",
                        Toast.LENGTH_LONG
                    ).show()
                }
                .setNeutralButton("Очистить все") { _, _ ->
                    updateSettings(settings.copy(whitelistedApps = emptySet()))
                }
                .setNegativeButton("Отмена", null)
                .showTv()
        }
    }

    // ==================== ДИАЛОГИ DPI / DOH / ДОМЕНЫ ====================
    private fun showEditDpiSniDialog() {
        val input = EditText(this).apply {
            setText(settings.dpiSni)
            hint = "google.com"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#667B9C"))
            setPadding(36, 28, 36, 28)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Фейковый SNI для DPIOff ({sni})")
            .setMessage("Подставляется в стратегии DPIOff вместо {sni} (по умолчанию google.com).")
            .setView(input)
            .setPositiveButton("Сохранить") { _, _ ->
                val v = input.text.toString().trim().ifEmpty { DpiCatalog.DEFAULT_DPI_SNI }
                updateSettings(settings.copy(dpiSni = v))
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun showEditDpiCommandDialog() {
        val input = EditText(this).apply {
            setText(settings.dpiCommand)
            hint = "-d1 -d3:5:3+s -r1+s -a1"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#667B9C"))
            setPadding(36, 28, 36, 28)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Команда DPIOff (аргументы ciadpi)")
            .setMessage("Можно указать любую команду из ByeByeDPI вручную:")
            .setView(input)
            .setPositiveButton("Применить") { _, _ ->
                val cmd = input.text.toString().trim().ifEmpty { DpiCatalog.DEFAULT_DPI_COMMAND }
                updateSettings(settings.copy(dpiEnabled = true, dpiCommand = cmd))
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun showCustomDohDialog() {
        val input = EditText(this).apply {
            setText(settings.customDohUrl)
            hint = "https://example.com/dns-query|1.2.3.4"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#667B9C"))
            setPadding(36, 28, 36, 28)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Свой DoH-сервер")
            .setMessage("Введите HTTPS DoH URL (необязательно с bootstrap IP через |). Оставьте пустым для отключения.")
            .setView(input)
            .setPositiveButton("Сохранить") { _, _ ->
                updateSettings(settings.copy(customDohUrl = input.text.toString().trim()))
            }
            .setNeutralButton("Очистить") { _, _ ->
                updateSettings(settings.copy(customDohUrl = ""))
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun showDomainsAndPacksDialog() {
        val items = arrayOf(
            "Google Gemini / AI Studio / NotebookLM",
            "ChatGPT / OpenAI / Sora",
            "Claude / Anthropic",
            "Copilot / Cursor / Perplexity / Grok / ElevenLabs",
            "Сайты с рег. ограничениями РФ (Canva, Spotify, Discord, YouTube…)"
        )
        val checked = booleanArrayOf(
            settings.packGoogleAi,
            settings.packOpenAi,
            settings.packClaude,
            settings.packDevAi,
            settings.packGeoWeb
        )
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Наборы доменов (для режима «По списку»)")
            .setTvMultiChoiceItems(items, checked) { which, isChecked ->
                checked[which] = isChecked
            }
            .setPositiveButton("Применить") { _, _ ->
                updateSettings(
                    settings.copy(
                        packGoogleAi = checked[0],
                        packOpenAi = checked[1],
                        packClaude = checked[2],
                        packDevAi = checked[3],
                        packGeoWeb = checked[4]
                    )
                )
            }
            .setNeutralButton("+ Свой домен") { _, _ -> showAddCustomDomainDialog() }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun showAddCustomDomainDialog() {
        val input = EditText(this).apply {
            hint = "например: deepmind.google"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#667B9C"))
            setPadding(36, 28, 36, 28)
        }
        val existing = if (settings.customDomains.isEmpty()) {
            "Своих доменов пока нет."
        } else {
            "Текущие: " + settings.customDomains.joinToString(", ")
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Добавить свой домен")
            .setMessage(existing)
            .setView(input)
            .setPositiveButton("Добавить") { _, _ ->
                val d = SettingsSnapshot.normalizeDomain(input.text.toString())
                if (d.isNotEmpty()) updateSettings(settings.copy(customDomains = settings.customDomains + d))
            }
            .setNeutralButton("Очистить свои") { _, _ ->
                updateSettings(settings.copy(customDomains = emptySet()))
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    // ==================== ЭКСПОРТ ЛОГОВ ====================
    private fun renderDiagLogs(recent: List<String>, total: Int) {
        if (!settings.loggingEnabled) return
        tvDiagLogsHeader.text = "ДИАГНОСТИЧЕСКИЙ ЛОГ (строк: $total)"
        tvDiagLogs.text = if (recent.isEmpty()) "События появятся здесь…" else recent.takeLast(12).joinToString("\n")
    }

    private fun renderLastYadiskLogLabel() {
        val tv = tvLastYadiskLog ?: return
        val (name, tsMs) = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getLastUploadedLog(this)
        if (name.isBlank()) {
            tv.text = "☁ Последний лог на Я.Диске: ещё не отправлялся"
            tv.setTextColor(Color.parseColor("#93A7C6"))
        } else {
            val timeStr = if (tsMs > 0L) {
                try {
                    java.text.SimpleDateFormat("dd.MM HH:mm:ss", Locale.US).format(java.util.Date(tsMs))
                } catch (_: Exception) { "" }
            } else ""
            val via = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.getLastUploadedLogVia(this)
            val viaTag = if (via.isNotEmpty()) " · $via" else ""
            val suffix = if (timeStr.isNotEmpty()) " ($timeStr)" else ""
            tv.text = "☁ Последний лог: $name$suffix$viaTag"
            tv.setTextColor(Color.parseColor("#34D399"))
        }
    }

    private fun exportReport(
        isFullDiagLog: Boolean,
        triggerBtn: TextView,
        origLabel: String,
        cloudOnlyPrompt: Boolean = false
    ) {
        triggerBtn.isEnabled = false
        triggerBtn.text = if (isFullDiagLog) "Сбор и отправка…" else "Сохранение…"
        if (cloudOnlyPrompt) {
            Toast.makeText(this, "☁ Собираю полный лог и отправляю на Я.Диск…", Toast.LENGTH_SHORT).show()
        }

        val cfgSnap = settings
        uiScope.launch {
            val bundle = withContext(Dispatchers.IO) {
                val txt = if (isFullDiagLog) {
                    DiagLogger.buildDiagLogTxt(this@MainActivity, cfgSnap)
                } else {
                    DiagLogger.buildJournalTxt(this@MainActivity, cfgSnap)
                }
                val finalTxt = if (cfgSnap.anonymizeLogs) LogExporter.anonymizeReport(txt) else txt
                val prefix = if (isFullDiagLog) "porivnet_full_log" else "porivnet_dns_journal"
                val localRes = LogExporter.saveTextReport(this@MainActivity, prefix, finalTxt)

                var cloudName = ""
                var cloudErr = ""
                if (isFullDiagLog) {
                    try {
                        val vkCfg = ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.load(this@MainActivity)
                        val tok = vkCfg.turnYadiskToken.trim()
                            .ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN }
                        val path = vkCfg.turnYadiskPath.trim()
                            .ifBlank { ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }
                        val stamp = java.text.SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(java.util.Date())
                        val rawModel = (android.os.Build.MODEL ?: "android").trim()
                            .replace(Regex("[^A-Za-z0-9_-]+"), "_")
                            .trim('_')
                            .take(24)
                            .ifBlank { "android" }
                        val remoteName = "porivnet_${rawModel}_${stamp}.txt"
                        val socksPortForLog = if (ru.muratoptimizer.smartdns.mirage.MirageClient.isVkTurnRunning()) {
                            ru.muratoptimizer.smartdns.mirage.MirageClient.LOCAL_MIRAGE_SOCKS_PORT
                        } else 0
                        val (upName, upVia) = ru.muratoptimizer.smartdns.mirage.MirageTurnInviteParser.uploadClientLogWithVia(
                            oauthToken = tok,
                            basePath = path,
                            fileName = remoteName,
                            content = finalTxt,
                            preferSocks5Port = socksPortForLog
                        )
                        cloudName = upName
                        ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.saveLastUploadedLog(
                            this@MainActivity,
                            cloudName,
                            System.currentTimeMillis()
                        )
                        ru.muratoptimizer.smartdns.mirage.MirageVkPrefs.saveLastUploadedLogVia(
                            this@MainActivity,
                            upVia
                        )
                        AppSettings.logI("MIRAGE", "☁ Полный лог отправлен ($upVia): $cloudName")
                    } catch (e: Exception) {
                        cloudErr = e.message ?: e.javaClass.simpleName
                        AppSettings.logW("MIRAGE", "Не удалось отправить лог на Я.Диск: $cloudErr")
                    }
                }
                Triple(localRes, cloudName, cloudErr)
            }
            if (isFinishing || isDestroyed) return@launch
            triggerBtn.isEnabled = true
            triggerBtn.text = origLabel

            val (res, cloudName, cloudErr) = bundle
            renderLastYadiskLogLabel()

            if (cloudOnlyPrompt) {
                if (cloudName.isNotEmpty()) {
                    val kb = String.format(Locale.US, "%.1f КБ", res.sizeBytes / 1024.0)
                    showNotice("✓ Лог отправлен на Я.Диск ($kb): $cloudName", "#34D399")
                    Toast.makeText(this@MainActivity, "☁ Отправлено на Я.Диск: $cloudName", Toast.LENGTH_LONG).show()
                } else {
                    val errTxt = cloudErr.ifBlank { res.error }
                    showNotice("✖ Ошибка отправки лога на Я.Диск: $errTxt", "#F87171")
                    Toast.makeText(this@MainActivity, "✖ Я.Диск: $errTxt", Toast.LENGTH_LONG).show()
                }
                return@launch
            }

            if (res.ok) {
                val kb = String.format(Locale.US, "%.1f КБ", res.sizeBytes / 1024.0)
                val title = if (isFullDiagLog) "Подробный лог сохранён" else "DNS-журнал сохранён"
                val cloudLine = when {
                    cloudName.isNotEmpty() -> "\n☁ Я.Диск: $cloudName"
                    isFullDiagLog && cloudErr.isNotEmpty() -> "\n⚠ Я.Диск: $cloudErr"
                    else -> ""
                }
                showNotice("✓ $title ($kb):\n${res.displayPath}$cloudLine", "#34D399")
                val toastTxt = if (cloudName.isNotEmpty()) "☁ Лог на Я.Диске: $cloudName" else "Сохранено: ${res.displayPath}"
                Toast.makeText(this@MainActivity, toastTxt, Toast.LENGTH_LONG).show()

                if (!isTelevision() && res.shareFile != null) {
                    val cloudDesc = when {
                        cloudName.isNotEmpty() -> "\n\n☁ Автоматически отправлен на Я.Диск:\n$cloudName"
                        isFullDiagLog && cloudErr.isNotEmpty() -> "\n\n⚠ Не удалось отправить на Я.Диск: $cloudErr"
                        else -> ""
                    }
                    AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                        .setTitle(title)
                        .setMessage("Файл ($kb) сохранён:\n${res.displayPath}$cloudDesc\n\nХотите также отправить его вручную?")
                        .setPositiveButton("Поделиться") { _, _ ->
                            awaitingExternalResult = true; LogExporter.shareFile(this@MainActivity, res.shareFile, title)
                        }
                        .setNegativeButton("ОК", null)
                        .showTv()
                }
            } else if (cloudName.isNotEmpty()) {
                showNotice("✓ Лог отправлен на Я.Диск: $cloudName", "#34D399")
                Toast.makeText(this@MainActivity, "☁ Отправлено на Я.Диск: $cloudName", Toast.LENGTH_LONG).show()
            } else {
                showNotice("✖ Не удалось сохранить файл: ${res.error}", "#F87171")
                Toast.makeText(this@MainActivity, "Ошибка сохранения: ${res.error}", Toast.LENGTH_LONG).show()
            }
        }
    }

    // ==================== ОБНОВЛЕНИЯ ЧЕРЕЗ GITHUB ====================
    private fun maybeAutoCheckGithubUpdate() {
        val repo = settings.githubRepo
        if (repo.isBlank() || updateBusy) return
        val now = System.currentTimeMillis()
        val last = AppSettings.getLastUpdateCheckMs(this)
        // Проверяем не чаще раза в 10 минут, чтобы сразу подхватывать свежие релизы после push
        if (now - last < 10L * 60L * 1000L) return
        AppSettings.setLastUpdateCheckMs(this, now)
        checkGithubUpdates(silent = true)
    }

    private fun showUpdateMenuDialog() {
        val repoLabel = settings.githubRepo.ifBlank { "не задан" }
        val autoLabel = if (settings.autoInstallUpdates) "✓ Автоскачивание: ВКЛ" else "Автоскачивание: ВЫКЛ"
        val items = arrayOf(
            "🔄 Проверить и обновить сейчас",
            autoLabel,
            "⚙ Указать GitHub-репозиторий ($repoLabel)"
        )
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Обновления через GitHub · v${BuildConfig.VERSION_NAME}")
            .setTvItems(items) { which ->
                when (which) {
                    0 -> {
                        if (settings.githubRepo.isBlank()) showEditGithubRepoDialog(checkAfterSave = true)
                        else checkGithubUpdates(silent = false)
                    }
                    1 -> {
                        val nextAuto = !settings.autoInstallUpdates
                        updateSettings(settings.copy(autoInstallUpdates = nextAuto), reloadVpn = false)
                        Toast.makeText(
                            this,
                            if (nextAuto) "✓ Автоскачивание обновлений включено" else "Автоскачивание обновлений выключено",
                            Toast.LENGTH_SHORT
                        ).show()
                        if (nextAuto && settings.githubRepo.isNotBlank()) {
                            checkGithubUpdates(silent = true)
                        }
                    }
                    2 -> showEditGithubRepoDialog(checkAfterSave = false)
                }
            }
            .setNegativeButton("Закрыть", null)
            .showTv()
    }

    private fun showEditGithubRepoDialog(checkAfterSave: Boolean) {
        val input = EditText(this).apply {
            setText(settings.githubRepo)
            hint = "owner/repo или ссылка GitHub"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#667B9C"))
            setPadding(36, 28, 36, 28)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("GitHub-репозиторий для обновлений")
            .setMessage("Введите логин/репозиторий или полную ссылку на GitHub.")
            .setView(input)
            .setPositiveButton("Сохранить") { _, _ ->
                val norm = GithubUpdater.normalizeRepo(input.text.toString())
                updateSettings(settings.copy(githubRepo = norm), reloadVpn = false)
                if (norm.isNotEmpty() && checkAfterSave) checkGithubUpdates(silent = false)
            }
            .setNeutralButton("Очистить") { _, _ -> updateSettings(settings.copy(githubRepo = ""), reloadVpn = false) }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun checkGithubUpdates(silent: Boolean) {
        if (updateBusy) return
        val repo = settings.githubRepo
        if (repo.isBlank()) {
            if (!silent) showEditGithubRepoDialog(checkAfterSave = true)
            return
        }
        updateBusy = true
        tvUpdateState.text = "ПОИСК…"
        tvUpdateState.setTextColor(Color.parseColor("#93A7C6"))
        if (!silent) showNotice("Проверяю обновления на GitHub ($repo)…", "#38BDF8")

        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                GithubUpdater.checkLatestRelease(repo, BuildConfig.VERSION_NAME)
            }
            updateBusy = false
            AppSettings.setLastUpdateCheckMs(this@MainActivity, System.currentTimeMillis())

            if (!res.ok) {
                tvUpdateState.text = "ПРОВЕРИТЬ"
                tvUpdateState.setTextColor(Color.parseColor("#38BDF8"))
                if (!silent) showNotice("✖ ${res.error}", "#F87171")
                return@launch
            }

            val rel = res.release
            if (res.hasUpdate && rel != null) {
                tvUpdateState.text = "НОВАЯ ${rel.tagName}"
                tvUpdateState.setTextColor(Color.parseColor("#34D399"))
                showNotice("✓ Найдено обновление ${rel.tagName} (у вас v${BuildConfig.VERSION_NAME}).", "#34D399")
                if (!isFinishing && !isDestroyed) {
                    if (settings.autoInstallUpdates && rel.apkUrl.isNotBlank()) {
                        downloadAndInstallUpdate(rel)
                    } else {
                        showUpdateAvailableDialog(rel)
                    }
                }
            } else {
                tvUpdateState.text = "АКТУАЛЬНО"
                tvUpdateState.setTextColor(Color.parseColor("#34D399"))
                if (!silent) {
                    val latestTag = rel?.tagName ?: "v${BuildConfig.VERSION_NAME}"
                    showNotice("✓ Установлена актуальная версия v${BuildConfig.VERSION_NAME} (на GitHub: $latestTag).", "#34D399")
                }
            }
        }
    }

    private fun showUpdateAvailableDialog(rel: ReleaseInfo) {
        val sizeMb = if (rel.apkSizeBytes > 0) String.format(Locale.US, " (%.1f МБ)", rel.apkSizeBytes / (1024.0 * 1024.0)) else ""
        val notesPreview = rel.notes.take(400).ifBlank { "Улучшения PorivNet." }
        val msg = "Найдена новая версия ${rel.tagName}$sizeMb\nТекущая версия: v${BuildConfig.VERSION_NAME}\n\n$notesPreview"

        val builder = AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Доступно обновление ${rel.tagName}")
            .setMessage(msg)
            .setNegativeButton("Позже", null)

        if (rel.apkUrl.isNotBlank()) {
            builder.setPositiveButton("Обновить сейчас") { _, _ -> downloadAndInstallUpdate(rel) }
        } else {
            builder.setPositiveButton("Открыть GitHub") { _, _ ->
                try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(rel.htmlUrl))) } catch (_: Exception) {}
            }
        }
        builder.showTv()
    }

    private fun downloadAndInstallUpdate(rel: ReleaseInfo) {
        if (updateBusy) return
        updateBusy = true
        tvUpdateState.text = "0%"
        tvUpdateState.setTextColor(Color.parseColor("#38BDF8"))
        showNotice("Скачиваю обновление ${rel.tagName}…", "#38BDF8")

        uiScope.launch {
            val (apkFile, err) = withContext(Dispatchers.IO) {
                GithubUpdater.downloadApk(this@MainActivity, rel) { pct ->
                    runOnUiThread {
                        tvUpdateState.text = "$pct%"
                        showNotice("Скачиваю обновление ${rel.tagName}: $pct%…", "#38BDF8")
                    }
                }
            }
            updateBusy = false

            if (apkFile == null) {
                tvUpdateState.text = "ОШИБКА"
                tvUpdateState.setTextColor(Color.parseColor("#F87171"))
                showNotice("✖ $err", "#F87171")
                return@launch
            }

            tvUpdateState.text = "УСТАНОВКА"
            tvUpdateState.setTextColor(Color.parseColor("#34D399"))
            showNotice("✓ Обновление ${rel.tagName} скачано. Открываю установщик…", "#34D399")

            awaitingExternalResult = true
            val (status, launchErr) = GithubUpdater.launchApkInstall(this@MainActivity, apkFile)
            when (status) {
                InstallLaunchStatus.LAUNCHED -> pendingInstallApk = null
                InstallLaunchStatus.NEEDS_PERMISSION -> {
                    pendingInstallApk = apkFile
                    AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                        .setTitle("Разрешите установку обновлений")
                        .setMessage("Android требует 1 раз включить переключатель «Установка неизвестных приложений».")
                        .setPositiveButton("Открыть настройки") { _, _ ->
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                try {
                                    awaitingExternalResult = true; unknownSourcesLauncher.launch(
                                        Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName"))
                                    )
                                } catch (exc: Exception) {
                                    Toast.makeText(this@MainActivity, "Откройте настройки вручную: ${exc.message}", Toast.LENGTH_LONG).show()
                                }
                            }
                        }
                        .setNegativeButton("Отмена", null)
                        .showTv()
                }
                InstallLaunchStatus.FAILED -> showNotice("✖ Ошибка запуска установщика: $launchErr", "#F87171")
            }
        }
    }

    private fun onAutoBootRowClicked() {
        if (settings.autoStartOnBoot) {
            val perm = AutoStartHelper.checkPermissions(this)
            if (!perm.isFullyReady()) {
                showAutoStartPermissionsDialog(allowDisable = true)
            } else {
                autoStartWizardActive = false
                AutoStartHelper.cancelBootNetworkRetryJob(this)
                updateSettings(settings.copy(autoStartOnBoot = false), reloadVpn = false)
                Toast.makeText(this, "Автозапуск и автоподключение выключены", Toast.LENGTH_SHORT).show()
            }
            return
        }

        // Включаем автозапуск и сразу переводим пользователя на нужные экраны разрешений
        updateSettings(settings.copy(autoStartOnBoot = true), reloadVpn = false)
        startAutoStartPermissionWizard()
    }

    private fun startAutoStartPermissionWizard() {
        autoStartWizardActive = true
        autoStartVpnStepDone = false
        autoStartBatteryStepDone = false
        autoStartOverlayStepDone = false
        continueAutoStartPermissionWizard()
    }

    private fun continueAutoStartPermissionWizard() {
        val perm = AutoStartHelper.checkPermissions(this)

        // Шаг 1: системное разрешение VPN (без него фоновый запуск после включения ТВ невозможен)
        if (!perm.vpnGranted && !autoStartVpnStepDone) {
            autoStartVpnStepDone = true
            val prep = try { VpnService.prepare(this) } catch (_: Exception) { null }
            if (prep != null) {
                Toast.makeText(
                    this,
                    "Разрешите создание VPN — нужно для автоподключения при включении ТВ",
                    Toast.LENGTH_LONG
                ).show()
                try {
                    awaitingExternalResult = true; autoStartVpnPermLauncher.launch(prep)
                    return
                } catch (_: Exception) {
                }
            }
        }

        // Шаг 2: отключение оптимизации батареи (чтобы Android TV не блокировал автостарт в фоне)
        if (!perm.batteryIgnored && !autoStartBatteryStepDone) {
            autoStartBatteryStepDone = true
            Toast.makeText(
                this,
                "Разрешите работу без ограничений батареи для PorivNet",
                Toast.LENGTH_LONG
            ).show()
            try {
                awaitingExternalResult = true; autoStartSettingsLauncher.launch(AutoStartHelper.buildBatterySettingsIntent(this))
                return
            } catch (_: Exception) {
                try {
                    awaitingExternalResult = true; autoStartSettingsLauncher.launch(AutoStartHelper.buildAppDetailsIntent(this))
                    return
                } catch (_: Exception) {
                }
            }
        }

        // Шаг 3: разрешение «Поверх других окон» (на Android TV 10+ гарантирует запуск из фона при старте ТВ)
        if (perm.needsOverlayForBackground() && !perm.overlayGranted && !autoStartOverlayStepDone) {
            autoStartOverlayStepDone = true
            Toast.makeText(
                this,
                "Включите «Поверх других окон» для PorivNet (гарантирует автостарт на ТВ)",
                Toast.LENGTH_LONG
            ).show()
            try {
                awaitingExternalResult = true; autoStartSettingsLauncher.launch(AutoStartHelper.buildOverlayIntent(this))
                return
            } catch (_: Exception) {
            }
        }

        autoStartWizardActive = false
        renderSettings()

        val finalPerm = AutoStartHelper.checkPermissions(this)
        if (finalPerm.isFullyReady()) {
            val msg = "✓ Автозапуск настроен! При включении ТВ подключение стартует автоматически."
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            showNotice(msg, "#34D399")
            if (!VpnStateBus.isRunning()) {
                requestStartVpn()
            }
        } else {
            showAutoStartPermissionsDialog(allowDisable = true)
        }
    }

    private fun showAutoStartPermissionsDialog(allowDisable: Boolean) {
        val perm = AutoStartHelper.checkPermissions(this)
        val items = mutableListOf<Pair<String, () -> Unit>>()

        if (perm.vpnGranted) {
            items.add("✓ Разрешение VPN выдано" to {
                Toast.makeText(this, "Разрешение VPN уже активно", Toast.LENGTH_SHORT).show()
            })
        } else {
            items.add("✖ Разрешение VPN — нажать и выдать" to {
                val prep = try { VpnService.prepare(this) } catch (_: Exception) { null }
                if (prep != null) {
                    try { awaitingExternalResult = true; autoStartVpnPermLauncher.launch(prep) } catch (_: Exception) {}
                }
            })
        }

        if (perm.batteryIgnored) {
            items.add("✓ Работа в фоне (батарея) разрешена" to {
                Toast.makeText(this, "Ограничения батареи уже сняты", Toast.LENGTH_SHORT).show()
            })
        } else {
            items.add("✖ Батарея / фон — открыть настройки" to {
                try { awaitingExternalResult = true; autoStartSettingsLauncher.launch(AutoStartHelper.buildBatterySettingsIntent(this)) } catch (_: Exception) {}
            })
        }

        if (perm.needsOverlayForBackground()) {
            if (perm.overlayGranted) {
                items.add("✓ Поверх других окон разрешено" to {
                    Toast.makeText(this, "Разрешение «Поверх других окон» уже выдано", Toast.LENGTH_SHORT).show()
                })
            } else {
                items.add("✖ Поверх других окон — открыть настройки" to {
                    try { awaitingExternalResult = true; autoStartSettingsLauncher.launch(AutoStartHelper.buildOverlayIntent(this)) } catch (_: Exception) {}
                })
            }
        }

        if (perm.hasVpnSettingsScreen) {
            items.add("🛡 Настройки VPN Android (Постоянный VPN)" to {
                try { awaitingExternalResult = true; autoStartSettingsLauncher.launch(AutoStartHelper.buildVpnSettingsIntent(this)) } catch (_: Exception) {}
            })
        }
        items.add("⚙ Настройки приложения (Автозапуск / Питание)" to {
            try { awaitingExternalResult = true; autoStartSettingsLauncher.launch(AutoStartHelper.buildAppDetailsIntent(this)) } catch (_: Exception) {}
        })

        val title = if (perm.isFullyReady()) {
            "Автозапуск ТВ: все права выданы ✓"
        } else {
            "Разрешения для автозапуска ТВ"
        }

        val b = AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle(title)
            .setTvItems(items.map { it.first }.toTypedArray()) { which ->
                items.getOrNull(which)?.second?.invoke()
            }
            .setPositiveButton("Готово", null)

        if (allowDisable) {
            b.setNegativeButton("Выключить автозапуск") { _, _ ->
                autoStartWizardActive = false
                AutoStartHelper.cancelBootNetworkRetryJob(this)
                updateSettings(settings.copy(autoStartOnBoot = false), reloadVpn = false)
                Toast.makeText(this, "Автозапуск выключен", Toast.LENGTH_SHORT).show()
            }
        }
        b.showTv()
    }

    private fun onQuickTileRowClicked() {
        val launched = SmartDnsTileService.requestPinTileIfSupported(this) { code ->
            runOnUiThread {
                val msg = when (code) {
                    1 -> "✓ Плитка «PorivNet» добавлена в шторку быстрых настроек!"
                    2 -> "✓ Плитка «SmartDNS» уже есть в шторке."
                    else -> "Свайпните шторку вниз → ✎ → перетащите «PorivNet»."
                }
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                showNotice(msg, "#34D399")
            }
        }
        if (launched) return
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Значок PorivNet в шторке")
            .setMessage("1. Свайпните верхнюю шторку вниз дважды.\n2. Нажмите ✎ («Изменить»).\n3. Перетащите плитку «PorivNet» наверх.")
            .setPositiveButton("Понятно", null)
            .showTv()
    }

    // ==================== ВКЛАДКА TELEGRAM АВТО-ПРОКСИ ====================

    private fun renderTelegramTab() {
        val mode = settings.tgProxyModeEnum()
        btnTgModeVpn.setBackgroundResource(if (mode == TelegramProxyMode.AUTO_VPN_TRANSPARENT) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnTgModeBridge.setBackgroundResource(if (mode == TelegramProxyMode.LOCAL_BRIDGE) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnTgModeOff.setBackgroundResource(if (mode == TelegramProxyMode.OFF) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)

        val socksBots = tgBots.count { it.enabled && it.kind == TelegramBotKind.SOCKS5 }
        val mtBots = tgBots.count { it.enabled && it.kind == TelegramBotKind.MTPROTO }
        tvTgBotsSummary.text = "Активных ботов: $socksBots SOCKS5 · $mtBots MTProto (всего ${tgBots.size})"

        renderTgSocksPoolList()

        val mtLabels = if (tgMtprotoPool.isEmpty()) {
            listOf("— Нажмите «Подобрать MTProto» выше —")
        } else {
            tgMtprotoPool.map { it.displayLabel() }
        }
        val mtAdapter = ArrayAdapter(this, R.layout.item_spinner_dark, mtLabels).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
        }
        spinnerTgMtproto.adapter = mtAdapter

        renderTelegramRuntime(TelegramStateBus.snapshot())
        updateTgYtAccessBadge()
    }

    private fun renderTgSocksPoolList() {
        if (tgSocksPool.isEmpty()) {
            tvTgSocksPoolList.text = "Горячий резерв пуст. Нажмите «Подобрать SOCKS5»."
        } else {
            val sb = StringBuilder()
            sb.append("Горячий резерв (${tgSocksPool.size} рабочих к Telegram):\n")
            for ((idx, p) in tgSocksPool.take(10).withIndex()) {
                sb.append(" ${idx + 1}. ${p.displayLabel()}\n")
            }
            tvTgSocksPoolList.text = sb.toString().trimEnd()
        }
    }

    private fun renderTelegramRuntime(snap: TelegramRuntimeSnapshot) {
        if (snap.relayRunning && (snap.poolSize != tgSocksPool.size || snap.lastCheckMs != lastRenderedTgCheckMs)) {
            lastRenderedTgCheckMs = snap.lastCheckMs
            tgSocksPool = AppSettings.loadTelegramSocksPool(this)
            renderTgSocksPoolList()
        }

        val active = snap.activeSocks
        val mode = settings.tgProxyModeEnum()
        val effectiveModeLabel = snap.mode.label
        val text = when {
            mode == TelegramProxyMode.OFF -> "Режим: Выключен"
            snap.relayRunning && active != null && snap.isConfirmed ->
                "✓ Связь подтверждена [$effectiveModeLabel]\nПрокси: ${active.displayLabel()} · Резерв: ${snap.poolSize} · Переключений: ${snap.totalSwitches}"
            snap.relayRunning && active != null ->
                "⟳ ${snap.statusText}\nКандидат: ${active.displayLabel()} · Резерв: ${snap.poolSize} · Переключений: ${snap.totalSwitches}"
            snap.relayRunning ->
                "✖ ${snap.statusText} (резерв: ${snap.poolSize} · переключений: ${snap.totalSwitches})"
            tgSocksPool.isNotEmpty() ->
                "Готов к работе (${tgSocksPool.size} прокси в резерве). Включите VPN на Главной."
            else ->
                "Режим: ${mode.label}. Нажмите «Подобрать SOCKS5» и включите VPN."
        }
        tvTgLiveStatus.text = text
        val color = when {
            mode == TelegramProxyMode.OFF -> "#93A7C6"
            snap.relayRunning && active != null && snap.isConfirmed -> "#34D399"
            snap.relayRunning && (snap.isChecking || active != null) -> "#FBBF24"
            snap.relayRunning -> "#F87171"
            else -> "#38BDF8"
        }
        tvTgLiveStatus.setTextColor(Color.parseColor(color))
        updateTgYtAccessBadge()
    }

    private fun toggleTgSocksScan() {
        if (tgScanRunning) {
            tgCancelFlag.set(true)
            tvTgScanStatus.text = "Останавливаю подбор…"
            return
        }
        tgScanRunning = true
        updateScanWakeLockState()
        tgCancelFlag.set(false)
        btnTgScanSocks.text = "■ Остановить"
        pbTgScan.progress = 0
        tvTgScanStatus.text = "Загрузка SOCKS5 со всех ботов…"

        val botsSnap = tgBots
        uiScope.launch {
            val found = withContext(Dispatchers.IO) {
                TelegramProxyTester.scanSocks5FromBots(
                    bots = botsSnap,
                    cancelFlag = tgCancelFlag,
                    maxCandidates = 500,
                    targetWorkingCount = 15,
                    onProgress = { done, total, msg ->
                        runOnUiThread {
                            pbTgScan.progress = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                            tvTgScanStatus.text = msg
                        }
                    }
                )
            }
            tgScanRunning = false
            updateScanWakeLockState()
            btnTgScanSocks.text = "▶ Подобрать SOCKS5"
            pbTgScan.progress = 100

            if (found.isNotEmpty()) {
                tgSocksPool = found
                AppSettings.saveTelegramSocksPool(this@MainActivity, found)
                SmartDnsVpnService.notifyTelegramPoolUpdated(this@MainActivity)
                tvTgScanStatus.text = "✓ Найдено ${found.size} рабочих SOCKS5 к Telegram (лучший: ${found.first().pingMs} мс)"
                Toast.makeText(this@MainActivity, "✓ Найдено ${found.size} прокси для Telegram!", Toast.LENGTH_SHORT).show()
            } else {
                tvTgScanStatus.text = "✖ Рабочих SOCKS5 не найдено — попробуйте «Найти новых ботов» или MTProto"
            }
            renderTelegramTab()
        }
    }

    private fun runTgMtprotoScan() {
        if (tgScanRunning) {
            Toast.makeText(this, "Дождитесь завершения текущего подбора", Toast.LENGTH_SHORT).show()
            return
        }
        tgScanRunning = true
        updateScanWakeLockState()
        tgCancelFlag.set(false)
        btnTgScanMtproto.text = "Поиск…"
        pbTgScan.progress = 0
        tvTgScanStatus.text = "Загрузка MTProto со всех ботов…"

        val botsSnap = tgBots
        uiScope.launch {
            val found = withContext(Dispatchers.IO) {
                TelegramProxyTester.scanMtprotoFromBots(
                    bots = botsSnap,
                    cancelFlag = tgCancelFlag,
                    onProgress = { done, total, msg ->
                        runOnUiThread {
                            pbTgScan.progress = if (total > 0) (done * 100 / total).coerceIn(0, 100) else 0
                            tvTgScanStatus.text = msg
                        }
                    }
                )
            }
            tgScanRunning = false
            updateScanWakeLockState()
            btnTgScanMtproto.text = "▶ Подобрать MTProto"
            pbTgScan.progress = 100

            if (found.isNotEmpty()) {
                tgMtprotoPool = found
                AppSettings.saveTelegramMtprotoPool(this@MainActivity, found)
                tvTgScanStatus.text = "✓ Найдено ${found.size} живых MTProto-прокси (лучший: ${found.first().pingMs} мс)"
                Toast.makeText(this@MainActivity, "✓ Найдено ${found.size} MTProto-прокси!", Toast.LENGTH_SHORT).show()
            } else {
                tvTgScanStatus.text = "✖ Живых MTProto-прокси не найдено"
            }
            renderTelegramTab()
        }
    }

    private fun runDiscoverTgBots() {
        if (tgScanRunning) {
            Toast.makeText(this, "Дождитесь завершения текущего подбора", Toast.LENGTH_SHORT).show()
            return
        }
        tgScanRunning = true
        updateScanWakeLockState()
        btnTgDiscoverBots.text = "Поиск ботов…"
        tvTgScanStatus.text = "Поиск свежих репозиториев ботов на GitHub…"

        val currentBots = tgBots
        uiScope.launch {
            val discovered = withContext(Dispatchers.IO) {
                TelegramProxyCatalog.discoverFreshBotsFromInternet(currentBots) { msg ->
                    runOnUiThread { tvTgScanStatus.text = msg }
                }
            }
            tgScanRunning = false
            updateScanWakeLockState()
            btnTgDiscoverBots.text = "🔎 Найти новых ботов"

            if (discovered.isNotEmpty()) {
                val merged = (currentBots + discovered).distinctBy { it.url.lowercase() }
                tgBots = merged
                AppSettings.saveTelegramBots(this@MainActivity, merged)
                tvTgScanStatus.text = "✓ Добавлено новых ботов из интернета: ${discovered.size}"
                Toast.makeText(this@MainActivity, "✓ Найдено новых ботов: ${discovered.size}", Toast.LENGTH_LONG).show()
            } else {
                tvTgScanStatus.text = "Новых ботов не найдено (все актуальные уже добавлены)"
                Toast.makeText(this@MainActivity, "Все актуальные боты уже в списке", Toast.LENGTH_SHORT).show()
            }
            renderTelegramTab()
        }
    }

    private fun showManageTgBotsDialog() {
        val list = tgBots.toMutableList()
        val labels = list.map { "[${it.kind.label}] ${it.name}" }.toTypedArray()
        val checked = BooleanArray(list.size) { list[it].enabled }

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Источники ботов (${list.size})")
            .setTvMultiChoiceItems(labels, checked) { which, isChecked ->
                list[which] = list[which].copy(enabled = isChecked)
            }
            .setPositiveButton("Сохранить") { _, _ ->
                tgBots = list
                AppSettings.saveTelegramBots(this, list)
                renderTelegramTab()
            }
            .setNeutralButton("＋ Свой URL") { _, _ ->
                showAddCustomTgBotDialog()
            }
            .setNegativeButton("Сбросить") { _, _ ->
                tgBots = TelegramProxyCatalog.DEFAULT_BOT_SOURCES
                AppSettings.saveTelegramBots(this, tgBots)
                renderTelegramTab()
                Toast.makeText(this, "Список ботов сброшен на стандартный", Toast.LENGTH_SHORT).show()
            }
            .showTv()
    }

    private fun showAddCustomTgBotDialog() {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 20, 40, 10)
        }
        val etName = EditText(this).apply {
            hint = "Название бота (например: Мой SOCKS5)"
            setSingleLine(true)
        }
        val etUrl = EditText(this).apply {
            hint = "https://raw.githubusercontent.com/.../socks5.txt"
            setSingleLine(true)
        }
        val cbMtproto = CheckBox(this).apply {
            text = "Это MTProto-список (иначе SOCKS5)"
        }
        box.addView(etName)
        box.addView(etUrl)
        box.addView(cbMtproto)

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Добавить источник бота")
            .setView(box)
            .setPositiveButton("Добавить") { _, _ ->
                val url = etUrl.text.toString().trim()
                if (!url.startsWith("http://") && !url.startsWith("https://")) {
                    Toast.makeText(this, "Укажите корректный http(s):// URL", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                val kind = if (cbMtproto.isChecked) TelegramBotKind.MTPROTO else TelegramBotKind.SOCKS5
                val name = etName.text.toString().trim().ifEmpty { "Свой ${kind.label}" }
                val bot = TelegramBotSource(
                    id = "custom_${System.currentTimeMillis()}",
                    name = name,
                    url = url,
                    kind = kind,
                    enabled = true,
                    isCustom = true
                )
                tgBots = tgBots + bot
                AppSettings.saveTelegramBots(this, tgBots)
                renderTelegramTab()
                Toast.makeText(this, "✓ Добавлен бот: $name", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun applyOnlyTelegramWhitelist() {
        val installedTg = TelegramProxyCatalog.KNOWN_TELEGRAM_PACKAGES.filter { pkg ->
            try {
                packageManager.getPackageInfo(pkg, 0)
                true
            } catch (_: Exception) {
                false
            }
        }.toSet()

        if (installedTg.isEmpty()) {
            Toast.makeText(this, "Telegram не найден автоматически — выберите приложение вручную", Toast.LENGTH_LONG).show()
            showAppWhitelistPickerDialog()
            return
        }

        val alreadyOnlyTg = settings.useAppWhitelist && settings.whitelistedApps == installedTg
        if (alreadyOnlyTg) {
            updateSettings(settings.copy(useAppWhitelist = false), reloadVpn = true)
            Toast.makeText(this, "Белый список выключен (через VPN идёт весь трафик)", Toast.LENGTH_SHORT).show()
        } else {
            updateSettings(
                settings.copy(
                    useAppWhitelist = true,
                    whitelistedApps = installedTg,
                    tgProxyMode = TelegramProxyMode.AUTO_VPN_TRANSPARENT.code
                ),
                reloadVpn = true
            )
            Toast.makeText(this, "✓ Через VPN идёт только Telegram (${installedTg.size} прил.)", Toast.LENGTH_LONG).show()
        }
        renderTelegramTab()
    }

    private fun openTelegramUri(uriStr: String) {
        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(uriStr)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } catch (_: Exception) {
            Toast.makeText(this, "Не удалось открыть Telegram. Скопируйте вручную: $uriStr", Toast.LENGTH_LONG).show()
        }
    }


    // ==================== ВКЛАДКА «БС / VLESS» (ОБХОД МОБИЛЬНЫХ ПРОВАЙДЕРОВ) ====================

    private fun toggleVlessMode() {
        val next = !settings.vlessEnabled
        val cachedCnt = AppSettings.getVlessDownloadedCacheCount(this)
        if (next && vlessPool.isEmpty() && cachedCnt == 0) {
            AlertDialog.Builder(this, R.style.TvDarkDialog)
                .setTitle("Списки БС/VLESS ещё не загружены")
                .setMessage("Сначала нужно на Wi-Fi нажать «📥 Загрузить списки» (чтобы сохранить ключи в офлайн-кэш), а на мобильной сети — «⚡ Проверить пинг».\n\nЗагрузить списки сейчас?")
                .setPositiveButton("📥 Загрузить списки") { _, _ ->
                    toggleVlessDownloadLists(silentBackground = false)
                }
                .setNegativeButton("Отмена", null)
                .showTv()
            return
        }
        if (next && !VlessXrayEngine.isXrayAvailable(this)) {
            Toast.makeText(
                this,
                "Ядро libxray.so не найдено в APK — соберите релиз через обновлённый GitHub Actions",
                Toast.LENGTH_LONG
            ).show()
            return
        }

        // Запоминаем ручное переключение для текущего типа сети (Wi-Fi или Мобильная),
        // чтобы авторежим не перебил выбор пользователя до реальной смены сети!
        val tKey = WifiProfileMonitor.queryCurrentNetwork(this).transportKey()
        if (tKey.isNotEmpty()) {
            AppSettings.setVlessManualOverrideForTransport(this, tKey)
        }

        val activeId = if (next && settings.vlessActiveNodeId.isBlank()) {
            vlessPool.firstOrNull()?.id.orEmpty()
        } else {
            settings.vlessActiveNodeId
        }
        updateSettings(
            settings.copy(vlessEnabled = next, vlessActiveNodeId = activeId),
            reloadVpn = VpnStateBus.isRunning()
        )
        renderVlessTab(selectActive = true)
        if (next && !VpnStateBus.isRunning()) {
            requestStartVpn()
        } else if (next) {
            Toast.makeText(this, "✓ Режим «Обход БС (VLESS)» включён — туннель переключается…", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(this, "Режим БС/VLESS выключен (возврат к SmartDNS + DPIOff)", Toast.LENGTH_SHORT).show()
        }
    }

    private fun applySelectedVlessNode(node: VlessNode, notifyUser: Boolean) {
        updateSettings(settings.copy(vlessActiveNodeId = node.id), reloadVpn = false)
        if (VpnStateBus.isRunning() && settings.vlessEnabled) {
            SmartDnsVpnService.switchVlessNode(this, node.id)
        }
        val idx = vlessPool.indexOfFirst { it.id == node.id }.coerceAtLeast(0)
        renderVlessNodeDetail(node, rankNumber = idx + 1)
        if (notifyUser) {
            Toast.makeText(this, "Выбран #${idx + 1}: ${node.name} (${node.tier.badge})", Toast.LENGTH_SHORT).show()
        }
    }

    private fun maybeQuietWifiHourlyDownloadInUi() {
        if (!settings.vlessWifiHourlySync) return
        if (vlessDownloadRunning || vlessScanRunning) return
        val net = WifiProfileMonitor.queryCurrentNetwork(this)
        if (net.kind != ActiveNetKind.WIFI && net.kind != ActiveNetKind.ETHERNET) return
        val lastMs = AppSettings.getVlessLastSyncMs(this)
        if (lastMs > 0L && System.currentTimeMillis() - lastMs < 3_600_000L) return
        toggleVlessDownloadLists(silentBackground = true)
    }

    /**
     * Кнопка 1: ТОЛЬКО загрузка свежих списков из интернета (Wi-Fi).
     * Сохраняет всё в офлайн-кэш и пополняет резерв БЕЗ переключения активного узла!
     */
    private fun toggleVlessDownloadLists(silentBackground: Boolean) {
        if (vlessDownloadRunning) {
            if (!silentBackground) {
                vlessCancelFlag.set(true)
                tvVlessScanStatus.text = "Останавливаю загрузку списков…"
            }
            return
        }
        if (vlessScanRunning) {
            if (!silentBackground) {
                Toast.makeText(this, "Сначала остановите проверку пинга", Toast.LENGTH_SHORT).show()
            }
            return
        }

        vlessDownloadRunning = true
        vlessCancelFlag.set(false)
        if (!silentBackground) {
            btnVlessDownloadLists.text = "■ Стоп"
            pbVlessScan.progress = 5
            tvVlessScanStatus.text = "📥 Загрузка списков БС из интернета (активный узел не меняется)…"
        }
        updateScanWakeLockState()

        val curSources = vlessSources
        val preferReality = settings.vlessPreferMobileReality
        val excludeRu = settings.vlessExcludeRuNodes

        uiScope.launch {
            val summary = withContext(Dispatchers.IO) {
                val effOp = MobileOperatorProfile.resolveEffective(this@MainActivity, settings.vlessOperatorCode)
                VlessSubscriptionTester.downloadListsOnly(
                    context = this@MainActivity,
                    sources = curSources,
                    excludeRuNodes = excludeRu,
                    preferMobileReality = preferReality,
                    operator = effOp,
                    cancelFlag = vlessCancelFlag,
                    onProgress = { done, total, msg ->
                        if (!silentBackground) {
                            runOnUiThread {
                                pbVlessScan.progress = (done * 100 / maxOf(1, total)).coerceIn(0, 100)
                                tvVlessScanStatus.text = msg
                            }
                        }
                    }
                )
            }
            vlessDownloadRunning = false
            btnVlessDownloadLists.text = "📥 Загрузить списки"
            updateScanWakeLockState()

            if (summary.deduplicated <= 0) {
                if (!silentBackground) {
                    pbVlessScan.progress = 0
                    val msg = "Не удалось скачать списки (на мобильной сети с БС используйте кнопку «⚡ Проверить пинг»)"
                    tvVlessScanStatus.text = "✖ $msg"
                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                }
                return@launch
            }

            // Обновляем локальный пул БЕЗ переключения активного узла!
            vlessPool = summary.reservePool
            if (VpnStateBus.isRunning() && settings.vlessEnabled) {
                SmartDnsVpnService.notifyVlessPoolUpdated(this@MainActivity)
            }
            if (!silentBackground) {
                pbVlessScan.progress = 100
            }
            val sec = maxOf(1L, summary.elapsedMs / 1000L)
            tvVlessScanStatus.text =
                "✓ Загружено за ${sec}с (${summary.succeededSources}/${summary.totalSources} ист.): " +
                    "${summary.deduplicated} узлов · в офлайн-кэше: ${summary.totalCached} · активный узел не менялся"
            renderVlessTab(selectActive = true)
            if (!silentBackground) {
                Toast.makeText(
                    this@MainActivity,
                    "✓ Списки загружены в кэш (${summary.totalCached} узлов). На мобильной сети нажмите «Проверить пинг».",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun confirmClearVlessCache() {
        if (vlessDownloadRunning || vlessScanRunning) {
            Toast.makeText(this, "Сначала остановите загрузку или проверку", Toast.LENGTH_SHORT).show()
            return
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Очистить кэш и резерв БС/VLESS?")
            .setMessage("Будут удалены все загруженные ключи (офлайн-кэш), резервный пул, локальная база CIDR/SNI и временные конфиги Xray.\n\nПосле очистки нажмите «📥 Загрузить списки».")
            .setPositiveButton("🧹 Очистить") { _, _ ->
                uiScope.launch {
                    withContext(Dispatchers.IO) {
                        AppSettings.clearVlessCacheAndPool(this@MainActivity)
                    }
                    vlessPool = emptyList()
                    updateSettings(settings.copy(vlessActiveNodeId = ""), reloadVpn = false)
                    if (!VpnStateBus.isRunning() || !VlessStateBus.snapshot.running) {
                        VlessStateBus.update(
                            VlessStateBus.snapshot.copy(
                                reserveCount = 0,
                                activeNode = null,
                                activeIndex = -1,
                                statusText = "Кэш очищен"
                            )
                        )
                    }
                    pbVlessScan.progress = 0
                    tvVlessScanStatus.text = "🧹 Кэш и резерв очищены — нажмите «📥 Загрузить списки»"
                    renderVlessTab(selectActive = false)
                    renderHomeVlessWidget(VlessStateBus.snapshot)
                    Toast.makeText(this@MainActivity, "✓ Кэш и резерв VLESS очищены", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    /**
     * Кнопка 2: ТОЛЬКО проверка пинга и реальный Xray-тест по локальному кэшу (работает на мобильной сети без GitHub!).
     */
    private fun toggleVlessTestLocalPool() {
        if (vlessScanRunning) {
            vlessCancelFlag.set(true)
            tvVlessScanStatus.text = "Останавливаю проверку пинга…"
            return
        }
        if (vlessDownloadRunning) {
            Toast.makeText(this, "Дождитесь завершения загрузки списков", Toast.LENGTH_SHORT).show()
            return
        }
        val cachedCnt = AppSettings.getVlessDownloadedCacheCount(this)
        if (cachedCnt == 0 && vlessPool.isEmpty()) {
            AlertDialog.Builder(this, R.style.TvDarkDialog)
                .setTitle("Локальный кэш списков пуст")
                .setMessage("В памяти ещё нет загруженных ключей БС. Сначала нажмите «📥 Загрузить списки» (лучше по Wi-Fi), затем можно проверять пинг на любой мобильной сети.")
                .setPositiveButton("📥 Загрузить сейчас") { _, _ ->
                    toggleVlessDownloadLists(silentBackground = false)
                }
                .setNegativeButton("Закрыть", null)
                .showTv()
            return
        }

        vlessScanRunning = true
        vlessCancelFlag.set(false)
        btnVlessTestPool.text = "■ Стоп"
        pbVlessScan.progress = 2
        tvVlessScanStatus.text = "⚡ Проверка пинга и скорости по локальному кэшу (без GitHub)…"
        updateScanWakeLockState()

        val preferReality = settings.vlessPreferMobileReality
        val excludeRu = settings.vlessExcludeRuNodes
        val sortMode = vlessSortMode

        uiScope.launch {
            val summary = withContext(Dispatchers.IO) {
                val effOp = MobileOperatorProfile.resolveEffective(this@MainActivity, settings.vlessOperatorCode)
                VlessSubscriptionTester.testLocalNodesOnly(
                    context = this@MainActivity,
                    preferMobileReality = preferReality,
                    excludeRuNodes = excludeRu,
                    sortMode = sortMode,
                    operator = effOp,
                    cancelFlag = vlessCancelFlag,
                    onProgress = { done, total, msg ->
                        runOnUiThread {
                            pbVlessScan.progress = (done * 100 / maxOf(1, total)).coerceIn(0, 100)
                            tvVlessScanStatus.text = msg
                        }
                    }
                )
            }
            vlessScanRunning = false
            btnVlessTestPool.text = "⚡ Проверить пинг"
            updateScanWakeLockState()

            if (summary.workingNodes.isEmpty()) {
                pbVlessScan.progress = 0
                val hint = "Из ${summary.deduplicated} узлов в кэше (TCP: ${summary.tcpReachable}) ни один не ответил на текущей сети"
                tvVlessScanStatus.text = "✖ $hint"
                Toast.makeText(this@MainActivity, hint, Toast.LENGTH_LONG).show()
                return@launch
            }

            vlessPool = summary.workingNodes
            AppSettings.saveVlessPool(this@MainActivity, vlessPool)
            val best = vlessPool.first()

            // Если VLESS сейчас работает и текущий активный узел жив в новом списке — НЕ рвём его, только обновляем резерв!
            // Если VPN выключен или старый узел мёртв — ставим лучший #1.
            val curLiveNode = VlessStateBus.snapshot.activeNode
            val keepCurrent = VpnStateBus.isRunning() && settings.vlessEnabled &&
                curLiveNode != null && vlessPool.any { it.id == curLiveNode.id }

            if (!keepCurrent) {
                updateSettings(settings.copy(vlessActiveNodeId = best.id), reloadVpn = false)
            }
            if (VpnStateBus.isRunning() && settings.vlessEnabled) {
                SmartDnsVpnService.notifyVlessPoolUpdated(this@MainActivity)
                if (!keepCurrent) {
                    SmartDnsVpnService.switchVlessNode(this@MainActivity, best.id)
                }
            }

            pbVlessScan.progress = 100
            val sec = maxOf(1L, summary.elapsedMs / 1000L)
            val modeTag = if (summary.usedXrayRealTest) "Xray тест" else "TCP-пинг"
            val realityCnt = vlessPool.count { it.tier.rank <= 2 }
            val xhttpCnt = vlessPool.count { it.tier.rank == 3 }
            tvVlessScanStatus.text =
                "✓ Проверено за ${sec}с ($modeTag): в резерве ${vlessPool.size} живых узлов " +
                    "(Reality: $realityCnt · XHTTP: $xhttpCnt · TCP: ${summary.tcpReachable})"
            renderVlessTab(selectActive = true)
            Toast.makeText(
                this@MainActivity,
                "✓ В резерве ${vlessPool.size} пингующих узлов! Топ-1: ${best.name} (${best.effectivePingMs()}мс)",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private fun renderVlessRuntime(snap: VlessRuntimeSnapshot) {
        if (!::tvVlessLiveStatus.isInitialized) return
        val hasBin = VlessXrayEngine.isXrayAvailable(this)
        val ccTag = if (snap.exitCountry.isNotBlank()) " [${snap.exitCountry}]" else ""
        val gemTag = if (snap.geminiOk) " · Gem✓" else ""
        val dataTag = if (snap.dataOk) " · 24КБ✓" else ""
        tvVlessLiveStatus.text = when {
            !hasBin -> "⚠ Ядро libxray.so не встроено (нужна сборка APK через GitHub Actions)"
            snap.running -> {
                val activeName = snap.activeNode?.name?.take(20) ?: "VLESS"
                val pingTxt = if (snap.lastPingMs in 1..8999) "${snap.lastPingMs} мс" else "—"
                val foTxt = if (snap.failovers > 0) " · перекл.: ${snap.failovers}" else ""
                "✓ Активен #${snap.activeIndex + 1}/${snap.reserveCount}: $activeName · $pingTxt$ccTag$gemTag$dataTag$foTxt"
            }
            settings.vlessEnabled -> "Режим БС/VLESS выбран (резерв: ${vlessPool.size}) — включите VPN на Главной"
            else -> "Выключен (на Wi-Fi по умолчанию ВЫКЛ) · Резерв: ${vlessPool.size}"
        }
        tvVlessLiveStatus.setTextColor(
            Color.parseColor(
                when {
                    !hasBin -> "#FBBF24"
                    snap.running -> "#34D399"
                    settings.vlessEnabled -> "#38BDF8"
                    else -> "#93A7C6"
                }
            )
        )
        renderHomeVlessWidget(snap)

        // Как только VLESS поднялся или переключился на другой узел — очищаем старые красные плитки и сразу перепроверяем!
        val triggerKey = if (snap.running) "ON:${snap.activeNode?.id.orEmpty()}" else "OFF"
        if (triggerKey != lastVlessTileTriggerKey) {
            lastVlessTileTriggerKey = triggerKey
            clearLiveTileProbes()
            updateServiceStatusTiles()
            if (snap.running && isActivityVisible) {
                scheduleTileProbeBurst(2500L, requireVlessRunning = true)
            }
        }
    }

    private fun renderHomeVlessWidget(snap: VlessRuntimeSnapshot) {
        if (!::btnHomeVlessToggle.isInitialized) return
        val hasBin = VlessXrayEngine.isXrayAvailable(this)
        val autoTag = if (settings.vlessAutoNetworkSwitch) " · авто" else ""

        btnHomeVlessToggle.setBackgroundResource(
            if (settings.vlessEnabled) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle
        )
        btnHomeVlessToggle.text = if (settings.vlessEnabled) {
            "🛡 БС/VLESS: ВКЛ$autoTag"
        } else {
            "🛡 БС/VLESS: ВЫКЛ$autoTag"
        }

        val showNextActive = VpnStateBus.isRunning() && settings.vlessEnabled
        btnHomeVlessNext.text = if (showNextActive) "⏭ Резерв" else "⚙ Вкладка БС"
        btnHomeVlessNext.setTextColor(Color.parseColor(if (showNextActive) "#FBBF24" else "#38BDF8"))

        val selectedFallback = if (settings.vlessActiveNodeId.isNotBlank()) {
            vlessPool.firstOrNull { it.id == settings.vlessActiveNodeId }
        } else null
        val displayNode = snap.activeNode ?: selectedFallback ?: vlessPool.firstOrNull()
        val totalReserve = if (snap.reserveCount > 0) snap.reserveCount else vlessPool.size

        tvHomeVlessNodeStatus.text = when {
            !hasBin -> "⚠ Ядро libxray.so не встроено · Соберите APK через GitHub Actions"
            snap.running && displayNode != null -> {
                val idxNum = if (snap.activeIndex >= 0) snap.activeIndex + 1 else 1
                val pingVal = if (snap.lastPingMs in 1..8999) snap.lastPingMs else displayNode.effectivePingMs()
                val pingTxt = if (pingVal in 1..8999) "${pingVal} мс" else "—"
                val cc = snap.exitCountry.ifBlank { displayNode.exitCountry }
                val ccTag = if (cc.isNotBlank()) " [$cc]" else ""
                val gemTag = if (snap.geminiOk || displayNode.hasGeminiAccess()) " · Gem✓" else ""
                val foTxt = if (snap.failovers > 0) " · ⟳${snap.failovers}" else ""
                "● #$idxNum/$totalReserve$ccTag ${displayNode.tier.badge} · ${displayNode.name.take(18)} · $pingTxt$gemTag$foTxt"
            }
            settings.vlessEnabled && displayNode != null -> {
                val pVal = displayNode.effectivePingMs()
                val pTxt = if (pVal in 1..8999) " (${pVal} мс)" else ""
                "Готов к запуску: ${displayNode.tier.badge} · ${displayNode.name.take(22)}$pTxt · резерв $totalReserve"
            }
            settings.vlessEnabled -> {
                "БС/VLESS включён, но резерв пуст · Нажмите здесь, чтобы загрузить списки →"
            }
            totalReserve > 0 -> {
                val topName = displayNode?.name?.take(20).orEmpty()
                "БС/VLESS выкл. (Wi-Fi) · Резерв: $totalReserve узлов ($topName) · Открыть →"
            }
            else -> {
                val cacheCnt = AppSettings.getVlessDownloadedCacheCount(this)
                if (cacheCnt > 0) {
                    "БС/VLESS выкл. · В офлайн-кэше $cacheCnt узлов · Проверить пинг →"
                } else {
                    "БС/VLESS выкл. · Списки не загружены · Нажмите, чтобы загрузить →"
                }
            }
        }
        tvHomeVlessNodeStatus.setTextColor(
            Color.parseColor(
                when {
                    !hasBin -> "#FBBF24"
                    snap.running -> "#34D399"
                    settings.vlessEnabled -> "#38BDF8"
                    else -> "#93A7C6"
                }
            )
        )
    }

    private fun renderVlessTab(selectActive: Boolean) {
        if (!::btnVlessToggleMode.isInitialized) return

        btnVlessToggleMode.setBackgroundResource(if (settings.vlessEnabled) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessToggleMode.text = if (settings.vlessEnabled) {
            "● Обход БС (VLESS): ВКЛЮЧЁН (туннель через Xray)"
        } else {
            "○ Обход БС (VLESS): ВЫКЛ — нажмите чтобы включить"
        }

        btnVlessPreferReality.setBackgroundResource(if (settings.vlessPreferMobileReality) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessPreferReality.text = if (settings.vlessPreferMobileReality) "★ Reality+Vision: ВКЛ" else "★ Reality+Vision: ВЫКЛ"

        btnVlessAutoFailover.setBackgroundResource(if (settings.vlessAutoFailover) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessAutoFailover.text = if (settings.vlessAutoFailover) "⟳ Авторезерв: ВКЛ" else "⟳ Авторезерв: ВЫКЛ"

        btnVlessBypassRu.setBackgroundResource(if (settings.vlessBypassRuDirect) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessBypassRu.text = if (settings.vlessBypassRuDirect) "🇷🇺 .ru напрямую: ВКЛ" else "🇷🇺 .ru напрямую: ВЫКЛ"

        btnVlessExcludeRu.setBackgroundResource(if (settings.vlessExcludeRuNodes) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessExcludeRu.text = if (settings.vlessExcludeRuNodes) "Без РФ-узлов: ВКЛ" else "Без РФ-узлов: ВЫКЛ"

        btnVlessAutoNetSwitch.setBackgroundResource(if (settings.vlessAutoNetworkSwitch) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessAutoNetSwitch.text = if (settings.vlessAutoNetworkSwitch) "📶 Авто-БС (Моб/Wi-Fi): ВКЛ" else "📶 Авто-БС (Моб/Wi-Fi): ВЫКЛ"

        btnVlessWifiHourlySync.setBackgroundResource(if (settings.vlessWifiHourlySync) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessWifiHourlySync.text = if (settings.vlessWifiHourlySync) "🕐 Wi-Fi автозагрузка 1ч: ВКЛ" else "🕐 Wi-Fi автозагрузка 1ч: ВЫКЛ"

        btnVlessSortRating.setBackgroundResource(if (vlessSortMode == VlessSortMode.BY_RATING) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessSortPing.setBackgroundResource(if (vlessSortMode == VlessSortMode.BY_PING) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnVlessSortCoverage.setBackgroundResource(if (vlessSortMode == VlessSortMode.BY_COVERAGE) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)

        renderVlessOperatorSpinner()
        val chosenOp = MobileOperatorProfile.fromCode(settings.vlessOperatorCode)
        val (simOp, simName) = MobileOperatorProfile.detectSimOperator(this)
        val effOp = if (chosenOp == MobileOperatorProfile.AUTO) simOp else chosenOp
        val opSources = VlessCatalog.sourcesForOperator(vlessSources, effOp)
        val cidrCnt = WhitelistCidrCache.getCidrCount()
        tvVlessOperatorHint.text = buildString {
            if (chosenOp == MobileOperatorProfile.AUTO) {
                val simTxt = if (simName.isNotBlank()) "$simName → ${simOp.title}" else simOp.title
                append("SIM: $simTxt · ")
            }
            append(effOp.shortHint)
            if (cidrCnt > 0) append(" (CIDR-база: $cidrCnt подсетей)")
        }
        if (!vlessDownloadRunning) {
            val opShort = effOp.title.substringBefore(" (")
            btnVlessDownloadLists.text = if (effOp == MobileOperatorProfile.ALL) "📥 Загрузить списки" else "📥 Загрузить ($opShort)"
        }

        val enSrc = opSources.size
        val custSrc = vlessSources.count { it.isCustom }
        val cacheCnt = AppSettings.getVlessDownloadedCacheCount(this)
        val lastMs = AppSettings.getVlessLastSyncMs(this)
        val syncTimeStr = if (lastMs > 0L) {
            java.text.SimpleDateFormat("HH:mm", Locale.getDefault()).format(java.util.Date(lastMs))
        } else "ещё не загружались"
        tvVlessSourcesSummary.text =
            "Источников: $enSrc/${vlessSources.size}" +
                (if (custSrc > 0) " (своих: $custSrc)" else "") +
                " · Офлайн-кэш: $cacheCnt узлов · Загружено: $syncTimeStr"

        renderVlessRuntime(VlessStateBus.snapshot)

        if (vlessPool.isEmpty()) {
            val emptyAd = ArrayAdapter(this, R.layout.item_spinner_dark, listOf("— Резерв пуст: загрузите списки и проверьте пинг —")).apply {
                setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
            }
            suppressVlessSpinner = true
            spinnerVlessNodes.adapter = emptyAd
            spinnerVlessNodes.post { suppressVlessSpinner = false }
            tvVlessSelectedSummary.text = "Резерв пока пуст (кэш: $cacheCnt узлов)."
            tvVlessNodeDetail.text = "1. На Wi-Fi нажмите «📥 Загрузить списки» (дальше будет обновляться само раз в час).\n2. На мобильной сети нажмите «⚡ Проверить пинг» — программа без GitHub отберёт все пингующие узлы в резерв."
            return
        }

        val labels = vlessPool.mapIndexed { idx, n -> n.shortSpinnerLabel(rankNumber = idx + 1) }
        val adapter = ArrayAdapter(this, R.layout.item_spinner_dark, labels).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
        }
        val selIdx = if (selectActive && settings.vlessActiveNodeId.isNotBlank()) {
            vlessPool.indexOfFirst { it.id == settings.vlessActiveNodeId }.takeIf { it >= 0 } ?: 0
        } else 0

        suppressVlessSpinner = true
        spinnerVlessNodes.adapter = adapter
        spinnerVlessNodes.setSelection(selIdx, false)
        spinnerVlessNodes.post { suppressVlessSpinner = false }

        renderVlessNodeDetail(vlessPool[selIdx], rankNumber = selIdx + 1)
    }

    private fun renderVlessNodeDetail(node: VlessNode, rankNumber: Int) {
        val gemCnt = vlessPool.count { it.hasGeminiAccess() }
        val dataCnt = vlessPool.count { it.hasRealData() }
        val realityCnt = vlessPool.count { it.tier.rank <= 2 }
        tvVlessSelectedSummary.text =
            "Выбран #$rankNumber из ${vlessPool.size} · ${node.tier.badge} · ${node.effectivePingMs()} мс " +
                "(Gemini✓: $gemCnt · 24КБ✓: $dataCnt · Reality: $realityCnt)"

        val sb = StringBuilder()
        sb.appendLine(node.detailBlock())
        sb.appendLine()
        sb.appendLine("─── ТОП РЕЗЕРВА (ВСЕГО ${vlessPool.size} ПИНГУЮЩИХ) ───")
        for (i in 0 until minOf(25, vlessPool.size)) {
            val n = vlessPool[i]
            val mark = if (n.id == node.id) "▶" else " "
            val p = n.effectivePingMs().let { if (it in 1..8999) "${it}мс" else "—" }
            val cov = if (n.totalTargets > 0) "${n.passedTargets}/${n.totalTargets}" else "TCP"
            val gMark = if (n.hasGeminiAccess()) " Gem✓" else ""
            val cMark = if (n.exitCountry.isNotBlank()) " [${n.exitCountry}]" else ""
            sb.appendLine("$mark#${i + 1} [$p|$cov]$gMark$cMark ${n.tier.badge} · ${n.name.take(18)} (${n.sni.ifBlank { n.host }.take(16)})")
        }
        if (vlessPool.size > 25) {
            sb.appendLine("… и ещё ${vlessPool.size - 25} резервных узлов в списке выбора выше.")
        }
        tvVlessNodeDetail.text = sb.toString().trim()
    }

    private fun showVlessSourcesManagerDialog() {
        val list = vlessSources.toMutableList()
        val labels = list.map { s ->
            val tag = if (s.isCustom) "[Свой] " else ""
            "$tag${s.name}\n${s.url.take(64)}"
        }.toTypedArray()
        val checked = list.map { it.enabled }.toBooleanArray()

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Подписки БС/VLESS (${list.size})")
            .setTvMultiChoiceItems(labels, checked) { which, isChecked ->
                if (which in list.indices) {
                    list[which] = list[which].copy(enabled = isChecked)
                }
            }
            .setPositiveButton("Сохранить") { _, _ ->
                vlessSources = list
                AppSettings.saveVlessSources(this, vlessSources)
                renderVlessTab(selectActive = true)
                Toast.makeText(this, "✓ Сохранено (${vlessSources.count { it.enabled }} активных)", Toast.LENGTH_SHORT).show()
            }
            .setNeutralButton("Сбросить стандартные") { _, _ ->
                AppSettings.resetVlessSources(this)
                vlessSources = AppSettings.loadVlessSources(this)
                renderVlessTab(selectActive = true)
                Toast.makeText(this, "Список подписок сброшен на стандартный (${vlessSources.size})", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun showAddCustomVlessUrlDialog() {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 20, 40, 10)
        }
        val etName = EditText(this).apply {
            hint = "Название (например: Мой список БС)"
            setSingleLine(true)
        }
        val etUrl = EditText(this).apply {
            hint = "https://... (ссылка на подписку) ИЛИ vless://..."
            setSingleLine(false)
            maxLines = 4
        }
        box.addView(etName)
        box.addView(etUrl)

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Добавить свою ссылку или ключ VLESS")
            .setMessage("Можно вставить URL подписки (GitHub, hub.mos.ru, gitverse.ru, Base64/plain) либо напрямую один/несколько ключей vless://, trojan://, ss://, vmess://")
            .setView(box)
            .setPositiveButton("Добавить") { _, _ ->
                val raw = etUrl.text.toString().trim()
                if (raw.isEmpty()) {
                    Toast.makeText(this, "Поле ссылки/ключа пустое", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                val isDirectKey = raw.startsWith("vless://", ignoreCase = true) ||
                    raw.startsWith("trojan://", ignoreCase = true) ||
                    raw.startsWith("ss://", ignoreCase = true) ||
                    raw.startsWith("vmess://", ignoreCase = true)

                if (isDirectKey) {
                    val customName = etName.text.toString().trim().ifEmpty { "Свой ключ" }
                    val curPoolSnap = vlessPool
                    val curSortMode = vlessSortMode
                    val preferReality = settings.vlessPreferMobileReality
                    val opCode = settings.vlessOperatorCode
                    uiScope.launch {
                        val res = withContext(Dispatchers.IO) {
                            val parsed = VlessCatalog.parseSubscriptionText(raw, customName)
                            if (parsed.isEmpty()) {
                                return@withContext null
                            }
                            val marked = parsed.map { it.copy(ok = true, targetDetails = "Добавлен вручную") }
                            val merged = LinkedHashMap<String, VlessNode>()
                            for (n in marked) merged[n.id] = n
                            for (n in curPoolSnap) merged.putIfAbsent(n.id, n)
                            val scoringOp = MobileOperatorProfile.resolveScoringProfile(this@MainActivity, opCode)
                            val sorted = VlessCatalog.sortPool(merged.values.toList(), curSortMode, preferReality, scoringOp)
                            AppSettings.saveVlessPool(this@MainActivity, sorted)
                            AppSettings.mergeDownloadedIntoCacheAndReserve(this@MainActivity, marked, preferReality)
                            marked to sorted
                        }
                        if (isFinishing || isDestroyed) return@launch
                        if (res == null) {
                            Toast.makeText(this@MainActivity, "Не удалось распознать VLESS/Trojan/SS ключ", Toast.LENGTH_LONG).show()
                            return@launch
                        }
                        val (marked, sorted) = res
                        vlessPool = sorted
                        val first = marked.first()
                        if (settings.vlessActiveNodeId.isBlank()) {
                            updateSettings(settings.copy(vlessActiveNodeId = first.id), reloadVpn = false)
                        }
                        SmartDnsVpnService.notifyVlessPoolUpdated(this@MainActivity)
                        renderVlessTab(selectActive = true)
                        Toast.makeText(this@MainActivity, "✓ Добавлено ключей: ${marked.size} (${first.tier.badge})", Toast.LENGTH_LONG).show()
                    }
                    return@setPositiveButton
                }

                if (!raw.startsWith("http://", ignoreCase = true) && !raw.startsWith("https://", ignoreCase = true)) {
                    Toast.makeText(this, "Укажите http(s):// ссылку или ключ vless://", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }

                val normUrl = VlessCatalog.normalizeSubscriptionUrl(raw)
                val name = etName.text.toString().trim().ifEmpty { "Свой список БС" }
                val src = VlessSubSource(
                    id = "custom_vless_${System.currentTimeMillis()}",
                    name = name,
                    url = normUrl,
                    category = "Свой источник",
                    enabled = true,
                    isCustom = true
                )
                vlessSources = listOf(src) + vlessSources
                AppSettings.saveVlessSources(this, vlessSources)
                renderVlessTab(selectActive = true)
                Toast.makeText(this, "✓ Добавлена подписка: $name", Toast.LENGTH_SHORT).show()

                AlertDialog.Builder(this, R.style.TvDarkDialog)
                    .setTitle("Подписка добавлена")
                    .setMessage("Источник «$name» сохранён и включён.\nЗагрузить списки в кэш сейчас?")
                    .setPositiveButton("📥 Загрузить списки") { _, _ -> toggleVlessDownloadLists(silentBackground = false) }
                    .setNegativeButton("Позже", null)
                    .showTv()
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }


    private fun renderVlessOperatorSpinner() {
        if (!::spinnerVlessOperator.isInitialized) return
        val (simOp, simName) = MobileOperatorProfile.detectSimOperator(this)
        val allOps = MobileOperatorProfile.values()
        val labels = allOps.map { op ->
            if (op == MobileOperatorProfile.AUTO) {
                val det = if (simName.isNotBlank()) "$simName → ${simOp.title}" else simOp.title
                "Авто ($det)"
            } else {
                op.title
            }
        }
        val selIdx = allOps.indexOfFirst { it.code == settings.vlessOperatorCode }.coerceAtLeast(0)
        val ad = ArrayAdapter(this, R.layout.item_spinner_dark, labels).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
        }
        suppressVlessOperatorSpinner = true
        spinnerVlessOperator.adapter = ad
        spinnerVlessOperator.setSelection(selIdx, false)
        spinnerVlessOperator.post { suppressVlessOperatorSpinner = false }
    }

    // ==================== ПОДМЕНЮ «✨ ДОП. ФУНКЦИИ (PLUS)» В НАСТРОЙКАХ ====================

    private fun refreshHostCacheCountAsync() {
        if (hostCacheRefreshInFlight) return
        hostCacheRefreshInFlight = true
        uiScope.launch {
            val cnt = try {
                withContext(Dispatchers.IO) {
                    PlusBlobAndFlowsealManager.countHostCacheEntries(this@MainActivity)
                }
            } finally {
                hostCacheRefreshInFlight = false
            }
            cachedHostCacheCount = cnt
            if (!isFinishing && !isDestroyed) {
                renderPlusSubmenu()
            }
        }
    }

    private fun ensureTgWsAvailabilityAsync() {
        if (tgWsAvailCheckInFlight || cachedTgWsAvailable != null) return
        tgWsAvailCheckInFlight = true
        uiScope.launch {
            val avail = try {
                withContext(Dispatchers.IO) {
                    TgWsPlusManager.isAvailable()
                }
            } finally {
                tgWsAvailCheckInFlight = false
            }
            cachedTgWsAvailable = avail
            if (!isFinishing && !isDestroyed) {
                renderPlusSubmenu()
            }
        }
    }

    private fun renderPlusSubmenu() {
        if (!::tvPlusSubmenuBadge.isInitialized) return

        val tgState = TgWsPlusManager.state
        var activeCount = 0
        if (settings.plusAiMalwDotEnabled) activeCount++
        if (settings.plusBypassRuApps) activeCount++
        if (settings.plusTgWsEnabled || tgState.running) activeCount++
        if (settings.plusBlobsEnabled) activeCount++
        if (settings.plusHostAutolearnEnabled) activeCount++

        val arrow = if (plusSubmenuExpanded) "▴" else "▾"
        tvPlusSubmenuBadge.text = if (activeCount > 0) "ВКЛ $activeCount/5 $arrow" else "0/5 $arrow"
        tvPlusSubmenuSub.text = "Ядро ciadpi 17.3-max · DoT malw.link · РФ-банки · TG WS · Блобы · Host Autolearn"
        tvPlusSubmenuBadge.setTextColor(Color.parseColor(if (activeCount > 0) "#34D399" else "#A78BFA"))
        layoutPlusSubmenuBody.visibility = if (plusSubmenuExpanded) View.VISIBLE else View.GONE

        setToggleLabel(tvPlusMalwDotState, settings.plusAiMalwDotEnabled)
        val dotServerLabel = settings.plusCustomAiDotEndpoint.ifBlank { "dns.malw.link:853" }
        tvPlusMalwDotSub.text = if (settings.plusAiMalwDotEnabled) {
            "Активно: $dotServerLabel (AI-домены → DoT, при сбое откат на основной SmartDNS)"
        } else {
            "Сервер: $dotServerLabel · Выкл. (работает ваш стандартный SmartDNS)"
        }
        btnPlusCustomDot.text = if (settings.plusCustomAiDotEndpoint.isNotBlank()) {
            "⚙ DoT: ${settings.plusCustomAiDotEndpoint.take(18)}"
        } else {
            "⚙ Свой DoT (tls://…)"
        }

        setToggleLabel(tvPlusRuBypassState, settings.plusBypassRuApps)
        val foundStr = if (cachedInstalledRuAppsCount >= 0) "Найдено: $cachedInstalledRuAppsCount прил." else "База: ${RuAppBypassCatalog.RU_BYPASS_PACKAGES.size} прил."
        tvPlusRuBypassSub.text = when {
            settings.plusBypassRuApps && settings.useAppWhitelist ->
                "⚠ Включён «Белый список» — автообход сработает, когда Белый список выключен ($foundStr)"
            settings.plusBypassRuApps ->
                "Активно: $foundStr (Сбер, Т-Банк, Альфа, ВТБ, Ozon, WB, Госуслуги идут мимо VPN)"
            else ->
                "$foundStr · Сбер, Т-Банк, Альфа, ВТБ, Ozon, WB, Госуслуги напрямую"
        }

        val tgAvail = cachedTgWsAvailable ?: Build.SUPPORTED_ABIS.any { it.startsWith("arm", ignoreCase = true) }
        if (plusSubmenuExpanded && cachedTgWsAvailable == null) {
            ensureTgWsAvailabilityAsync()
        }
        if (!tgAvail) {
            tvPlusTgWsState.text = "НЕТ ABI"
            tvPlusTgWsState.setTextColor(Color.parseColor("#FBBF24"))
            tvPlusTgWsSub.text = "Библиотека libtgwsproxy.so поддерживает ARM / ARM64 (на x86 недоступна)"
        } else if (tgState.running) {
            tvPlusTgWsState.text = "ВКЛ :${tgState.port}"
            tvPlusTgWsState.setTextColor(Color.parseColor("#34D399"))
            val domTag = if (tgState.activeDomain.isNotBlank()) " · CF: ${tgState.activeDomain}" else ""
            tvPlusTgWsSub.text = "● Работает на 127.0.0.1:${tgState.port}$domTag (не мешает SOCKS5-релею)"
        } else {
            setToggleLabel(tvPlusTgWsState, false)
            tvPlusTgWsSub.text = if (tgState.lastError.isNotBlank()) {
                "⚠ ${tgState.lastError}"
            } else {
                "Локальный Rust-мост MTProto WS (127.0.0.1:1443) — работает без списков SOCKS5"
            }
        }
        btnPlusTgWsConnect.alpha = if (tgState.running) 1.0f else 0.55f

        setToggleLabel(tvPlusBlobsState, settings.plusBlobsEnabled)
        tvPlusBlobsSub.text = if (settings.plusBlobsEnabled) {
            "Активно: +24 стратегии ciadpi 17.3-max с .bin-блобами, --autottl, --tls-pad и Discord UDP в DPIOff"
        } else {
            "27 фейковых .bin-блобов + 24 стратегии ciadpi 17.3-max + списки Flowseal для DPIOff"
        }

        setToggleLabel(tvPlusHostAutolearnState, settings.plusHostAutolearnEnabled)
        if (plusSubmenuExpanded && cachedHostCacheCount < 0) {
            refreshHostCacheCountAsync()
        }
        val hcTxt = if (cachedHostCacheCount >= 0) cachedHostCacheCount.toString() else "…"
        tvPlusHostAutolearnSub.text = if (settings.plusHostAutolearnEnabled) {
            "Активно: --host-cache-file (обучено доменов: $hcTxt · привязано к текущей стратегии)"
        } else {
            "Ядро ciadpi 17.3-max · Запоминает рабочую группу по SNI/домену (в кэше: $hcTxt)"
        }
    }

    private fun applyRecommendedCiadpiMaxMode() {
        uiScope.launch {
            withContext(Dispatchers.IO) {
                PlusBlobAndFlowsealManager.ensureBlobsExtracted(this@MainActivity)
            }
            val cmd = PlusBlobAndFlowsealManager.RECOMMENDED_CIADPI_MAX_STRATEGY
            updateSettings(
                settings.copy(
                    dpiEnabled = true,
                    dpiCommand = cmd,
                    plusBlobsEnabled = true,
                    plusHostAutolearnEnabled = true
                ),
                reloadVpn = VpnStateBus.isRunning()
            )
            renderSettings()
            renderDpiScanTab(selectActive = true)
            renderPlusSubmenu()
            Toast.makeText(
                this@MainActivity,
                "✓ Включён режим ciadpi 17.3-max (YouTube + Discord + .bin-блобы + Host Autolearn)",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private fun showPlusCustomDotDialog() {
        val input = EditText(this).apply {
            hint = "dns.malw.link или tls://host:853|1.2.3.4"
            setText(settings.plusCustomAiDotEndpoint)
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#94A3B8"))
            setPadding(36, 28, 36, 28)
            setSingleLine(true)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Свой AI DoT-сервер (Plus)")
            .setMessage("Оставьте пустым для встроенного dns.malw.link:853, либо укажите свой DoT (tls://host:853).")
            .setView(input)
            .setPositiveButton("Сохранить") { _, _ ->
                val v = input.text.toString().trim()
                if (v.isNotEmpty() && PlusDotResolver.parseCustomDotSpec(v) == null) {
                    Toast.makeText(this, "Некорректный формат DoT (пример: dns.malw.link или tls://host:853)", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                updateSettings(settings.copy(plusCustomAiDotEndpoint = v), reloadVpn = false)
                if (VpnStateBus.isRunning()) SmartDnsVpnService.clearCache(this)
                renderPlusSubmenu()
                Toast.makeText(this, if (v.isEmpty()) "Используется dns.malw.link:853" else "✓ Сохранён DoT: $v", Toast.LENGTH_SHORT).show()
            }
            .setNeutralButton("Сбросить") { _, _ ->
                updateSettings(settings.copy(plusCustomAiDotEndpoint = ""), reloadVpn = false)
                renderPlusSubmenu()
            }
            .setNegativeButton("Отмена", null)
            .showTv()
    }

    private fun runPlusDotLiveProbe() {
        btnPlusTestDot.isEnabled = false
        btnPlusTestDot.text = "⟳ Тест…"
        val customEp = settings.plusCustomAiDotEndpoint
        uiScope.launch {
            val res = withContext(Dispatchers.IO) { PlusDotResolver.probeMalwDotLive(customEp) }
            btnPlusTestDot.isEnabled = true
            btnPlusTestDot.text = "⚡ Тест DoT"
            AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                .setTitle("Тест AI DoT (${res.rttMs} мс)")
                .setMessage("Сервер: ${res.serverLabel}\nДомен: gemini.google.com\nРезультат: ${res.detail}")
                .setPositiveButton("ОК", null)
                .showTv()
        }
    }

    private fun showPlusInstalledRuAppsDialog() {
        uiScope.launch {
            val installed = withContext(Dispatchers.IO) { RuAppBypassCatalog.findInstalledRuApps(this@MainActivity) }
            cachedInstalledRuAppsCount = installed.size
            renderPlusSubmenu()
            val body = if (installed.isEmpty()) {
                "Из ${RuAppBypassCatalog.RU_BYPASS_PACKAGES.size} российских банков, маркетплейсов и госсервисов на этом устройстве пока ничего не найдено."
            } else {
                "Найдено ${installed.size} из ${RuAppBypassCatalog.RU_BYPASS_PACKAGES.size} приложений:\n\n" +
                    installed.joinToString("\n") { "• ${it.first} (${it.second})" }
            }
            AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                .setTitle("🏦 РФ-приложения для автообхода")
                .setMessage(body)
                .setPositiveButton("ОК", null)
                .showTv()
        }
    }

    private fun togglePlusTgWsProxy() {
        val knownAvail = cachedTgWsAvailable
        if (knownAvail == null) {
            tvPlusTgWsState.text = "ПРОВЕРКА…"
            tvPlusTgWsState.setTextColor(Color.parseColor("#38BDF8"))
            uiScope.launch {
                val avail = withContext(Dispatchers.IO) { TgWsPlusManager.isAvailable() }
                cachedTgWsAvailable = avail
                if (!isFinishing && !isDestroyed) {
                    togglePlusTgWsProxy()
                }
            }
            return
        }
        if (!knownAvail) {
            Toast.makeText(this, "libtgwsproxy.so поддерживается только на ARM / ARM64 устройствах", Toast.LENGTH_LONG).show()
            return
        }
        val turningOn = !TgWsPlusManager.isRunning()
        updateSettings(settings.copy(plusTgWsEnabled = turningOn), reloadVpn = false)
        if (turningOn) {
            tvPlusTgWsState.text = "СТАРТ…"
            tvPlusTgWsState.setTextColor(Color.parseColor("#38BDF8"))
            TgWsPlusManager.startAsync(this) { ok, msg ->
                runOnUiThread {
                    if (!ok) updateSettings(settings.copy(plusTgWsEnabled = false), reloadVpn = false)
                    renderPlusSubmenu()
                    Toast.makeText(this, if (ok) "✓ TG WS-прокси: $msg" else "✖ $msg", Toast.LENGTH_LONG).show()
                }
            }
        } else {
            TgWsPlusManager.stopAsync {
                runOnUiThread {
                    renderPlusSubmenu()
                    Toast.makeText(this, "TG WS-прокси остановлен", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun showPlusTgWsConfigDialog() {
        TgWsPlusManager.refreshStats(this)
        val st = TgWsPlusManager.state
        val items = arrayOf(
            "Cloudflare WS режим: ${if (settings.plusTgWsCfEnabled) "ВКЛ" else "ВЫКЛ"} (нажмите для смены)",
            "Порт 80 HTTP WS (быстрый обход): ${if (settings.plusTgWsHttp80) "ВКЛ" else "ВЫКЛ"}",
            "FakeTLS домен: ${settings.plusTgWsFakeTlsDomain.ifBlank { "авто (dd-секрет)" }}",
            "📋 Скопировать ссылку tg://proxy (127.0.0.1:${st.port})",
            "📊 Показать статистику Rust-ядра"
        )
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("✈ Параметры Telegram WS (Plus)")
            .setTvItems(items) { which ->
                when (which) {
                    0 -> {
                        updateSettings(settings.copy(plusTgWsCfEnabled = !settings.plusTgWsCfEnabled), reloadVpn = false)
                        if (TgWsPlusManager.isRunning()) TgWsPlusManager.stopAsync { TgWsPlusManager.startAsync(this) }
                        renderPlusSubmenu()
                    }
                    1 -> {
                        updateSettings(settings.copy(plusTgWsHttp80 = !settings.plusTgWsHttp80), reloadVpn = false)
                        if (TgWsPlusManager.isRunning()) TgWsPlusManager.stopAsync { TgWsPlusManager.startAsync(this) }
                        renderPlusSubmenu()
                    }
                    2 -> {
                        val inp = EditText(this).apply {
                            hint = "Например: google.com (или пусто)"
                            setText(settings.plusTgWsFakeTlsDomain)
                            setTextColor(Color.WHITE)
                            setHintTextColor(Color.parseColor("#94A3B8"))
                            setPadding(36, 28, 36, 28)
                            setSingleLine(true)
                        }
                        AlertDialog.Builder(this, R.style.TvDarkDialog)
                            .setTitle("FakeTLS домен для TG WS")
                            .setView(inp)
                            .setPositiveButton("Сохранить") { _, _ ->
                                updateSettings(settings.copy(plusTgWsFakeTlsDomain = inp.text.toString().trim()), reloadVpn = false)
                                if (TgWsPlusManager.isRunning()) TgWsPlusManager.stopAsync { TgWsPlusManager.startAsync(this) }
                                renderPlusSubmenu()
                            }
                            .setNegativeButton("Отмена", null)
                            .showTv()
                    }
                    3 -> {
                        val uri = TgWsPlusManager.buildTelegramUri(this)
                        val cm = getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
                        cm?.setPrimaryClip(android.content.ClipData.newPlainText("TG WS Proxy", uri))
                        Toast.makeText(this, "✓ Ссылка скопирована: $uri", Toast.LENGTH_LONG).show()
                    }
                    4 -> {
                        val statsTxt = st.statsSummary.ifBlank { "Прокси не запущен или статистика пока пуста." }
                        val domTxt = st.activeDomain.ifBlank { "не выбран" }
                        AlertDialog.Builder(this, R.style.TvDarkDialog)
                            .setTitle("Статистика libtgwsproxy")
                            .setMessage("Статус: ${if (st.running) "Работает (127.0.0.1:${st.port})" else "Остановлен"}\nCF-домен: $domTxt\n\n$statsTxt")
                            .setPositiveButton("ОК", null)
                            .showTv()
                    }
                }
            }
            .setNegativeButton("Закрыть", null)
            .showTv()
    }

    private fun runPlusFlowsealUpdate() {
        if (plusFlowsealUpdating) return
        plusFlowsealUpdating = true
        btnPlusFlowsealUpdate.isEnabled = false
        btnPlusFlowsealUpdate.text = "⟳ Загрузка Flowseal и .bin-блобов…"

        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                PlusBlobAndFlowsealManager.updateFlowsealFromGithub(this@MainActivity) { done, total, label ->
                    runOnUiThread { btnPlusFlowsealUpdate.text = "⟳ $done/$total · ${label.take(26)}" }
                }
            }
            plusFlowsealUpdating = false
            btnPlusFlowsealUpdate.isEnabled = true
            btnPlusFlowsealUpdate.text = "⬇ Обновить .bin-блобы и списки Flowseal (GitHub)"

            val msg = if (res.ok) {
                "✓ Flowseal обновлён: Google (${res.googleDomains} дом.), General (${res.generalDomains} дом.), .bin-блобов: ${res.blobsUpdated}"
            } else {
                "✖ ${res.error}"
            }
            Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            renderPlusSubmenu()
        }
    }

    // ==================== СТИЛИЗАЦИЯ СПИСКОВ И ДИАЛОГОВ ДЛЯ ANDROID TV (ЯРКИЙ КУРСОР ПУЛЬТА) ====================

    private class TvListHighlightController(
        private val lv: ListView,
        initialFocusPos: Int,
        private val activePos: Int
    ) {
        @Volatile
        var focusedPos: Int = initialFocusPos

        fun applyRowStyle(view: View, position: Int) {
            val isCursor = (position == focusedPos)
            val isActive = (activePos >= 0 && position == activePos)
            when {
                isCursor -> {
                    view.setBackgroundResource(R.drawable.bg_tv_row_focused)
                    (view as? TextView)?.setTextColor(Color.WHITE)
                }
                isActive -> {
                    view.setBackgroundResource(R.drawable.bg_tv_row_active)
                    (view as? TextView)?.setTextColor(Color.parseColor("#6EE7B7"))
                }
                else -> {
                    view.setBackgroundResource(R.drawable.bg_tv_dialog_item)
                    (view as? TextView)?.setTextColor(Color.parseColor("#E2E8F0"))
                }
            }
        }

        fun syncVisibleRows() {
            val first = lv.firstVisiblePosition
            for (i in 0 until lv.childCount) {
                val child = lv.getChildAt(i) ?: continue
                applyRowStyle(child, first + i)
            }
        }

        fun syncNow() {
            val sel = lv.selectedItemPosition
            if (sel != AdapterView.INVALID_POSITION) {
                focusedPos = sel
            } else if (focusedPos < 0 && lv.count > 0) {
                focusedPos = 0
            }
            syncVisibleRows()
        }
    }

    private inner class TvHighlightArrayAdapter(
        context: android.content.Context,
        resource: Int,
        items: List<String>,
        private val focusedPosProvider: () -> Int,
        private val activePos: Int = -1
    ) : ArrayAdapter<String>(context, resource, items) {
        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val v = super.getView(position, convertView, parent)
            val isCursor = (position == focusedPosProvider())
            val isActive = (activePos >= 0 && position == activePos)
            when {
                isCursor -> {
                    v.setBackgroundResource(R.drawable.bg_tv_row_focused)
                    (v as? TextView)?.setTextColor(Color.WHITE)
                }
                isActive -> {
                    v.setBackgroundResource(R.drawable.bg_tv_row_active)
                    (v as? TextView)?.setTextColor(Color.parseColor("#6EE7B7"))
                }
                else -> {
                    v.setBackgroundResource(R.drawable.bg_tv_dialog_item)
                    (v as? TextView)?.setTextColor(Color.parseColor("#E2E8F0"))
                }
            }
            return v
        }
    }

    private fun attachTvListViewHighlighter(
        lv: ListView,
        initialFocusPos: Int = 0,
        activePos: Int = -1
    ): TvListHighlightController {
        val ctrl = TvListHighlightController(lv, initialFocusPos.coerceAtLeast(0), activePos)
        lv.selector = ContextCompat.getDrawable(this, R.drawable.bg_tv_list_selector)
        lv.setDrawSelectorOnTop(false)
        lv.isFocusable = true
        lv.isFocusableInTouchMode = false
        lv.tag = ctrl

        lv.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                ctrl.focusedPos = position
                ctrl.syncVisibleRows()
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {
                ctrl.syncVisibleRows()
            }
        }
        lv.setOnFocusChangeListener { _, hasFocus ->
            if (hasFocus) {
                ctrl.syncNow()
            } else {
                ctrl.focusedPos = -1
                ctrl.syncVisibleRows()
            }
        }
        lv.setOnKeyListener { _, keyCode, event ->
            if (keyCode == KeyEvent.KEYCODE_DPAD_UP || keyCode == KeyEvent.KEYCODE_DPAD_DOWN) {
                lv.post { ctrl.syncNow() }
            }
            false
        }
        return ctrl
    }

    private fun attachTvSpinnerRemoteSupport(spinner: Spinner, dialogTitle: String) {
        spinner.isFocusable = true
        spinner.setOnFocusChangeListener { view, hasFocus ->
            val scale = if (hasFocus) 1.02f else 1.0f
            view.animate().scaleX(scale).scaleY(scale).setDuration(100).start()
            view.elevation = if (hasFocus) 8f else 0f
        }
        spinner.setOnKeyListener { _, keyCode, event ->
            if (keyCode == KeyEvent.KEYCODE_DPAD_CENTER ||
                keyCode == KeyEvent.KEYCODE_ENTER ||
                keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER ||
                keyCode == KeyEvent.KEYCODE_BUTTON_A ||
                keyCode == KeyEvent.KEYCODE_SPACE
            ) {
                if (event.action == KeyEvent.ACTION_DOWN) {
                    true
                } else if (event.action == KeyEvent.ACTION_UP) {
                    showTvSpinnerPickerDialog(spinner, dialogTitle)
                    true
                } else {
                    false
                }
            } else {
                false
            }
        }
        // На Android TV также открываем наш контрастный диалог выбора при клике аэромышью/указателем
        spinner.setOnTouchListener { _, event ->
            if (isTelevision()) {
                if (event.action == MotionEvent.ACTION_UP) {
                    showTvSpinnerPickerDialog(spinner, dialogTitle)
                }
                true
            } else {
                false
            }
        }
    }

    private fun showTvSpinnerPickerDialog(spinner: Spinner, title: String) {
        val spAdapter = spinner.adapter ?: return
        val count = spAdapter.count
        if (count <= 0) return

        val curPos = spinner.selectedItemPosition.coerceIn(0, count - 1)
        val labels = List(count) { idx ->
            val raw = spAdapter.getItem(idx)?.toString().orEmpty()
            if (idx == curPos) "✓ $raw" else raw
        }

        val dp = resources.displayMetrics.density
        val lv = ListView(this).apply {
            divider = ColorDrawable(Color.parseColor("#1E293B"))
            dividerHeight = 1
            setPadding((10 * dp).toInt(), (8 * dp).toInt(), (10 * dp).toInt(), (8 * dp).toInt())
            clipToPadding = false
        }
        val highlight = attachTvListViewHighlighter(lv, initialFocusPos = curPos, activePos = curPos)
        lv.adapter = TvHighlightArrayAdapter(
            this,
            R.layout.item_tv_dialog_choice,
            labels,
            focusedPosProvider = { highlight.focusedPos },
            activePos = curPos
        )

        val dlg = AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle(title)
            .setView(lv)
            .setNegativeButton("Закрыть", null)
            .showTv()

        lv.setOnItemClickListener { _, _, position, _ ->
            dlg.dismiss()
            if (position in 0 until (spinner.adapter?.count ?: 0)) {
                spinner.setSelection(position, true)
            }
            spinner.post { spinner.requestFocus() }
        }

        lv.post {
            lv.requestFocus()
            lv.setSelection(curPos)
            highlight.focusedPos = curPos
            highlight.syncVisibleRows()
        }
    }

    private fun AlertDialog.Builder.setTvItems(
        items: Array<String>,
        onClick: (Int) -> Unit
    ): AlertDialog.Builder {
        val adapter = object : ArrayAdapter<String>(
            this@MainActivity,
            R.layout.item_tv_dialog_choice,
            items
        ) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val v = super.getView(position, convertView, parent)
                val ctrl = (parent as? ListView)?.tag as? TvListHighlightController
                if (ctrl != null) {
                    ctrl.applyRowStyle(v, position)
                } else {
                    v.setBackgroundResource(R.drawable.bg_tv_dialog_item)
                    (v as? TextView)?.setTextColor(Color.parseColor("#E2E8F0"))
                }
                return v
            }
        }
        return setAdapter(adapter) { _, which -> onClick(which) }
    }

    private fun AlertDialog.Builder.setTvMultiChoiceItems(
        items: Array<String>,
        checked: BooleanArray,
        onToggle: (Int, Boolean) -> Unit
    ): AlertDialog.Builder {
        val lv = ListView(this@MainActivity).apply {
            choiceMode = ListView.CHOICE_MODE_MULTIPLE
            divider = ColorDrawable(Color.parseColor("#1E293B"))
            dividerHeight = 1
            setPadding(12, 8, 12, 8)
            clipToPadding = false
        }
        val highlight = attachTvListViewHighlighter(lv, initialFocusPos = 0, activePos = -1)
        lv.adapter = TvHighlightArrayAdapter(
            this@MainActivity,
            R.layout.item_tv_dialog_multichoice,
            items.toList(),
            focusedPosProvider = { highlight.focusedPos },
            activePos = -1
        )
        for (i in items.indices) {
            lv.setItemChecked(i, checked.getOrElse(i) { false })
        }
        lv.setOnItemClickListener { _, _, position, _ ->
            val next = lv.isItemChecked(position)
            if (position in checked.indices) checked[position] = next
            highlight.focusedPos = position
            highlight.syncVisibleRows()
            onToggle(position, next)
        }
        return setView(lv)
    }

    private fun AlertDialog.Builder.showTv(): AlertDialog = showTvDialog(this)

    private fun showTvDialog(builder: AlertDialog.Builder): AlertDialog {
        val dialog = builder.create()
        dialog.show()
        applyTvDialogStyling(dialog)
        return dialog
    }

    private fun findFirstListView(root: View?): ListView? {
        if (root is ListView) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                val found = findFirstListView(root.getChildAt(i))
                if (found != null) return found
            }
        }
        return null
    }

    private fun applyTvDialogStyling(dialog: AlertDialog) {
        try {
            dialog.window?.setBackgroundDrawableResource(R.drawable.bg_tv_dialog_panel)

            val titleView = dialog.findViewById<TextView>(androidx.appcompat.R.id.alertTitle)
            titleView?.setTextColor(Color.parseColor("#FFFFFF"))
            titleView?.textSize = 17f

            val msgView = dialog.findViewById<TextView>(android.R.id.message)
            msgView?.setTextColor(Color.parseColor("#E2E8F0"))
            msgView?.textSize = 14.5f

            val decor = dialog.window?.decorView
            val lv = dialog.listView ?: findFirstListView(decor)
            if (lv != null) {
                lv.divider = ColorDrawable(Color.parseColor("#1E293B"))
                lv.dividerHeight = 1
                val existingCtrl = lv.tag as? TvListHighlightController
                if (existingCtrl == null) {
                    attachTvListViewHighlighter(lv, initialFocusPos = 0, activePos = -1)
                }
            }

            if (decor is ViewGroup) {
                enforceLightTextInDialogTree(decor)
            }

            val dp = resources.displayMetrics.density
            val btnConfigs = listOf(
                DialogInterface.BUTTON_POSITIVE to "#FFFFFF",
                DialogInterface.BUTTON_NEUTRAL to "#7DD3FC",
                DialogInterface.BUTTON_NEGATIVE to "#E2E8F0"
            )
            var firstVisibleBtn: View? = null
            for ((which, hexColor) in btnConfigs) {
                val btn = dialog.getButton(which) ?: continue
                if (btn.visibility != View.VISIBLE) continue
                if (firstVisibleBtn == null) firstVisibleBtn = btn
                val baseColor = Color.parseColor(hexColor)
                btn.setTextColor(baseColor)
                btn.isAllCaps = false
                btn.textSize = 13.5f
                btn.isFocusable = true
                btn.setBackgroundResource(R.drawable.bg_tv_dialog_btn)
                btn.setPadding((14 * dp).toInt(), (9 * dp).toInt(), (14 * dp).toInt(), (9 * dp).toInt())
                (btn.layoutParams as? LinearLayout.LayoutParams)?.let { lp ->
                    lp.marginStart = (6 * dp).toInt()
                    lp.marginEnd = (4 * dp).toInt()
                    btn.layoutParams = lp
                }
                btn.setOnFocusChangeListener { v, hasFocus ->
                    (v as? TextView)?.setTextColor(if (hasFocus) Color.WHITE else baseColor)
                    v.animate().scaleX(if (hasFocus) 1.04f else 1.0f).scaleY(if (hasFocus) 1.04f else 1.0f).setDuration(90).start()
                }
            }

            decor?.post {
                if (lv != null && lv.count > 0) {
                    lv.requestFocus()
                    val targetPos = (lv.tag as? TvListHighlightController)?.focusedPos
                        ?.takeIf { it in 0 until lv.count } ?: 0
                    lv.setSelection(targetPos)
                    (lv.tag as? TvListHighlightController)?.let { c ->
                        c.focusedPos = targetPos
                        c.syncVisibleRows()
                    }
                } else {
                    firstVisibleBtn?.requestFocus()
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun enforceLightTextInDialogTree(group: ViewGroup) {
        for (i in 0 until group.childCount) {
            val child = group.getChildAt(i)
            when (child) {
                is EditText -> {
                    child.setTextColor(Color.WHITE)
                    child.setHintTextColor(Color.parseColor("#94A3B8"))
                    child.setBackgroundResource(R.drawable.bg_tv_dialog_input)
                    child.setPadding(28, 22, 28, 22)
                    child.isFocusable = true
                }
                is CheckBox -> {
                    child.setTextColor(Color.parseColor("#F8FAFC"))
                    child.buttonTintList = ColorStateList.valueOf(Color.parseColor("#38BDF8"))
                    child.setBackgroundResource(R.drawable.bg_tv_dialog_item)
                    child.isFocusable = true
                }
                is ViewGroup -> enforceLightTextInDialogTree(child)
            }
        }
    }
}
