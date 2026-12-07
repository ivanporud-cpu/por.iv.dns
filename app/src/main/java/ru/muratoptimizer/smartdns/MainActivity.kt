package ru.muratoptimizer.smartdns

import android.Manifest
import android.app.Activity
import android.app.UiModeManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.KeyEvent
import android.view.View
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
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
import java.io.File

class MainActivity : AppCompatActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var settings: SettingsSnapshot

    private lateinit var tvHeaderStatus: TextView
    private lateinit var btnPower: LinearLayout
    private lateinit var tvPowerTitle: TextView
    private lateinit var tvPowerSub: TextView
    private lateinit var tvStatSmart: TextView
    private lateinit var tvStatDirect: TextView
    private lateinit var tvStatCache: TextView
    private lateinit var tvStatErr: TextView

    private lateinit var btnModeAll: TextView
    private lateinit var btnModeList: TextView
    private lateinit var rowExcludeGemini: LinearLayout
    private lateinit var cbExcludeGemini: CheckBox
    private lateinit var tvExcludeGeminiSub: TextView
    private lateinit var btnTestGemini: TextView
    private lateinit var btnClearCache: TextView
    private lateinit var tvTestResult: TextView

    private lateinit var rowGeohide: LinearLayout
    private lateinit var tvGeohideState: TextView
    private lateinit var rowDnsAi: LinearLayout
    private lateinit var tvDnsAiState: TextView
    private lateinit var rowCustomDoh: LinearLayout
    private lateinit var tvCustomDohVal: TextView

    private lateinit var rowAutoBoot: LinearLayout
    private lateinit var tvAutoBootState: TextView
    private lateinit var rowIpv6Block: LinearLayout
    private lateinit var tvIpv6State: TextView
    private lateinit var rowCustomDomains: LinearLayout
    private lateinit var tvDomainsSummary: TextView
    private lateinit var rowQuickTile: LinearLayout
    private lateinit var tvQuickTileSub: TextView
    private lateinit var rowUpdates: LinearLayout
    private lateinit var tvUpdateSub: TextView
    private lateinit var tvUpdateState: TextView
    private lateinit var tvDnsLogsHeader: TextView

    private var pendingInstallApk: File? = null
    private var updateBusy: Boolean = false
    private lateinit var tvDnsLogs: TextView
    private lateinit var btnDownloadJournal: TextView
    private lateinit var btnDownloadLog: TextView
    private lateinit var tvDiagLogsHeader: TextView
    private lateinit var tvDiagLogs: TextView

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            SmartDnsVpnService.startService(this)
        } else {
            Toast.makeText(this, "Нужно разрешить локальный VPN для перехвата DNS", Toast.LENGTH_LONG).show()
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val unknownSourcesLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        val apk = pendingInstallApk
        if (apk != null && apk.exists()) {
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
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        settings = AppSettings.load(this)
        DiagLogger.i("APP", "Открыт главный экран SmartDNS v${BuildConfig.VERSION_NAME} (TV=${isTelevision()}, mode=${settings.mode}, doh=${settings.enabledProviderNames()}, repo=${settings.githubRepo.ifBlank { "none" }})")
        DiagLogger.logNetworkSnapshot(this, "APP_OPEN")
        bindViews()
        setupTvRemoteFocusAnimations()
        setupClicks()
        renderSettings()
        renderRuntime(VpnStateBus.snapshot())

        // Запрашиваем разрешение на уведомления (Android 13+)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        // Ставим начальный фокус пульта прямо на главную кнопку питания
        btnPower.post { btnPower.requestFocus() }

        if (intent?.getBooleanExtra("auto_start_vpn", false) == true && !VpnStateBus.isRunning()) {
            requestStartVpn()
        }

        // Тихая автопроверка обновлений на GitHub при запуске (не чаще 1 раза в 6 часов)
        maybeAutoCheckGithubUpdate()
    }

    override fun onStart() {
        super.onStart()
        VpnStateBus.addListener(stateListener)
        DiagLogger.addListener(diagListener)
    }

    override fun onStop() {
        super.onStop()
        VpnStateBus.removeListener(stateListener)
        DiagLogger.removeListener(diagListener)
    }

    override fun onDestroy() {
        uiScope.cancel()
        super.onDestroy()
    }

    private fun isTelevision(): Boolean {
        val uiModeMgr = getSystemService(UiModeManager::class.java)
        return uiModeMgr?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
    }

    private fun bindViews() {
        tvHeaderStatus = findViewById(R.id.tvHeaderStatus)
        btnPower = findViewById(R.id.btnPower)
        tvPowerTitle = findViewById(R.id.tvPowerTitle)
        tvPowerSub = findViewById(R.id.tvPowerSub)
        tvStatSmart = findViewById(R.id.tvStatSmart)
        tvStatDirect = findViewById(R.id.tvStatDirect)
        tvStatCache = findViewById(R.id.tvStatCache)
        tvStatErr = findViewById(R.id.tvStatErr)

        btnModeAll = findViewById(R.id.btnModeAll)
        btnModeList = findViewById(R.id.btnModeList)
        rowExcludeGemini = findViewById(R.id.rowExcludeGemini)
        cbExcludeGemini = findViewById(R.id.cbExcludeGemini)
        tvExcludeGeminiSub = findViewById(R.id.tvExcludeGeminiSub)
        btnTestGemini = findViewById(R.id.btnTestGemini)
        btnClearCache = findViewById(R.id.btnClearCache)
        tvTestResult = findViewById(R.id.tvTestResult)

        rowGeohide = findViewById(R.id.rowGeohide)
        tvGeohideState = findViewById(R.id.tvGeohideState)
        rowDnsAi = findViewById(R.id.rowDnsAi)
        tvDnsAiState = findViewById(R.id.tvDnsAiState)
        rowCustomDoh = findViewById(R.id.rowCustomDoh)
        tvCustomDohVal = findViewById(R.id.tvCustomDohVal)

        rowAutoBoot = findViewById(R.id.rowAutoBoot)
        tvAutoBootState = findViewById(R.id.tvAutoBootState)
        rowIpv6Block = findViewById(R.id.rowIpv6Block)
        tvIpv6State = findViewById(R.id.tvIpv6State)
        rowCustomDomains = findViewById(R.id.rowCustomDomains)
        tvDomainsSummary = findViewById(R.id.tvDomainsSummary)
        rowQuickTile = findViewById(R.id.rowQuickTile)
        tvQuickTileSub = findViewById(R.id.tvQuickTileSub)
        rowUpdates = findViewById(R.id.rowUpdates)
        tvUpdateSub = findViewById(R.id.tvUpdateSub)
        tvUpdateState = findViewById(R.id.tvUpdateState)
        tvDnsLogsHeader = findViewById(R.id.tvDnsLogsHeader)
        tvDnsLogs = findViewById(R.id.tvDnsLogs)
        btnDownloadJournal = findViewById(R.id.btnDownloadJournal)
        btnDownloadLog = findViewById(R.id.btnDownloadLog)
        tvDiagLogsHeader = findViewById(R.id.tvDiagLogsHeader)
        tvDiagLogs = findViewById(R.id.tvDiagLogs)
    }

    private fun setupTvRemoteFocusAnimations() {
        val focusables: List<View> = listOf(
            btnPower, btnModeAll, btnModeList, rowExcludeGemini, btnTestGemini, btnClearCache,
            rowGeohide, rowDnsAi, rowCustomDoh, rowAutoBoot, rowIpv6Block, rowCustomDomains,
            rowQuickTile, rowUpdates, btnDownloadJournal, btnDownloadLog
        )
        for (v in focusables) {
            v.setOnFocusChangeListener { view, hasFocus ->
                val scale = if (hasFocus) 1.025f else 1.0f
                view.animate().scaleX(scale).scaleY(scale).setDuration(110).start()
                view.elevation = if (hasFocus) 10f else 0f
            }
            // Поддержка кнопки OK / Enter на любом пульте Android TV
            v.setOnKeyListener { view, keyCode, event ->
                if (event.action == KeyEvent.ACTION_UP &&
                    (keyCode == KeyEvent.KEYCODE_DPAD_CENTER || keyCode == KeyEvent.KEYCODE_ENTER || keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER)
                ) {
                    view.performClick()
                    true
                } else {
                    false
                }
            }
        }
    }

    private fun setupClicks() {
        btnPower.setOnClickListener {
            if (VpnStateBus.isRunning()) {
                SmartDnsVpnService.stopService(this)
            } else {
                requestStartVpn()
            }
        }

        btnModeAll.setOnClickListener {
            updateSettings(settings.copy(mode = AppSettings.MODE_ALL_EXCEPT_RU))
        }

        btnModeList.setOnClickListener {
            updateSettings(settings.copy(mode = AppSettings.MODE_SMART_LIST))
        }

        rowExcludeGemini.setOnClickListener {
            updateSettings(settings.copy(excludeGeminiInAllMode = !settings.excludeGeminiInAllMode))
        }

        rowGeohide.setOnClickListener {
            val next = !settings.useGeohide
            if (!next && !settings.useDnsAi && settings.customDohUrl.isBlank()) {
                Toast.makeText(this, "Должен остаться хотя бы один DoH-провайдер", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            updateSettings(settings.copy(useGeohide = next))
        }

        rowDnsAi.setOnClickListener {
            val next = !settings.useDnsAi
            if (!next && !settings.useGeohide && settings.customDohUrl.isBlank()) {
                Toast.makeText(this, "Должен остаться хотя бы один DoH-провайдер", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            updateSettings(settings.copy(useDnsAi = next))
        }

        rowCustomDoh.setOnClickListener { showCustomDohDialog() }

        rowAutoBoot.setOnClickListener {
            updateSettings(settings.copy(autoStartOnBoot = !settings.autoStartOnBoot))
        }

        rowIpv6Block.setOnClickListener {
            updateSettings(settings.copy(blockIpv6OnSmartDns = !settings.blockIpv6OnSmartDns))
        }

        rowCustomDomains.setOnClickListener { showDomainsAndPacksDialog() }
        rowQuickTile.setOnClickListener { onQuickTileRowClicked() }
        rowUpdates.setOnClickListener { showUpdateMenuDialog() }

        btnClearCache.setOnClickListener {
            SmartDnsVpnService.clearCache(this)
            VpnStateBus.resetStats()
            DiagLogger.i("APP", "Пользователь сбросил кэш и журнал DNS")
            tvTestResult.setTextColor(Color.parseColor("#34D399"))
            tvTestResult.text = "✓ Кэш SmartDNS и счётчики сброшены."
        }

        btnTestGemini.setOnClickListener { runStrategyAutoSelect() }
        btnDownloadJournal.setOnClickListener { exportReport(isFullDiagLog = false) }
        btnDownloadLog.setOnClickListener { exportReport(isFullDiagLog = true) }
    }

    private fun requestStartVpn() {
        val prepareIntent = try {
            VpnService.prepare(this)
        } catch (exc: Exception) {
            tvTestResult.setTextColor(Color.parseColor("#F87171"))
            tvTestResult.text = "✖ Прошивка ТВ не поддерживает стандартный VpnService: ${exc.message}"
            return
        }
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            SmartDnsVpnService.startService(this)
        }
    }

    private fun updateSettings(next: SettingsSnapshot) {
        settings = next
        AppSettings.save(this, next)
        renderSettings()
        SmartDnsVpnService.reloadConfig(this)
    }

    private fun renderSettings() {
        val isAll = settings.mode == AppSettings.MODE_ALL_EXCEPT_RU
        btnModeAll.setBackgroundResource(if (isAll) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
        btnModeList.setBackgroundResource(if (!isAll) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)

        cbExcludeGemini.isChecked = settings.excludeGeminiInAllMode
        rowExcludeGemini.alpha = if (isAll) 1.0f else 0.65f
        tvExcludeGeminiSub.text = when {
            isAll && settings.excludeGeminiInAllMode ->
                "Активно: Gemini идёт в обход SmartDNS (DIRECT), защита от бана"
            isAll && !settings.excludeGeminiInAllMode ->
                "Выключено: Gemini идёт через SmartDNS вместе с остальными сайтами"
            else ->
                "Сработает при выборе «Все зарубежные» (сейчас выбран «По списку»)"
        }

        // На Android TV шторки быстрых настроек нет — скрываем эту строку на ТВ
        rowQuickTile.visibility = if (isTelevision()) View.GONE else View.VISIBLE
        if (!isTelevision()) {
            tvQuickTileSub.text = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                "Нажмите, чтобы добавить плитку SmartDNS в шторку в 1 клик"
            } else {
                "Плитка «SmartDNS» готова — нажмите для инструкции по добавлению в шторку"
            }
        }

        setToggleLabel(tvGeohideState, settings.useGeohide)
        setToggleLabel(tvDnsAiState, settings.useDnsAi)
        setToggleLabel(tvAutoBootState, settings.autoStartOnBoot)
        setToggleLabel(tvIpv6State, settings.blockIpv6OnSmartDns)

        tvCustomDohVal.text = if (settings.customDohUrl.isBlank()) {
            "Не задан (нажмите OK, чтобы указать)"
        } else {
            settings.customDohUrl
        }

        val activePacks = mutableListOf<String>()
        if (settings.packGoogleAi) activePacks.add("Google AI")
        if (settings.packOpenAi) activePacks.add("ChatGPT")
        if (settings.packClaude) activePacks.add("Claude")
        if (settings.packDevAi) activePacks.add("Другие AI")
        val packsStr = if (activePacks.isEmpty()) "наборы выкл." else activePacks.joinToString(", ")
        tvDomainsSummary.text = "$packsStr · своих доменов: ${settings.customDomains.size}"
        tvUpdateSub.text = if (settings.githubRepo.isBlank()) {
            "v${BuildConfig.VERSION_NAME} · укажите GitHub owner/repo"
        } else {
            "v${BuildConfig.VERSION_NAME} · ${settings.githubRepo}"
        }
        renderPinnedSummaryIfIdle()
    }

    private fun renderPinnedSummaryIfIdle() {
        if (!btnTestGemini.isEnabled) return
        val pins = AppSettings.loadRankedRoutes(this)
        if (pins.isEmpty()) {
            tvTestResult.setTextColor(Color.parseColor("#93A7C6"))
            tvTestResult.text = "Нажмите «Автоподбор», чтобы перебрать DoH + 10 релеев GeoHide (TCP→TLS→HTTP) и закрепить топ-3 быстрых IP."
        } else {
            val lead = pins["gemini.google.com"]?.ips?.firstOrNull() ?: pins.values.first().ips.first()
            tvTestResult.setTextColor(Color.parseColor("#34D399"))
            tvTestResult.text = "✓ Закреплено маршрутов: ${pins.size}/${RouteRanker.CORE_TARGETS.size} · лучший: ${lead.ip} (${lead.rttMs} мс, ${lead.provider})"
        }
    }

    private fun setToggleLabel(tv: TextView, enabled: Boolean) {
        tv.text = if (enabled) "ВКЛ" else "ВЫКЛ"
        tv.setTextColor(Color.parseColor(if (enabled) "#34D399" else "#667B9C"))
    }

    private fun renderRuntime(snap: VpnRuntimeSnapshot) {
        val modeShort = when {
            settings.mode == AppSettings.MODE_ALL_EXCEPT_RU && settings.excludeGeminiInAllMode -> "Все зарубежные (без Gemini)"
            settings.mode == AppSettings.MODE_ALL_EXCEPT_RU -> "Все зарубежные"
            else -> "По списку"
        }
        val provShort = settings.enabledProviderNames().joinToString(" + ")

        if (snap.running) {
            btnPower.setBackgroundResource(R.drawable.bg_power_on)
            tvPowerTitle.text = "SMARTDNS АКТИВЕН (ВЫКЛЮЧИТЬ)"
            tvPowerSub.text = "$provShort · $modeShort · 10.215.0.2"
            tvHeaderStatus.text = "● Активен · $provShort"
            tvHeaderStatus.setTextColor(Color.parseColor("#34D399"))
        } else {
            btnPower.setBackgroundResource(R.drawable.bg_power_off)
            tvPowerTitle.text = "ВКЛЮЧИТЬ SMARTDNS"
            tvPowerSub.text = if (isTelevision()) {
                "Нажмите OK на пульте для запуска ($provShort)"
            } else {
                "Нажмите, чтобы включить ($provShort · $modeShort)"
            }
            tvHeaderStatus.text = if (isTelevision()) {
                "Выключен · Управление с пульта (▲▼◄► + OK)"
            } else {
                "Выключен · трафик напрямую"
            }
            tvHeaderStatus.setTextColor(Color.parseColor("#93A7C6"))
        }

        tvStatSmart.text = snap.smartDnsHits.toString()
        tvStatDirect.text = snap.directHits.toString()
        tvStatCache.text = snap.cacheHits.toString()
        tvStatErr.text = snap.errors.toString()
        tvDnsLogsHeader.text = "ПОСЛЕДНИЕ DNS-ЗАПРОСЫ (в журнале: ${snap.totalJournalCount})"

        if (snap.logs.isEmpty()) {
            tvDnsLogs.text = if (snap.running) {
                "SmartDNS работает. Откройте браузер или приложение — запросы появятся здесь."
            } else {
                "Ожидание включения SmartDNS…"
            }
        } else {
            val sb = StringBuilder()
            for (item in snap.logs.take(10)) {
                val mark = if (item.ok) "✓" else "✖"
                sb.append("${item.ts} $mark ${item.host} [${item.qType}] → ${item.route} (${item.ip}, ${item.ms}мс)\n")
            }
            tvDnsLogs.text = sb.toString().trimEnd()
        }
    }

    private fun renderDiagLogs(recent: List<String>, total: Int) {
        tvDiagLogsHeader.text = "ДИАГНОСТИЧЕСКИЙ ЛОГ (строк: $total)"
        if (recent.isEmpty()) {
            tvDiagLogs.text = "Лог событий (DoH, TLS, TUN, сеть) появится здесь…"
        } else {
            tvDiagLogs.text = recent.takeLast(10).joinToString("\n")
        }
    }

    private fun exportReport(isFullDiagLog: Boolean) {
        val btn = if (isFullDiagLog) btnDownloadLog else btnDownloadJournal
        val origLabel = if (isFullDiagLog) "⬇ Скачать лог" else "⬇ Скачать журнал"
        btn.isEnabled = false
        btn.text = "Сохранение…"

        val cfgSnap = settings
        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                val txt = if (isFullDiagLog) {
                    DiagLogger.buildDiagLogTxt(this@MainActivity, cfgSnap)
                } else {
                    DiagLogger.buildJournalTxt(this@MainActivity, cfgSnap)
                }
                val prefix = if (isFullDiagLog) "smartdns_diag_log" else "smartdns_dns_journal"
                LogExporter.saveTextReport(this@MainActivity, prefix, txt)
            }
            btn.isEnabled = true
            btn.text = origLabel

            if (res.ok) {
                val kb = String.format(java.util.Locale.US, "%.1f КБ", res.sizeBytes / 1024.0)
                val title = if (isFullDiagLog) "Диагностический лог сохранён" else "DNS-журнал сохранён"
                tvTestResult.setTextColor(Color.parseColor("#34D399"))
                tvTestResult.text = "✓ $title ($kb):\n${res.displayPath}"
                Toast.makeText(this@MainActivity, "Сохранено: ${res.displayPath}", Toast.LENGTH_LONG).show()

                // На смартфоне предлагаем сразу отправить TXT-файл в 1 клик (удобно скинуть на анализ)
                if (!isTelevision() && res.shareFile != null) {
                    AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                        .setTitle(title)
                        .setMessage("Файл ($kb) сохранён:\n${res.displayPath}\n\nХотите сразу отправить его?")
                        .setPositiveButton("Поделиться") { _, _ ->
                            LogExporter.shareFile(this@MainActivity, res.shareFile, title)
                        }
                        .setNegativeButton("ОК", null)
                        .show()
                }
            } else {
                tvTestResult.setTextColor(Color.parseColor("#F87171"))
                tvTestResult.text = "✖ Не удалось сохранить файл: ${res.error}"
                Toast.makeText(this@MainActivity, "Ошибка сохранения: ${res.error}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun runStrategyAutoSelect() {
        btnTestGemini.isEnabled = false
        btnTestGemini.text = "Подбор…"
        tvTestResult.setTextColor(Color.parseColor("#38BDF8"))
        tvTestResult.text = "Запуск перебора стратегий (DoH + 10 релеев GeoHide → TCP → TLS → HTTP)…"

        val cfgSnap = settings
        val prevPins = AppSettings.loadRankedRoutes(this)

        uiScope.launch {
            val report = withContext(Dispatchers.IO) {
                val r = SmartDnsResolver()
                RouteRanker.discoverAndRank(
                    resolver = r,
                    settings = cfgSnap,
                    previousPins = prevPins,
                    onProgress = { msg ->
                        runOnUiThread {
                            tvTestResult.setTextColor(Color.parseColor("#93A7C6"))
                            tvTestResult.text = msg
                        }
                    }
                )
            }

            btnTestGemini.isEnabled = true
            btnTestGemini.text = "Автоподбор"

            if (report.ranked.isNotEmpty()) {
                // Объединяем новые рабочие пины с уже сохранёнными, не затирая исправные хосты
                val merged = LinkedHashMap<String, RankedHost>(prevPins)
                for (rh in report.ranked) {
                    merged[rh.host] = rh
                }
                AppSettings.saveRankedRoutes(this@MainActivity, merged.values.toList())
                SmartDnsVpnService.reloadConfig(this@MainActivity)
            }

            val sb = StringBuilder()
            if (report.ranked.isNotEmpty()) {
                sb.append("✓ Автоподбор завершён за ${report.totalMs} мс (закреплено ${report.ranked.size}/${RouteRanker.CORE_TARGETS.size}):\n")
                for (rh in report.ranked) {
                    val best = rh.ips.first()
                    sb.append("• ${rh.host}: ${best.ip} (${best.rttMs} мс, резерв: ${rh.ips.size})\n")
                }
            }
            if (report.failures.isNotEmpty()) {
                val firstFail = report.failures.first()
                sb.append("⚠ Не прошли (${report.failures.size}): ")
                sb.append(report.failures.joinToString(", ") { "${it.label} [${it.stage.label}]" })
                sb.append("\nСовет: ${firstFail.stage.advice}")
            }

            tvTestResult.setTextColor(
                Color.parseColor(
                    when {
                        report.ranked.isNotEmpty() && report.failures.isEmpty() -> "#34D399"
                        report.ranked.isNotEmpty() -> "#FBBF24"
                        else -> "#F87171"
                    }
                )
            )
            tvTestResult.text = sb.toString().trimEnd()
        }
    }

    private fun maybeAutoCheckGithubUpdate() {
        val repo = settings.githubRepo
        if (repo.isBlank()) return
        val now = System.currentTimeMillis()
        val last = AppSettings.getLastUpdateCheckMs(this)
        val sixHoursMs = 6L * 60L * 60L * 1000L
        if (now - last < sixHoursMs) return
        AppSettings.setLastUpdateCheckMs(this, now)
        checkGithubUpdates(silent = true)
    }

    private fun showUpdateMenuDialog() {
        val repoLabel = settings.githubRepo.ifBlank { "не задан" }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Обновления через GitHub")
            .setMessage("Текущая версия: v${BuildConfig.VERSION_NAME}\nРепозиторий: $repoLabel")
            .setPositiveButton("Проверить сейчас") { _, _ ->
                if (settings.githubRepo.isBlank()) {
                    showEditGithubRepoDialog(checkAfterSave = true)
                } else {
                    checkGithubUpdates(silent = false)
                }
            }
            .setNeutralButton("Указать репозиторий") { _, _ ->
                showEditGithubRepoDialog(checkAfterSave = false)
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showEditGithubRepoDialog(checkAfterSave: Boolean) {
        val input = EditText(this).apply {
            setText(settings.githubRepo)
            hint = "owner/SmartDNS_Android_TV или ссылка GitHub"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#667B9C"))
            setPadding(36, 28, 36, 28)
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("GitHub-репозиторий для обновлений")
            .setMessage("Введите логин/репозиторий (например: user/SmartDNS_Android_TV) или полную ссылку.")
            .setView(input)
            .setPositiveButton("Сохранить") { _, _ ->
                val norm = GithubUpdater.normalizeRepo(input.text.toString())
                updateSettings(settings.copy(githubRepo = norm))
                if (norm.isNotEmpty() && checkAfterSave) {
                    checkGithubUpdates(silent = false)
                }
            }
            .setNeutralButton("Очистить") { _, _ ->
                updateSettings(settings.copy(githubRepo = ""))
            }
            .setNegativeButton("Отмена", null)
            .show()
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
        if (!silent) {
            tvTestResult.setTextColor(Color.parseColor("#38BDF8"))
            tvTestResult.text = "Проверяю обновления в GitHub ($repo)…"
        }

        uiScope.launch {
            val res = withContext(Dispatchers.IO) {
                GithubUpdater.checkLatestRelease(repo, BuildConfig.VERSION_NAME)
            }
            updateBusy = false
            AppSettings.setLastUpdateCheckMs(this@MainActivity, System.currentTimeMillis())

            if (!res.ok) {
                tvUpdateState.text = "ПРОВЕРИТЬ"
                tvUpdateState.setTextColor(Color.parseColor("#38BDF8"))
                if (!silent) {
                    tvTestResult.setTextColor(Color.parseColor("#F87171"))
                    tvTestResult.text = "✖ ${res.error}"
                }
                return@launch
            }

            val rel = res.release
            if (res.hasUpdate && rel != null) {
                tvUpdateState.text = "НОВАЯ ${rel.tagName}"
                tvUpdateState.setTextColor(Color.parseColor("#34D399"))
                tvTestResult.setTextColor(Color.parseColor("#34D399"))
                tvTestResult.text = "✓ Доступно обновление ${rel.tagName} (у вас v${BuildConfig.VERSION_NAME})."
                if (!isFinishing && !isDestroyed) {
                    showUpdateAvailableDialog(rel)
                }
            } else {
                tvUpdateState.text = "АКТУАЛЬНО"
                tvUpdateState.setTextColor(Color.parseColor("#34D399"))
                if (!silent) {
                    val latestTag = rel?.tagName ?: "v${BuildConfig.VERSION_NAME}"
                    tvTestResult.setTextColor(Color.parseColor("#34D399"))
                    tvTestResult.text = "✓ Установлена актуальная версия v${BuildConfig.VERSION_NAME} (на GitHub: $latestTag)."
                }
            }
        }
    }

    private fun showUpdateAvailableDialog(rel: ReleaseInfo) {
        val sizeMb = if (rel.apkSizeBytes > 0) {
            String.format(java.util.Locale.US, " (%.1f МБ)", rel.apkSizeBytes / (1024.0 * 1024.0))
        } else {
            ""
        }
        val notesPreview = rel.notes.take(400).ifBlank { "Улучшения стабильности и обхода SmartDNS." }
        val msg = "Найдена новая версия ${rel.tagName}$sizeMb\nТекущая версия: v${BuildConfig.VERSION_NAME}\n\n$notesPreview"

        val builder = AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Доступно обновление ${rel.tagName}")
            .setMessage(msg)
            .setNegativeButton("Позже", null)

        if (rel.apkUrl.isNotBlank()) {
            builder.setPositiveButton("Обновить сейчас") { _, _ ->
                downloadAndInstallUpdate(rel)
            }
        } else {
            builder.setPositiveButton("Открыть GitHub") { _, _ ->
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(rel.htmlUrl)))
                } catch (_: Exception) {
                }
            }
        }
        builder.show()
    }

    private fun downloadAndInstallUpdate(rel: ReleaseInfo) {
        if (updateBusy) return
        updateBusy = true
        tvUpdateState.text = "0%"
        tvUpdateState.setTextColor(Color.parseColor("#38BDF8"))
        tvTestResult.setTextColor(Color.parseColor("#38BDF8"))
        tvTestResult.text = "Скачиваю обновление ${rel.tagName}…"

        uiScope.launch {
            val (apkFile, err) = withContext(Dispatchers.IO) {
                GithubUpdater.downloadApk(this@MainActivity, rel) { pct ->
                    runOnUiThread {
                        tvUpdateState.text = "$pct%"
                        tvTestResult.text = "Скачиваю обновление ${rel.tagName}: $pct%…"
                    }
                }
            }
            updateBusy = false

            if (apkFile == null) {
                tvUpdateState.text = "ОШИБКА"
                tvUpdateState.setTextColor(Color.parseColor("#F87171"))
                tvTestResult.setTextColor(Color.parseColor("#F87171"))
                tvTestResult.text = "✖ $err"
                return@launch
            }

            tvUpdateState.text = "УСТАНОВКА"
            tvUpdateState.setTextColor(Color.parseColor("#34D399"))
            tvTestResult.setTextColor(Color.parseColor("#34D399"))
            tvTestResult.text = "✓ Обновление ${rel.tagName} скачано. Открываю установщик…"

            val (status, launchErr) = GithubUpdater.launchApkInstall(this@MainActivity, apkFile)
            when (status) {
                InstallLaunchStatus.LAUNCHED -> {
                    pendingInstallApk = null
                }
                InstallLaunchStatus.NEEDS_PERMISSION -> {
                    pendingInstallApk = apkFile
                    AlertDialog.Builder(this@MainActivity, R.style.TvDarkDialog)
                        .setTitle("Разрешите установку обновлений")
                        .setMessage("Android требует 1 раз включить переключатель «Установка неизвестных приложений» для SmartDNS Bypass. После включения установка продолжится автоматически.")
                        .setPositiveButton("Открыть настройки") { _, _ ->
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                try {
                                    val permIntent = Intent(
                                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                        Uri.parse("package:$packageName")
                                    )
                                    unknownSourcesLauncher.launch(permIntent)
                                } catch (exc: Exception) {
                                    Toast.makeText(this@MainActivity, "Откройте настройки вручную: ${exc.message}", Toast.LENGTH_LONG).show()
                                }
                            }
                        }
                        .setNegativeButton("Отмена", null)
                        .show()
                }
                InstallLaunchStatus.FAILED -> {
                    tvTestResult.setTextColor(Color.parseColor("#F87171"))
                    tvTestResult.text = "✖ Ошибка запуска установщика: $launchErr"
                }
            }
        }
    }

    private fun onQuickTileRowClicked() {
        val launchedNativePrompt = SmartDnsTileService.requestPinTileIfSupported(this) { code ->
            runOnUiThread {
                val msg = when (code) {
                    1 -> "✓ Плитка «SmartDNS» добавлена в шторку быстрых настроек!"
                    2 -> "✓ Плитка «SmartDNS» уже есть в шторке быстрых настроек."
                    else -> "Можно добавить вручную: свайп шторки вниз → ✎ → перетащите «SmartDNS»."
                }
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                tvTestResult.setTextColor(Color.parseColor("#34D399"))
                tvTestResult.text = msg
            }
        }
        if (launchedNativePrompt) return

        // Android 7–12 (включая TECNO Android 12): плитка уже зарегистрирована в системе — показываем 3 коротких шага
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Значок SmartDNS в шторке")
            .setMessage(
                "Кнопка «SmartDNS» уже добавлена в список быстрых настроек Android!\n\n" +
                "Как вынести её рядом с Wi-Fi и Bluetooth:\n" +
                "1. Свайпните верхнюю шторку вниз дважды (до полного раскрытия).\n" +
                "2. Нажмите значок карандаша (✎) или «Изменить».\n" +
                "3. Найдите внизу плитку «SmartDNS» и перетащите её наверх.\n\n" +
                "Короткое нажатие — вкл/выкл SmartDNS. Удержание — открыть настройки."
            )
            .setPositiveButton("Понятно", null)
            .show()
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
            .show()
    }

    private fun showDomainsAndPacksDialog() {
        val items = arrayOf(
            "Набор: Google Gemini / AI Studio / NotebookLM",
            "Набор: ChatGPT / OpenAI / Sora",
            "Набор: Claude / Anthropic",
            "Набор: Copilot / Cursor / Perplexity / Grok / Spotify"
        )
        val checked = booleanArrayOf(
            settings.packGoogleAi,
            settings.packOpenAi,
            settings.packClaude,
            settings.packDevAi
        )
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Наборы доменов (для режима «По списку»)")
            .setMultiChoiceItems(items, checked) { _, which, isChecked ->
                checked[which] = isChecked
            }
            .setPositiveButton("Применить") { _, _ ->
                updateSettings(
                    settings.copy(
                        packGoogleAi = checked[0],
                        packOpenAi = checked[1],
                        packClaude = checked[2],
                        packDevAi = checked[3]
                    )
                )
            }
            .setNeutralButton("+ Свой домен") { _, _ ->
                showAddCustomDomainDialog()
            }
            .setNegativeButton("Отмена", null)
            .show()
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
                if (d.isNotEmpty()) {
                    updateSettings(settings.copy(customDomains = settings.customDomains + d))
                }
            }
            .setNeutralButton("Очистить свои") { _, _ ->
                updateSettings(settings.copy(customDomains = emptySet()))
            }
            .setNegativeButton("Отмена", null)
            .show()
    }
}
