package ru.muratoptimizer.smartdns

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * Полноценное изолированное окно управления конкретным ПК-сервером (Mirage + PorivNet + Логи + AI-Агент).
 * - Оформление в графитово-чёрном стиле с синими, зелёными и красными кнопками.
 * - На телефонах: блокировка альбомной ориентации, живой нейросетевой фон, плавные раздвижные секции,
 *   пружинные кнопки, плавный скроллинг логов и чата, живые индикаторы загрузки/считывания.
 * - На Android TV: лёгкий режим без тяжёлых анимаций, сохранение альбомной ориентации и полная D-pad навигация.
 * - Все запросы идут строго в /PorivNet/ota/servers/<pcId>/ в обход локальных туннелей (directHttp -> Я.Диск -> DIRECT_NET).
 */
class ServerControlActivity : AppCompatActivity() {

    enum class BtnTone { BLUE, GREEN, RED, GRAPHITE }

    data class ActionBtn(
        val label: String,
        val tone: BtnTone = BtnTone.GRAPHITE,
        val onClick: () -> Unit
    )

    companion object {
        const val EXTRA_PC_ID = "extra_pc_id"
        const val EXTRA_PC_ALIAS = "extra_pc_alias"
        const val EXTRA_BASE_DIR = "extra_base_dir"
        const val EXTRA_YADISK_TOKEN = "extra_yadisk_token"

        private const val PREFS_REMOTE = "porivnet_server_remote_v1"
        private const val KEY_LOCAL_DEEPSEEK = "local_deepseek_key"

        fun launch(context: Context, pcId: String, alias: String, baseDir: String, yadiskToken: String) {
            val i = Intent(context, ServerControlActivity::class.java).apply {
                putExtra(EXTRA_PC_ID, pcId)
                putExtra(EXTRA_PC_ALIAS, alias)
                putExtra(EXTRA_BASE_DIR, baseDir)
                putExtra(EXTRA_YADISK_TOKEN, yadiskToken)
            }
            context.startActivity(i)
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var remote: ServerRemoteClient
    private var pcId: String = ""
    private var pcAlias: String = ""

    private var stateJson: JSONObject? = null
    private var activeTab: Int = 0
    private var busyAction: Boolean = false
    private val collapsedSections = HashSet<String>()

    private var neuralBackdrop: NeuralBackdropView? = null
    private lateinit var neuralStatusBar: NeuralStatusBarView
    private lateinit var tvHeaderTitle: TextView
    private lateinit var tvHeaderSub: TextView
    private val tabBtns = ArrayList<TextView>()
    private lateinit var contentHolder: LinearLayout

    // Состояние вкладки «Логи»
    private var lastLogFilename: String = ""
    private var lastLogFullText: String = ""
    private var tvLogViewerRef: TextView? = null
    private var svLogViewerRef: ScrollView? = null
    private var tvLogMetaRef: TextView? = null

    // Состояние вкладки «AI-Агент»
    private val chatHistory = ArrayList<Pair<String, String>>()
    private var tvChatTranscriptRef: TextView? = null
    private var svChatTranscriptRef: ScrollView? = null
    private var etChatInputRef: EditText? = null

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        UiMotionHelper.enforcePortraitOnPhone(this)
        super.onCreate(savedInstanceState)

        pcId = intent.getStringExtra(EXTRA_PC_ID)?.trim().orEmpty()
        pcAlias = intent.getStringExtra(EXTRA_PC_ALIAS)?.trim().orEmpty().ifBlank { pcId }
        val baseDir = intent.getStringExtra(EXTRA_BASE_DIR)?.trim().orEmpty().ifBlank { "/PorivNet" }
        val token = intent.getStringExtra(EXTRA_YADISK_TOKEN)?.trim().orEmpty()

        if (pcId.isEmpty() || token.isEmpty()) {
            Toast.makeText(this, "Не задан ПК или OAuth-токен Яндекс Диска", Toast.LENGTH_LONG).show()
            finish()
            return
        }
        // По умолчанию на вкладке Сервер и Порыв длинные списки тумблеров можно сворачивать/раздвигать
        remote = ServerRemoteClient(pcId = pcId, baseDir = baseDir, yadiskToken = token)
        setContentView(buildRootView())
        refreshState(forceServerPoll = false)
    }

    override fun onResume() {
        super.onResume()
        neuralBackdrop?.setPaused(false)
    }

    override fun onPause() {
        neuralBackdrop?.setPaused(true)
        super.onPause()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    // ==================== ПОСТРОЕНИЕ БАЗОВОГО КАРКАСА ====================

    private fun buildRootView(): View {
        val frame = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#07080A"))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        // Живой нейросетевой фон (только на телефонах; на ТВ сам становится GONE)
        val bg = NeuralBackdropView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                dp(160)
            )
        }
        neuralBackdrop = bg
        frame.addView(bg)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        // Верхняя графитовая шапка
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor("#E6101216"))
            setPadding(dp(10), dp(10), dp(10), dp(8))
        }
        header.addView(makeChipButton("← Назад", BtnTone.GRAPHITE) { finish() })

        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), 0, dp(8), 0)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        tvHeaderTitle = TextView(this).apply {
            text = if (pcAlias != pcId) "$pcAlias ($pcId)" else pcId
            setTextColor(Color.parseColor("#F4F6FA"))
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            maxLines = 1
        }
        tvHeaderSub = TextView(this).apply {
            text = "Считывание состояния сервера (в обход туннелей)…"
            setTextColor(Color.parseColor("#9CA3AF"))
            textSize = 11f
            maxLines = 2
        }
        titleCol.addView(tvHeaderTitle)
        titleCol.addView(tvHeaderSub)
        header.addView(titleCol)

        val btnCheck = makeChipButton("🩺 Чек", BtnTone.GREEN) { runFastCheck() }
        header.addView(btnCheck)
        val btnRef = makeChipButton("🔄", BtnTone.BLUE) { refreshState(forceServerPoll = true) }
        (btnRef.layoutParams as LinearLayout.LayoutParams).marginStart = dp(6)
        header.addView(btnRef)
        root.addView(header)

        // Живой нейросетевой индикатор ожидания / считывания / загрузки
        neuralStatusBar = NeuralStatusBarView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                setMargins(dp(10), dp(6), dp(10), dp(2))
            }
        }
        root.addView(neuralStatusBar)

        // 4 вкладки управления: Сервер | Порыв | Логи | AI-Агент
        val tabBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(Color.parseColor("#CC0D0F13"))
            setPadding(dp(8), dp(6), dp(8), dp(6))
        }
        tabBtns.clear()
        val tabNames = listOf("🖥 Сервер", "⚡ Порыв", "📄 Логи", "🤖 AI-Агент")
        tabNames.forEachIndexed { idx, label ->
            val tb = TextView(this).apply {
                text = label
                gravity = Gravity.CENTER
                textSize = 12f
                setTypeface(null, Typeface.BOLD)
                setPadding(dp(4), dp(9), dp(4), dp(9))
                isClickable = true
                isFocusable = true
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    if (idx > 0) marginStart = dp(5)
                }
                setOnClickListener { selectTab(idx) }
            }
            applyTvKeyConfirm(tb)
            UiMotionHelper.attachSpringPress(tb)
            tabBtns.add(tb)
            tabBar.addView(tb)
        }
        root.addView(tabBar)

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            isSmoothScrollingEnabled = true
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        contentHolder = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(8), dp(10), dp(24))
        }
        scroll.addView(contentHolder)
        root.addView(scroll)

        frame.addView(root)
        updateTabStyles()
        return frame
    }

    private fun selectTab(idx: Int) {
        activeTab = idx
        updateTabStyles()
        renderActiveTab(animate = true)
    }

    private fun updateTabStyles() {
        tabBtns.forEachIndexed { i, tv ->
            val sel = (i == activeTab)
            tv.setBackgroundResource(if (sel) R.drawable.bg_seg_selected else R.drawable.bg_seg_idle)
            tv.setTextColor(Color.parseColor(if (sel) "#FFFFFF" else "#9CA3AF"))
        }
    }

    // ==================== ЗАГРУЗКА СОСТОЯНИЯ И ВЫПОЛНЕНИЕ КОМАНД ====================

    private fun refreshState(forceServerPoll: Boolean) {
        scope.launch {
            neuralStatusBar.showBusy(
                if (forceServerPoll) "Считываю свежий снимок с $pcId…" else "Загружаю состояние $pcId…",
                NeuralStatusBarView.Mode.READING
            )
            try {
                if (forceServerPoll) {
                    val rep = withContext(Dispatchers.IO) { remote.sendCommand("state.refresh", JSONObject(), timeoutSec = 25) }
                    if (rep.ok && rep.result.optJSONObject("state") != null) {
                        stateJson = rep.result.optJSONObject("state")
                        neuralStatusBar.showResult("✓ Свежий снимок получен за ${rep.elapsedSec}с", ok = true)
                        updateHeaderFromState()
                        renderActiveTab(animate = false)
                        return@launch
                    }
                }
                val st = withContext(Dispatchers.IO) { remote.fetchState() }
                if (st != null) {
                    stateJson = st
                    neuralStatusBar.hideBar()
                } else {
                    neuralStatusBar.showResult("⚠ Нет данных от $pcId на Я.Диске (нужен Guardian v3.8)", ok = false)
                }
                updateHeaderFromState()
                renderActiveTab(animate = false)
            } catch (e: Exception) {
                neuralStatusBar.showResult("✖ Ошибка считывания: ${e.message}", ok = false)
            }
        }
    }

    private fun runCmd(
        label: String,
        action: String,
        params: JSONObject = JSONObject(),
        timeoutSec: Int = 45,
        refreshAfter: Boolean = true,
        mode: NeuralStatusBarView.Mode = NeuralStatusBarView.Mode.WORKING,
        onDone: ((ServerRemoteClient.CmdReply) -> Unit)? = null
    ) {
        if (busyAction) {
            Toast.makeText(this, "Дождитесь завершения текущей операции…", Toast.LENGTH_SHORT).show()
            return
        }
        busyAction = true
        neuralStatusBar.showBusy("[$pcId] $label…", mode)
        scope.launch {
            try {
                val rep = withContext(Dispatchers.IO) { remote.sendCommand(action, params, timeoutSec) }
                if (rep.ok) {
                    val msg = rep.result.optString("message", "").ifBlank { "Выполнено (${rep.elapsedSec}с)" }
                    neuralStatusBar.showResult("✓ [$pcId] $msg", ok = true)
                    if (rep.result.optJSONObject("state") != null) {
                        stateJson = rep.result.optJSONObject("state")
                        updateHeaderFromState()
                    }
                } else {
                    neuralStatusBar.showResult("✖ [$pcId] ${rep.error.ifBlank { "Ошибка команды $action" }}", ok = false)
                }
                onDone?.invoke(rep)
                if (refreshAfter) {
                    val fresh = withContext(Dispatchers.IO) { try { remote.fetchState() } catch (_: Exception) { null } }
                    if (fresh != null) {
                        stateJson = fresh
                        updateHeaderFromState()
                    }
                    renderActiveTab(animate = false)
                }
            } catch (e: Exception) {
                neuralStatusBar.showResult("✖ [$pcId] ${e.message}", ok = false)
            } finally {
                busyAction = false
            }
        }
    }

    private fun runFastCheck() {
        runCmd(
            label = "Быстрая проверка Mirage + Порыв + DNS :1053",
            action = "check.fast",
            timeoutSec = 35,
            refreshAfter = true,
            mode = NeuralStatusBarView.Mode.READING
        ) { rep ->
            if (rep.ok) {
                val report = rep.result.optString("report", "")
                if (report.isNotBlank()) showTextModal("🩺 Быстрая проверка · $pcId", report)
            }
        }
    }

    private fun updateHeaderFromState() {
        val st = stateJson ?: return
        val gVer = st.optString("guardian_version", "?")
        val mOn = st.optBoolean("mirage_running", false)
        val mMan = st.optBoolean("mirage_manual_stop", false)
        val pn = st.optJSONObject("porivnet")
        val pnOn = pn?.optBoolean("online", false) == true
        val pnRun = pn?.optBoolean("running", false) == true
        val pnMan = pn?.optBoolean("manual_stop", false) == true
        val d1053 = pn?.optJSONObject("dns_1053")
        val dTxt = when {
            !pnOn -> "DNS:—"
            d1053?.optBoolean("ok", false) == true -> "DNS:${d1053.optInt("ms")}мс"
            else -> "DNS:ERR"
        }
        val ts = st.optLong("ts", 0L)
        val ageS = if (ts > 0L) ((System.currentTimeMillis() / 1000L) - ts).coerceAtLeast(0L) else -1L
        val ageTxt = if (ageS >= 0L) "${ageS}с назад" else "—"
        val mTag = when {
            mOn -> "Mirage:ВКЛ"
            mMan -> "Mirage:СТОП"
            else -> "Mirage:ВЫКЛ"
        }
        val pTag = when {
            pnOn -> "Порыв:ОНЛАЙН"
            pnRun -> "Порыв:ПРОЦ"
            pnMan -> "Порыв:СТОП"
            else -> "Порыв:ВЫКЛ"
        }
        val ip = st.optString("physical_ip", "")
        tvHeaderSub.text = "$mTag · $pTag · $dTxt · Агент v$gVer · $ip ($ageTxt)"
    }

    private fun renderActiveTab(animate: Boolean) {
        tvLogViewerRef = null
        svLogViewerRef = null
        tvLogMetaRef = null
        tvChatTranscriptRef = null
        svChatTranscriptRef = null
        etChatInputRef = null
        contentHolder.removeAllViews()
        when (activeTab) {
            0 -> renderMirageServerTab()
            1 -> renderPorivnetTab()
            2 -> renderLogsTab()
            3 -> renderAiAgentTab()
        }
        if (animate) UiMotionHelper.animateEntrance(contentHolder)
    }

    // ==================== ВКЛАДКА 1: СЕРВЕР (MIRAGE PC — 100% КНОПОК И НАСТРОЕК) ====================

    private fun renderMirageServerTab() {
        val st = stateJson
        val mObj = st?.optJSONObject("mirage") ?: JSONObject()
        val cfg = mObj.optJSONObject("config") ?: JSONObject()
        val pnObj = st?.optJSONObject("porivnet") ?: JSONObject()
        val mRunning = st?.optBoolean("mirage_running", false) == true
        val pnRunning = pnObj.optBoolean("running", false) || pnObj.optBoolean("online", false)
        val mVer = mObj.optString("version", "?")
        val slAlive = mObj.optInt("slots_alive", 0)
        val slTot = mObj.optInt("slots_total", 0)
        val cli = mObj.optInt("clients", 0)
        val accOn = mObj.optBoolean("accept_clients", cfg.optBoolean("accept_clients", true))
        val ytEmpty = st?.optInt("yt_empty_last_3min", 0) ?: 0

        if (st?.optBoolean("legacy_only", false) == true) {
            contentHolder.addView(makeNoticeCard(
                "⚠ На сервере $pcId ещё не установлен Mirage v6.56 (Guardian v3.8). " +
                    "Обновите этот ПК через вкладку «Сервер» -> OTA, чтобы заработало полное управление.",
                "#FBBF24"
            ))
        }

        // 1. Питание и жизненный цикл
        val (pWrap, powerCard) = makeCollapsibleCard("srv_power", "⚡ ПИТАНИЕ И ЗАПУСК ($pcId)", defaultExpanded = true)
        powerCard.addView(makeSubText(
            "Mirage v$mVer: ${if (mRunning) "🟢 РАБОТАЕТ" else "🔴 ЗАКРЫТ"} · Слоты: $slAlive/$slTot · Клиенты: $cli · YT-EMPTY(3м): $ytEmpty\n" +
                "PorivNet: ${if (pnObj.optBoolean("online")) "🟢 ОНЛАЙН" else if (pnRunning) "🟡 ПРОЦЕСС БЕЗ МОСТА" else "🔴 ЗАКРЫТ"} · Связь: Я.Диск (в обход туннелей)"
        ))

        powerCard.addView(makeButtonRow(
            ActionBtn("🚀 Запустить ВСЁ", BtnTone.GREEN) { runCmd("Запуск Mirage + PorivNet", "power.both_start") },
            ActionBtn("⛔ Закрыть ВСЁ", BtnTone.RED) {
                confirm("Полностью закрыть Mirage и PorivNet на $pcId?", "Агент останется на связи через Я.Диск, чтобы запустить их обратно.") {
                    runCmd("Полное закрытие Mirage + PorivNet", "power.both_stop")
                }
            },
            ActionBtn("♻ Рестарт ВСЁ", BtnTone.BLUE) { runCmd("Перезапуск Mirage + PorivNet", "power.both_restart") }
        ))

        powerCard.addView(makeButtonRow(
            ActionBtn("▶ Старт Mirage", BtnTone.GREEN) { runCmd("Запуск Mirage", "power.mirage_start") },
            ActionBtn("⛔ Закр. Mirage", BtnTone.RED) {
                confirm("Полностью закрыть Mirage на $pcId?", "Все слоты будут остановлены, автоподъём встанет на паузу до кнопки Старт.") {
                    runCmd("Полное закрытие Mirage", "power.mirage_stop")
                }
            },
            ActionBtn("♻ Рест. Mirage", BtnTone.BLUE) { runCmd("Перезапуск Mirage", "power.mirage_restart") }
        ))

        powerCard.addView(makeButtonRow(
            ActionBtn("▶ Старт Порыва", BtnTone.GREEN) { runCmd("Запуск PorivNet", "power.porivnet_start") },
            ActionBtn("⛔ Закр. Порыв", BtnTone.RED) {
                confirm("Полностью закрыть PorivNet на $pcId?", "Туннель и процесс закроются, агент останется на связи на физической сети.") {
                    runCmd("Полное закрытие PorivNet", "power.porivnet_stop")
                }
            },
            ActionBtn("♻ Рест. Порыв", BtnTone.BLUE) { runCmd("Перезапуск PorivNet", "power.porivnet_restart") }
        ))

        powerCard.addView(makeButtonRow(
            ActionBtn("⚡ Открыть Порыв →", BtnTone.BLUE) { selectTab(1) },
            ActionBtn("🔄 Перезагр. ПК", BtnTone.RED) {
                confirm("Перезагрузить Windows на $pcId?", "ПК уйдёт в перезагрузку через 5 секунд. Все программы поднимутся автостартом.") {
                    runCmd("Перезагрузка Windows", "power.pc_reboot", JSONObject().put("delay_sec", 5))
                }
            },
            ActionBtn("🗑 Удалить", BtnTone.RED) { confirmDeleteThisServer() }
        ))
        contentHolder.addView(pWrap)

        // 2. Основные кнопки окна Mirage PC
        val (cWrap, ctrlCard) = makeCollapsibleCard("srv_ctrl", "🎛 КНОПКИ ОКНА MIRAGE", defaultExpanded = true)
        ctrlCard.addView(makeButtonRow(
            ActionBtn("🚀 1. TURN (CDP)", BtnTone.GREEN) { runMirageCmd("Запуск Chrome CDP (1. TURN)", "mirage.start_cdp") },
            ActionBtn("▶ Старт моста", BtnTone.BLUE) { runMirageCmd("Старт моста Mirage", "mirage.start_bridge") },
            ActionBtn("■ Стоп моста", BtnTone.RED) { runMirageCmd("Стоп слотов Mirage", "mirage.stop_bridge") }
        ))
        ctrlCard.addView(makeButtonRow(
            ActionBtn(if (accOn) "📱 Приём: ВКЛ" else "⏸ Приём: ПАУЗА", if (accOn) BtnTone.GREEN else BtnTone.RED) {
                runMirageCmd("Переключение приёма телефонов", "mirage.set_accept_clients", JSONObject().put("enabled", !accOn))
            },
            ActionBtn("🧪 Самотест", BtnTone.BLUE) { runMirageCmd("Запуск самотеста", "mirage.selftest") },
            ActionBtn("↻ Ротация", BtnTone.GRAPHITE) { runMirageCmd("Ротация старого слота", "mirage.rotate_oldest") }
        ))
        ctrlCard.addView(makeButtonRow(
            ActionBtn("☁ Выгр. Я.Диск", BtnTone.BLUE) { runMirageCmd("Выгрузка пула на Я.Диск", "mirage.upload_yadisk") },
            ActionBtn("📋 Диаг-захват", BtnTone.GRAPHITE) { runMirageCmd("Переключение диагностики", "mirage.toggle_diag") },
            ActionBtn("📥 Трей / Окно", BtnTone.GRAPHITE) { runMirageCmd("Переключение трея", "mirage.toggle_tray") }
        ))
        ctrlCard.addView(makeButtonRow(
            ActionBtn("🤖 Рестарт агента", BtnTone.BLUE) { runMirageCmd("Перезапуск AI-агента", "mirage.restart_guardian") },
            ActionBtn("⚡ Хард-ресет", BtnTone.RED) {
                confirm("Выполнить Хард-ресет Mirage?", "Сбросит все слоты и полностью перезапустит процесс Mirage.") {
                    runMirageCmd("Хард-ресет Mirage", "mirage.hard_reset")
                }
            },
            ActionBtn("🧹 Очист. лог", BtnTone.GRAPHITE) { runMirageCmd("Очистка лога Mirage", "mirage.clear_log") }
        ))
        contentHolder.addView(cWrap)

        // 3. Живые слоты Mirage
        val slotsArr = mObj.optJSONArray("slots") ?: JSONArray()
        if (slotsArr.length() > 0) {
            val (sWrap, slCard) = makeCollapsibleCard("srv_slots", "🔌 СЛОТЫ VK-TURN (${slotsArr.length()})", defaultExpanded = true)
            for (i in 0 until slotsArr.length()) {
                val sl = slotsArr.optJSONObject(i) ?: continue
                val sid = sl.optInt("slot_id", i + 1)
                val alive = sl.optBoolean("alive", false)
                val c = sl.optInt("clients", 0)
                val ageMin = sl.optInt("age_s", 0) / 60
                val host = sl.optString("turn_host", "")
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setBackgroundResource(R.drawable.bg_panel_sub)
                    setPadding(dp(8), dp(6), dp(8), dp(6))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(4) }
                }
                val tv = TextView(this).apply {
                    text = "${if (alive) "🟢" else "⚪"} S$sid · кл:$c · ${ageMin}м · $host"
                    setTextColor(Color.parseColor("#E5E7EB"))
                    textSize = 11.5f
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                row.addView(tv)
                row.addView(makeChipButton("🔄 Перезвон", BtnTone.BLUE) {
                    runMirageCmd("Перезвон слота S$sid", "mirage.redial_slot", JSONObject().put("slot_id", sid))
                })
                slCard.addView(row)
            }
            contentHolder.addView(sWrap)
        }

        // 4. Параметры TURN, маршруты, устройства, блокировка
        val (prWrap, paramsCard) = makeCollapsibleCard("srv_params", "⚙ ПАРАМЕТРЫ TURN, МАРШРУТЫ И ЗАЩИТА", defaultExpanded = true)
        paramsCard.addView(makeSubText(
            "Слоты: ${cfg.optString("num_slots", "4")} · Каналы: ${cfg.optString("channels", "2")} · " +
                "Лимит: ${cfg.optString("pace_mbps", "3.2")} Мбит/с · Транспорт: ${cfg.optString("transport", "udp").uppercase()}\n" +
                "TURN: ${cfg.optString("host", "авто")}:${cfg.optString("port", "19302")} · " +
                "VK-пульт: ${cfg.optString("vk_control_bot_id", "244429000")} · Имя: ${cfg.optString("server_alias", pcId)}"
        ))
        paramsCard.addView(makeButtonRow(
            ActionBtn("✏ Параметры TURN", BtnTone.BLUE) { showMirageParamsDialog(cfg) },
            ActionBtn("🔀 Маршруты", BtnTone.BLUE) { showMirageRoutesDialog(mObj.optJSONObject("routes_detail") ?: JSONObject()) }
        ))
        paramsCard.addView(makeButtonRow(
            ActionBtn("🛡 Устройства / БС (${mObj.optJSONArray("devices")?.length() ?: 0})", BtnTone.GREEN) {
                showMirageDevicesDialog(mObj.optJSONArray("devices") ?: JSONArray())
            },
            ActionBtn("🧱 Блок / Анти-троян", BtnTone.RED) {
                showMirageFirewallDialog(mObj.optJSONObject("firewall") ?: JSONObject())
            }
        ))
        contentHolder.addView(prWrap)

        // 5. Все тумблеры Mirage (плавно раздвигающаяся секция!)
        val (tWrap, togglesCard) = makeCollapsibleCard("srv_toggles", "☑ ВСЕ НАСТРОЙКИ И ТУМБЛЕРЫ MIRAGE (20)", defaultExpanded = false)
        val apOn = st?.optBoolean("autopilot_enabled", true) == true
        togglesCard.addView(makeToggleRow("🤖 Автопилот AI-агента (автолечение)", apOn) { next ->
            runCmd("Автопилот агента", "guardian.autopilot", JSONObject().put("enabled", next))
        })
        val toggleSpecs = listOf(
            "auto_dial_on_launch" to "Автодозвон при старте",
            "auto_start" to "Автостарт моста после TURN",
            "auto_close_chrome" to "Закрывать Chrome после TURN",
            "minimize_chrome" to "Сворачивать Chrome",
            "prevent_sleep" to "🛡 Антисон Windows",
            "win_autostart" to "🪟 Автостарт Mirage с Windows",
            "minimize_to_tray" to "📥 Сворачивать в трей",
            "start_in_tray" to "🔇 Старт сразу в трее",
            "keep_slot1_awake" to "🔒 Не усыплять слот S1",
            "proactive_rotation" to "♻ Проактивная ротация слотов (50м)",
            "auto_start_guardian" to "🤖 Автозапуск AI-агента",
            "auto_start_porivnet" to "🚀 Автозапуск PorivNet",
            "device_whitelist_only" to "🛡 Только Белый список (device_id)",
            "block_lan" to "🧱 Блок локальной сети LAN (192.168/10/172.16)",
            "dns_watchdog" to "🩺 Встроенный DNS-сторож Mirage",
            "yadisk_auto" to "☁ Автосинхронизация с Яндекс Диском",
            "vk_monitor_15s" to "📊 Отчёт мониторинга в VK каждые 15с",
            "vk_bot_alerts" to "🔔 Уведомления VK-бота о событиях",
            "use_local_socks5" to "🔌 Локальный SOCKS5 (${cfg.optString("local_socks5_addr", "127.0.0.1:1080")})"
        )
        for ((key, title) in toggleSpecs) {
            val cur = cfg.optBoolean(key, false)
            togglesCard.addView(makeToggleRow(title, cur) { next ->
                runMirageCmd("$title -> ${if (next) "ВКЛ" else "ВЫКЛ"}", "mirage.config_update", JSONObject().put("patch", JSONObject().put(key, next)))
            })
        }
        contentHolder.addView(tWrap)
    }

    private fun confirmDeleteThisServer() {
        if (busyAction) {
            Toast.makeText(this, "Дождитесь завершения текущей операции…", Toast.LENGTH_SHORT).show()
            return
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🗑 Удалить сервер $pcId?")
            .setMessage(
                "Удалить папку этого сервера с Яндекс Диска (/ota/servers/$pcId)?\n\n" +
                    "Сервер исчезнет и в мобильном приложении, и в ПК-загрузчике. " +
                    "(Если ПК сейчас включён и работает, через 20с он снова создаст папку.)"
            )
            .setPositiveButton("Удалить") { _, _ ->
                busyAction = true
                neuralStatusBar.showBusy("Удаляю папку $pcId с Яндекс Диска…", NeuralStatusBarView.Mode.WORKING)
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) { remote.deleteServerFolder() }
                        try {
                            val sp = getSharedPreferences("porivnet_server_ota_v1", Context.MODE_PRIVATE)
                            val rawAl = sp.getString("ota_pc_aliases_json", "").orEmpty()
                            if (rawAl.isNotBlank()) {
                                val jo = JSONObject(rawAl)
                                jo.remove(pcId)
                                sp.edit().putString("ota_pc_aliases_json", jo.toString()).apply()
                            }
                        } catch (_: Exception) {}
                        Toast.makeText(this@ServerControlActivity, "Сервер $pcId удалён с Яндекс Диска", Toast.LENGTH_LONG).show()
                        finish()
                    } catch (e: Exception) {
                        neuralStatusBar.showResult("✖ Ошибка удаления: ${e.message}", ok = false)
                        busyAction = false
                    }
                }
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun runMirageCmd(label: String, subCmd: String, subParams: JSONObject = JSONObject()) {
        val body = JSONObject().apply {
            put("sub_cmd", subCmd)
            put("params", subParams)
        }
        runCmd(label, "mirage.cmd", body)
    }

    // ==================== ВКЛАДКА 2: ПОРЫВ (PORIVNET PC — 100% НАСТРОЕК И УПРАВЛЕНИЯ) ====================

    private fun renderPorivnetTab() {
        val st = stateJson
        val pn = st?.optJSONObject("porivnet") ?: JSONObject()
        val pnOnline = pn.optBoolean("online", false)
        val pnSt = pn.optJSONObject("status") ?: JSONObject()
        val tun = pnSt.optJSONObject("tunnel") ?: JSONObject()
        val mods = pnSt.optJSONObject("modules") ?: JSONObject()
        val strats = pnSt.optJSONObject("strategies") ?: JSONObject()
        val health = pnSt.optJSONObject("health") ?: JSONObject()
        val sett = pn.optJSONObject("settings") ?: JSONObject()
        val d1053 = pn.optJSONObject("dns_1053") ?: JSONObject()
        val autoSt = pn.optJSONObject("autostart") ?: JSONObject()

        val ver = pnSt.optString("version", "?")
        val tunOn = tun.optBoolean("running", false)
        val dnsOk = d1053.optBoolean("ok", false)
        val bans = health.optJSONArray("active_bans")?.length() ?: 0

        // 1. Статус и управление процессом + туннелем
        val (hWrap, hdrCard) = makeCollapsibleCard("pn_hdr", "⚡ PORIVNET PC v$ver ($pcId)", defaultExpanded = true)
        val statusTxt = if (pnOnline) {
            "Мост :17890: 🟢 ОНЛАЙН · Админ: ${if (pnSt.optBoolean("is_admin")) "ДА" else "НЕТ"}\n" +
                "Туннель: ${if (tunOn) "🟢 АКТИВЕН" else "🔴 ОСТАНОВЛЕН"} · ${tun.optString("banner", "—")}\n" +
                "UDP DNS :${d1053.optInt("port", 1053)}: ${if (dnsOk) "🟢 OK (${d1053.optInt("ms")}мс -> ${d1053.optString("ip")})" else "🔴 ${d1053.optString("error", "нет ответа")}"}\n" +
                "AI: ${strats.optJSONObject("ai")?.optString("name", "—") ?: "—"} · Банов: $bans · " +
                "Смарт:${tun.optInt("smart_dns_hits")} / Прям:${tun.optInt("direct_hits")} / Ош:${tun.optInt("errors")}"
        } else {
            "Мост :17890: 🔴 ОФЛАЙН (${pn.optString("error", "процесс остановлен")})\n" +
                "Запустите PorivNet кнопкой ниже — команда уйдёт через агента в обход туннелей."
        }
        hdrCard.addView(makeSubText(statusTxt))

        hdrCard.addView(makeButtonRow(
            ActionBtn("▶ Старт Порыва", BtnTone.GREEN) { runCmd("Запуск PorivNet", "power.porivnet_start") },
            ActionBtn("⛔ Закрыть Порыв", BtnTone.RED) {
                confirm("Полностью закрыть PorivNet на $pcId?", "Процесс PorivNet будет завершён полностью.") {
                    runCmd("Полное закрытие PorivNet", "power.porivnet_stop")
                }
            },
            ActionBtn("♻ Рестарт (Админ)", BtnTone.BLUE) { runCmd("Перезапуск PorivNet", "power.porivnet_restart") }
        ))

        if (pnOnline) {
            hdrCard.addView(makeButtonRow(
                ActionBtn("▶ Старт туннеля", BtnTone.GREEN) { runPorivnetCmd("Старт туннеля", "tunnel.start") },
                ActionBtn("■ Стоп туннеля", BtnTone.RED) { runPorivnetCmd("Стоп туннеля", "tunnel.stop") },
                ActionBtn("♻ Рест. туннеля", BtnTone.BLUE) { runPorivnetCmd("Рестарт туннеля", "tunnel.restart") }
            ))
            hdrCard.addView(makeButtonRow(
                ActionBtn("🔄 Reload", BtnTone.GRAPHITE) { runPorivnetCmd("Reload конфига", "tunnel.reload") },
                ActionBtn("⚡ Авар. сброс", BtnTone.RED) {
                    confirm("Аварийный сброс сети и туннеля?", "Сбросит Wintun/DNS и автоматически поднимет туннель обратно.") {
                        runPorivnetCmd("Аварийный сброс туннеля", "tunnel.emergency_reset", JSONObject().put("restart", true), 60)
                    }
                },
                ActionBtn("💥 Hard Reset", BtnTone.RED) {
                    confirm("Полный Hard Reset PorivNet?", "Сбросит сеть и перезапустит процесс PorivNet.") {
                        runPorivnetCmd("Hard Reset PorivNet", "app.hard_reset")
                    }
                }
            ))
        }
        contentHolder.addView(hWrap)

        if (!pnOnline) return

        // 2. Модули
        val (mWrap, modCard) = makeCollapsibleCard("pn_mods", "🧩 МОДУЛИ ПОРЫВА", defaultExpanded = true)
        val aiOn = mods.optBoolean("ai", sett.optBoolean("ai_dns_enabled", true))
        val webOn = mods.optBoolean("web", sett.optBoolean("web_dns_enabled", true))
        val dpiOn = mods.optBoolean("dpi", sett.optBoolean("dpi_enabled", true))
        val tgMode = mods.optString("telegram", sett.optString("tg_proxy_mode", "off"))

        modCard.addView(makeToggleRow("🤖 SmartDNS — Нейросети (AI)", aiOn) { next ->
            runPorivnetCmd("AI DNS -> $next", "modules.set", JSONObject().put("ai", next))
        })
        modCard.addView(makeToggleRow("🌐 SmartDNS — Интернет (Гео-сайты)", webOn) { next ->
            runPorivnetCmd("Web DNS -> $next", "modules.set", JSONObject().put("web", next))
        })
        modCard.addView(makeToggleRow("🛡 DPIOff (ByeDPI — YouTube/Discord)", dpiOn) { next ->
            runPorivnetCmd("DPIOff -> $next", "modules.set", JSONObject().put("dpi", next))
        })
        modCard.addView(makeButtonRow(
            ActionBtn("✈ Telegram: $tgMode", BtnTone.BLUE) { showPorivnetTelegramModeDialog(tgMode) },
            ActionBtn("🤖 Автонастройка", BtnTone.GREEN) {
                runPorivnetCmd("Автонастройка PorivNet", "autosetup.start", JSONObject().put("auto_connect", true))
            }
        ))
        contentHolder.addView(mWrap)

        // 3. Инструменты и сканеры
        val (tlWrap, toolsCard) = makeCollapsibleCard("pn_tools", "🔬 ПРОВЕРКИ, DNS-ЗДОРОВЬЕ И СКАНЕРЫ", defaultExpanded = true)
        toolsCard.addView(makeButtonRow(
            ActionBtn("🔎 dns.resolve", BtnTone.BLUE) { showDnsResolveDialog() },
            ActionBtn("🩺 Диагностика", BtnTone.GREEN) {
                runPorivnetCmd("Быстрая диагностика Порыва", "diagnostics.run", JSONObject().put("quick", true), 50) { rep ->
                    val sum = rep.result.optJSONObject("result")?.optString("summary", "") ?: rep.result.optString("summary", "")
                    if (sum.isNotBlank()) showTextModal("🩺 Диагностика PorivNet", sum)
                }
            },
            ActionBtn("🧪 Плитки", BtnTone.BLUE) {
                runPorivnetCmd("Проверка плиток", "tiles.probe", JSONObject(), 55) { rep ->
                    showTextModal("🧪 Плитки сервисов PorivNet", rep.result.toString(2))
                }
            }
        ))
        toolsCard.addView(makeButtonRow(
            ActionBtn("🛡 Здоровье DNS", BtnTone.GREEN) {
                runPorivnetCmd("Проверка здоровья DNS", "dns.health.check_now", JSONObject().put("allow_rotate", true), 50)
            },
            ActionBtn("↻ Ротация AI", BtnTone.BLUE) {
                runPorivnetCmd("Ротация AI DNS", "dns.health.rotate", JSONObject().put("scope", "ai"))
            },
            ActionBtn("↻ Ротация Web", BtnTone.BLUE) {
                runPorivnetCmd("Ротация Web DNS", "dns.health.rotate", JSONObject().put("scope", "web"))
            }
        ))
        toolsCard.addView(makeButtonRow(
            ActionBtn("🔓 Снять баны ($bans)", BtnTone.GREEN) { runPorivnetCmd("Снятие банов DNS", "dns.health.unban") },
            ActionBtn("🧹 Сброс кэша", BtnTone.BLUE) {
                runPorivnetCmd("Сброс кэша DNS + браузеры", "dns.cache.flush", JSONObject().put("browsers", true))
            },
            ActionBtn("☁ Синхр. баз", BtnTone.GRAPHITE) {
                runPorivnetCmd("Обновление онлайн-баз", "feeds.sync", JSONObject().put("wait", true), 55)
            }
        ))
        toolsCard.addView(makeButtonRow(
            ActionBtn("📡 Скан AI", BtnTone.GRAPHITE) { runPorivnetCmd("Скан AI DNS", "dns.scan.start", JSONObject().put("scope", "ai")) },
            ActionBtn("📡 Скан Web", BtnTone.GRAPHITE) { runPorivnetCmd("Скан Web DNS", "dns.scan.start", JSONObject().put("scope", "web")) },
            ActionBtn("📡 Скан DPI", BtnTone.GRAPHITE) { runPorivnetCmd("Скан DPI", "dpi.scan.start") },
            ActionBtn("📡 Скан TG", BtnTone.GRAPHITE) { runPorivnetCmd("Скан Telegram", "telegram.scan.start") }
        ))
        contentHolder.addView(tlWrap)

        // 4. Стратегии, профили, домены
        val (cfWrap, cfgCard) = makeCollapsibleCard("pn_cfg", "🎯 СТРАТЕГИИ, ПРОФИЛИ И ДОМЕНЫ", defaultExpanded = true)
        val dpiCmd = strats.optJSONObject("dpi")?.optString("command", sett.optString("dpi_command", "")) ?: ""
        val dpiSni = strats.optJSONObject("dpi")?.optString("sni", sett.optString("dpi_sni", "")) ?: ""
        cfgCard.addView(makeSubText(
            "Профиль: ${pnSt.optString("active_profile_id", "home")} · Режим DNS: ${sett.optString("mode", "smart_list")}\n" +
                "DPI: $dpiCmd (SNI: $dpiSni)\n" +
                "Прямой DNS: ${sett.optString("direct_upstream_dns", "77.88.8.8")}"
        ))
        cfgCard.addView(makeButtonRow(
            ActionBtn("🤖 Стратегия AI", BtnTone.BLUE) { showPorivnetDnsStrategyDialog(pn, "ai") },
            ActionBtn("🌐 Стратегия Web", BtnTone.BLUE) { showPorivnetDnsStrategyDialog(pn, "web") },
            ActionBtn("🛡 DPI / SNI", BtnTone.BLUE) { showPorivnetDpiEditDialog(dpiCmd, dpiSni) }
        ))
        cfgCard.addView(makeButtonRow(
            ActionBtn("👤 Профили", BtnTone.GREEN) { showPorivnetProfilesDialog(pn) },
            ActionBtn("🌐 Свои домены", BtnTone.BLUE) { showPorivnetDomainsDialog(pn) },
            ActionBtn("🔍 Найти базы", BtnTone.GRAPHITE) {
                runPorivnetCmd("Поиск новых баз DNS", "feeds.discover", JSONObject().put("save", true), 55)
            }
        ))
        cfgCard.addView(makeButtonRow(
            ActionBtn("⚙ Upstream DNS / DoH", BtnTone.GRAPHITE) { showPorivnetUpstreamDialog(sett) },
            ActionBtn("📄 Полный лог Порыва →", BtnTone.BLUE) {
                selectTab(2)
                fetchAndShowLog("porivnet_full")
            }
        ))
        contentHolder.addView(cfWrap)

        // 5. Все настройки и тумблеры PorivNet (плавно раздвигающаяся секция!)
        val (psWrap, pnSetCard) = makeCollapsibleCard("pn_toggles", "☑ ВСЕ НАСТРОЙКИ ПОРЫВА (20)", defaultExpanded = false)
        val taskAutoOn = autoSt.optBoolean("task_enabled", sett.optBoolean("auto_start_on_boot", true))
        pnSetCard.addView(makeToggleRow("🪟 Автозапуск Windows (Планировщик Админ без UAC)", taskAutoOn) { next ->
            runPorivnetCmd("Автозапуск Windows -> $next", "autostart.set", JSONObject().put("enabled", next))
        })
        val pnToggles = listOf(
            "block_ipv6_on_smart_dns" to "🛡 Защита от утечки IPv6 / QUIC (UDP:443)",
            "auto_flush_chrome_on_dns_change" to "🌐 Автосброс DNS-кэша Chrome/Edge",
            "auto_rotate_on_ban" to "♻ Авторотация релеев при бане /sorry/ / 429",
            "auto_update_feeds" to "☁ Автообновление онлайн-баз DNS",
            "start_minimized_to_tray" to "🔇 Запускать свёрнутым в трей",
            "minimize_to_tray_on_close" to "📥 Сворачивать в трей при закрытии",
            "use_magicdns" to "Провайдер: MagicDNS",
            "use_pereval" to "Провайдер: Pereval",
            "use_bezmezhau" to "Провайдер: Bezmezhau",
            "use_dns_ai" to "Провайдер: DNS.AI",
            "use_geohide" to "Провайдер: GeoHide",
            "pack_google_ai" to "Пакет доменов: Google AI / Gemini",
            "pack_openai" to "Пакет доменов: OpenAI / ChatGPT",
            "pack_claude" to "Пакет доменов: Anthropic / Claude",
            "pack_dev_ai" to "Пакет доменов: Dev AI (Cursor/Copilot/Grok)",
            "pack_geo_web" to "Пакет доменов: Гео-сайты (Canva/Notion/Spotify)",
            "exclude_gemini_in_all_mode" to "Исключать Gemini в режиме «Все сайты»",
            "use_app_whitelist" to "Белый список приложений Windows",
            "anonymize_logs" to "Обезличивать логи при экспорте"
        )
        for ((k, lbl) in pnToggles) {
            val v = sett.optBoolean(k, false)
            pnSetCard.addView(makeToggleRow(lbl, v) { next ->
                runPorivnetCmd("$lbl -> ${if (next) "ВКЛ" else "ВЫКЛ"}", "settings.update", JSONObject().put("patch", JSONObject().put(k, next)))
            })
        }
        contentHolder.addView(psWrap)
    }

    private fun runPorivnetCmd(
        label: String,
        pnCmd: String,
        pnParams: JSONObject = JSONObject(),
        timeoutSec: Int = 45,
        onDone: ((ServerRemoteClient.CmdReply) -> Unit)? = null
    ) {
        val body = JSONObject().apply {
            put("cmd", pnCmd)
            put("params", pnParams)
            put("timeout_sec", timeoutSec)
        }
        runCmd(label, "porivnet.cmd", body, timeoutSec = timeoutSec + 10, onDone = onDone)
    }

    // ==================== ВКЛАДКА 3: ПОДРОБНЫЕ ЛОГИ С ПЛАВНЫМ СКРОЛЛИНГОМ И СКАЧИВАНИЕМ ====================

    private fun renderLogsTab() {
        val (pWrap, pickCard) = makeCollapsibleCard("logs_pick", "📄 ВЫБОР И СЧИТЫВАНИЕ ЛОГОВ ($pcId)", defaultExpanded = true)
        pickCard.addView(makeSubText("Любой лог забирается с ПК через агента в обход туннелей — работает даже при закрытых Mirage и Порыве."))

        pickCard.addView(makeButtonRow(
            ActionBtn("📦 ВСЁ В ОДНОМ", BtnTone.GREEN) { fetchAndShowLog("all_bundle") },
            ActionBtn("🖥 Mirage Полный", BtnTone.BLUE) { fetchAndShowLog("mirage_full") },
            ActionBtn("⚡ Порыв Полный", BtnTone.BLUE) { fetchAndShowLog("porivnet_full") }
        ))
        pickCard.addView(makeButtonRow(
            ActionBtn("🖥 Автолог", BtnTone.GRAPHITE) { fetchAndShowLog("mirage_autolog") },
            ActionBtn("🖥 UI-лог", BtnTone.GRAPHITE) { fetchAndShowLog("mirage_ui") },
            ActionBtn("🤖 Лог Агента", BtnTone.GRAPHITE) { fetchAndShowLog("guardian") }
        ))
        pickCard.addView(makeButtonRow(
            ActionBtn("⚡ Порыв DNS", BtnTone.GRAPHITE) { fetchAndShowLog("porivnet_dns") },
            ActionBtn("⚡ sing-box/DPI", BtnTone.GRAPHITE) { fetchAndShowLog("porivnet_engines") },
            ActionBtn("📦 Лог OTA", BtnTone.GRAPHITE) { fetchAndShowLog("ota") }
        ))
        contentHolder.addView(pWrap)

        val (vWrap, viewCard) = makeCollapsibleCard("logs_view", "👁 ПРОСМОТР (ПЛАВНЫЙ СКРОЛЛ) И ЭКСПОРТ", defaultExpanded = true)
        tvLogMetaRef = TextView(this).apply {
            text = if (lastLogFilename.isNotBlank()) {
                "Загружен: $lastLogFilename (${lastLogFullText.toByteArray().size / 1024} КБ)"
            } else {
                "Нажмите любую кнопку выше, чтобы считать и скачать лог с $pcId."
            }
            setTextColor(Color.parseColor("#9CA3AF"))
            textSize = 11.5f
        }
        viewCard.addView(tvLogMetaRef)

        viewCard.addView(makeButtonRow(
            ActionBtn("⬇ В Загрузки", BtnTone.GREEN) { exportCurrentLog(shareAfter = false) },
            ActionBtn("📤 Поделиться", BtnTone.BLUE) { exportCurrentLog(shareAfter = true) },
            ActionBtn("📋 Копировать", BtnTone.GRAPHITE) {
                if (lastLogFullText.isBlank()) {
                    Toast.makeText(this, "Сначала загрузите лог", Toast.LENGTH_SHORT).show()
                } else {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText(lastLogFilename.ifBlank { "server_log" }, lastLogFullText.takeLast(80_000)))
                    Toast.makeText(this, "Лог скопирован в буфер", Toast.LENGTH_SHORT).show()
                }
            },
            ActionBtn("↓ Конец", BtnTone.GRAPHITE) { UiMotionHelper.smoothScrollToBottom(svLogViewerRef) }
        ))

        val logScroll = ScrollView(this).apply {
            setBackgroundResource(R.drawable.bg_panel_sub)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(340)
            ).apply { topMargin = dp(8) }
        }
        UiMotionHelper.enableSmoothNestedScroll(logScroll)
        svLogViewerRef = logScroll

        tvLogViewerRef = TextView(this).apply {
            text = lastLogFullText.takeLast(24_000).ifBlank { "Ожидание считывания лога…" }
            setTextColor(Color.parseColor("#D1D5DB"))
            textSize = 10.5f
            typeface = Typeface.MONOSPACE
            setPadding(dp(10), dp(10), dp(10), dp(10))
            setTextIsSelectable(true)
        }
        logScroll.addView(tvLogViewerRef)
        viewCard.addView(logScroll)
        contentHolder.addView(vWrap)
    }

    private fun fetchAndShowLog(which: String) {
        runCmd(
            label = "Считывание лога ($which)",
            action = "logs.fetch",
            params = JSONObject().put("which", which),
            timeoutSec = 55,
            refreshAfter = false,
            mode = NeuralStatusBarView.Mode.READING
        ) { rep ->
            if (!rep.ok) return@runCmd
            val fname = rep.result.optString("filename", "${pcId}_${which}.txt")
            val remotePath = rep.result.optString("remote_path", "")
            val preview = rep.result.optString("preview", "")
            scope.launch {
                val full = if (remotePath.isNotBlank()) {
                    neuralStatusBar.showBusy("⬇ Скачиваю полный файл $fname…", NeuralStatusBarView.Mode.LOADING)
                    withContext(Dispatchers.IO) {
                        try { remote.downloadTextFile(remotePath) } catch (_: Exception) { null }
                    } ?: preview
                } else {
                    preview
                }
                lastLogFilename = fname
                lastLogFullText = full
                tvLogMetaRef?.text = "Загружен: $fname (${full.toByteArray().size / 1024} КБ)"
                tvLogViewerRef?.text = full.takeLast(28_000).ifBlank { "[Пустой лог]" }
                UiMotionHelper.smoothScrollToBottom(svLogViewerRef)
                neuralStatusBar.showResult("✓ Лог $fname готов (${full.toByteArray().size / 1024} КБ)", ok = true)
            }
        }
    }

    private fun exportCurrentLog(shareAfter: Boolean) {
        if (lastLogFullText.isBlank()) {
            Toast.makeText(this, "Сначала загрузите лог кнопкой выше", Toast.LENGTH_SHORT).show()
            return
        }
        val prefix = lastLogFilename.removeSuffix(".txt").ifBlank { "${pcId}_log" }
        val res = LogExporter.saveTextReport(this, prefix, lastLogFullText)
        if (!res.ok) {
            Toast.makeText(this, "Ошибка сохранения: ${res.error}", Toast.LENGTH_LONG).show()
            return
        }
        Toast.makeText(this, "Сохранено: ${res.displayPath}", Toast.LENGTH_LONG).show()
        if (shareAfter && res.shareFile != null) {
            LogExporter.shareFile(this, res.shareFile, "Отправить лог $pcId")
        }
    }

    // ==================== ВКЛАДКА 4: ВСТРОЕННЫЙ AI-АГЕНТ ====================

    private fun renderAiAgentTab() {
        val st = stateJson
        val pcKeySet = st?.optBoolean("deepseek_key_set", false) == true
        val localKeySet = getLocalDeepSeekKey().startsWith("sk-")

        val (tWrap, topCard) = makeCollapsibleCard("ai_top", "🤖 AI-АГЕНТ СЕРВЕРА ($pcId)", defaultExpanded = true)
        topCard.addView(makeSubText(
            "Знает всю архитектуру Mirage PC, PorivNet PC, AI Guardian и Android/TV-клиента. " +
                "Вызывает живые инструменты на $pcId в обход туннелей.\n" +
                "Ключ DeepSeek на ПК: ${if (pcKeySet) "🟢 задан" else "⚪ нет"} · Резерв в телефоне: ${if (localKeySet) "🟢 задан" else "⚪ нет"}"
        ))
        topCard.addView(makeButtonRow(
            ActionBtn("🔑 Ключ DeepSeek", BtnTone.BLUE) { showDeepSeekKeyDialog() },
            ActionBtn("🧹 Очистить чат", BtnTone.RED) {
                chatHistory.clear()
                renderChatTranscript()
            }
        ))

        val hs = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        val presetRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for (pr in ServerAgentPrompt.QUICK_PRESETS) {
            val b = makeChipButton(pr.label, BtnTone.BLUE) { sendAiPrompt(pr.prompt) }
            (b.layoutParams as LinearLayout.LayoutParams).marginEnd = dp(6)
            presetRow.addView(b)
        }
        hs.addView(presetRow)
        topCard.addView(hs)
        contentHolder.addView(tWrap)

        // Окно чата с плавным вложенным скроллингом
        val (cWrap, chatCard) = makeCollapsibleCard("ai_chat", "💬 ДИАЛОГ И ПОДСКАЗКИ ПО НАСТРОЙКАМ", defaultExpanded = true)
        val chatScroll = ScrollView(this).apply {
            setBackgroundResource(R.drawable.bg_panel_sub)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(310)
            )
        }
        UiMotionHelper.enableSmoothNestedScroll(chatScroll)
        svChatTranscriptRef = chatScroll

        tvChatTranscriptRef = TextView(this).apply {
            setTextColor(Color.parseColor("#E5E7EB"))
            textSize = 12.5f
            setPadding(dp(10), dp(10), dp(10), dp(10))
            setTextIsSelectable(true)
        }
        chatScroll.addView(tvChatTranscriptRef)
        chatCard.addView(chatScroll)
        renderChatTranscript()

        val inputRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        etChatInputRef = EditText(this).apply {
            hint = "Спросите про $pcId, Порыв, настройки, логи…"
            setHintTextColor(Color.parseColor("#6B7280"))
            setTextColor(Color.parseColor("#F4F6FA"))
            textSize = 13f
            setBackgroundResource(R.drawable.bg_tv_dialog_input)
            setPadding(dp(10), dp(9), dp(10), dp(9))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        inputRow.addView(etChatInputRef)
        val btnSend = makeChipButton("Отправить ▶", BtnTone.GREEN) {
            val q = etChatInputRef?.text?.toString()?.trim().orEmpty()
            if (q.isNotEmpty()) {
                etChatInputRef?.setText("")
                sendAiPrompt(q)
            }
        }
        (btnSend.layoutParams as LinearLayout.LayoutParams).marginStart = dp(6)
        inputRow.addView(btnSend)
        chatCard.addView(inputRow)
        contentHolder.addView(cWrap)
    }

    private fun renderChatTranscript() {
        val tv = tvChatTranscriptRef ?: return
        if (chatHistory.isEmpty()) {
            tv.text = "Нажмите одну из кнопок быстрого анализа выше или задайте любой вопрос по серверу $pcId, Порыву и настройкам."
            return
        }
        val sb = StringBuilder()
        for ((role, msg) in chatHistory) {
            if (role == "user") {
                sb.append("👤 ВЫ:\n").append(msg).append("\n\n")
            } else {
                sb.append("🤖 АГЕНТ ($pcId):\n").append(msg).append("\n\n────────────────────────\n\n")
            }
        }
        tv.text = sb.toString().trim()
        UiMotionHelper.smoothScrollToBottom(svChatTranscriptRef)
    }

    private fun sendAiPrompt(promptText: String) {
        if (busyAction) {
            Toast.makeText(this, "Агент уже обрабатывает запрос…", Toast.LENGTH_SHORT).show()
            return
        }
        chatHistory.add("user" to promptText)
        renderChatTranscript()
        busyAction = true
        neuralStatusBar.showBusy("🤖 [$pcId] Агент анализирует сервер и вызывает инструменты…", NeuralStatusBarView.Mode.LOADING)

        scope.launch {
            try {
                val histJson = JSONArray()
                for ((r, c) in chatHistory.dropLast(1).takeLast(8)) {
                    histJson.put(JSONObject().put("role", r).put("content", c))
                }
                val params = JSONObject().apply {
                    put("prompt", promptText)
                    put("history", histJson)
                    put("client_context", "Android PorivNet v${BuildConfig.VERSION_NAME}, VPN=${VpnStateBus.isRunning()}")
                }
                val rep = withContext(Dispatchers.IO) { remote.sendCommand("ai.ask", params, timeoutSec = 95) }
                if (rep.ok) {
                    val ans = rep.result.optString("answer", "").ifBlank { "Готово." }
                    val stepsArr = rep.result.optJSONArray("steps")
                    val stepLine = if (stepsArr != null && stepsArr.length() > 0) {
                        val names = (0 until stepsArr.length()).mapNotNull { stepsArr.optJSONObject(it)?.optString("tool") }
                        "\n\n[Инструменты на ПК: ${names.joinToString(", ")} · ${rep.elapsedSec}с]"
                    } else ""
                    chatHistory.add("assistant" to (ans + stepLine))
                    neuralStatusBar.showResult("✓ Ответ AI получен за ${rep.elapsedSec}с", ok = true)
                } else {
                    val localKey = getLocalDeepSeekKey()
                    if (localKey.startsWith("sk-")) {
                        neuralStatusBar.showBusy("⟳ ПК-агент не ответил — анализирую напрямую с телефона…", NeuralStatusBarView.Mode.READING)
                        val fallbackAns = withContext(Dispatchers.IO) {
                            remote.askDeepSeekDirectFallback(localKey, promptText, stateJson, chatHistory.dropLast(1))
                        }
                        chatHistory.add("assistant" to "$fallbackAns\n\n[Резервный офлайн-анализ с телефона]")
                        neuralStatusBar.showResult("✓ Ответ AI получен (резервный режим)", ok = true)
                    } else {
                        chatHistory.add("assistant" to "✖ Ошибка: ${rep.error}")
                        neuralStatusBar.showResult("✖ ${rep.error}", ok = false)
                    }
                }
                renderChatTranscript()
            } catch (e: Exception) {
                chatHistory.add("assistant" to "✖ Ошибка запроса: ${e.message}")
                neuralStatusBar.showResult("✖ ${e.message}", ok = false)
                renderChatTranscript()
            } finally {
                busyAction = false
            }
        }
    }

    // ==================== ДИАЛОГИ НАСТРОЕК ====================

    private fun showMirageParamsDialog(cfg: JSONObject) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(6))
        }
        fun field(hint: String, def: String, num: Boolean = false): EditText {
            box.addView(TextView(this).apply {
                text = hint
                setTextColor(Color.parseColor("#9CA3AF"))
                textSize = 11.5f
                setPadding(0, dp(6), 0, dp(2))
            })
            val et = EditText(this).apply {
                setText(def)
                setTextColor(Color.parseColor("#F4F6FA"))
                textSize = 13f
                setBackgroundResource(R.drawable.bg_tv_dialog_input)
                setPadding(dp(8), dp(7), dp(8), dp(7))
                if (num) inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL
            }
            box.addView(et)
            return et
        }
        val etAlias = field("Имя сервера (server_alias):", cfg.optString("server_alias", pcId))
        val etSlots = field("Количество слотов (1..8):", cfg.optString("num_slots", "4"), num = true)
        val etCh = field("Каналы на слот (1..4):", cfg.optString("channels", "2"), num = true)
        val etPace = field("Лимит скорости pace_mbps (1.8..3.8):", cfg.optString("pace_mbps", "3.2"), num = true)
        val etTr = field("Транспорт (udp / tls / tcp):", cfg.optString("transport", "udp"))
        val etHost = field("TURN host (пусто = авто):", cfg.optString("host", ""))
        val etPort = field("TURN port:", cfg.optString("port", "19302"), num = true)
        val etBot = field("VK-пульт (244429000 / 244428945 / Выкл):", cfg.optString("vk_control_bot_id", "244429000"))
        val etSocks = field("Локальный SOCKS5 (host:port):", cfg.optString("local_socks5_addr", "127.0.0.1:1080"))

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("⚙ Параметры Mirage ($pcId)")
            .setView(ScrollView(this).apply { addView(box) })
            .setPositiveButton("Сохранить на ПК") { _, _ ->
                val patch = JSONObject().apply {
                    put("server_alias", etAlias.text.toString().trim())
                    put("num_slots", etSlots.text.toString().trim())
                    put("channels", etCh.text.toString().trim())
                    put("pace_mbps", etPace.text.toString().trim())
                    put("transport", etTr.text.toString().trim().lowercase())
                    put("host", etHost.text.toString().trim())
                    put("port", etPort.text.toString().trim())
                    put("vk_control_bot_id", etBot.text.toString().trim())
                    put("local_socks5_addr", etSocks.text.toString().trim())
                }
                runMirageCmd("Сохранение параметров Mirage", "mirage.config_update", JSONObject().put("patch", patch))
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showMirageRoutesDialog(rd: JSONObject) {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(10), dp(16), dp(6)) }
        fun field(lbl: String, v: String): EditText {
            box.addView(TextView(this).apply { text = lbl; setTextColor(Color.parseColor("#9CA3AF")); textSize = 11.5f; setPadding(0, dp(6), 0, dp(2)) })
            val et = EditText(this).apply {
                setText(v); setTextColor(Color.parseColor("#F4F6FA")); textSize = 13f
                setBackgroundResource(R.drawable.bg_tv_dialog_input); setPadding(dp(8), dp(7), dp(8), dp(7))
            }
            box.addView(et)
            return et
        }
        val etYt = field("YouTube (auto / zapret / byedpi / smartdns / direct):", rd.optString("youtube", "auto"))
        val etAi = field("AI / Нейросети (auto / smartdns / direct):", rd.optString("ai", "auto"))
        val etTg = field("Telegram (auto / smartdns / direct):", rd.optString("telegram", "auto"))
        val etDef = field("Остальной трафик (direct / auto):", rd.optString("default", "direct"))

        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🔀 Маршруты трафика ($pcId)")
            .setView(ScrollView(this).apply { addView(box) })
            .setPositiveButton("Применить") { _, _ ->
                runMirageCmd("Обновление маршрутов", "mirage.routes_set", JSONObject().apply {
                    put("youtube", etYt.text.toString().trim())
                    put("ai", etAi.text.toString().trim())
                    put("telegram", etTg.text.toString().trim())
                    put("default", etDef.text.toString().trim())
                })
            }
            .setNeutralButton("🔍 Сканировать ПК") { _, _ -> runMirageCmd("Сканирование маршрутов ПК", "mirage.routes_scan") }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showMirageDevicesDialog(devs: JSONArray) {
        if (devs.length() == 0) {
            Toast.makeText(this, "Список устройств на $pcId пуст", Toast.LENGTH_SHORT).show()
            return
        }
        val labels = Array(devs.length()) { i ->
            val d = devs.optJSONObject(i) ?: JSONObject()
            val name = d.optString("alias", "").ifBlank { d.optString("name", d.optString("id", "?")) }
            val wl = if (d.optBoolean("whitelisted", false)) "🟢БС" else "⚪"
            val bl = if (d.optBoolean("blacklisted", false)) " ⛔ЧС" else ""
            "$wl$bl $name (${d.optString("id", "").take(10)})"
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🛡 Устройства ($pcId)")
            .setItems(labels) { _, idx ->
                val d = devs.optJSONObject(idx) ?: return@setItems
                val key = d.optString("key", d.optString("id", ""))
                val isWl = d.optBoolean("whitelisted", false)
                val isBl = d.optBoolean("blacklisted", false)
                val acts = arrayOf(
                    if (isWl) "Убрать из Белого списка" else "Добавить в Белый список",
                    if (isBl) "Убрать из Чёрного списка" else "Добавить в Чёрный список",
                    "🗑 Удалить запись"
                )
                AlertDialog.Builder(this, R.style.TvDarkDialog)
                    .setTitle(labels[idx])
                    .setItems(acts) { _, aIdx ->
                        when (aIdx) {
                            0 -> runMirageCmd("Белый список", "mirage.device_action", JSONObject().put("action", "whitelist").put("dev_key", key).put("value", !isWl))
                            1 -> runMirageCmd("Чёрный список", "mirage.device_action", JSONObject().put("action", "blacklist").put("dev_key", key).put("value", !isBl))
                            2 -> runMirageCmd("Удаление устройства", "mirage.device_action", JSONObject().put("action", "delete").put("dev_key", key))
                        }
                    }.show()
            }
            .setNegativeButton("Закрыть", null)
            .show()
    }

    private fun showMirageFirewallDialog(fw: JSONObject) {
        val master = fw.optBoolean("master_enabled", true)
        val anti = fw.optBoolean("antitrojan_all", false)
        val rules = fw.optJSONArray("rules") ?: JSONArray()
        val items = ArrayList<String>()
        items.add(if (master) "🧱 Файервол: ВКЛ (выключить)" else "🧱 Файервол: ВЫКЛ (включить)")
        items.add(if (anti) "🛡 Анти-троян (блок голых IP): ВКЛ (выкл)" else "🛡 Анти-троян (блок голых IP): ВЫКЛ (вкл)")
        items.add("➕ Добавить правило блокировки…")
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            val st = if (r.optBoolean("enabled", true)) "⛔" else "⚪"
            items.add("$st ${r.optString("target", "?")} (${r.optString("scope_label", "Все")})")
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🧱 Блокировка и Анти-троян ($pcId)")
            .setItems(items.toTypedArray()) { _, which ->
                when (which) {
                    0 -> runMirageCmd("Файервол -> ${!master}", "mirage.firewall_action", JSONObject().put("action", "master_toggle").put("enabled", !master))
                    1 -> runMirageCmd("Анти-троян -> ${!anti}", "mirage.firewall_action", JSONObject().put("action", "antitrojan").put("scope", "*").put("enabled", !anti))
                    2 -> {
                        val et = EditText(this).apply { hint = "Домен или IP (например ads.example.com)"; setTextColor(Color.parseColor("#F4F6FA")) }
                        AlertDialog.Builder(this, R.style.TvDarkDialog)
                            .setTitle("Новое правило блокировки")
                            .setView(et)
                            .setPositiveButton("Заблокировать") { _, _ ->
                                val t = et.text.toString().trim()
                                if (t.isNotEmpty()) runMirageCmd("Блокировка $t", "mirage.firewall_action", JSONObject().put("action", "add").put("target", t))
                            }
                            .setNegativeButton("Отмена", null)
                            .show()
                    }
                    else -> {
                        val r = rules.optJSONObject(which - 3) ?: return@setItems
                        val rid = r.optString("id", "")
                        AlertDialog.Builder(this, R.style.TvDarkDialog)
                            .setTitle(r.optString("target", "?"))
                            .setItems(arrayOf("⏯ Вкл / Выкл правило", "🗑 Удалить правило")) { _, act ->
                                val a = if (act == 0) "toggle" else "delete"
                                runMirageCmd("Правило $a", "mirage.firewall_action", JSONObject().put("action", a).put("rule_id", rid))
                            }.show()
                    }
                }
            }
            .setNegativeButton("Закрыть", null)
            .show()
    }

    private fun showDnsResolveDialog() {
        val et = EditText(this).apply {
            setText("gemini.google.com")
            setTextColor(Color.parseColor("#F4F6FA"))
            setBackgroundResource(R.drawable.bg_tv_dialog_input)
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🔎 Проверка dns.resolve через PorivNet")
            .setView(et)
            .setPositiveButton("Проверить") { _, _ ->
                val host = et.text.toString().trim()
                if (host.isNotEmpty()) {
                    runPorivnetCmd("dns.resolve $host", "dns.resolve", JSONObject().put("host", host)) { rep ->
                        showTextModal("🔎 dns.resolve: $host", rep.result.toString(2))
                    }
                }
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showPorivnetTelegramModeDialog(curMode: String) {
        val codes = arrayOf("off", "auto_vpn_transparent", "local_socks5")
        val names = arrayOf("Выключен (off)", "Прозрачный TUN (auto_vpn_transparent)", "Локальный SOCKS5 (local_socks5)")
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("✈ Режим Telegram-прокси (сейчас: $curMode)")
            .setItems(names) { _, idx ->
                runPorivnetCmd("Telegram -> ${codes[idx]}", "telegram.mode.set", JSONObject().put("mode", codes[idx]))
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showPorivnetDnsStrategyDialog(pn: JSONObject, scopeKey: String) {
        val stratObj = pn.optJSONObject("dns_strategies")
        val arr = stratObj?.optJSONArray(scopeKey) ?: stratObj?.optJSONArray("strategies") ?: JSONArray()
        if (arr.length() == 0) {
            Toast.makeText(this, "Список стратегий $scopeKey пуст — запустите сканирование", Toast.LENGTH_SHORT).show()
            return
        }
        val labels = Array(arr.length()) { i ->
            val s = arr.optJSONObject(i) ?: JSONObject()
            "${s.optString("name", s.optString("id", "?"))} (${s.optInt("ping_ms")}мс)"
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("Выбор DNS-стратегии ($scopeKey)")
            .setItems(labels) { _, idx ->
                val sid = arr.optJSONObject(idx)?.optString("id", "").orEmpty()
                if (sid.isNotEmpty()) runPorivnetCmd("Стратегия $scopeKey -> $sid", "dns.strategy.apply", JSONObject().put("scope", scopeKey).put("strategy_id", sid))
            }
            .setNeutralButton("↺ Авто") { _, _ ->
                runPorivnetCmd("Сброс стратегии $scopeKey", "dns.strategy.reset", JSONObject().put("scope", scopeKey))
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showPorivnetDpiEditDialog(curCmd: String, curSni: String) {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(10), dp(16), dp(6)) }
        val etCmd = EditText(this).apply { setText(curCmd); hint = "Команда ByeDPI"; setTextColor(Color.parseColor("#F4F6FA")) }
        val etSni = EditText(this).apply { setText(curSni); hint = "SNI"; setTextColor(Color.parseColor("#F4F6FA")) }
        box.addView(TextView(this).apply { text = "Команда ByeDPI:"; setTextColor(Color.parseColor("#9CA3AF")) })
        box.addView(etCmd)
        box.addView(TextView(this).apply { text = "Fake SNI:"; setTextColor(Color.parseColor("#9CA3AF")); setPadding(0, dp(8), 0, 0) })
        box.addView(etSni)
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🛡 Настройка DPIOff (ByeDPI)")
            .setView(box)
            .setPositiveButton("Применить") { _, _ ->
                runPorivnetCmd("Применение DPI-стратегии", "dpi.strategy.apply", JSONObject().apply {
                    put("command", etCmd.text.toString().trim())
                    put("sni", etSni.text.toString().trim())
                })
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showPorivnetProfilesDialog(pn: JSONObject) {
        val arr = pn.optJSONObject("profiles")?.optJSONArray("profiles") ?: JSONArray()
        val labels = Array(arr.length()) { i ->
            val o = arr.optJSONObject(i) ?: JSONObject()
            val act = if (o.optBoolean("active", false)) "✓ " else ""
            "$act${o.optString("name", o.optString("id", "?"))}"
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("👤 Профили PorivNet")
            .setItems(labels) { _, idx ->
                val pid = arr.optJSONObject(idx)?.optString("id", "").orEmpty()
                if (pid.isNotEmpty()) runPorivnetCmd("Профиль -> $pid", "profiles.switch", JSONObject().put("profile_id", pid))
            }
            .setNegativeButton("Закрыть", null)
            .show()
    }

    private fun showPorivnetDomainsDialog(pn: JSONObject) {
        val custom = pn.optJSONObject("domains")?.optJSONArray("custom_domains") ?: JSONArray()
        val curList = (0 until custom.length()).map { custom.optString(it) }
        val et = EditText(this).apply { hint = "Домены через запятую"; setTextColor(Color.parseColor("#F4F6FA")) }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🌐 Свои домены (${curList.size})")
            .setMessage(if (curList.isEmpty()) "Своих доменов пока нет." else "Текущие: ${curList.joinToString(", ")}")
            .setView(et)
            .setPositiveButton("➕ Добавить") { _, _ ->
                val arr = JSONArray()
                et.text.toString().split(',', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                if (arr.length() > 0) runPorivnetCmd("Добавление доменов", "domains.custom.add", JSONObject().put("domains", arr))
            }
            .setNeutralButton("➖ Удалить") { _, _ ->
                val arr = JSONArray()
                et.text.toString().split(',', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                if (arr.length() > 0) runPorivnetCmd("Удаление доменов", "domains.custom.remove", JSONObject().put("domains", arr))
            }
            .setNegativeButton("Закрыть", null)
            .show()
    }

    private fun showPorivnetUpstreamDialog(sett: JSONObject) {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(10), dp(16), dp(6)) }
        val etDir = EditText(this).apply { setText(sett.optString("direct_upstream_dns", "77.88.8.8")); setTextColor(Color.parseColor("#F4F6FA")) }
        val etDoh = EditText(this).apply { setText(sett.optString("custom_doh_url", "")); hint = "https://.../dns-query"; setTextColor(Color.parseColor("#F4F6FA")) }
        box.addView(TextView(this).apply { text = "Прямой upstream DNS:"; setTextColor(Color.parseColor("#9CA3AF")) })
        box.addView(etDir)
        box.addView(TextView(this).apply { text = "Свой DoH URL (необязательно):"; setTextColor(Color.parseColor("#9CA3AF")); setPadding(0, dp(8), 0, 0) })
        box.addView(etDoh)
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("⚙ Upstream DNS и DoH")
            .setView(box)
            .setPositiveButton("Сохранить") { _, _ ->
                val patch = JSONObject().apply {
                    put("direct_upstream_dns", etDir.text.toString().trim())
                    put("custom_doh_url", etDoh.text.toString().trim())
                }
                runPorivnetCmd("Обновление DNS настроек", "settings.update", JSONObject().put("patch", patch))
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun getLocalDeepSeekKey(): String =
        getSharedPreferences(PREFS_REMOTE, Context.MODE_PRIVATE).getString(KEY_LOCAL_DEEPSEEK, "").orEmpty().trim()

    private fun showDeepSeekKeyDialog() {
        val et = EditText(this).apply {
            setText(getLocalDeepSeekKey())
            hint = "sk-..."
            setTextColor(Color.parseColor("#F4F6FA"))
            setBackgroundResource(R.drawable.bg_tv_dialog_input)
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle("🔑 Ключ DeepSeek API")
            .setMessage("Ключ сохранится в резерве на телефоне и (по кнопке) отправится на ПК-агент $pcId.")
            .setView(et)
            .setPositiveButton("На ПК + Телефон") { _, _ ->
                val k = et.text.toString().trim()
                if (!k.startsWith("sk-")) {
                    Toast.makeText(this, "Ключ должен начинаться с sk-", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                getSharedPreferences(PREFS_REMOTE, Context.MODE_PRIVATE).edit().putString(KEY_LOCAL_DEEPSEEK, k).apply()
                runCmd("Сохранение ключа DeepSeek на ПК", "guardian.set_key", JSONObject().put("api_key", k))
            }
            .setNeutralButton("Только телефон") { _, _ ->
                val k = et.text.toString().trim()
                getSharedPreferences(PREFS_REMOTE, Context.MODE_PRIVATE).edit().putString(KEY_LOCAL_DEEPSEEK, k).apply()
                renderActiveTab(animate = false)
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    // ==================== UI-КОМПОНЕНТЫ (СЕРО-ЧЁРНАЯ ТЕМА + СИНИЙ / ЗЕЛЁНЫЙ / КРАСНЫЙ + ПЛАВНОЕ РАЗДВИГАНИЕ) ====================

    private fun toneBg(tone: BtnTone): Int = when (tone) {
        BtnTone.BLUE -> R.drawable.bg_btn_blue
        BtnTone.GREEN -> R.drawable.bg_btn_green
        BtnTone.RED -> R.drawable.bg_btn_red
        BtnTone.GRAPHITE -> R.drawable.bg_btn_graphite
    }

    private fun toneTextColor(tone: BtnTone): Int = when (tone) {
        BtnTone.BLUE -> Color.parseColor("#EFF6FF")
        BtnTone.GREEN -> Color.parseColor("#ECFDF5")
        BtnTone.RED -> Color.parseColor("#FEF2F2")
        BtnTone.GRAPHITE -> Color.parseColor("#E5E7EB")
    }

    private fun applyTvKeyConfirm(v: View) {
        v.setOnKeyListener { view, keyCode, event ->
            if (event.action == KeyEvent.ACTION_UP &&
                (keyCode == KeyEvent.KEYCODE_DPAD_CENTER || keyCode == KeyEvent.KEYCODE_ENTER || keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER)
            ) {
                view.performClick()
                true
            } else false
        }
    }

    /** Карточка-аккордеон: нажатие по шапке плавно раздвигает / сворачивает содержимое (на телефоне с анимацией!). */
    private fun makeCollapsibleCard(sectionId: String, title: String, defaultExpanded: Boolean): Pair<LinearLayout, LinearLayout> {
        val isExpandedInitial = if (sectionId in collapsedSections) false else defaultExpanded
        if (!isExpandedInitial) collapsedSections.add(sectionId)

        val outer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundResource(R.drawable.bg_panel)
            setPadding(dp(11), dp(9), dp(11), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }

        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = if (isExpandedInitial) View.VISIBLE else View.GONE
            setPadding(0, dp(6), 0, 0)
        }

        val arrow = TextView(this).apply {
            text = if (isExpandedInitial) "▾" else "▸"
            setTextColor(Color.parseColor("#60A5FA"))
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(8), 0, dp(2), 0)
        }

        val hdrRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            setOnClickListener {
                val nowOpen = (body.visibility != View.VISIBLE)
                UiMotionHelper.animateLayoutChange(contentHolder, 240L)
                body.visibility = if (nowOpen) View.VISIBLE else View.GONE
                arrow.text = if (nowOpen) "▾" else "▸"
                if (nowOpen) collapsedSections.remove(sectionId) else collapsedSections.add(sectionId)
            }
        }
        applyTvKeyConfirm(hdrRow)
        hdrRow.addView(TextView(this).apply {
            text = title
            setTextColor(Color.parseColor("#93C5FD"))
            textSize = 11.5f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        hdrRow.addView(arrow)

        outer.addView(hdrRow)
        outer.addView(body)
        return outer to body
    }

    private fun makeNoticeCard(msg: String, colorHex: String): TextView = TextView(this).apply {
        text = msg
        setTextColor(Color.parseColor(colorHex))
        textSize = 12f
        setBackgroundResource(R.drawable.bg_panel_sub)
        setPadding(dp(10), dp(9), dp(10), dp(9))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(10) }
    }

    private fun makeSubText(txt: String): TextView = TextView(this).apply {
        text = txt
        setTextColor(Color.parseColor("#D1D5DB"))
        textSize = 11.5f
        setPadding(0, 0, 0, dp(6))
    }

    private fun makeChipButton(label: String, tone: BtnTone, onClick: () -> Unit): TextView {
        val tv = TextView(this).apply {
            text = label
            setTextColor(toneTextColor(tone))
            textSize = 11.5f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            setBackgroundResource(toneBg(tone))
            setPadding(dp(10), dp(8), dp(10), dp(8))
            isClickable = true
            isFocusable = true
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            setOnClickListener { onClick() }
        }
        applyTvKeyConfirm(tv)
        UiMotionHelper.attachSpringPress(tv)
        return tv
    }

    private fun makeButtonRow(vararg items: ActionBtn): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        }
        items.forEachIndexed { idx, item ->
            val tv = TextView(this).apply {
                text = item.label
                setTextColor(toneTextColor(item.tone))
                textSize = 11.5f
                setTypeface(null, Typeface.BOLD)
                gravity = Gravity.CENTER
                setBackgroundResource(toneBg(item.tone))
                setPadding(dp(6), dp(9), dp(6), dp(9))
                isClickable = true
                isFocusable = true
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    if (idx > 0) marginStart = dp(6)
                }
                setOnClickListener { item.onClick() }
            }
            applyTvKeyConfirm(tv)
            UiMotionHelper.attachSpringPress(tv)
            row.addView(tv)
        }
        return row
    }

    private fun makeToggleRow(label: String, checked: Boolean, onToggle: (Boolean) -> Unit): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundResource(R.drawable.bg_btn_graphite)
            setPadding(dp(10), dp(9), dp(10), dp(9))
            isClickable = true
            isFocusable = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(5) }
            setOnClickListener { onToggle(!checked) }
        }
        applyTvKeyConfirm(row)
        UiMotionHelper.attachSpringPress(row)
        row.addView(TextView(this).apply {
            text = label
            setTextColor(Color.parseColor("#E5E7EB"))
            textSize = 12f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        row.addView(TextView(this).apply {
            text = if (checked) "ВКЛ" else "ВЫКЛ"
            setTextColor(Color.parseColor(if (checked) "#34D399" else "#9CA3AF"))
            textSize = 11.5f
            setTypeface(null, Typeface.BOLD)
            setBackgroundResource(if (checked) R.drawable.bg_btn_green else R.drawable.bg_panel_sub)
            setPadding(dp(8), dp(3), dp(8), dp(3))
        })
        return row
    }

    private fun confirm(title: String, msg: String, onYes: () -> Unit) {
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle(title)
            .setMessage(msg)
            .setPositiveButton("Выполнить") { _, _ -> onYes() }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showTextModal(title: String, body: String) {
        val sv = ScrollView(this)
        UiMotionHelper.enableSmoothNestedScroll(sv)
        val tv = TextView(this).apply {
            text = body
            setTextColor(Color.parseColor("#E5E7EB"))
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setPadding(dp(14), dp(10), dp(14), dp(10))
            setTextIsSelectable(true)
        }
        sv.addView(tv)
        AlertDialog.Builder(this, R.style.TvDarkDialog)
            .setTitle(title)
            .setView(sv)
            .setPositiveButton("Закрыть", null)
            .setNeutralButton("📋 Копировать") { _, _ ->
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText(title, body))
                Toast.makeText(this, "Скопировано", Toast.LENGTH_SHORT).show()
            }
            .show()
    }
}
