package ru.muratoptimizer.smartdns.mirage

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.R
import ru.muratoptimizer.smartdns.SmartDnsVpnService
import ru.muratoptimizer.smartdns.VpnStateBus
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

object MirageConfigDialog {
    @Volatile
    private var activeDialog: AlertDialog? = null

    fun dismissIfShowing() {
        try {
            val d = activeDialog
            activeDialog = null
            if (d != null && d.isShowing) {
                d.dismiss()
            }
        } catch (_: Exception) {
        }
    }

    fun show(activity: Activity, onSaved: (() -> Unit)? = null) {
        if (activity.isFinishing || activity.isDestroyed) return
        dismissIfShowing()

        val density = activity.resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        val cur = AppSettings.load(activity)
        val curVk = MirageVkPrefs.load(activity)
        var selectedTransport = curVk.transport
        var selectedPacketMode = curVk.packetMode
        var selectedTurnOverride = curVk.turnTransportOverride

        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(10))
            setBackgroundColor(Color.parseColor("#0F172A"))
        }

        fun pillDrawable(selected: Boolean, accentHex: String = "#38BDF8"): GradientDrawable {
            return GradientDrawable().apply {
                setColor(Color.parseColor(if (selected) "#1D3557" else "#1E293B"))
                cornerRadius = dp(8).toFloat()
                setStroke(dp(if (selected) 2 else 1), Color.parseColor(if (selected) accentHex else "#334155"))
            }
        }

        fun styledEdit(
            hintText: String,
            initial: String,
            isSecret: Boolean,
            isNumber: Boolean = false,
            isDecimal: Boolean = false
        ): EditText {
            return EditText(activity).apply {
                hint = hintText
                setText(initial)
                setTextColor(Color.parseColor("#F1F5F9"))
                setHintTextColor(Color.parseColor("#64748B"))
                textSize = 12.6f
                isFocusable = true
                setSingleLine(true)
                inputType = when {
                    isDecimal -> InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL
                    isNumber -> InputType.TYPE_CLASS_NUMBER
                    isSecret -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                    else -> InputType.TYPE_CLASS_TEXT
                }
                setPadding(dp(9), dp(7), dp(9), dp(7))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#1E293B"))
                    cornerRadius = dp(8).toFloat()
                    setStroke(dp(1), Color.parseColor("#334155"))
                }
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(6) }
            }
        }

        // --- Переключатель транспорта: Quad-VK / Яндекс Диск ---
        val modeRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        val btnModeTurn = TextView(activity).apply {
            text = "🚀 VK-TURN"
            gravity = Gravity.CENTER
            textSize = 12.2f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(6), dp(9), dp(6), dp(9))
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.15f).apply {
                marginEnd = dp(5)
            }
        }
        val btnModeVk = TextView(activity).apply {
            text = "⚡ Quad-VK"
            gravity = Gravity.CENTER
            textSize = 12.0f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(6), dp(9), dp(6), dp(9))
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(5)
            }
        }
        val btnModeDisk = TextView(activity).apply {
            text = "☁ Я.Диск"
            gravity = Gravity.CENTER
            textSize = 12.0f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(6), dp(9), dp(6), dp(9))
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f)
        }
        modeRow.addView(btnModeTurn)
        modeRow.addView(btnModeVk)
        modeRow.addView(btnModeDisk)

        val tvInfo = TextView(activity).apply {
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 11.4f
            setPadding(0, 0, 0, dp(8))
        }

        // --- Секция VK-TURN (RTP Multi-Channel — основной быстрый транспорт) ---
        val turnBox = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }

        val etTurnInvite = styledEdit("Инвайт mirage-turn://... от ПК-моста v5.0", curVk.turnInvite, isSecret = false).apply {
            setSingleLine(false)
            maxLines = 3
        }
        val tvTurnSummary = TextView(activity).apply {
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 11.2f
            setPadding(0, 0, 0, dp(6))
        }
        fun refreshTurnSummary(raw: String) {
            val s = raw.trim()
            if (s.isEmpty()) {
                tvTurnSummary.setTextColor(Color.parseColor("#94A3B8"))
                tvTurnSummary.text = "Инвайт не вставлен — нажмите «📋 Вставить» или «☁ Я.Диск»"
                return
            }
            try {
                val parsed = MirageTurnInviteParser.decodeInviteToken(s)
                tvTurnSummary.setTextColor(Color.parseColor("#34D399"))
                tvTurnSummary.text = "✓ ${parsed.host}:${parsed.port} [${parsed.transport.uppercase()}] · Каналов: ${parsed.relays.size} · Пейс: ${parsed.paceMbps} Мбит/с"
            } catch (e: Exception) {
                tvTurnSummary.setTextColor(Color.parseColor("#F87171"))
                tvTurnSummary.text = "✖ Неверный формат инвайта (${e.message})"
            }
        }
        refreshTurnSummary(curVk.turnInvite)

        val turnActRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(7) }
        }
        val btnTurnPaste = TextView(activity).apply {
            text = "📋 Вставить инвайт"
            gravity = Gravity.CENTER
            textSize = 11.8f
            setTextColor(Color.parseColor("#E0F2FE"))
            setPadding(dp(8), dp(8), dp(8), dp(8))
            background = pillDrawable(true, "#38BDF8")
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(5) }
        }
        val btnTurnPullYd = TextView(activity).apply {
            text = "☁ Подтянуть Я.Диск"
            gravity = Gravity.CENTER
            textSize = 11.8f
            setTextColor(Color.parseColor("#E2E8F0"))
            setPadding(dp(8), dp(8), dp(8), dp(8))
            background = pillDrawable(false, "#38BDF8")
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        turnActRow.addView(btnTurnPaste)
        turnActRow.addView(btnTurnPullYd)

        // Переключатель транспорта TURN: Авто / UDP:19302 / TLS:443 / TCP:443
        val tvTurnTrHdr = TextView(activity).apply {
            text = "Транспорт VK-TURN (переключается на лету):"
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 11.0f
            setPadding(0, 0, 0, dp(4))
        }
        val turnTrRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(7) }
        }
        fun mkTurnTrBtn(label: String, marginR: Int): TextView = TextView(activity).apply {
            text = label
            gravity = Gravity.CENTER
            textSize = 11.2f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(4), dp(7), dp(4), dp(7))
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(marginR)
            }
        }
        val btnTurnTrAuto = mkTurnTrBtn("Авто", 4)
        val btnTurnTrUdp = mkTurnTrBtn("UDP:19302", 4)
        val btnTurnTrTls = mkTurnTrBtn("TLS:443", 4)
        val btnTurnTrTcp = mkTurnTrBtn("TCP:443", 0)
        turnTrRow.addView(btnTurnTrAuto)
        turnTrRow.addView(btnTurnTrUdp)
        turnTrRow.addView(btnTurnTrTls)
        turnTrRow.addView(btnTurnTrTcp)

        fun updateTurnTrUi() {
            val map = listOf(
                btnTurnTrAuto to MirageVkPrefs.TURN_TR_AUTO,
                btnTurnTrUdp to MirageVkPrefs.TURN_TR_UDP,
                btnTurnTrTls to MirageVkPrefs.TURN_TR_TLS,
                btnTurnTrTcp to MirageVkPrefs.TURN_TR_TCP
            )
            for ((btn, code) in map) {
                val sel = selectedTurnOverride == code
                btn.background = pillDrawable(sel, "#34D399")
                btn.setTextColor(Color.parseColor(if (sel) "#34D399" else "#94A3B8"))
            }
        }
        btnTurnTrAuto.setOnClickListener { selectedTurnOverride = MirageVkPrefs.TURN_TR_AUTO; updateTurnTrUi() }
        btnTurnTrUdp.setOnClickListener { selectedTurnOverride = MirageVkPrefs.TURN_TR_UDP; updateTurnTrUi() }
        btnTurnTrTls.setOnClickListener { selectedTurnOverride = MirageVkPrefs.TURN_TR_TLS; updateTurnTrUi() }
        btnTurnTrTcp.setOnClickListener { selectedTurnOverride = MirageVkPrefs.TURN_TR_TCP; updateTurnTrUi() }

        val etTurnYdTok = styledEdit("Яндекс Диск OAuth для авто-ключа (опц., y0__...)", curVk.turnYadiskToken, isSecret = true)
        val etTurnYdPath = styledEdit("Путь на Я.Диске (/PorivNet/mirage_turn.json)", curVk.turnYadiskPath, isSecret = false)
        val cbTurnAutoSync = CheckBox(activity).apply {
            text = "☁ Автоподхват свежего инвайта с Я.Диска при старте"
            isChecked = curVk.turnAutoSyncYadisk
            setTextColor(Color.parseColor("#CBD5E1"))
            textSize = 11.8f
        }

        val tvTurnTestStatus = TextView(activity).apply {
            setTextColor(Color.parseColor("#38BDF8"))
            textSize = 11.2f
            visibility = View.GONE
            setPadding(0, dp(4), 0, dp(4))
        }
        val btnTurnTest = TextView(activity).apply {
            text = "🧪 Тест рукопожатия VK-TURN с домашним ПК"
            gravity = Gravity.CENTER
            textSize = 11.8f
            setTextColor(Color.parseColor("#DCFCE7"))
            setPadding(dp(8), dp(8), dp(8), dp(8))
            background = pillDrawable(true, "#34D399")
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4); bottomMargin = dp(6) }
        }

        btnTurnPaste.setOnClickListener {
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clipText = cm?.primaryClip?.getItemAt(0)?.coerceToText(activity)?.toString().orEmpty().trim()
            if (clipText.isEmpty()) {
                Toast.makeText(activity, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
            } else {
                etTurnInvite.setText(clipText)
                refreshTurnSummary(clipText)
            }
        }

        btnTurnPullYd.setOnClickListener {
            val tok = etTurnYdTok.text.toString().trim()
            val pth = etTurnYdPath.text.toString().trim().ifEmpty { MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }
            if (tok.isEmpty()) {
                Toast.makeText(activity, "Введите OAuth-токен Яндекс Диска выше", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            btnTurnPullYd.isEnabled = false
            tvTurnTestStatus.visibility = View.VISIBLE
            tvTurnTestStatus.setTextColor(Color.parseColor("#38BDF8"))
            tvTurnTestStatus.text = "☁ Загружаю инвайт с Яндекс Диска ($pth)…"
            thread(name = "MirageTurnYdPull", isDaemon = true) {
                try {
                    val (cfgYd, invStr) = MirageTurnInviteParser.downloadFromYandexDisk(tok, pth)
                    activity.runOnUiThread {
                        btnTurnPullYd.isEnabled = true
                        etTurnInvite.setText(invStr)
                        refreshTurnSummary(invStr)
                        tvTurnTestStatus.setTextColor(Color.parseColor("#34D399"))
                        tvTurnTestStatus.text = "✓ Инвайт загружен: ${cfgYd.host}:${cfgYd.port} (${cfgYd.relays.size} кан.)"
                    }
                } catch (e: Exception) {
                    activity.runOnUiThread {
                        btnTurnPullYd.isEnabled = true
                        tvTurnTestStatus.setTextColor(Color.parseColor("#F87171"))
                        tvTurnTestStatus.text = "✖ Я.Диск: ${e.message}"
                    }
                }
            }
        }

        btnTurnTest.setOnClickListener {
            val rawInv = etTurnInvite.text.toString().trim()
            if (rawInv.isEmpty()) {
                tvTurnTestStatus.visibility = View.VISIBLE
                tvTurnTestStatus.setTextColor(Color.parseColor("#F87171"))
                tvTurnTestStatus.text = "✖ Сначала вставьте инвайт mirage-turn:// от ПК"
                return@setOnClickListener
            }
            btnTurnTest.isEnabled = false
            tvTurnTestStatus.visibility = View.VISIBLE
            tvTurnTestStatus.setTextColor(Color.parseColor("#38BDF8"))
            tvTurnTestStatus.text = "⟳ Проверка Allocate + ChannelBind + HELLO с домашним ПК…"
            thread(name = "MirageTurnProbe", isDaemon = true) {
                var eng: MirageTurnEngine? = null
                try {
                    val t0 = System.currentTimeMillis()
                    val base = MirageTurnInviteParser.decodeInviteToken(rawInv)
                    val cfg = base.withTransportOverride(selectedTurnOverride)
                    eng = MirageTurnEngine(
                        cfg = cfg,
                        protectUdp = { ds -> SmartDnsVpnService.protectDatagramIfRunning(ds) },
                        protectTcp = { s -> SmartDnsVpnService.protectSocketIfRunning(s) },
                        logCb = {}
                    )
                    val ok = eng.start(handshakeTimeoutMs = 7000L)
                    val ms = System.currentTimeMillis() - t0
                    eng.stop()
                    activity.runOnUiThread {
                        btnTurnTest.isEnabled = true
                        if (ok) {
                            tvTurnTestStatus.setTextColor(Color.parseColor("#34D399"))
                            tvTurnTestStatus.text = "✓ СВЯЗЬ С ПК ЕСТЬ! (${cfg.transport.uppercase()} ${cfg.host}:${cfg.port}, ${cfg.relays.size} кан., за ${ms}мс)"
                        } else {
                            tvTurnTestStatus.setTextColor(Color.parseColor("#F87171"))
                            tvTurnTestStatus.text = "✖ TURN прошёл, но ПК не ответил на HELLO (проверьте, запущен ли мост)"
                        }
                    }
                } catch (e: Exception) {
                    try { eng?.stop() } catch (_: Exception) {}
                    activity.runOnUiThread {
                        btnTurnTest.isEnabled = true
                        tvTurnTestStatus.setTextColor(Color.parseColor("#F87171"))
                        tvTurnTestStatus.text = "✖ Сбой VK-TURN: ${e.message}"
                    }
                }
            }
        }

        turnBox.addView(etTurnInvite)
        turnBox.addView(tvTurnSummary)
        turnBox.addView(turnActRow)
        turnBox.addView(tvTurnTrHdr)
        turnBox.addView(turnTrRow)
        turnBox.addView(etTurnYdTok)
        turnBox.addView(etTurnYdPath)
        turnBox.addView(cbTurnAutoSync)
        turnBox.addView(btnTurnTest)
        turnBox.addView(tvTurnTestStatus)

        // --- Секция Quad-VK (до 4 сообществ) ---
        val vkBox = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }

        val etVkTokens = ArrayList<EditText>(MirageVkPrefs.MAX_GROUPS)
        val etVkGroupIds = ArrayList<EditText>(MirageVkPrefs.MAX_GROUPS)
        val roleHints = listOf(
            "Токен Гр.1 (vk1.a...)",
            "Токен Гр.2 (vk1.a...)",
            "Токен Гр.3 (vk1.a...)",
            "Токен Гр.4 (vk1.a...)"
        )

        for (i in 0 until MirageVkPrefs.MAX_GROUPS) {
            val slot = curVk.groups.getOrNull(i) ?: VkGroupSlot()
            val row = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(6) }
            }
            val etTok = styledEdit(roleHints[i], slot.token, isSecret = true).apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.55f).apply {
                    marginEnd = dp(5)
                }
            }
            val etGid = styledEdit(
                "ID #${i + 1}",
                if (slot.groupId > 0L) slot.groupId.toString() else "",
                isSecret = false,
                isNumber = true
            ).apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.85f)
            }
            etVkTokens.add(etTok)
            etVkGroupIds.add(etGid)
            row.addView(etTok)
            row.addView(etGid)
            vkBox.addView(row)
        }

        // Кнопка массовой вставки 1..4 токенов из буфера обмена
        val btnPaste4 = TextView(activity).apply {
            text = "📋 Вставить 1–4 токена из буфера обмена сразу"
            gravity = Gravity.CENTER
            textSize = 11.6f
            setTextColor(Color.parseColor("#CBD5E1"))
            setPadding(dp(8), dp(7), dp(8), dp(7))
            background = pillDrawable(false, "#475569")
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(7) }
        }
        btnPaste4.setOnClickListener {
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clipText = cm?.primaryClip?.getItemAt(0)?.coerceToText(activity)?.toString().orEmpty()
            val found = MirageVkPrefs.extractTokensFromText(clipText)
            if (found.isEmpty()) {
                Toast.makeText(activity, "В буфере обмена нет токенов формата vk1.a...", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            // Если в буфере 8 токенов (4 пары ПК+Тел), берём чётные (2,4,6,8) или первые 4? Спросим кратко!
            if (found.size >= 6) {
                AlertDialog.Builder(activity, R.style.TvDarkDialog)
                    .setTitle("Найдено ${found.size} токенов в буфере")
                    .setMessage("Какие 4 токена вставить для телефона?")
                    .setPositiveButton("Чётные (2,4,6,8 — если парами)") { _, _ ->
                        val picked = found.filterIndexed { idx, _ -> idx % 2 == 1 }.take(4)
                        picked.forEachIndexed { idx, t -> etVkTokens[idx].setText(t) }
                        Toast.makeText(activity, "✓ Вставлено ${picked.size} токенов — нажмите «Автоопределить ID»", Toast.LENGTH_SHORT).show()
                    }
                    .setNeutralButton("Последние 4") { _, _ ->
                        val picked = found.takeLast(4)
                        picked.forEachIndexed { idx, t -> etVkTokens[idx].setText(t) }
                        Toast.makeText(activity, "✓ Вставлено ${picked.size} токенов — нажмите «Автоопределить ID»", Toast.LENGTH_SHORT).show()
                    }
                    .setNegativeButton("Первые 4") { _, _ ->
                        val picked = found.take(4)
                        picked.forEachIndexed { idx, t -> etVkTokens[idx].setText(t) }
                        Toast.makeText(activity, "✓ Вставлено ${picked.size} токенов — нажмите «Автоопределить ID»", Toast.LENGTH_SHORT).show()
                    }
                    .show()
            } else {
                val cnt = minOf(MirageVkPrefs.MAX_GROUPS, found.size)
                for (i in 0 until cnt) etVkTokens[i].setText(found[i])
                Toast.makeText(activity, "✓ Вставлено токенов: $cnt — нажмите «Автоопределить ID»", Toast.LENGTH_SHORT).show()
            }
        }
        vkBox.addView(btnPaste4)

        // Ряд: User ID + API Host
        val idHostRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }
        val etVkUserId = styledEdit(
            "Ваш User ID (196344871)",
            if (curVk.userId > 0L) curVk.userId.toString() else "",
            isSecret = false,
            isNumber = true
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(5)
            }
        }
        val etVkApiHost = styledEdit("api.vk.com", curVk.apiHost, isSecret = false).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        idHostRow.addView(etVkUserId)
        idHostRow.addView(etVkApiHost)
        vkBox.addView(idHostRow)

        val tvPktHdr = TextView(activity).apply {
            text = "Режим пакетов (защита от Flood Control [9]):"
            setTextColor(Color.parseColor("#CBD5E1"))
            textSize = 11.4f
            setPadding(0, dp(2), 0, dp(5))
        }
        val pktRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(7) }
        }
        fun pktPill(label: String): TextView = TextView(activity).apply {
            text = label
            gravity = Gravity.CENTER
            textSize = 11.4f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(4), dp(7), dp(4), dp(7))
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        val btnPktHybrid = pktPill("⚡ Гибрид")
        val btnPktAntiFlood = pktPill("🛡 Анти-флуд")
        val btnPktText = pktPill("📝 Текст").apply {
            (layoutParams as LinearLayout.LayoutParams).marginEnd = 0
        }
        pktRow.addView(btnPktHybrid)
        pktRow.addView(btnPktAntiFlood)
        pktRow.addView(btnPktText)

        val numRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        val col1 = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val col2 = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        col1.addView(TextView(activity).apply {
            text = "Макс. файл (16..1024 КБ)"
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 10.6f
        })
        val etVkMaxDoc = styledEdit("384", curVk.maxDocKb.toString(), isSecret = false, isNumber = true).apply {
            (layoutParams as LinearLayout.LayoutParams).bottomMargin = 0
        }
        col1.addView(etVkMaxDoc)

        col2.addView(TextView(activity).apply {
            text = "Лимит сообщ/с (на 1 гр.)"
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 10.6f
        })
        val etVkRps = styledEdit("0.7", curVk.vkRps.toString(), isSecret = false, isDecimal = true).apply {
            (layoutParams as LinearLayout.LayoutParams).bottomMargin = 0
        }
        col2.addView(etVkRps)
        numRow.addView(col1)
        numRow.addView(col2)

        val tvVkTestStatus = TextView(activity).apply {
            text = ""
            setTextColor(Color.parseColor("#38BDF8"))
            textSize = 11.2f
            visibility = View.GONE
            setPadding(0, 0, 0, dp(6))
        }
        val btnVkAutoDetect = TextView(activity).apply {
            text = "🔍 Автоопределить все ID + Тест всех групп (LP + Файл)"
            gravity = Gravity.CENTER
            textSize = 11.8f
            setTextColor(Color.parseColor("#E0F2FE"))
            setPadding(dp(8), dp(8), dp(8), dp(8))
            background = pillDrawable(true, "#38BDF8")
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }

        vkBox.addView(tvPktHdr)
        vkBox.addView(pktRow)
        vkBox.addView(numRow)
        vkBox.addView(btnVkAutoDetect)
        vkBox.addView(tvVkTestStatus)

        // --- Секция Яндекс Диска ---
        val diskBox = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
        val initialDiskTok = if (cur.mirageDiskToken == MirageVkPrefs.VK_TOKEN_SENTINEL) "" else cur.mirageDiskToken
        val etToken = styledEdit("Токен 1 (UP1): Аплинк #1 (y0__...)", initialDiskTok, isSecret = true)
        val etUp2Token = styledEdit("Токен 2 (UP2): Аплинк #2 (опционально)", cur.mirageDiskUp2Token, isSecret = true)
        val etRxToken = styledEdit("Токен 3 (RX): Быстрые ответы (опционально)", cur.mirageDiskRxToken, isSecret = true)
        val etDlToken = styledEdit("Токен 4 (DL): Тяжёлые dl_*.jpg (опционально)", cur.mirageDiskDlToken, isSecret = true)
        diskBox.addView(etToken)
        diskBox.addView(etUp2Token)
        diskBox.addView(etRxToken)
        diskBox.addView(etDlToken)

        // --- Общие параметры ---
        val etSecret = styledEdit("Секретный ключ шифрования Mirage (одинаковый на ПК и телефоне)", cur.mirageSecret, isSecret = true)

        val cbBypassRu = CheckBox(activity).apply {
            text = "Умный DIRECT для .ru/Яндекс/VK (авто-откат в Mirage при блоке)"
            isChecked = cur.mirageBypassRu
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 12f
        }
        val cbBlockTrackers = CheckBox(activity).apply {
            text = "🛡 Резать рекламу и фоновую телеметрию для скорости"
            isChecked = cur.mirageBlockTrackers
            setTextColor(Color.parseColor("#FBBF24"))
            textSize = 12f
        }
        val cbIsolated = CheckBox(activity).apply {
            text = "🧪 Чистый тест Mirage (откл. плитки, DNS AI/Web, DPIOff)"
            isChecked = cur.mirageIsolatedTestMode
            setTextColor(Color.parseColor("#38BDF8"))
            textSize = 12f
        }
        val cbEnabled = CheckBox(activity).apply {
            text = "Включить транспорт Mirage (:1097)"
            isChecked = cur.mirageEnabled
            setTextColor(Color.parseColor("#34D399"))
            textSize = 12.8f
            setTypeface(null, Typeface.BOLD)
        }

        fun updatePacketModeUi() {
            val isH = selectedPacketMode == MirageVkPrefs.PACKET_MODE_HYBRID
            val isA = selectedPacketMode == MirageVkPrefs.PACKET_MODE_ANTIFLOOD
            val isT = selectedPacketMode == MirageVkPrefs.PACKET_MODE_TEXT_ONLY
            btnPktHybrid.background = pillDrawable(isH, "#34D399")
            btnPktHybrid.setTextColor(Color.parseColor(if (isH) "#34D399" else "#94A3B8"))
            btnPktAntiFlood.background = pillDrawable(isA, "#FBBF24")
            btnPktAntiFlood.setTextColor(Color.parseColor(if (isA) "#FBBF24" else "#94A3B8"))
            btnPktText.background = pillDrawable(isT, "#38BDF8")
            btnPktText.setTextColor(Color.parseColor(if (isT) "#38BDF8" else "#94A3B8"))
        }

        fun updateTransportUi() {
            val isTurn = selectedTransport == MirageVkPrefs.TRANSPORT_VK_TURN
            val isVk = selectedTransport == MirageVkPrefs.TRANSPORT_VK_LP
            val isDisk = !isTurn && !isVk
            btnModeTurn.background = pillDrawable(isTurn, "#34D399")
            btnModeTurn.setTextColor(Color.parseColor(if (isTurn) "#34D399" else "#94A3B8"))
            btnModeVk.background = pillDrawable(isVk, "#FBBF24")
            btnModeVk.setTextColor(Color.parseColor(if (isVk) "#FBBF24" else "#94A3B8"))
            btnModeDisk.background = pillDrawable(isDisk, "#38BDF8")
            btnModeDisk.setTextColor(Color.parseColor(if (isDisk) "#38BDF8" else "#94A3B8"))

            turnBox.visibility = if (isTurn) View.VISIBLE else View.GONE
            vkBox.visibility = if (isVk) View.VISIBLE else View.GONE
            diskBox.visibility = if (isDisk) View.VISIBLE else View.GONE
            etSecret.visibility = if (isTurn) View.GONE else View.VISIBLE

            tvInfo.text = when {
                isTurn -> "🚀 VK-TURN (RTP 0x80): без лимитов и Flood Control, ~2.5 Мбит/с на канал (до 9 Мбит/с в мультипотоке), работает на Yota LTE. Ключ PSK уже встроен в инвайт."
                isVk -> "Quad-VK (резерв): 4 группы VK Bots Long Poll + авто-лимит против Flood [9]."
                else -> "Quad-Disk (резерв): 4 Яндекс Диска (UP1 + UP2 + RX + DL)."
            }
            updatePacketModeUi()
            updateTurnTrUi()
        }

        btnModeTurn.setOnClickListener { selectedTransport = MirageVkPrefs.TRANSPORT_VK_TURN; updateTransportUi() }
        btnModeVk.setOnClickListener { selectedTransport = MirageVkPrefs.TRANSPORT_VK_LP; updateTransportUi() }
        btnModeDisk.setOnClickListener { selectedTransport = MirageVkPrefs.TRANSPORT_DISK; updateTransportUi() }
        btnPktHybrid.setOnClickListener {
            selectedPacketMode = MirageVkPrefs.PACKET_MODE_HYBRID
            etVkMaxDoc.setText("384"); etVkRps.setText("0.7")
            updatePacketModeUi()
        }
        btnPktAntiFlood.setOnClickListener {
            selectedPacketMode = MirageVkPrefs.PACKET_MODE_ANTIFLOOD
            etVkMaxDoc.setText("1024"); etVkRps.setText("0.5")
            updatePacketModeUi()
        }
        btnPktText.setOnClickListener {
            selectedPacketMode = MirageVkPrefs.PACKET_MODE_TEXT_ONLY
            etVkRps.setText("0.8")
            updatePacketModeUi()
        }

        btnVkAutoDetect.setOnClickListener {
            val host = etVkApiHost.text.toString().trim()
                .removePrefix("https://").removePrefix("http://").substringBefore('/')
                .ifEmpty { MirageVkPrefs.DEFAULT_API_HOST }
            val toks = etVkTokens.map { it.text.toString().trim() }
            if (toks.none { it.startsWith("vk1.") }) {
                tvVkTestStatus.visibility = View.VISIBLE
                tvVkTestStatus.setTextColor(Color.parseColor("#F87171"))
                tvVkTestStatus.text = "✖ Вставьте хотя бы 1 ключ сообщества (vk1.a...)"
                return@setOnClickListener
            }
            btnVkAutoDetect.isEnabled = false
            tvVkTestStatus.visibility = View.VISIBLE
            tvVkTestStatus.setTextColor(Color.parseColor("#38BDF8"))
            tvVkTestStatus.text = "⟳ Проверка всех заполненных групп на $host…"

            thread(name = "MirageVkDetectAll", isDaemon = true) {
                val cli = OkHttpClient.Builder()
                    .connectTimeout(8, TimeUnit.SECONDS)
                    .readTimeout(14, TimeUnit.SECONDS)
                    .followRedirects(true)
                    .followSslRedirects(true)
                    .build()
                fun callVk(tok: String, method: String, extra: Map<String, String> = emptyMap()): JSONObject {
                    val fb = FormBody.Builder().add("access_token", tok).add("v", "5.199")
                    for ((k, v) in extra) fb.add(k, v)
                    val req = Request.Builder().url("https://$host/method/$method").post(fb.build()).build()
                    cli.newCall(req).execute().use { r ->
                        val body = r.body?.string().orEmpty()
                        if (!r.isSuccessful) throw RuntimeException("HTTP ${r.code}")
                        val j = JSONObject(body)
                        if (j.has("error")) {
                            val e = j.optJSONObject("error")
                            throw RuntimeException("VK[${e?.optInt("error_code")}] ${e?.optString("error_msg")}")
                        }
                        return j
                    }
                }

                var detectedUid = etVkUserId.text.toString().trim().toLongOrNull() ?: 0L
                val lines = ArrayList<String>()
                var allOk = true
                var docTested = false
                var docOk = false
                var docNote = ""

                for (i in toks.indices) {
                    val tok = toks[i]
                    if (!tok.startsWith("vk1.")) continue
                    try {
                        val gJson = callVk(tok, "groups.getById")
                        val respObj = gJson.optJSONObject("response")
                        val arr = respObj?.optJSONArray("groups") ?: gJson.optJSONArray("response")
                        val g0 = arr?.optJSONObject(0)
                        val gid = g0?.optLong("id", 0L) ?: 0L
                        val gname = g0?.optString("name", "").orEmpty()

                        if (gid > 0L) {
                            activity.runOnUiThread { etVkGroupIds[i].setText(gid.toString()) }
                        }

                        var hasDialog = false
                        try {
                            val cJson = callVk(tok, "messages.getConversations", mapOf("count" to "10"))
                            val items = cJson.optJSONObject("response")?.optJSONArray("items")
                            if (items != null) {
                                for (k in 0 until items.length()) {
                                    val peer = items.optJSONObject(k)?.optJSONObject("conversation")?.optJSONObject("peer")
                                    if (peer?.optString("type") == "user") {
                                        val pid = peer.optLong("id", 0L)
                                        if (detectedUid <= 0L && pid > 0L) {
                                            detectedUid = pid
                                            activity.runOnUiThread { etVkUserId.setText(pid.toString()) }
                                        }
                                        if (pid == detectedUid || detectedUid <= 0L) hasDialog = true
                                    }
                                }
                            }
                        } catch (_: Exception) {
                        }

                        var lpOk = false
                        var lpErr = ""
                        if (gid > 0L) {
                            try {
                                callVk(tok, "groups.getLongPollServer", mapOf("group_id" to gid.toString()))
                                lpOk = true
                            } catch (e: Exception) {
                                lpErr = e.message.orEmpty()
                            }
                        }

                        if (!docTested && lpOk && detectedUid > 0L) {
                            docTested = true
                            try {
                                val t0 = System.currentTimeMillis()
                                val upSrv = callVk(tok, "docs.getMessagesUploadServer", mapOf("type" to "doc", "peer_id" to detectedUid.toString()))
                                val upUrl = upSrv.optJSONObject("response")?.optString("upload_url", "").orEmpty()
                                val testBytes = "MIRAGE_QUAD_VK_PROBE_2026".toByteArray(Charsets.UTF_8)
                                val mb = MultipartBody.Builder().setType(MultipartBody.FORM)
                                    .addFormDataPart("file", "m_probe.txt", testBytes.toRequestBody("application/octet-stream".toMediaType()))
                                    .build()
                                val fileField = cli.newCall(Request.Builder().url(upUrl).header("Connection", "close").post(mb).build()).execute().use { r ->
                                    if (!r.isSuccessful) throw RuntimeException("up HTTP ${r.code}")
                                    JSONObject(r.body?.string().orEmpty()).optString("file", "")
                                }
                                val saved = callVk(tok, "docs.save", mapOf("file" to fileField, "title" to "m_probe.txt"))
                                val dlUrl = saved.optJSONObject("response")?.optJSONObject("doc")?.optString("url", "").orEmpty()
                                val got = cli.newCall(Request.Builder().url(dlUrl).get().build()).execute().use { r ->
                                    if (!r.isSuccessful) throw RuntimeException("dl HTTP ${r.code}")
                                    r.body?.bytes() ?: ByteArray(0)
                                }
                                if (!got.contentEquals(testBytes)) throw RuntimeException("mismatch")
                                docOk = true
                                docNote = "Файлы VK ✓ (${System.currentTimeMillis() - t0}мс)"
                            } catch (e: Exception) {
                                docNote = "Файлы VK ✖ (${e.message})"
                            }
                        }

                        if (lpOk) {
                            val dlgWarn = if (hasDialog) "" else " (напишите группе 'привет'!)"
                            lines.add("Гр.${i + 1} '$gname'($gid): LP✓$dlgWarn")
                        } else {
                            allOk = false
                            lines.add("Гр.${i + 1} '$gname'($gid): ✖ $lpErr")
                        }
                    } catch (e: Exception) {
                        allOk = false
                        lines.add("Гр.${i + 1}: ✖ ${e.message}")
                    }
                }
                if (docNote.isNotEmpty()) lines.add(docNote)

                activity.runOnUiThread {
                    btnVkAutoDetect.isEnabled = true
                    tvVkTestStatus.setTextColor(
                        Color.parseColor(
                            when {
                                allOk && (!docTested || docOk) -> "#34D399"
                                allOk -> "#FBBF24"
                                else -> "#F87171"
                            }
                        )
                    )
                    tvVkTestStatus.text = lines.joinToString("\n")
                }
            }
        }

        root.addView(modeRow)
        root.addView(tvInfo)
        root.addView(turnBox)
        root.addView(vkBox)
        root.addView(diskBox)
        root.addView(etSecret)
        root.addView(cbBypassRu)
        root.addView(cbBlockTrackers)
        root.addView(cbIsolated)
        root.addView(cbEnabled)
        updateTransportUi()

        val scroll = ScrollView(activity).apply { addView(root) }

        val dlg = AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("🚀 Mirage v11.0 (VK-TURN RTP · Quad-VK · Диск)")
            .setView(scroll)
            .setPositiveButton("Сохранить") { _, _ ->
                val isTurn = selectedTransport == MirageVkPrefs.TRANSPORT_VK_TURN
                val isVk = selectedTransport == MirageVkPrefs.TRANSPORT_VK_LP
                val sec = etSecret.text.toString().trim()

                val slots = List(MirageVkPrefs.MAX_GROUPS) { i ->
                    VkGroupSlot(
                        token = etVkTokens[i].text.toString().trim(),
                        groupId = etVkGroupIds[i].text.toString().trim().toLongOrNull() ?: 0L
                    )
                }
                val vkUid = etVkUserId.text.toString().trim().toLongOrNull() ?: 0L
                val vkHost = etVkApiHost.text.toString().trim().ifEmpty { MirageVkPrefs.DEFAULT_API_HOST }
                val maxDoc = (etVkMaxDoc.text.toString().trim().toIntOrNull() ?: 384).coerceIn(16, 1024)
                val rps = (etVkRps.text.toString().trim().replace(',', '.').toFloatOrNull() ?: 0.7f).coerceIn(0.2f, 12.0f)

                val turnInv = etTurnInvite.text.toString().trim()
                val turnYdTok = etTurnYdTok.text.toString().trim()
                val turnYdPath = etTurnYdPath.text.toString().trim().ifEmpty { MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }

                val nextVk = MirageVkConfig(
                    transport = selectedTransport,
                    groups = slots,
                    userId = vkUid,
                    apiHost = vkHost,
                    packetMode = selectedPacketMode,
                    maxDocKb = maxDoc,
                    docThresholdKb = if (selectedPacketMode == MirageVkPrefs.PACKET_MODE_ANTIFLOOD) 2 else 3,
                    vkRps = rps,
                    turnInvite = turnInv,
                    turnTransportOverride = selectedTurnOverride,
                    turnYadiskToken = turnYdTok,
                    turnYadiskPath = turnYdPath,
                    turnAutoSyncYadisk = cbTurnAutoSync.isChecked
                )
                MirageVkPrefs.save(activity, nextVk)

                val diskTokRaw = etToken.text.toString().trim()
                val diskTokToSave = if ((isVk || isTurn) && diskTokRaw.isEmpty()) MirageVkPrefs.VK_TOKEN_SENTINEL else diskTokRaw
                val up2Tok = etUp2Token.text.toString().trim()
                val rxTok = etRxToken.text.toString().trim()
                val dlTok = etDlToken.text.toString().trim()

                val activeCnt = nextVk.activeGroups().size
                val credsOk = when {
                    isTurn -> nextVk.isTurnReady
                    isVk -> nextVk.isVkReady && sec.isNotEmpty()
                    else -> diskTokRaw.isNotEmpty() && sec.isNotEmpty()
                }
                val next = AppSettings.load(activity).copy(
                    mirageDiskToken = diskTokToSave,
                    mirageDiskUp2Token = up2Tok,
                    mirageDiskRxToken = rxTok,
                    mirageDiskDlToken = dlTok,
                    mirageSecret = if (isTurn && sec.isEmpty()) "vk_turn_psk" else sec,
                    mirageBypassRu = cbBypassRu.isChecked,
                    mirageBlockTrackers = cbBlockTrackers.isChecked,
                    mirageIsolatedTestMode = cbIsolated.isChecked,
                    mirageEnabled = cbEnabled.isChecked && credsOk
                )
                AppSettings.save(activity, next)
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.reloadConfig(activity)
                }
                onSaved?.invoke()

                val toastMsg = when {
                    cbEnabled.isChecked && !credsOk && isTurn ->
                        "⚠ Вставьте инвайт mirage-turn:// от ПК или укажите Я.Диск"
                    cbEnabled.isChecked && !credsOk ->
                        "⚠ Заполните хотя бы 1 группу VK (токен+ID), User ID и секретный ключ"
                    next.mirageEnabled && isTurn ->
                        "✓ Mirage VK-TURN (${selectedTurnOverride.uppercase()}) включён!"
                    next.mirageEnabled && isVk ->
                        "✓ Mirage Quad-VK ($activeCnt гр., $selectedPacketMode, до ${maxDoc}КБ) включён"
                    next.mirageEnabled -> {
                        val diskCnt = setOf(diskTokRaw, up2Tok, rxTok, dlTok).count { it.isNotEmpty() }
                        "✓ Mirage Quad-Disk ($diskCnt д.) включён"
                    }
                    else -> "Настройки Mirage сохранены"
                }
                Toast.makeText(activity, toastMsg, Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Отмена", null)
            .create()
        dlg.setOnDismissListener {
            if (activeDialog === dlg) activeDialog = null
        }
        activeDialog = dlg
        dlg.show()
    }
}
