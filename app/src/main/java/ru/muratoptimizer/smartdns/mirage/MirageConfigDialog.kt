package ru.muratoptimizer.smartdns.mirage

import android.app.Activity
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
                textSize = 13f
                isFocusable = true
                setSingleLine(true)
                inputType = when {
                    isDecimal -> InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL
                    isNumber -> InputType.TYPE_CLASS_NUMBER
                    isSecret -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                    else -> InputType.TYPE_CLASS_TEXT
                }
                setPadding(dp(10), dp(8), dp(10), dp(8))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#1E293B"))
                    cornerRadius = dp(8).toFloat()
                    setStroke(dp(1), Color.parseColor("#334155"))
                }
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(8) }
            }
        }

        // --- Переключатель транспорта: VK / Яндекс Диск ---
        val modeRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        val btnModeVk = TextView(activity).apply {
            text = "⚡ VK Гибрид"
            gravity = Gravity.CENTER
            textSize = 12.8f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(8), dp(9), dp(8), dp(9))
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val btnModeDisk = TextView(activity).apply {
            text = "☁ Яндекс Диск"
            gravity = Gravity.CENTER
            textSize = 12.8f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(8), dp(9), dp(8), dp(9))
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        modeRow.addView(btnModeVk)
        modeRow.addView(btnModeDisk)

        val tvInfo = TextView(activity).apply {
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 11.6f
            setPadding(0, 0, 0, dp(8))
        }

        // --- Секция VK Bots Long Poll + Настройки пакетов ---
        val vkBox = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
        val etVkToken = styledEdit("Токен телефона VK (vk1.a... управление+сообщения+файлы)", curVk.tokenPhone, isSecret = true)
        val etVkGroupId = styledEdit(
            "Group ID сообщества (например: 244405883)",
            if (curVk.groupId > 0L) curVk.groupId.toString() else "244405883",
            isSecret = false,
            isNumber = true
        )
        val etVkUserId = styledEdit(
            "Ваш числовой User ID VK (например: 196344871)",
            if (curVk.userId > 0L) curVk.userId.toString() else "",
            isSecret = false,
            isNumber = true
        )
        val etVkApiHost = styledEdit("API хост VK (по умолчанию: api.vk.com)", curVk.apiHost, isSecret = false)

        val tvPktHdr = TextView(activity).apply {
            text = "Режим пакетов (защита от Flood Control [9]):"
            setTextColor(Color.parseColor("#CBD5E1"))
            textSize = 11.6f
            setPadding(0, dp(2), 0, dp(5))
        }
        val pktRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        fun pktPill(label: String): TextView = TextView(activity).apply {
            text = label
            gravity = Gravity.CENTER
            textSize = 11.5f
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

        // Ряд: Макс. файл (КБ) и Лимит сообщ/сек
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
            textSize = 10.8f
        })
        val etVkMaxDoc = styledEdit("512", curVk.maxDocKb.toString(), isSecret = false, isNumber = true).apply {
            (layoutParams as LinearLayout.LayoutParams).bottomMargin = 0
        }
        col1.addView(etVkMaxDoc)

        col2.addView(TextView(activity).apply {
            text = "Лимит сообщ/с (0.5..12)"
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 10.8f
        })
        val etVkRps = styledEdit("3.0", curVk.vkRps.toString(), isSecret = false, isDecimal = true).apply {
            (layoutParams as LinearLayout.LayoutParams).bottomMargin = 0
        }
        col2.addView(etVkRps)
        numRow.addView(col1)
        numRow.addView(col2)

        val tvVkTestStatus = TextView(activity).apply {
            text = ""
            setTextColor(Color.parseColor("#38BDF8"))
            textSize = 11.4f
            visibility = View.GONE
            setPadding(0, 0, 0, dp(6))
        }
        val btnVkAutoDetect = TextView(activity).apply {
            text = "🔍 Автоопределить ID + Тест VK (API и Файлы)"
            gravity = Gravity.CENTER
            textSize = 12f
            setTextColor(Color.parseColor("#E0F2FE"))
            setPadding(dp(10), dp(8), dp(10), dp(8))
            background = pillDrawable(true, "#38BDF8")
            isFocusable = true
            isClickable = true
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }

        vkBox.addView(etVkToken)
        vkBox.addView(etVkGroupId)
        vkBox.addView(etVkUserId)
        vkBox.addView(etVkApiHost)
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
            textSize = 12.2f
        }
        val cbBlockTrackers = CheckBox(activity).apply {
            text = "🛡 Резать рекламу и фоновую телеметрию для скорости"
            isChecked = cur.mirageBlockTrackers
            setTextColor(Color.parseColor("#FBBF24"))
            textSize = 12.2f
        }
        val cbIsolated = CheckBox(activity).apply {
            text = "🧪 Чистый тест Mirage (откл. плитки, DNS AI/Web, DPIOff)"
            isChecked = cur.mirageIsolatedTestMode
            setTextColor(Color.parseColor("#38BDF8"))
            textSize = 12.2f
        }
        val cbEnabled = CheckBox(activity).apply {
            text = "Включить транспорт Mirage (:1097)"
            isChecked = cur.mirageEnabled
            setTextColor(Color.parseColor("#34D399"))
            textSize = 13f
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
            val isVk = selectedTransport == MirageVkPrefs.TRANSPORT_VK_LP
            btnModeVk.background = pillDrawable(isVk, "#34D399")
            btnModeVk.setTextColor(Color.parseColor(if (isVk) "#34D399" else "#94A3B8"))
            btnModeDisk.background = pillDrawable(!isVk, "#38BDF8")
            btnModeDisk.setTextColor(Color.parseColor(if (!isVk) "#38BDF8" else "#94A3B8"))
            vkBox.visibility = if (isVk) View.VISIBLE else View.GONE
            diskBox.visibility = if (isVk) View.GONE else View.VISIBLE
            tvInfo.text = if (isVk) {
                "Гибридный мост VK v10.2: мелкие пакеты летят текстом (≤2.6 КБ), крупные — зашифрованными файлами до 1 МБ (в 50× меньше сообщений, защита от Flood Control [9])."
            } else {
                "4 диска (Quad-Disk): UP1 + UP2 на аплинк, RX на быстрые ответы, DL на тяжёлые файлы."
            }
            updatePacketModeUi()
        }

        btnModeVk.setOnClickListener { selectedTransport = MirageVkPrefs.TRANSPORT_VK_LP; updateTransportUi() }
        btnModeDisk.setOnClickListener { selectedTransport = MirageVkPrefs.TRANSPORT_DISK; updateTransportUi() }
        btnPktHybrid.setOnClickListener {
            selectedPacketMode = MirageVkPrefs.PACKET_MODE_HYBRID
            etVkMaxDoc.setText("512"); etVkRps.setText("3.0")
            updatePacketModeUi()
        }
        btnPktAntiFlood.setOnClickListener {
            selectedPacketMode = MirageVkPrefs.PACKET_MODE_ANTIFLOOD
            etVkMaxDoc.setText("1024"); etVkRps.setText("2.2")
            updatePacketModeUi()
        }
        btnPktText.setOnClickListener {
            selectedPacketMode = MirageVkPrefs.PACKET_MODE_TEXT_ONLY
            etVkRps.setText("2.5")
            updatePacketModeUi()
        }

        btnVkAutoDetect.setOnClickListener {
            val tok = etVkToken.text.toString().trim()
            val host = etVkApiHost.text.toString().trim()
                .removePrefix("https://").removePrefix("http://").substringBefore('/')
                .ifEmpty { MirageVkPrefs.DEFAULT_API_HOST }
            if (!tok.startsWith("vk1.")) {
                tvVkTestStatus.visibility = View.VISIBLE
                tvVkTestStatus.setTextColor(Color.parseColor("#F87171"))
                tvVkTestStatus.text = "✖ Сначала вставьте ключ сообщества VK (vk1.a...)"
                return@setOnClickListener
            }
            btnVkAutoDetect.isEnabled = false
            tvVkTestStatus.visibility = View.VISIBLE
            tvVkTestStatus.setTextColor(Color.parseColor("#38BDF8"))
            tvVkTestStatus.text = "⟳ Проверка $host, Long Poll и загрузки/скачивания файлов VK…"

            thread(name = "MirageVkDetect", isDaemon = true) {
                val cli = OkHttpClient.Builder()
                    .connectTimeout(8, TimeUnit.SECONDS)
                    .readTimeout(14, TimeUnit.SECONDS)
                    .followRedirects(true)
                    .followSslRedirects(true)
                    .build()
                fun callVk(method: String, extra: Map<String, String> = emptyMap()): JSONObject {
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
                try {
                    val gJson = callVk("groups.getById")
                    val respObj = gJson.optJSONObject("response")
                    val arr = respObj?.optJSONArray("groups") ?: gJson.optJSONArray("response")
                    val g0 = arr?.optJSONObject(0)
                    val gid = g0?.optLong("id", 0L) ?: 0L
                    val gname = g0?.optString("name", "").orEmpty()

                    var uid = etVkUserId.text.toString().trim().toLongOrNull() ?: 0L
                    if (uid <= 0L) {
                        try {
                            val cJson = callVk("messages.getConversations", mapOf("count" to "10"))
                            val items = cJson.optJSONObject("response")?.optJSONArray("items")
                            if (items != null) {
                                for (i in 0 until items.length()) {
                                    val peer = items.optJSONObject(i)?.optJSONObject("conversation")?.optJSONObject("peer")
                                    if (peer?.optString("type") == "user") {
                                        uid = peer.optLong("id", 0L)
                                        break
                                    }
                                }
                            }
                        } catch (_: Exception) {
                        }
                    }

                    var lpOk = false
                    var lpErr = ""
                    if (gid > 0L) {
                        try {
                            callVk("groups.getLongPollServer", mapOf("group_id" to gid.toString()))
                            lpOk = true
                        } catch (e: Exception) {
                            lpErr = e.message.orEmpty()
                        }
                    }

                    // Тест загрузки + скачивания файла VK (без отправки сообщения — не тратит лимит [9]!)
                    var docStatus = "нет user_id"
                    var docOk = false
                    if (uid > 0L) {
                        try {
                            val t0 = System.currentTimeMillis()
                            val upSrv = callVk("docs.getMessagesUploadServer", mapOf("type" to "doc", "peer_id" to uid.toString()))
                            val upUrl = upSrv.optJSONObject("response")?.optString("upload_url", "").orEmpty()
                            if (upUrl.isEmpty()) throw RuntimeException("нет upload_url")
                            val testBytes = "MIRAGE_VK_DOC_PROBE_OK_2026".toByteArray(Charsets.UTF_8)
                            val mb = MultipartBody.Builder().setType(MultipartBody.FORM)
                                .addFormDataPart("file", "m_probe.txt", testBytes.toRequestBody("application/octet-stream".toMediaType()))
                                .build()
                            val fileField = cli.newCall(Request.Builder().url(upUrl).post(mb).build()).execute().use { r ->
                                if (!r.isSuccessful) throw RuntimeException("upload HTTP ${r.code}")
                                JSONObject(r.body?.string().orEmpty()).optString("file", "")
                            }
                            if (fileField.isEmpty()) throw RuntimeException("пустой ответ upload")
                            val saved = callVk("docs.save", mapOf("file" to fileField, "title" to "m_probe.txt"))
                            val dObj = saved.optJSONObject("response")?.optJSONObject("doc")
                            val dlUrl = dObj?.optString("url", "").orEmpty()
                            if (dlUrl.isEmpty()) throw RuntimeException("нет doc.url")
                            val got = cli.newCall(Request.Builder().url(dlUrl).get().build()).execute().use { r ->
                                if (!r.isSuccessful) throw RuntimeException("dl HTTP ${r.code}")
                                r.body?.bytes() ?: ByteArray(0)
                            }
                            if (!got.contentEquals(testBytes)) throw RuntimeException("байты не совпали")
                            val dt = System.currentTimeMillis() - t0
                            docOk = true
                            docStatus = "Файлы VK ✓ (${dt}мс)"
                        } catch (e: Exception) {
                            docStatus = "Файлы VK ✖ (${e.message})"
                        }
                    }

                    activity.runOnUiThread {
                        btnVkAutoDetect.isEnabled = true
                        if (gid > 0L) etVkGroupId.setText(gid.toString())
                        if (uid > 0L) etVkUserId.setText(uid.toString())
                        if (lpOk && docOk) {
                            tvVkTestStatus.setTextColor(Color.parseColor("#34D399"))
                            tvVkTestStatus.text = "✓ '$gname' (club$gid) · LP ✓ · $docStatus"
                        } else if (lpOk) {
                            tvVkTestStatus.setTextColor(Color.parseColor("#FBBF24"))
                            tvVkTestStatus.text = "⚠ '$gname' · LP ✓ · $docStatus (лучше режим Текст)"
                        } else {
                            tvVkTestStatus.setTextColor(Color.parseColor("#F87171"))
                            tvVkTestStatus.text = "✖ '$gname' · LP: $lpErr · $docStatus"
                        }
                    }
                } catch (e: Exception) {
                    activity.runOnUiThread {
                        btnVkAutoDetect.isEnabled = true
                        tvVkTestStatus.setTextColor(Color.parseColor("#F87171"))
                        tvVkTestStatus.text = "✖ Ошибка: ${e.message}"
                    }
                }
            }
        }

        root.addView(modeRow)
        root.addView(tvInfo)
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
            .setTitle("☁ Mirage v10.2 (VK Гибрид / Quad-Disk)")
            .setView(scroll)
            .setPositiveButton("Сохранить") { _, _ ->
                val isVk = selectedTransport == MirageVkPrefs.TRANSPORT_VK_LP
                val sec = etSecret.text.toString().trim()

                val vkTok = etVkToken.text.toString().trim()
                val vkGid = etVkGroupId.text.toString().trim().toLongOrNull() ?: 0L
                val vkUid = etVkUserId.text.toString().trim().toLongOrNull() ?: 0L
                val vkHost = etVkApiHost.text.toString().trim().ifEmpty { MirageVkPrefs.DEFAULT_API_HOST }
                val maxDoc = (etVkMaxDoc.text.toString().trim().toIntOrNull() ?: 512).coerceIn(16, 1024)
                val rps = (etVkRps.text.toString().trim().replace(',', '.').toFloatOrNull() ?: 3.0f).coerceIn(0.5f, 12.0f)

                val nextVk = MirageVkConfig(
                    transport = selectedTransport,
                    tokenPhone = vkTok,
                    groupId = vkGid,
                    userId = vkUid,
                    apiHost = vkHost,
                    packetMode = selectedPacketMode,
                    maxDocKb = maxDoc,
                    docThresholdKb = if (selectedPacketMode == MirageVkPrefs.PACKET_MODE_ANTIFLOOD) 2 else 3,
                    vkRps = rps
                )
                MirageVkPrefs.save(activity, nextVk)

                val diskTokRaw = etToken.text.toString().trim()
                val diskTokToSave = if (isVk && diskTokRaw.isEmpty()) MirageVkPrefs.VK_TOKEN_SENTINEL else diskTokRaw
                val up2Tok = etUp2Token.text.toString().trim()
                val rxTok = etRxToken.text.toString().trim()
                val dlTok = etDlToken.text.toString().trim()

                val credsOk = if (isVk) (nextVk.isVkReady && sec.isNotEmpty()) else (diskTokRaw.isNotEmpty() && sec.isNotEmpty())
                val next = AppSettings.load(activity).copy(
                    mirageDiskToken = diskTokToSave,
                    mirageDiskUp2Token = up2Tok,
                    mirageDiskRxToken = rxTok,
                    mirageDiskDlToken = dlTok,
                    mirageSecret = sec,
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
                    cbEnabled.isChecked && !credsOk ->
                        "⚠ Заполните все обязательные поля и секретный ключ Mirage"
                    next.mirageEnabled && isVk ->
                        "✓ Mirage VK ($selectedPacketMode, до ${maxDoc}КБ) сохранён и включён"
                    next.mirageEnabled -> {
                        val diskCnt = setOf(diskTokRaw, up2Tok, rxTok, dlTok).count { it.isNotEmpty() }
                        "✓ Mirage Quad-Disk ($diskCnt д.) сохранён и включён"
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
