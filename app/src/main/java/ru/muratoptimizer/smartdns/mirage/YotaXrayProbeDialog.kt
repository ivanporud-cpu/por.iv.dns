package ru.muratoptimizer.smartdns.mirage

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.InputType
import android.view.Gravity
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import ru.muratoptimizer.smartdns.R
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Диалог запуска 8 зондов «Yota X-Ray» (0 ₽) в тёмном стиле PorivNet.
 */
object YotaXrayProbeDialog {

    private const val PREFS = "mirage_probe_prefs"
    private const val KEY_HOME_HOST = "home_host"
    private const val KEY_HOME_PORT = "home_port"
    private const val KEY_DISK_URL = "disk_url"

    fun show(activity: Activity) {
        val prefs = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val density = activity.resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(12))
            setBackgroundColor(Color.parseColor("#0F172A"))
        }

        val title = TextView(activity).apply {
            text = "🔬 Yota X-Ray · 8 зондов (0 ₽)"
            setTextColor(Color.parseColor("#38BDF8"))
            textSize = 17f
            setTypeface(null, Typeface.BOLD)
        }
        val subtitle = TextView(activity).apply {
            text = "Выключите Wi-Fi и VPN для чистого замера БС. Домашний IP необязателен — без него проверятся Z1, Z6 (Яндекс Диск/Mail/GitVerse) и Z7 (DNS)."
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 12f
            setPadding(0, dp(4), 0, dp(10))
        }

        fun styledInput(hintText: String, initial: String, inputTypeVal: Int): EditText {
            return EditText(activity).apply {
                hint = hintText
                setText(initial)
                setTextColor(Color.parseColor("#F1F5F9"))
                setHintTextColor(Color.parseColor("#64748B"))
                textSize = 13f
                inputType = inputTypeVal
                isFocusable = true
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

        val rowHostPort = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        val etHost = styledInput(
            "Домашний IP (опц., напр. 95.x.x.x)",
            prefs.getString(KEY_HOME_HOST, "").orEmpty(),
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2.3f).apply {
                rightMargin = dp(6)
                bottomMargin = dp(8)
            }
        }
        val etPort = styledInput(
            "Порт",
            prefs.getString(KEY_HOME_PORT, "52014").orEmpty(),
            InputType.TYPE_CLASS_NUMBER
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                bottomMargin = dp(8)
            }
        }
        rowHostPort.addView(etHost)
        rowHostPort.addView(etPort)

        val etDiskUrl = styledInput(
            "URL файла 1–2 МБ с Яндекс Диска (опц., замер Мбит/с)",
            prefs.getString(KEY_DISK_URL, "").orEmpty(),
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        )

        val tvOutput = TextView(activity).apply {
            text = YotaXrayProbeRunner.lastReportText.ifBlank {
                "Готов к запуску. Результат автоматически попадёт в «⬇ Лог»."
            }
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setPadding(dp(10), dp(8), dp(10), dp(8))
            setTextIsSelectable(true)
        }
        val scroll = ScrollView(activity).apply {
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#020617"))
                cornerRadius = dp(8).toFloat()
                setStroke(dp(1), Color.parseColor("#1E293B"))
            }
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(260)
            ).apply { bottomMargin = dp(10) }
            addView(tvOutput)
        }

        val btnRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
        }
        fun styledBtn(label: String, bgHex: String): TextView {
            return TextView(activity).apply {
                text = label
                setTextColor(Color.WHITE)
                textSize = 13f
                setTypeface(null, Typeface.BOLD)
                gravity = Gravity.CENTER
                isClickable = true
                isFocusable = true
                setPadding(dp(14), dp(9), dp(14), dp(9))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(bgHex))
                    cornerRadius = dp(8).toFloat()
                }
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { leftMargin = dp(8) }
            }
        }

        val btnCopy = styledBtn("📋 Копировать", "#334155")
        val btnRun = styledBtn("🔬 Старт", "#0284C7")
        val btnClose = styledBtn("Закрыть", "#1E293B")
        btnRow.addView(btnCopy)
        btnRow.addView(btnRun)
        btnRow.addView(btnClose)

        root.addView(title)
        root.addView(subtitle)
        root.addView(rowHostPort)
        root.addView(etDiskUrl)
        root.addView(scroll)
        root.addView(btnRow)

        val dialog = AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setView(root)
            .setCancelable(true)
            .create()

        val cancelFlag = AtomicBoolean(false)
        val running = AtomicBoolean(false)
        val reportBuf = StringBuilder(YotaXrayProbeRunner.lastReportText)

        btnCopy.setOnClickListener {
            val txt = reportBuf.toString().ifBlank { tvOutput.text.toString() }
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("Yota X-Ray Report", txt))
            Toast.makeText(activity, "✓ Отчёт Yota X-Ray скопирован", Toast.LENGTH_SHORT).show()
        }

        btnRun.setOnClickListener {
            if (running.get()) {
                cancelFlag.set(true)
                btnRun.text = "Остановка…"
                return@setOnClickListener
            }
            val host = etHost.text.toString().trim()
            val port = etPort.text.toString().trim().toIntOrNull() ?: 52014
            val diskUrl = etDiskUrl.text.toString().trim()
            prefs.edit()
                .putString(KEY_HOME_HOST, host)
                .putString(KEY_HOME_PORT, port.toString())
                .putString(KEY_DISK_URL, diskUrl)
                .apply()

            cancelFlag.set(false)
            running.set(true)
            reportBuf.setLength(0)
            tvOutput.text = ""
            btnRun.text = "■ Стоп"

            thread(name = "YotaXrayProbe", isDaemon = true) {
                try {
                    YotaXrayProbeRunner.runAllProbes(
                        context = activity.applicationContext,
                        config = YotaProbeConfig(
                            homeHost = host,
                            homePort = port,
                            yandexDiskTestUrl = diskUrl
                        ),
                        cancelFlag = cancelFlag,
                        onLine = { line ->
                            reportBuf.append(line).append('\n')
                            activity.runOnUiThread {
                                tvOutput.text = reportBuf.toString()
                                scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
                            }
                        }
                    )
                } finally {
                    running.set(false)
                    activity.runOnUiThread {
                        btnRun.text = "🔬 Старт"
                    }
                }
            }
        }

        btnClose.setOnClickListener {
            cancelFlag.set(true)
            dialog.dismiss()
        }
        dialog.setOnDismissListener { cancelFlag.set(true) }
        dialog.show()
    }
}
