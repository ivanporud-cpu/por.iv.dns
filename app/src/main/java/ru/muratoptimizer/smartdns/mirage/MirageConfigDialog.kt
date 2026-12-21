package ru.muratoptimizer.smartdns.mirage

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.InputType
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.R
import ru.muratoptimizer.smartdns.SmartDnsVpnService
import ru.muratoptimizer.smartdns.VpnStateBus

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

        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(10))
            setBackgroundColor(Color.parseColor("#0F172A"))
        }

        val tvInfo = TextView(activity).apply {
            text = "4 диска (Quad-Disk): UP1 + UP2 на аплинк, RX на быстрые ответы, DL на тяжёлые файлы. Любой из доп. токенов (UP2/RX/DL) можно оставить пустым — мост сам перейдёт на 1–3 диска."
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 11.8f
            setPadding(0, 0, 0, dp(10))
        }

        fun styledEdit(hintText: String, initial: String, isSecret: Boolean): EditText {
            return EditText(activity).apply {
                hint = hintText
                setText(initial)
                setTextColor(Color.parseColor("#F1F5F9"))
                setHintTextColor(Color.parseColor("#64748B"))
                textSize = 13f
                isFocusable = true
                setSingleLine(true)
                inputType = if (isSecret) {
                    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                } else {
                    InputType.TYPE_CLASS_TEXT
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

        val etToken = styledEdit("Токен 1 (UP1): Аплинк #1 (y0__...)", cur.mirageDiskToken, isSecret = true)
        val etUp2Token = styledEdit("Токен 2 (UP2): Аплинк #2 (опционально)", cur.mirageDiskUp2Token, isSecret = true)
        val etRxToken = styledEdit("Токен 3 (RX): Быстрые ответы (опционально)", cur.mirageDiskRxToken, isSecret = true)
        val etDlToken = styledEdit("Токен 4 (DL): Тяжёлые dl_*.jpg (опционально)", cur.mirageDiskDlToken, isSecret = true)
        val etSecret = styledEdit("Секретный ключ шифрования Mirage", cur.mirageSecret, isSecret = true)

        val cbBypassRu = CheckBox(activity).apply {
            text = "Умный DIRECT для .ru/Яндекс/VK (авто-откат в Mirage при блоке)"
            isChecked = cur.mirageBypassRu
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 12.2f
        }
        val cbBlockTrackers = CheckBox(activity).apply {
            text = "🛡 Резать рекламу и телеметрию (Tecno/трекеры) для скорости"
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
            text = "Включить транспорт Mirage Pure-Disk (:1097)"
            isChecked = cur.mirageEnabled
            setTextColor(Color.parseColor("#34D399"))
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
        }

        root.addView(tvInfo)
        root.addView(etToken)
        root.addView(etUp2Token)
        root.addView(etRxToken)
        root.addView(etDlToken)
        root.addView(etSecret)
        root.addView(cbBypassRu)
        root.addView(cbBlockTrackers)
        root.addView(cbIsolated)
        root.addView(cbEnabled)

        val scroll = ScrollView(activity).apply { addView(root) }

        val dlg = AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("☁ Mirage Pure-Disk v9 (Quad-Disk · 4 диска)")
            .setView(scroll)
            .setPositiveButton("Сохранить") { _, _ ->
                val tok = etToken.text.toString().trim()
                val up2Tok = etUp2Token.text.toString().trim()
                val rxTok = etRxToken.text.toString().trim()
                val dlTok = etDlToken.text.toString().trim()
                val sec = etSecret.text.toString().trim()
                val next = AppSettings.load(activity).copy(
                    mirageDiskToken = tok,
                    mirageDiskUp2Token = up2Tok,
                    mirageDiskRxToken = rxTok,
                    mirageDiskDlToken = dlTok,
                    mirageSecret = sec,
                    mirageBypassRu = cbBypassRu.isChecked,
                    mirageBlockTrackers = cbBlockTrackers.isChecked,
                    mirageIsolatedTestMode = cbIsolated.isChecked,
                    mirageEnabled = cbEnabled.isChecked && tok.isNotEmpty() && sec.isNotEmpty()
                )
                AppSettings.save(activity, next)
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.reloadConfig(activity)
                }
                onSaved?.invoke()
                val diskCnt = setOf(tok, up2Tok, rxTok, dlTok).count { it.isNotEmpty() }
                Toast.makeText(
                    activity,
                    if (next.mirageEnabled) "✓ Mirage v9 ($diskCnt д.) сохранён и включён" else "Настройки Mirage сохранены",
                    Toast.LENGTH_SHORT
                ).show()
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
