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
            text = "Белый IP дома и домен не нужны. Токен (y0__...) и секретная фраза должны совпадать с mirage_config.json на ПК."
            setTextColor(Color.parseColor("#94A3B8"))
            textSize = 12f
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

        val etToken = styledEdit("OAuth-токен Яндекс Диска (y0__...)", cur.mirageDiskToken, isSecret = true)
        val etSecret = styledEdit("Секретный ключ шифрования Mirage", cur.mirageSecret, isSecret = true)
        val cbBypassRu = CheckBox(activity).apply {
            text = "Пропускать .ru напрямую (ВЫКЛ = ВЕСЬ трафик через Mirage без отсеиваний)"
            isChecked = cur.mirageBypassRu
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 12.5f
        }
        val cbIsolated = CheckBox(activity).apply {
            text = "🧪 Чистый тест Mirage (откл. плитки, DNS AI/Web, DPIOff и обход РФ-прил.)"
            isChecked = cur.mirageIsolatedTestMode
            setTextColor(Color.parseColor("#38BDF8"))
            textSize = 12.5f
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
        root.addView(etSecret)
        root.addView(cbBypassRu)
        root.addView(cbIsolated)
        root.addView(cbEnabled)

        val dlg = AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("☁ Mirage Pure-Disk (Яндекс Диск · 0 ₽)")
            .setView(root)
            .setPositiveButton("Сохранить") { _, _ ->
                val tok = etToken.text.toString().trim()
                val sec = etSecret.text.toString().trim()
                val next = AppSettings.load(activity).copy(
                    mirageDiskToken = tok,
                    mirageSecret = sec,
                    mirageBypassRu = cbBypassRu.isChecked,
                    mirageIsolatedTestMode = cbIsolated.isChecked,
                    mirageEnabled = cbEnabled.isChecked && tok.isNotEmpty() && sec.isNotEmpty()
                )
                AppSettings.save(activity, next)
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.reloadConfig(activity)
                }
                onSaved?.invoke()
                Toast.makeText(
                    activity,
                    if (next.mirageEnabled) "✓ Mirage Pure-Disk сохранён и включён" else "Настройки Mirage сохранены",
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
