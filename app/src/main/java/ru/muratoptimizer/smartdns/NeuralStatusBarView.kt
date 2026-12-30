package ru.muratoptimizer.smartdns

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.Typeface
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.sin

/**
 * Технологичный индикатор ожидания, загрузки, считывания и сканирования.
 * Показывает пульсирующую точку статуса, текст операции и бегущую световую волну-сканер.
 * На Android TV не крутит покадровую анимацию (экономит CPU/GPU), но чётко отображает статус.
 */
class NeuralStatusBarView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : LinearLayout(context, attrs, defStyleAttr) {

    enum class Mode(val accentColor: Int) {
        LOADING(Color.parseColor("#3B82F6")),
        READING(Color.parseColor("#60A5FA")),
        WORKING(Color.parseColor("#10B981")),
        OK(Color.parseColor("#10B981")),
        ERROR(Color.parseColor("#EF4444"))
    }

    private val isTvDevice: Boolean = UiMotionHelper.isTv(context)
    private val density: Float = resources.displayMetrics.density
    private val tvLabel: TextView
    private val railView: ScannerRailView
    private var currentMode: Mode = Mode.LOADING
    private var activeLoading: Boolean = false

    init {
        orientation = VERTICAL
        setBackgroundResource(R.drawable.bg_panel_sub)
        val pH = (11 * density).toInt()
        val pV = (8 * density).toInt()
        setPadding(pH, pV, pH, pV)

        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        tvLabel = TextView(context).apply {
            setTextColor(Color.parseColor("#F4F6FA"))
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f)
        }
        row.addView(tvLabel)
        addView(row)

        railView = ScannerRailView(context, isTvDevice).apply {
            layoutParams = LayoutParams(LayoutParams.MATCH_PARENT, (4 * density).toInt()).apply {
                topMargin = (6 * density).toInt()
            }
        }
        addView(railView)
        visibility = GONE
    }

    fun showBusy(message: String, mode: Mode = Mode.LOADING) {
        currentMode = mode
        activeLoading = true
        val prefix = when (mode) {
            Mode.READING -> "◉ Считывание: "
            Mode.WORKING -> "⚡ Выполнение: "
            else -> "◎ Загрузка: "
        }
        tvLabel.text = if (message.startsWith("⏳") || message.startsWith("⟳") || message.startsWith("🤖") || message.startsWith("⬇") || message.startsWith("◉") || message.startsWith("◎")) {
            message
        } else {
            "$prefix$message"
        }
        tvLabel.setTextColor(Color.parseColor("#F4F6FA"))
        railView.visibility = VISIBLE
        railView.setState(mode.accentColor, animated = !isTvDevice)
        if (visibility != VISIBLE) {
            (parent as? ViewGroup)?.let { UiMotionHelper.animateLayoutChange(it, 190L) }
            visibility = VISIBLE
        }
    }

    fun showResult(message: String, ok: Boolean) {
        currentMode = if (ok) Mode.OK else Mode.ERROR
        activeLoading = false
        tvLabel.text = message
        tvLabel.setTextColor(if (ok) Color.parseColor("#34D399") else Color.parseColor("#F87171"))
        railView.visibility = VISIBLE
        railView.setState(currentMode.accentColor, animated = false)
        if (visibility != VISIBLE) {
            (parent as? ViewGroup)?.let { UiMotionHelper.animateLayoutChange(it, 190L) }
            visibility = VISIBLE
        }
    }

    fun hideBar() {
        activeLoading = false
        railView.setState(currentMode.accentColor, animated = false)
        if (visibility != GONE) {
            (parent as? ViewGroup)?.let { UiMotionHelper.animateLayoutChange(it, 180L) }
            visibility = GONE
        }
    }

    private class ScannerRailView(context: Context, private val isTv: Boolean) : View(context) {
        private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#242830")
            style = Paint.Style.FILL
        }
        private val barPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.FILL
        }
        private val rect = RectF()
        private var accent: Int = Color.parseColor("#3B82F6")
        private var animRunning: Boolean = false
        private var phase: Float = 0f

        fun setState(color: Int, animated: Boolean) {
            accent = color
            animRunning = animated && !isTv
            invalidate()
        }

        override fun onDraw(canvas: Canvas) {
            val w = width.toFloat()
            val h = height.toFloat()
            if (w <= 0f || h <= 0f) return
            val r = h / 2f
            rect.set(0f, 0f, w, h)
            canvas.drawRoundRect(rect, r, r, bgPaint)

            if (!animRunning) {
                barPaint.shader = null
                barPaint.color = accent
                canvas.drawRoundRect(rect, r, r, barPaint)
                return
            }

            phase = (phase + 0.032f) % 2f
            val norm = (sin((phase * Math.PI) - Math.PI / 2.0).toFloat() + 1f) * 0.5f
            val segW = w * 0.36f
            val left = (w + segW) * norm - segW
            val right = left + segW
            val c0 = Color.argb(0, Color.red(accent), Color.green(accent), Color.blue(accent))
            val cMid = Color.argb(245, Color.red(accent), Color.green(accent), Color.blue(accent))
            barPaint.shader = LinearGradient(left, 0f, right, 0f, intArrayOf(c0, cMid, Color.WHITE, cMid, c0), floatArrayOf(0f, 0.35f, 0.5f, 0.65f, 1f), Shader.TileMode.CLAMP)
            rect.set(left.coerceAtLeast(0f), 0f, right.coerceAtMost(w), h)
            canvas.drawRoundRect(rect, r, r, barPaint)
            if (isAttachedToWindow && visibility == VISIBLE) {
                postInvalidateDelayed(24L)
            }
        }
    }
}
