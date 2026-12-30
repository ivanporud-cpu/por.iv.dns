package ru.muratoptimizer.smartdns

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.Typeface
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.sin

/**
 * Технологичный индикатор ожидания, загрузки и считывания без нагрузки на UI-поток:
 * - Не вызывает TransitionManager на корневом ViewGroup (исключает лаги и зависания).
 * - Использует кэшированный LinearGradient + Matrix (0 аллокаций в onDraw).
 * - На Android TV работает в статическом лёгком режиме.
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
            animate().cancel()
            visibility = VISIBLE
            if (!isTvDevice) {
                alpha = 0f
                animate().alpha(1f).setDuration(150L).start()
            } else {
                alpha = 1f
            }
        }
    }

    fun showResult(message: String, ok: Boolean) {
        currentMode = if (ok) Mode.OK else Mode.ERROR
        tvLabel.text = message
        tvLabel.setTextColor(if (ok) Color.parseColor("#34D399") else Color.parseColor("#F87171"))
        railView.visibility = VISIBLE
        railView.setState(currentMode.accentColor, animated = false)
        if (visibility != VISIBLE) {
            animate().cancel()
            visibility = VISIBLE
            alpha = 1f
        }
    }

    fun hideBar() {
        railView.setState(currentMode.accentColor, animated = false)
        if (visibility != GONE) {
            animate().cancel()
            visibility = GONE
            alpha = 1f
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
        private val shaderMatrix = Matrix()
        private var cachedShader: LinearGradient? = null
        private var cachedAccent: Int = 0
        private var cachedSegW: Float = 0f
        private var accent: Int = Color.parseColor("#3B82F6")
        private var animRunning: Boolean = false
        private var phase: Float = 0f

        fun setState(color: Int, animated: Boolean) {
            accent = color
            animRunning = animated && !isTv
            if (cachedAccent != color) {
                cachedShader = null
            }
            invalidate()
        }

        private fun ensureShader(segW: Float) {
            if (cachedShader != null && cachedAccent == accent && cachedSegW == segW) return
            cachedAccent = accent
            cachedSegW = segW
            val c0 = Color.argb(0, Color.red(accent), Color.green(accent), Color.blue(accent))
            val cMid = Color.argb(240, Color.red(accent), Color.green(accent), Color.blue(accent))
            cachedShader = LinearGradient(
                0f, 0f, segW, 0f,
                intArrayOf(c0, cMid, Color.WHITE, cMid, c0),
                floatArrayOf(0f, 0.35f, 0.5f, 0.65f, 1f),
                Shader.TileMode.CLAMP
            )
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

            phase = (phase + 0.045f) % 2f
            val norm = (sin((phase * Math.PI) - Math.PI / 2.0).toFloat() + 1f) * 0.5f
            val segW = (w * 0.36f).coerceAtLeast(24f)
            val left = (w + segW) * norm - segW
            ensureShader(segW)
            shaderMatrix.setTranslate(left, 0f)
            cachedShader?.setLocalMatrix(shaderMatrix)
            barPaint.shader = cachedShader
            rect.set(left.coerceAtLeast(0f), 0f, (left + segW).coerceAtMost(w), h)
            canvas.drawRoundRect(rect, r, r, barPaint)
            if (isAttachedToWindow && visibility == VISIBLE) {
                postInvalidateDelayed(33L)
            }
        }
    }
}
