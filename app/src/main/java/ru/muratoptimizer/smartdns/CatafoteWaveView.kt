package ru.muratoptimizer.smartdns

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.os.SystemClock
import android.util.AttributeSet
import android.view.View
import kotlin.math.PI
import kotlin.math.ceil
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Нативный рендерер водных катафотов с эффектом магнита кинескопа,
 * живой градиентной рамкой и реакцией на прикосновение.
 * Пресет: shape=circle, step=2.8dp, scale=100%, crtMagnet=100%, speed=1.4, white=100%, liveBorder=1.0dp.
 */
class CatafoteWaveView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    enum class Mode {
        POWER_ON,
        POWER_OFF,
        OK,
        LOADING,
        FAIL,
        AMBER,
        IDLE
    }

    private data class Ripple(
        val x: Float,
        val y: Float,
        val t0Ms: Long,
        val strength: Float
    )

    private val density = resources.displayMetrics.density
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val clipPath = Path()
    private val boundsRect = RectF()
    private val ripples = ArrayList<Ripple>(4)

    var mode: Mode = Mode.IDLE
        set(value) {
            if (field != value) {
                field = value
                if (value == Mode.POWER_ON) targetPowerBlend = 1f
                else if (value == Mode.POWER_OFF) targetPowerBlend = 0f
                postInvalidateOnAnimation()
            }
        }

    var cornerRadiusDp: Float = 13f
    var phaseOffset: Float = 0f
    var isPowerButton: Boolean = false

    private var powerBlend: Float = 0f
    private var targetPowerBlend: Float = 0f
    private var animActive: Boolean = false
    private val startMs = SystemClock.uptimeMillis()

    // Cached perimeter points for live border
    private var cachedW = 0
    private var cachedH = 0
    private var borderPtsX = FloatArray(0)
    private var borderPtsY = FloatArray(0)

    fun triggerRipple(x: Float, y: Float, strength: Float = 1.15f) {
        if (ripples.size >= 5) ripples.removeAt(0)
        ripples.add(Ripple(x, y, SystemClock.uptimeMillis(), strength))
        postInvalidateOnAnimation()
    }

    fun setAnimating(active: Boolean) {
        if (animActive == active) return
        animActive = active
        if (active) postInvalidateOnAnimation()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        animActive = visibility == VISIBLE
        if (animActive) postInvalidateOnAnimation()
    }

    override fun onDetachedFromWindow() {
        animActive = false
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        animActive = (visibility == VISIBLE && isAttachedToWindow)
        if (animActive) postInvalidateOnAnimation()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        boundsRect.set(0f, 0f, w.toFloat(), h.toFloat())
        val rPx = cornerRadiusDp * density
        clipPath.reset()
        clipPath.addRoundRect(boundsRect, rPx, rPx, Path.Direction.CW)
        cachedW = w
        cachedH = h
        rebuildBorderPoints(w.toFloat(), h.toFloat(), rPx, max(1f, 1.0f * density))
    }

    private fun rebuildBorderPoints(w: Float, h: Float, rPx: Float, bw: Float) {
        if (w <= 4f || h <= 4f) return
        val inset = bw * 0.5f
        val rw = w - bw
        val rh = h - bw
        val rr = min(max(2f, rPx - inset), min(rw / 2f, rh / 2f))
        val xs = ArrayList<Float>(64)
        val ys = ArrayList<Float>(64)
        val straightStep = max(14f, 12f * density)

        fun pushLine(x1: Float, y1: Float, x2: Float, y2: Float) {
            val dist = hypot((x2 - x1).toDouble(), (y2 - y1).toDouble()).toFloat()
            val steps = max(2, ceil((dist / straightStep).toDouble()).toInt())
            for (i in 0 until steps) {
                val k = i.toFloat() / steps.toFloat()
                xs.add(inset + x1 + (x2 - x1) * k)
                ys.add(inset + y1 + (y2 - y1) * k)
            }
        }
        fun pushArc(cx: Float, cy: Float, a0: Float, a1: Float) {
            val segs = 5
            for (i in 0 until segs) {
                val a = a0 + (a1 - a0) * (i.toFloat() / segs.toFloat())
                xs.add(inset + cx + cos(a.toDouble()).toFloat() * rr)
                ys.add(inset + cy + sin(a.toDouble()).toFloat() * rr)
            }
        }
        pushLine(rr, 0f, rw - rr, 0f)
        pushArc(rw - rr, rr, (-PI / 2.0).toFloat(), 0f)
        pushLine(rw, rr, rw, rh - rr)
        pushArc(rw - rr, rh - rr, 0f, (PI / 2.0).toFloat())
        pushLine(rw - rr, rh, rr, rh)
        pushArc(rr, rh - rr, (PI / 2.0).toFloat(), PI.toFloat())
        pushLine(0f, rh - rr, 0f, rr)
        pushArc(rr, rr, PI.toFloat(), (PI * 1.5).toFloat())

        borderPtsX = FloatArray(xs.size) { xs[it] }
        borderPtsY = FloatArray(ys.size) { ys[it] }
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 2f || h <= 2f) return

        val nowMs = SystemClock.uptimeMillis()
        val sec = (nowMs - startMs) / 1000f
        val t = sec * SPEED + phaseOffset

        if (isPowerButton) {
            powerBlend += (targetPowerBlend - powerBlend) * 0.14f
        }

        val intensityMul = when (mode) {
            Mode.POWER_ON, Mode.POWER_OFF -> 1.0f
            Mode.OK -> 0.90f
            Mode.LOADING -> 0.96f
            Mode.AMBER -> 0.88f
            Mode.FAIL -> {
                val p = max(0f, sin((sec * 1.65f + phaseOffset).toDouble()).toFloat()).pow(2.2f)
                0.24f + p * 0.76f
            }
            Mode.IDLE -> 0.35f
        }

        val save = canvas.save()
        canvas.clipPath(clipPath)

        drawCatafoteFrame(
            canvas = canvas,
            w = w,
            h = h,
            density = density,
            t = t,
            nowMs = nowMs,
            mode = mode,
            isPower = isPowerButton,
            powerBlend = powerBlend,
            intensityMul = intensityMul,
            ripples = ripples,
            bgPaint = bgPaint,
            dotPaint = dotPaint,
            borderPaint = borderPaint,
            borderPtsX = borderPtsX,
            borderPtsY = borderPtsY
        )

        canvas.restoreToCount(save)

        if (animActive && mode != Mode.IDLE) {
            postInvalidateOnAnimation()
        }
    }

    companion object {
        // Финальный пресет пользователя:
        // shape=circle, step=2.8px (адаптировано под dp), scale=100%, crtMagnet=100%, speed=1.4, white=100%, liveBorder=1.0dp
        const val SPEED = 1.4f
        const val MAX_FILL = 1.00f
        const val CRT_MAGNET = 1.00f
        const val WHITE_BOOST = 1.00f

        private fun lerp(a: Float, b: Float, t: Float): Float = a + (b - a) * t

        private fun waterWaveField(x: Float, y: Float, w: Float, h: Float, t: Float): Float {
            val nx = x / max(w, 120f)
            val ny = y / max(h, 60f)
            val a = sin((nx * 3.4f - t * 1.25f + sin((ny * 2.6f + t * 0.75f).toDouble()).toFloat() * 0.85f).toDouble()).toFloat()
            val b = sin(((nx * 2.1f + ny * 3.2f) + t * 0.95f + cos((nx * 2.5f - t * 0.6f).toDouble()).toFloat() * 0.6f).toDouble()).toFloat()
            val c = cos(((nx * 4.6f - ny * 2.4f) - t * 1.1f).toDouble()).toFloat()
            val v = (a * 0.46f + b * 0.34f + c * 0.20f) * 0.5f + 0.5f
            return max(0f, min(1f, v)).pow(1.45f)
        }

        private fun touchRippleOffset(ripples: MutableList<Ripple>?, x: Float, y: Float, nowMs: Long, density: Float): Float {
            if (ripples == null || ripples.isEmpty()) return 0f
            var sum = 0f
            val speedPx = 190f * density
            val sigma = 24f * density
            val inv2Sigma2 = 1f / (2f * sigma * sigma)
            val freq = 0.16f / max(1f, density * 0.7f)
            var i = ripples.size - 1
            while (i >= 0) {
                val rp = ripples[i]
                val age = (nowMs - rp.t0Ms) / 1000f
                if (age > 2.0f) {
                    ripples.removeAt(i)
                    i--
                    continue
                }
                val dx = x - rp.x
                val dy = y - rp.y
                val dist = sqrt(dx * dx + dy * dy)
                val band = dist - age * speedPx
                val env = exp((-band * band * inv2Sigma2).toDouble()).toFloat() * exp((-age * 1.35f).toDouble()).toFloat()
                val osc = cos((band * freq).toDouble()).toFloat()
                sum += env * osc * rp.strength * 0.85f
                i--
            }
            return sum
        }

        private fun drawCatafoteFrame(
            canvas: Canvas,
            w: Float,
            h: Float,
            density: Float,
            t: Float,
            nowMs: Long,
            mode: Mode,
            isPower: Boolean,
            powerBlend: Float,
            intensityMul: Float,
            ripples: MutableList<Ripple>?,
            bgPaint: Paint,
            dotPaint: Paint,
            borderPaint: Paint,
            borderPtsX: FloatArray,
            borderPtsY: FloatArray
        ) {
            val darkR: Float
            val darkG: Float
            val darkB: Float
            val baseR: Float
            val baseG: Float
            val baseB: Float

            if (isPower) {
                darkR = lerp(24f, 5f, powerBlend)
                darkG = lerp(7f, 24f, powerBlend)
                darkB = lerp(13f, 20f, powerBlend)
                baseR = lerp(244f, 34f, powerBlend)
                baseG = lerp(63f, 211f, powerBlend)
                baseB = lerp(82f, 153f, powerBlend)
            } else {
                when (mode) {
                    Mode.POWER_ON, Mode.OK -> {
                        darkR = 5f; darkG = 22f; darkB = 18f
                        baseR = 34f; baseG = 211f; baseB = 153f
                    }
                    Mode.LOADING -> {
                        darkR = 8f; darkG = 18f; darkB = 34f
                        baseR = 56f; baseG = 189f; baseB = 248f
                    }
                    Mode.AMBER -> {
                        darkR = 26f; darkG = 18f; darkB = 8f
                        baseR = 251f; baseG = 191f; baseB = 36f
                    }
                    Mode.POWER_OFF, Mode.FAIL -> {
                        darkR = 28f; darkG = 7f; darkB = 13f
                        baseR = 248f; baseG = 84f; baseB = 96f
                    }
                    Mode.IDLE -> {
                        darkR = 14f; darkG = 24f; darkB = 42f
                        baseR = 45f; baseG = 74f; baseB = 112f
                    }
                }
            }

            bgPaint.color = Color.argb(
                (238 * intensityMul).toInt().coerceIn(0, 255),
                darkR.toInt().coerceIn(0, 255),
                darkG.toInt().coerceIn(0, 255),
                darkB.toInt().coerceIn(0, 255)
            )
            canvas.drawRect(0f, 0f, w, h, bgPaint)

            // Адаптивный мелкий шаг (~3.4dp на кнопке, ~3.2dp на плитках) — визуально как 2.8px в браузере, но стабильно 60 FPS на Android
            val stepPx = max(6.5f, (if (isPower) 3.4f else 3.2f) * density)
            val rowH = stepPx * 0.88f
            val cols = ceil((w / stepPx).toDouble()).toInt() + 2
            val rows = ceil((h / rowH).toDouble()).toInt() + 2

            for (row in 0 until rows) {
                val y = row * rowH
                val xOff = (row and 1) * (stepPx * 0.5f)
                for (col in -1 until cols) {
                    val x = col * stepPx + xOff
                    val baseW = waterWaveField(x, y, w, h, t)
                    val rip = touchRippleOffset(ripples, x, y, nowMs, density)
                    val energy = max(0f, min(1f, baseW + rip)) * intensityMul
                    val radius = stepPx * (0.11f + energy * (MAX_FILL * 0.37f))
                    if (radius < 0.7f) continue

                    val whiteMix = energy.pow(1.8f) * WHITE_BOOST
                    var r = lerp(lerp(darkR, baseR, energy), 255f, whiteMix)
                    var g = lerp(lerp(darkG, baseG, energy), 255f, whiteMix)
                    var b = lerp(lerp(darkB, baseB, energy), 255f, whiteMix)

                    // Эффект магнита кинескопа (crtMagnet=100%)
                    val distFromCrest = (1f - energy).pow(1.05f)
                    val visGate = min(1f, energy * 2.8f + 0.28f)
                    val magStr = distFromCrest * visGate * CRT_MAGNET

                    val nx = x / max(w, 120f)
                    val ny = y / max(h, 60f)
                    val magPhase = nx * 6.8f - ny * 4.9f + t * 0.85f + (1f - energy) * 4.2f
                    val mr = (sin(magPhase.toDouble()).toFloat() * 0.5f + 0.5f) * 255f
                    val mg = (sin((magPhase + 2.0944f).toDouble()).toFloat() * 0.5f + 0.5f) * 255f
                    val mb = (sin((magPhase + 4.1888f).toDouble()).toFloat() * 0.5f + 0.5f) * 255f

                    r = lerp(r, mr, magStr * 0.78f)
                    g = lerp(g, mg, magStr * 0.78f)
                    b = lerp(b, mb, magStr * 0.78f)

                    val triad = ((col + row * 2) % 3 + 3) % 3
                    val tBoost = magStr * 115f
                    when (triad) {
                        0 -> { r += tBoost; b -= tBoost * 0.3f }
                        1 -> { g += tBoost; r -= tBoost * 0.3f }
                        else -> { b += tBoost; g -= tBoost * 0.3f }
                    }

                    val a = ((0.28f + energy * 0.72f) * intensityMul * 255f).toInt().coerceIn(0, 255)
                    dotPaint.color = Color.argb(
                        a,
                        r.toInt().coerceIn(0, 255),
                        g.toInt().coerceIn(0, 255),
                        b.toInt().coerceIn(0, 255)
                    )
                    canvas.drawCircle(x, y, radius, dotPaint)
                }
            }

            // Живая градиентная рамка 1.0dp, подстраивающаяся под цвет ближайших кружков
            val nPts = borderPtsX.size
            if (nPts >= 4) {
                borderPaint.strokeWidth = max(1.5f, 1.0f * density)
                for (i in 0 until nPts) {
                    val j = (i + 1) % nPts
                    val x1 = borderPtsX[i]
                    val y1 = borderPtsY[i]
                    val x2 = borderPtsX[j]
                    val y2 = borderPtsY[j]
                    val mx = (x1 + x2) * 0.5f
                    val my = (y1 + y2) * 0.5f
                    val sx = mx + (w * 0.5f - mx) * 0.06f
                    val sy = my + (h * 0.5f - my) * 0.06f

                    val e = max(0f, min(1f, waterWaveField(sx, sy, w, h, t) + touchRippleOffset(ripples, sx, sy, nowMs, density))) * intensityMul
                    val wm = e.pow(1.8f) * WHITE_BOOST
                    var rr = lerp(lerp(darkR, baseR, e), 255f, wm)
                    var gg = lerp(lerp(darkG, baseG, e), 255f, wm)
                    var bb = lerp(lerp(darkB, baseB, e), 255f, wm)

                    val dC = (1f - e).pow(1.05f)
                    val vG = min(1f, e * 2.8f + 0.28f)
                    val mS = dC * vG * CRT_MAGNET
                    val mp = (sx / max(w, 120f)) * 6.8f - (sy / max(h, 60f)) * 4.9f + t * 0.85f + (1f - e) * 4.2f
                    rr = lerp(rr, (sin(mp.toDouble()).toFloat() * 0.5f + 0.5f) * 255f, mS * 0.78f)
                    gg = lerp(gg, (sin((mp + 2.0944f).toDouble()).toFloat() * 0.5f + 0.5f) * 255f, mS * 0.78f)
                    bb = lerp(bb, (sin((mp + 4.1888f).toDouble()).toFloat() * 0.5f + 0.5f) * 255f, mS * 0.78f)

                    val ba = (min(1f, (0.58f + e * 0.42f) * max(0.5f, intensityMul)) * 255f).toInt().coerceIn(0, 255)
                    borderPaint.color = Color.argb(
                        ba,
                        min(255f, rr * 1.15f + 16f).toInt().coerceIn(0, 255),
                        min(255f, gg * 1.15f + 16f).toInt().coerceIn(0, 255),
                        min(255f, bb * 1.15f + 16f).toInt().coerceIn(0, 255)
                    )
                    canvas.drawLine(x1, y1, x2, y2, borderPaint)
                }
            }
        }

        /**
         * Рендерит кадр водных катафотов с живой рамкой в Bitmap для виджета рабочего стола.
         */
        fun renderToBitmap(
            widthPx: Int,
            heightPx: Int,
            density: Float,
            mode: Mode,
            cornerRadiusDp: Float,
            phaseSec: Float
        ): Bitmap {
            val w = max(32, widthPx)
            val h = max(24, heightPx)
            val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            val rPx = cornerRadiusDp * density
            val clip = Path().apply {
                addRoundRect(RectF(0f, 0f, w.toFloat(), h.toFloat()), rPx, rPx, Path.Direction.CW)
            }
            canvas.clipPath(clip)

            val bw = max(1.5f, 1.0f * density)
            val inset = bw * 0.5f
            val rw = w - bw
            val rh = h - bw
            val rr = min(max(2f, rPx - inset), min(rw / 2f, rh / 2f))
            val xs = ArrayList<Float>(48)
            val ys = ArrayList<Float>(48)
            val stepL = max(14f, 14f * density)
            fun pLine(x1: Float, y1: Float, x2: Float, y2: Float) {
                val d = hypot((x2 - x1).toDouble(), (y2 - y1).toDouble()).toFloat()
                val s = max(2, ceil((d / stepL).toDouble()).toInt())
                for (i in 0 until s) {
                    val k = i.toFloat() / s.toFloat()
                    xs.add(inset + x1 + (x2 - x1) * k)
                    ys.add(inset + y1 + (y2 - y1) * k)
                }
            }
            fun pArc(cx: Float, cy: Float, a0: Float, a1: Float) {
                for (i in 0 until 4) {
                    val a = a0 + (a1 - a0) * (i / 4f)
                    xs.add(inset + cx + cos(a.toDouble()).toFloat() * rr)
                    ys.add(inset + cy + sin(a.toDouble()).toFloat() * rr)
                }
            }
            pLine(rr, 0f, rw - rr, 0f); pArc(rw - rr, rr, (-PI / 2.0).toFloat(), 0f)
            pLine(rw, rr, rw, rh - rr); pArc(rw - rr, rh - rr, 0f, (PI / 2.0).toFloat())
            pLine(rw - rr, rh, rr, rh); pArc(rr, rh - rr, (PI / 2.0).toFloat(), PI.toFloat())
            pLine(0f, rh - rr, 0f, rr); pArc(rr, rr, PI.toFloat(), (PI * 1.5).toFloat())

            val bgP = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
            val dotP = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
            val brdP = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                style = Paint.Style.STROKE
                strokeCap = Paint.Cap.ROUND
            }
            val isPwr = (mode == Mode.POWER_ON || mode == Mode.POWER_OFF)
            val pBlend = if (mode == Mode.POWER_ON) 1f else 0f
            val iMul = if (mode == Mode.IDLE) 0.45f else 0.96f

            drawCatafoteFrame(
                canvas = canvas,
                w = w.toFloat(),
                h = h.toFloat(),
                density = density,
                t = phaseSec * SPEED,
                nowMs = 0L,
                mode = mode,
                isPower = isPwr,
                powerBlend = pBlend,
                intensityMul = iMul,
                ripples = null,
                bgPaint = bgP,
                dotPaint = dotP,
                borderPaint = brdP,
                borderPtsX = FloatArray(xs.size) { xs[it] },
                borderPtsY = FloatArray(ys.size) { ys[it] }
            )
            return bmp
        }
    }
}
