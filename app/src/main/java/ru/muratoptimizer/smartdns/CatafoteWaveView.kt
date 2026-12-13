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
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Оптимизированный нативный рендерер водных катафотов с эффектом магнита кинескопа,
 * живой градиентной рамкой и реакцией на прикосновение.
 * Оптимизации v2.8.7:
 * - Шаг сетки увеличен в 2 раза (в 4 раза меньше точек на кадр)
 * - Частота кадров ограничена ~30 FPS (33 мс)
 * - Таблица синусов (LUT 512) и быстрая математика без Math.pow внутри цикла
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
                if (value == Mode.IDLE) {
                    setAnimating(false)
                } else if (visibility == VISIBLE && isAttachedToWindow) {
                    setAnimating(true)
                }
                invalidate()
            }
        }

    var cornerRadiusDp: Float = 13f
    var phaseOffset: Float = 0f
    var isPowerButton: Boolean = false

    private var powerBlend: Float = 0f
    private var targetPowerBlend: Float = 0f
    private var animActive: Boolean = false
    private val startMs = SystemClock.uptimeMillis()

    private var borderPtsX = FloatArray(0)
    private var borderPtsY = FloatArray(0)

    private val frameTick = Runnable {
        if (animActive && isAttachedToWindow && visibility == VISIBLE && mode != Mode.IDLE) {
            invalidate()
        }
    }

    fun triggerRipple(x: Float, y: Float, strength: Float = 1.15f) {
        if (visibility != VISIBLE) return
        if (ripples.size >= 4) ripples.removeAt(0)
        ripples.add(Ripple(x, y, SystemClock.uptimeMillis(), strength))
        invalidate()
    }

    fun setAnimating(active: Boolean) {
        animActive = active
        removeCallbacks(frameTick)
        if (active && isAttachedToWindow && visibility == VISIBLE && mode != Mode.IDLE) {
            postOnAnimationDelayed(frameTick, FRAME_INTERVAL_MS)
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        animActive = (visibility == VISIBLE && mode != Mode.IDLE)
        removeCallbacks(frameTick)
        if (animActive) postOnAnimationDelayed(frameTick, FRAME_INTERVAL_MS)
    }

    override fun onDetachedFromWindow() {
        animActive = false
        removeCallbacks(frameTick)
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        removeCallbacks(frameTick)
        animActive = (visibility == VISIBLE && isAttachedToWindow && mode != Mode.IDLE)
        if (animActive) postOnAnimationDelayed(frameTick, FRAME_INTERVAL_MS)
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        boundsRect.set(0f, 0f, w.toFloat(), h.toFloat())
        val rPx = cornerRadiusDp * density
        clipPath.reset()
        clipPath.addRoundRect(boundsRect, rPx, rPx, Path.Direction.CW)
        rebuildBorderPoints(w.toFloat(), h.toFloat(), rPx, max(1f, 1.0f * density))
    }

    private fun rebuildBorderPoints(w: Float, h: Float, rPx: Float, bw: Float) {
        if (w <= 4f || h <= 4f) return
        val inset = bw * 0.5f
        val rw = w - bw
        val rh = h - bw
        val rr = min(max(2f, rPx - inset), min(rw / 2f, rh / 2f))
        val xs = ArrayList<Float>(48)
        val ys = ArrayList<Float>(48)
        val straightStep = max(20f, 18f * density)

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
            val segs = 4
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
        val sec = (nowMs - startMs) * 0.001f
        val t = sec * SPEED + phaseOffset

        if (isPowerButton) {
            powerBlend += (targetPowerBlend - powerBlend) * 0.20f
        }

        val intensityMul = when (mode) {
            Mode.POWER_ON, Mode.POWER_OFF -> 1.0f
            Mode.OK -> 0.90f
            Mode.LOADING -> 0.96f
            Mode.AMBER -> 0.88f
            Mode.FAIL -> {
                val s = max(0f, fastSin(sec * 1.65f + phaseOffset))
                0.24f + (s * s) * 0.76f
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

        if (animActive && mode != Mode.IDLE && isAttachedToWindow && visibility == VISIBLE) {
            removeCallbacks(frameTick)
            postOnAnimationDelayed(frameTick, FRAME_INTERVAL_MS)
        }
    }

    companion object {
        private const val FRAME_INTERVAL_MS = 33L // ~30 FPS
        private const val LUT_SIZE = 512
        private const val LUT_MASK = LUT_SIZE - 1
        private const val TWO_PI = (PI * 2.0).toFloat()
        private const val RAD_TO_LUT = LUT_SIZE / TWO_PI

        private val SIN_LUT = FloatArray(LUT_SIZE) { i ->
            sin(i * TWO_PI / LUT_SIZE.toDouble()).toFloat()
        }

        const val SPEED = 1.4f
        const val MAX_FILL = 1.00f
        const val CRT_MAGNET = 1.00f
        const val WHITE_BOOST = 1.00f

        private inline fun fastSin(rad: Float): Float {
            val idx = (rad * RAD_TO_LUT).toInt() and LUT_MASK
            return SIN_LUT[idx]
        }

        private inline fun fastCos(rad: Float): Float {
            val idx = ((rad * RAD_TO_LUT).toInt() + (LUT_SIZE shr 2)) and LUT_MASK
            return SIN_LUT[idx]
        }

        private inline fun lerp(a: Float, b: Float, t: Float): Float = a + (b - a) * t

        private inline fun clamp01(v: Float): Float = if (v < 0f) 0f else if (v > 1f) 1f else v

        private inline fun clamp255(v: Float): Int = when {
            v <= 0f -> 0
            v >= 255f -> 255
            else -> v.toInt()
        }

        private fun waterWaveField(nx: Float, ny: Float, t: Float): Float {
            val a = fastSin(nx * 3.4f - t * 1.25f + fastSin(ny * 2.6f + t * 0.75f) * 0.85f)
            val b = fastSin((nx * 2.1f + ny * 3.2f) + t * 0.95f + fastCos(nx * 2.5f - t * 0.6f) * 0.6f)
            val c = fastCos((nx * 4.6f - ny * 2.4f) - t * 1.1f)
            val v = clamp01((a * 0.46f + b * 0.34f + c * 0.20f) * 0.5f + 0.5f)
            return v * (0.55f + 0.45f * v)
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
                val age = (nowMs - rp.t0Ms) * 0.001f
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
                sum += env * fastCos(band * freq) * rp.strength * 0.85f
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
                clamp255(238f * intensityMul),
                clamp255(darkR),
                clamp255(darkG),
                clamp255(darkB)
            )
            canvas.drawRect(0f, 0f, w, h, bgPaint)

            // Шаг сетки увеличен в 2 раза (6.8dp на кнопке, 6.4dp на плитках) — в 4 раза меньше точек на кадр!
            val stepPx = max(12f, (if (isPower) 6.8f else 6.4f) * density)
            val rowH = stepPx * 0.88f
            val invW = 1f / max(w, 120f)
            val invH = 1f / max(h, 60f)
            val cols = (w / stepPx).toInt() + 2
            val rows = (h / rowH).toInt() + 2
            val hasRipples = ripples != null && ripples.isNotEmpty()

            for (row in 0 until rows) {
                val y = row * rowH
                val ny = y * invH
                val xOff = if ((row and 1) == 1) stepPx * 0.5f else 0f
                for (col in -1 until cols) {
                    val x = col * stepPx + xOff
                    val nx = x * invW

                    val baseW = waterWaveField(nx, ny, t)
                    val rip = if (hasRipples) touchRippleOffset(ripples, x, y, nowMs, density) else 0f
                    val energy = clamp01(baseW + rip) * intensityMul
                    val radius = stepPx * (0.11f + energy * (MAX_FILL * 0.37f))
                    if (radius < 0.8f) continue

                    val whiteMix = (energy * energy) * WHITE_BOOST
                    var r = lerp(lerp(darkR, baseR, energy), 255f, whiteMix)
                    var g = lerp(lerp(darkG, baseG, energy), 255f, whiteMix)
                    var b = lerp(lerp(darkB, baseB, energy), 255f, whiteMix)

                    // Эффект магнита кинескопа (crtMagnet=100%)
                    val distFromCrest = 1f - energy
                    val visGate = min(1f, energy * 2.8f + 0.28f)
                    val magStr = distFromCrest * visGate * CRT_MAGNET

                    val magPhase = nx * 6.8f - ny * 4.9f + t * 0.85f + distFromCrest * 4.2f
                    val mr = (fastSin(magPhase) * 0.5f + 0.5f) * 255f
                    val mg = (fastSin(magPhase + 2.0944f) * 0.5f + 0.5f) * 255f
                    val mb = (fastSin(magPhase + 4.1888f) * 0.5f + 0.5f) * 255f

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

                    dotPaint.color = Color.argb(
                        clamp255((0.28f + energy * 0.72f) * intensityMul * 255f),
                        clamp255(r),
                        clamp255(g),
                        clamp255(b)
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

                    val snx = sx * invW
                    val sny = sy * invH
                    val rip = if (hasRipples) touchRippleOffset(ripples, sx, sy, nowMs, density) else 0f
                    val e = clamp01(waterWaveField(snx, sny, t) + rip) * intensityMul
                    val wm = (e * e) * WHITE_BOOST
                    var rr = lerp(lerp(darkR, baseR, e), 255f, wm)
                    var gg = lerp(lerp(darkG, baseG, e), 255f, wm)
                    var bb = lerp(lerp(darkB, baseB, e), 255f, wm)

                    val dC = 1f - e
                    val vG = min(1f, e * 2.8f + 0.28f)
                    val mS = dC * vG * CRT_MAGNET
                    val mp = snx * 6.8f - sny * 4.9f + t * 0.85f + dC * 4.2f
                    rr = lerp(rr, (fastSin(mp) * 0.5f + 0.5f) * 255f, mS * 0.78f)
                    gg = lerp(gg, (fastSin(mp + 2.0944f) * 0.5f + 0.5f) * 255f, mS * 0.78f)
                    bb = lerp(bb, (fastSin(mp + 4.1888f) * 0.5f + 0.5f) * 255f, mS * 0.78f)

                    val ba = clamp255(min(1f, (0.58f + e * 0.42f) * max(0.5f, intensityMul)) * 255f)
                    borderPaint.color = Color.argb(
                        ba,
                        clamp255(rr * 1.15f + 16f),
                        clamp255(gg * 1.15f + 16f),
                        clamp255(bb * 1.15f + 16f)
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
            val xs = ArrayList<Float>(40)
            val ys = ArrayList<Float>(40)
            val stepL = max(18f, 18f * density)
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
