package ru.muratoptimizer.smartdns

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Rect
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator

/**
 * Плавный осциллограф скорости с непрерывным горизонтальным скроллингом (60 fps):
 * каждая новая точка плавно выезжает справа, вся кривая равномерно скользит влево
 * без скачков и дёрганий на стыке секунд.
 */
class SpeedSparklineView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    // 44 видимых интервала + 3 буферных точки (1 слева за краем, 1 справа за краем, 1 для касательной сплайна)
    private val visibleIntervals = 44
    private val bufSize = visibleIntervals + 3
    private val rxHistory = FloatArray(bufSize)
    private val txHistory = FloatArray(bufSize)

    private var smoothRx = 0f
    private var smoothTx = 0f
    private var displayedMaxVal = 32f
    private var scrollFraction = 1f
    private var lastPushTimeMs = 0L

    private var scrollAnimator: ValueAnimator? = null
    private var hostPaused: Boolean = false
    private var windowVisible: Boolean = true
    private val visibleRect = Rect()

    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#223456")
        strokeWidth = 1.2f
        style = Paint.Style.STROKE
        pathEffect = DashPathEffect(floatArrayOf(8f, 8f), 0f)
    }

    private val rxLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#10B981")
        strokeWidth = 3.4f
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    private val rxFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }

    private val txLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#38BDF8")
        strokeWidth = 2.4f
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    private val txFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }

    private val dotGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(95, 52, 211, 153)
        style = Paint.Style.FILL
    }

    private val dotCorePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#34D399")
        style = Paint.Style.FILL
    }

    private val rxPath = Path()
    private val rxFillPath = Path()
    private val txPath = Path()
    private val txFillPath = Path()

    private val tmpXs = FloatArray(bufSize)
    private val tmpYs = FloatArray(bufSize)

    fun setPaused(paused: Boolean) {
        hostPaused = paused
        if (paused || !canAnimate()) {
            stopAnimatorAndSnap()
        } else {
            invalidate()
        }
    }

    private fun canAnimate(): Boolean {
        return !hostPaused &&
            windowVisible &&
            isAttachedToWindow &&
            isShown &&
            visibility == VISIBLE &&
            width > 0 &&
            height > 0 &&
            getGlobalVisibleRect(visibleRect)
    }

    private fun stopAnimatorAndSnap() {
        scrollAnimator?.cancel()
        scrollAnimator = null
        scrollFraction = 1f
    }

    fun pushSample(rxKbps: Float, txKbps: Float) {
        val now = System.currentTimeMillis()
        val sampleIntervalMs = if (lastPushTimeMs > 0L) {
            (now - lastPushTimeMs).coerceIn(600L, 1400L)
        } else {
            1000L
        }
        lastPushTimeMs = now

        val rawRx = maxOf(0f, rxKbps)
        val rawTx = maxOf(0f, txKbps)

        // Мягкое экспоненциальное сглаживание (EMA)
        smoothRx = if (smoothRx <= 0.01f && rawRx > 0f) rawRx else smoothRx * 0.38f + rawRx * 0.62f
        smoothTx = if (smoothTx <= 0.01f && rawTx > 0f) rawTx else smoothTx * 0.38f + rawTx * 0.62f

        // Сдвигаем буфер на 1 влево; старая точка k при scrollFraction=1.0
        // теперь имеет индекс k-1 при scrollFraction=0.0 -> её экранная координата X НЕ меняется (ноль скачка!)
        System.arraycopy(rxHistory, 1, rxHistory, 0, bufSize - 1)
        System.arraycopy(txHistory, 1, txHistory, 0, bufSize - 1)
        rxHistory[bufSize - 1] = smoothRx
        txHistory[bufSize - 1] = smoothTx

        if (!canAnimate()) {
            stopAnimatorAndSnap()
            return
        }

        scrollAnimator?.cancel()
        scrollFraction = 0f
        scrollAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = sampleIntervalMs
            interpolator = LinearInterpolator()
            addUpdateListener { anim ->
                if (!canAnimate()) {
                    anim.cancel()
                    scrollAnimator = null
                    scrollFraction = 1f
                    return@addUpdateListener
                }
                scrollFraction = anim.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    fun reset() {
        scrollAnimator?.cancel()
        rxHistory.fill(0f)
        txHistory.fill(0f)
        smoothRx = 0f
        smoothTx = 0f
        displayedMaxVal = 32f
        scrollFraction = 1f
        lastPushTimeMs = 0L
        invalidate()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        windowVisible = (windowVisibility == VISIBLE)
        if (!windowVisible) {
            stopAnimatorAndSnap()
        }
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        windowVisible = (visibility == VISIBLE)
        if (!windowVisible) {
            stopAnimatorAndSnap()
        } else if (!hostPaused && isShown) {
            invalidate()
        }
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        if (!isShown) {
            stopAnimatorAndSnap()
        }
    }

    override fun onDetachedFromWindow() {
        stopAnimatorAndSnap()
        super.onDetachedFromWindow()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        rxFillPaint.shader = LinearGradient(
            0f, 0f, 0f, h.toFloat(),
            Color.argb(105, 16, 185, 129),
            Color.argb(0, 16, 185, 129),
            Shader.TileMode.CLAMP
        )
        txFillPaint.shader = LinearGradient(
            0f, 0f, 0f, h.toFloat(),
            Color.argb(55, 56, 189, 248),
            Color.argb(0, 56, 189, 248),
            Shader.TileMode.CLAMP
        )
    }

    private fun buildScrollingCurve(
        values: FloatArray,
        maxVal: Float,
        usableW: Float,
        h: Float,
        padTop: Float,
        padBot: Float,
        strokePath: Path,
        fillPath: Path
    ): Float {
        val n = values.size
        val drawH = maxOf(4f, h - padTop - padBot)
        val stepX = usableW / visibleIntervals.toFloat()

        // Индекс (n - 2) при scrollFraction = 0.0 ровно на правом краю usableW;
        // при scrollFraction = 1.0 на правый край плавно доезжает индекс (n - 1).
        for (i in 0 until n) {
            tmpXs[i] = (i - 1f - scrollFraction) * stepX
            val ratio = (values[i] / maxVal).coerceIn(0f, 1f)
            tmpYs[i] = padTop + drawH * (1f - ratio)
        }

        strokePath.reset()
        fillPath.reset()
        strokePath.moveTo(tmpXs[0], tmpYs[0])
        fillPath.moveTo(tmpXs[0], h - padBot)
        fillPath.lineTo(tmpXs[0], tmpYs[0])

        val minY = padTop
        val maxY = h - padBot

        // Гладкий кубический сплайн Catmull-Rom -> Bezier по всем точкам буфера
        for (i in 0 until n - 1) {
            val x0 = tmpXs[maxOf(0, i - 1)]
            val y0 = tmpYs[maxOf(0, i - 1)]
            val x1 = tmpXs[i]
            val y1 = tmpYs[i]
            val x2 = tmpXs[i + 1]
            val y2 = tmpYs[i + 1]
            val x3 = tmpXs[minOf(n - 1, i + 2)]
            val y3 = tmpYs[minOf(n - 1, i + 2)]

            val cp1x = x1 + (x2 - x0) / 6f
            val cp1y = (y1 + (y2 - y0) / 6f).coerceIn(minY, maxY)
            val cp2x = x2 - (x3 - x1) / 6f
            val cp2y = (y2 - (y3 - y1) / 6f).coerceIn(minY, maxY)

            strokePath.cubicTo(cp1x, cp1y, cp2x, cp2y, x2, y2)
            fillPath.cubicTo(cp1x, cp1y, cp2x, cp2y, x2, y2)
        }

        fillPath.lineTo(tmpXs[n - 1], h - padBot)
        fillPath.close()

        // Точная Y-координата на правом краю (x = usableW) вдоль последнего кубического сегмента [n-2 .. n-1]
        val y0 = tmpYs[n - 3]
        val y1 = tmpYs[n - 2]
        val y2 = tmpYs[n - 1]
        val y3 = tmpYs[n - 1]
        val cp1y = (y1 + (y2 - y0) / 6f).coerceIn(minY, maxY)
        val cp2y = (y2 - (y3 - y1) / 6f).coerceIn(minY, maxY)
        val t = scrollFraction.coerceIn(0f, 1f)
        val omt = 1f - t
        val edgeY = omt * omt * omt * y1 +
            3f * omt * omt * t * cp1y +
            3f * omt * t * t * cp2y +
            t * t * t * y2
        return edgeY.coerceIn(minY, maxY)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 12f || h <= 8f) return

        val padTop = 8f
        val padBot = 6f
        val padRight = 8f
        val usableW = maxOf(8f, w - padRight)
        val drawH = maxOf(4f, h - padTop - padBot)

        canvas.drawLine(0f, padTop + drawH * 0.25f, usableW, padTop + drawH * 0.25f, gridPaint)
        canvas.drawLine(0f, padTop + drawH * 0.50f, usableW, padTop + drawH * 0.50f, gridPaint)
        canvas.drawLine(0f, padTop + drawH * 0.75f, usableW, padTop + drawH * 0.75f, gridPaint)

        var peak = 32f
        for (i in 1 until bufSize) {
            if (rxHistory[i] > peak) peak = rxHistory[i]
            if (txHistory[i] > peak) peak = txHistory[i]
        }
        val targetMax = peak * 1.18f
        // Плавная адаптация вертикального масштаба на каждом кадре
        displayedMaxVal = if (targetMax > displayedMaxVal) {
            displayedMaxVal + (targetMax - displayedMaxVal) * 0.08f
        } else {
            displayedMaxVal + (targetMax - displayedMaxVal) * 0.03f
        }
        val maxVal = maxOf(24f, displayedMaxVal)

        buildScrollingCurve(txHistory, maxVal, usableW, h, padTop, padBot, txPath, txFillPath)
        val edgeRxY = buildScrollingCurve(rxHistory, maxVal, usableW, h, padTop, padBot, rxPath, rxFillPath)

        // Обрезаем кривые строго по границам графика, чтобы вход справа и выход слева были бесшовными
        val save = canvas.save()
        canvas.clipRect(0f, 0f, usableW, h)
        canvas.drawPath(txFillPath, txFillPaint)
        canvas.drawPath(rxFillPath, rxFillPaint)
        canvas.drawPath(txPath, txLinePaint)
        canvas.drawPath(rxPath, rxLinePaint)
        canvas.restoreToCount(save)

        // Светящаяся точка на правом краю (плавно скользит вверх/вниз вместе с волной)
        canvas.drawCircle(usableW, edgeRxY, 7.5f, dotGlowPaint)
        canvas.drawCircle(usableW, edgeRxY, 3.6f, dotCorePaint)
    }
}
