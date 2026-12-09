package ru.muratoptimizer.smartdns

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator

class SpeedSparklineView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private val maxPoints = 52
    private val rxHistory = FloatArray(maxPoints)
    private val txHistory = FloatArray(maxPoints)

    private var prevRxTarget = 0f
    private var curRxTarget = 0f
    private var prevTxTarget = 0f
    private var curTxTarget = 0f
    private var smoothRx = 0f
    private var smoothTx = 0f
    private var displayedMaxVal = 32f
    private var interpFraction = 1f

    private var flowAnimator: ValueAnimator? = null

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
        color = Color.argb(90, 52, 211, 153)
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

    private val tmpXs = FloatArray(maxPoints)
    private val tmpYs = FloatArray(maxPoints)

    fun pushSample(rxKbps: Float, txKbps: Float) {
        val rawRx = maxOf(0f, rxKbps)
        val rawTx = maxOf(0f, txKbps)

        // Мягкое экспоненциальное сглаживание (EMA) убирает резкие «зубья»
        smoothRx = if (smoothRx <= 0.01f && rawRx > 0f) rawRx else smoothRx * 0.42f + rawRx * 0.58f
        smoothTx = if (smoothTx <= 0.01f && rawTx > 0f) rawTx else smoothTx * 0.42f + rawTx * 0.58f

        // Сдвигаем историю на 1 шаг влево
        System.arraycopy(rxHistory, 1, rxHistory, 0, maxPoints - 1)
        System.arraycopy(txHistory, 1, txHistory, 0, maxPoints - 1)
        prevRxTarget = rxHistory[maxPoints - 2]
        prevTxTarget = txHistory[maxPoints - 2]
        curRxTarget = smoothRx
        curTxTarget = smoothTx
        rxHistory[maxPoints - 1] = prevRxTarget
        txHistory[maxPoints - 1] = prevTxTarget

        flowAnimator?.cancel()
        flowAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 880L
            interpolator = LinearInterpolator()
            addUpdateListener { anim ->
                interpFraction = anim.animatedValue as Float
                val eased = interpFraction * interpFraction * (3f - 2f * interpFraction)
                rxHistory[maxPoints - 1] = prevRxTarget + (curRxTarget - prevRxTarget) * eased
                txHistory[maxPoints - 1] = prevTxTarget + (curTxTarget - prevTxTarget) * eased
                invalidate()
            }
            start()
        }
    }

    fun reset() {
        flowAnimator?.cancel()
        rxHistory.fill(0f)
        txHistory.fill(0f)
        prevRxTarget = 0f
        curRxTarget = 0f
        prevTxTarget = 0f
        curTxTarget = 0f
        smoothRx = 0f
        smoothTx = 0f
        displayedMaxVal = 32f
        interpFraction = 1f
        invalidate()
    }

    override fun onDetachedFromWindow() {
        flowAnimator?.cancel()
        flowAnimator = null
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

    private fun buildSmoothCurve(
        values: FloatArray,
        maxVal: Float,
        w: Float,
        h: Float,
        padTop: Float,
        padBot: Float,
        strokePath: Path,
        fillPath: Path
    ): Pair<Float, Float> {
        val n = values.size
        val drawH = maxOf(4f, h - padTop - padBot)
        val padRight = 6f
        val usableW = maxOf(4f, w - padRight)
        val stepX = usableW / (n - 1).toFloat()

        for (i in 0 until n) {
            tmpXs[i] = i * stepX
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

        // Плавная кубическая сплайн-кривая (Catmull-Rom -> Bezier) с ограничением вылета за границы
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
        return tmpXs[n - 1] to tmpYs[n - 1]
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 8f || h <= 8f) return

        val padTop = 8f
        val padBot = 6f
        val drawH = maxOf(4f, h - padTop - padBot)

        canvas.drawLine(0f, padTop + drawH * 0.25f, w, padTop + drawH * 0.25f, gridPaint)
        canvas.drawLine(0f, padTop + drawH * 0.50f, w, padTop + drawH * 0.50f, gridPaint)
        canvas.drawLine(0f, padTop + drawH * 0.75f, w, padTop + drawH * 0.75f, gridPaint)

        var peak = 32f
        for (v in rxHistory) if (v > peak) peak = v
        for (v in txHistory) if (v > peak) peak = v
        val targetMax = peak * 1.18f
        // Плавная адаптация масштаба оси Y
        displayedMaxVal = if (targetMax > displayedMaxVal) {
            displayedMaxVal + (targetMax - displayedMaxVal) * 0.25f
        } else {
            displayedMaxVal + (targetMax - displayedMaxVal) * 0.08f
        }
        val maxVal = maxOf(24f, displayedMaxVal)

        buildSmoothCurve(txHistory, maxVal, w, h, padTop, padBot, txPath, txFillPath)
        val (lastRxX, lastRxY) = buildSmoothCurve(rxHistory, maxVal, w, h, padTop, padBot, rxPath, rxFillPath)

        canvas.drawPath(txFillPath, txFillPaint)
        canvas.drawPath(rxFillPath, rxFillPaint)
        canvas.drawPath(txPath, txLinePaint)
        canvas.drawPath(rxPath, rxLinePaint)

        // Светящаяся точка текущего значения приёма
        canvas.drawCircle(lastRxX, lastRxY, 7.5f, dotGlowPaint)
        canvas.drawCircle(lastRxX, lastRxY, 3.6f, dotCorePaint)
    }
}
