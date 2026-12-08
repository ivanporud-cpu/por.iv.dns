package ru.muratoptimizer.smartdns

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View

class SpeedSparklineView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private val maxPoints = 45
    private val rxHistory = ArrayDeque<Float>(maxPoints)
    private val txHistory = ArrayDeque<Float>(maxPoints)

    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#1E2F4D")
        strokeWidth = 1.2f
        style = Paint.Style.STROKE
    }

    private val rxLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#10B981")
        strokeWidth = 3.2f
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

    private val rxPath = Path()
    private val rxFillPath = Path()
    private val txPath = Path()

    init {
        for (i in 0 until maxPoints) {
            rxHistory.addLast(0f)
            txHistory.addLast(0f)
        }
    }

    fun pushSample(rxKbps: Float, txKbps: Float) {
        if (rxHistory.size >= maxPoints) rxHistory.removeFirst()
        if (txHistory.size >= maxPoints) txHistory.removeFirst()
        rxHistory.addLast(maxOf(0f, rxKbps))
        txHistory.addLast(maxOf(0f, txKbps))
        invalidate()
    }

    fun reset() {
        rxHistory.clear()
        txHistory.clear()
        for (i in 0 until maxPoints) {
            rxHistory.addLast(0f)
            txHistory.addLast(0f)
        }
        invalidate()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        rxFillPaint.shader = LinearGradient(
            0f, 0f, 0f, h.toFloat(),
            Color.argb(90, 16, 185, 129),
            Color.argb(4, 16, 185, 129),
            Shader.TileMode.CLAMP
        )
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 4f || h <= 4f) return

        val padTop = 6f
        val padBot = 6f
        val drawH = maxOf(4f, h - padTop - padBot)

        canvas.drawLine(0f, padTop + drawH * 0.33f, w, padTop + drawH * 0.33f, gridPaint)
        canvas.drawLine(0f, padTop + drawH * 0.66f, w, padTop + drawH * 0.66f, gridPaint)

        var maxVal = 32f
        for (v in rxHistory) if (v > maxVal) maxVal = v
        for (v in txHistory) if (v > maxVal) maxVal = v
        maxVal *= 1.15f

        val n = rxHistory.size
        if (n < 2) return
        val stepX = w / (n - 1).toFloat()

        rxPath.reset()
        rxFillPath.reset()
        txPath.reset()

        var idx = 0
        for (v in rxHistory) {
            val x = idx * stepX
            val y = padTop + drawH * (1f - (v / maxVal).coerceIn(0f, 1f))
            if (idx == 0) {
                rxPath.moveTo(x, y)
                rxFillPath.moveTo(x, h - padBot)
                rxFillPath.lineTo(x, y)
            } else {
                rxPath.lineTo(x, y)
                rxFillPath.lineTo(x, y)
            }
            idx++
        }
        rxFillPath.lineTo(w, h - padBot)
        rxFillPath.close()

        idx = 0
        for (v in txHistory) {
            val x = idx * stepX
            val y = padTop + drawH * (1f - (v / maxVal).coerceIn(0f, 1f))
            if (idx == 0) txPath.moveTo(x, y) else txPath.lineTo(x, y)
            idx++
        }

        canvas.drawPath(rxFillPath, rxFillPaint)
        canvas.drawPath(txPath, txLinePaint)
        canvas.drawPath(rxPath, rxLinePaint)
    }
}
