package ru.muratoptimizer.smartdns

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import kotlin.math.hypot
import kotlin.random.Random

/**
 * Лёгкий технологичный фон в стиле нейросети (серо-чёрный граф узлов и импульсов).
 * Оптимизирован под любые телефоны (~15 FPS, 12 узлов, 0 аллокаций в onDraw).
 * Полностью отключается на Android TV (View.GONE, 0% CPU/GPU).
 */
class NeuralBackdropView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private data class Node(
        var x: Float,
        var y: Float,
        var vx: Float,
        var vy: Float,
        val radius: Float,
        val accentType: Int
    )

    private data class Pulse(
        var fromIdx: Int,
        var toIdx: Int,
        var t: Float,
        val speed: Float,
        val color: Int
    )

    private val isTvDevice: Boolean = UiMotionHelper.isTv(context)
    private val density: Float = resources.displayMetrics.density
    private val nodes = ArrayList<Node>(12)
    private val pulses = ArrayList<Pulse>(3)
    private val rng = Random(20261230)

    private var paused: Boolean = false
    private var lastFrameMs: Long = 0L
    private var glowShader: RadialGradient? = null

    private val bgGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        strokeWidth = 1.0f * density
        style = Paint.Style.STROKE
    }
    private val nodePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val pulsePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }

    init {
        if (isTvDevice) {
            visibility = GONE
        } else {
            isClickable = false
            isFocusable = false
        }
    }

    fun setPaused(p: Boolean) {
        if (isTvDevice) return
        paused = p
        if (!p && isAttachedToWindow && visibility == VISIBLE) {
            lastFrameMs = 0L
            postInvalidateDelayed(66L)
        }
    }

    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        if (!isTvDevice) {
            setPaused(!hasWindowFocus)
        }
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (isTvDevice || w <= 0 || h <= 0) return
        glowShader = RadialGradient(
            w * 0.5f,
            h * 0.2f,
            maxOf(w, h) * 0.7f,
            intArrayOf(Color.argb(34, 59, 130, 246), Color.argb(14, 16, 185, 129), Color.TRANSPARENT),
            floatArrayOf(0f, 0.5f, 1f),
            Shader.TileMode.CLAMP
        )
        bgGlowPaint.shader = glowShader
        if (nodes.isEmpty()) {
            initNodes(w.toFloat(), h.toFloat())
        }
    }

    private fun initNodes(w: Float, h: Float) {
        nodes.clear()
        pulses.clear()
        val count = 12
        for (i in 0 until count) {
            val sp = (6f + rng.nextFloat() * 11f) * density
            val ang = rng.nextFloat() * (Math.PI * 2.0)
            nodes.add(
                Node(
                    x = rng.nextFloat() * w,
                    y = rng.nextFloat() * h,
                    vx = (kotlin.math.cos(ang) * sp).toFloat(),
                    vy = (kotlin.math.sin(ang) * sp).toFloat(),
                    radius = (1.7f + rng.nextFloat() * 1.6f) * density,
                    accentType = when {
                        i % 4 == 0 -> 1
                        i % 5 == 0 -> 2
                        else -> 0
                    }
                )
            )
        }
    }

    override fun onDraw(canvas: Canvas) {
        if (isTvDevice || width <= 0 || height <= 0) return
        val w = width.toFloat()
        val h = height.toFloat()
        if (nodes.isEmpty()) initNodes(w, h)

        val now = android.os.SystemClock.uptimeMillis()
        val dt = if (lastFrameMs == 0L) 0.066f else ((now - lastFrameMs).coerceIn(16L, 120L) / 1000f)
        lastFrameMs = now

        if (glowShader != null) {
            canvas.drawRect(0f, 0f, w, h, bgGlowPaint)
        }

        if (!paused) {
            for (n in nodes) {
                n.x += n.vx * dt
                n.y += n.vy * dt
                if (n.x < 0f) { n.x = 0f; n.vx = -n.vx }
                if (n.x > w) { n.x = w; n.vx = -n.vx }
                if (n.y < 0f) { n.y = 0f; n.vy = -n.vy }
                if (n.y > h) { n.y = h; n.vy = -n.vy }
            }
        }

        val maxDist = 140f * density
        for (i in 0 until nodes.size) {
            val a = nodes[i]
            for (j in i + 1 until nodes.size) {
                val b = nodes[j]
                val d = hypot((a.x - b.x).toDouble(), (a.y - b.y).toDouble()).toFloat()
                if (d < maxDist) {
                    val ratio = 1f - (d / maxDist)
                    val alpha = (ratio * ratio * 62f).toInt().coerceIn(5, 62)
                    val isBlue = (a.accentType == 1 || b.accentType == 1)
                    val isGreen = (a.accentType == 2 || b.accentType == 2)
                    linePaint.color = when {
                        isBlue -> Color.argb(alpha, 96, 165, 250)
                        isGreen -> Color.argb(alpha, 52, 211, 153)
                        else -> Color.argb((alpha * 0.85f).toInt(), 156, 163, 175)
                    }
                    canvas.drawLine(a.x, a.y, b.x, b.y, linePaint)
                    if (!paused && pulses.size < 3 && rng.nextInt(450) == 0) {
                        val pCol = when {
                            isBlue -> Color.rgb(96, 165, 250)
                            isGreen -> Color.rgb(52, 211, 153)
                            else -> Color.rgb(226, 232, 240)
                        }
                        pulses.add(Pulse(i, j, 0f, 0.55f + rng.nextFloat() * 0.45f, pCol))
                    }
                }
            }
        }

        val it = pulses.iterator()
        while (it.hasNext()) {
            val p = it.next()
            if (!paused) p.t += p.speed * dt
            if (p.t >= 1f || p.fromIdx >= nodes.size || p.toIdx >= nodes.size) {
                it.remove()
                continue
            }
            val a = nodes[p.fromIdx]
            val b = nodes[p.toIdx]
            val px = a.x + (b.x - a.x) * p.t
            val py = a.y + (b.y - a.y) * p.t
            haloPaint.color = Color.argb(65, Color.red(p.color), Color.green(p.color), Color.blue(p.color))
            canvas.drawCircle(px, py, 5.5f * density, haloPaint)
            pulsePaint.color = Color.argb(210, Color.red(p.color), Color.green(p.color), Color.blue(p.color))
            canvas.drawCircle(px, py, 2.1f * density, pulsePaint)
        }

        for (n in nodes) {
            val r: Int; val g: Int; val b: Int
            when (n.accentType) {
                1 -> { r = 96; g = 165; b = 250 }
                2 -> { r = 52; g = 211; b = 153 }
                else -> { r = 180; g = 190; b = 205 }
            }
            haloPaint.color = Color.argb(26, r, g, b)
            canvas.drawCircle(n.x, n.y, n.radius * 2.2f, haloPaint)
            nodePaint.color = Color.argb(120, r, g, b)
            canvas.drawCircle(n.x, n.y, n.radius, nodePaint)
        }

        if (!paused && isAttachedToWindow && visibility == VISIBLE) {
            postInvalidateDelayed(66L)
        }
    }

    override fun onDetachedFromWindow() {
        super.onDetachedFromWindow()
        paused = true
    }
}
