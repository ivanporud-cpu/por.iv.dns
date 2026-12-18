package ru.muratoptimizer.smartdns

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.RuntimeShader
import android.os.Build
import android.os.SystemClock
import android.util.AttributeSet
import android.view.View
import androidx.annotation.RequiresApi
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Гибридный рендерер водных катафотов с эффектом магнита кинескопа,
 * живой градиентной рамкой и реакцией на прикосновение.
 *
 * Оптимизации производительности (Пакет 4):
 * - Честная пауза от хоста (`hostAllowsAnimation`): изменение `mode` больше не перезапускает
 *   анимацию, пока вкладка скрыта или приложение свёрнуто.
 * - Поддержка `onWindowVisibilityChanged` и проверка реальной видимости на экране
 *   (`getGlobalVisibleRect`): плитки за пределами экрана или на соседних вкладках не рендерятся.
 * - Адаптивный лимит FPS:
 *   - GPU AGSL (Android 13+): 60 FPS во время касания/переключения кнопки, 30 FPS в покое
 *     для плиток (убирает перегрузку GPU 120 Гц на 11 View одновременно).
 *   - CPU Canvas (Android 7–12): ~24 FPS для кнопки и ~18 FPS для плиток, оптимизированный
 *     шаг сетки (~2x меньше вызовов drawCircle/drawLine на Main Thread).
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
    private val visibleRect = Rect()
    private val ripples = ArrayList<Ripple>(4)

    // Изолированный GPU-рендерер для Android 13+ (безопасен на API 24-32)
    private var agslRenderer: AgslRenderer? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        try {
            AgslRenderer()
        } catch (_: Throwable) {
            null
        }
    } else {
        null
    }

    val isGpuShaderActive: Boolean
        get() = agslRenderer != null && isHardwareAccelerated

    var mode: Mode = Mode.IDLE
        set(value) {
            if (field != value) {
                field = value
                if (value == Mode.POWER_ON) targetPowerBlend = 1f
                else if (value == Mode.POWER_OFF) targetPowerBlend = 0f
                updateAnimState()
                invalidate()
            }
        }

    var cornerRadiusDp: Float = 13f
    var phaseOffset: Float = 0f
    var isPowerButton: Boolean = false

    private var powerBlend: Float = 0f
    private var targetPowerBlend: Float = 0f
    private var hostAllowsAnimation: Boolean = true
    private var windowVisible: Boolean = true
    private var animActive: Boolean = false
    private val startMs = SystemClock.uptimeMillis()

    private var borderPtsX = FloatArray(0)
    private var borderPtsY = FloatArray(0)

    private val frameTick = Runnable {
        if (animActive && isAttachedToWindow && visibility == VISIBLE && windowVisible && mode != Mode.IDLE) {
            invalidate()
        }
    }

    fun triggerRipple(x: Float, y: Float, strength: Float = 1.15f) {
        if (visibility != VISIBLE || !hostAllowsAnimation) return
        if (ripples.size >= 4) ripples.removeAt(0)
        ripples.add(Ripple(x, y, SystemClock.uptimeMillis(), strength))
        invalidate()
    }

    fun setAnimating(active: Boolean) {
        hostAllowsAnimation = active
        updateAnimState()
    }

    private fun shouldRunAnimation(): Boolean {
        return hostAllowsAnimation &&
            windowVisible &&
            isAttachedToWindow &&
            visibility == VISIBLE &&
            mode != Mode.IDLE
    }

    private fun updateAnimState() {
        val next = shouldRunAnimation()
        animActive = next
        removeCallbacks(frameTick)
        if (next) {
            scheduleNextFrame(offscreen = false)
        }
    }

    private fun scheduleNextFrame(offscreen: Boolean) {
        removeCallbacks(frameTick)
        if (!animActive) return
        if (offscreen) {
            postOnAnimationDelayed(frameTick, OFFSCREEN_POLL_MS)
            return
        }
        val needsHighFps = ripples.isNotEmpty() || (isPowerButton && abs(targetPowerBlend - powerBlend) > 0.02f)
        if (isGpuShaderActive) {
            if (needsHighFps) {
                postInvalidateOnAnimation()
            } else {
                val interval = if (isPowerButton) GPU_POWER_INTERVAL_MS else GPU_TILE_INTERVAL_MS
                postOnAnimationDelayed(frameTick, interval)
            }
        } else {
            val interval = if (isPowerButton) CPU_POWER_INTERVAL_MS else CPU_TILE_INTERVAL_MS
            postOnAnimationDelayed(frameTick, interval)
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        windowVisible = (windowVisibility == VISIBLE)
        updateAnimState()
    }

    override fun onDetachedFromWindow() {
        animActive = false
        removeCallbacks(frameTick)
        super.onDetachedFromWindow()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        windowVisible = (visibility == VISIBLE)
        updateAnimState()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        updateAnimState()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        boundsRect.set(0f, 0f, w.toFloat(), h.toFloat())
        val rPx = cornerRadiusDp * density
        clipPath.reset()
        clipPath.addRoundRect(boundsRect, rPx, rPx, Path.Direction.CW)
        if (agslRenderer == null) {
            rebuildBorderPoints(w.toFloat(), h.toFloat(), rPx, max(1f, 1.0f * density))
        }
    }

    private fun rebuildBorderPoints(w: Float, h: Float, rPx: Float, bw: Float) {
        if (w <= 4f || h <= 4f) return
        val inset = bw * 0.5f
        val rw = w - bw
        val rh = h - bw
        val rr = min(max(2f, rPx - inset), min(rw / 2f, rh / 2f))
        val xs = ArrayList<Float>(36)
        val ys = ArrayList<Float>(36)
        val straightStep = max(24f, 24f * density)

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
            val segs = 3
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

        // Если View полностью скрыта за пределами видимого окна (соседняя вкладка или скролл) — не тратим CPU/GPU
        val visibleOnScreen = isShown && getGlobalVisibleRect(visibleRect) && visibleRect.width() > 0 && visibleRect.height() > 0
        if (!visibleOnScreen) {
            if (animActive && mode != Mode.IDLE) {
                scheduleNextFrame(offscreen = true)
            }
            return
        }

        val nowMs = SystemClock.uptimeMillis()
        val sec = (nowMs - startMs) * 0.001f
        val t = sec * SPEED + phaseOffset

        if (isPowerButton) {
            val blendRate = if (isGpuShaderActive) 0.16f else 0.24f
            powerBlend += (targetPowerBlend - powerBlend) * blendRate
            if (abs(targetPowerBlend - powerBlend) < 0.005f) {
                powerBlend = targetPowerBlend
            }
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

        var ri = ripples.size - 1
        while (ri >= 0) {
            if ((nowMs - ripples[ri].t0Ms) > 2100L) {
                ripples.removeAt(ri)
            }
            ri--
        }

        // 1) Аппаратный GPU-путь (Android 13+ AGSL RuntimeShader)
        val gpu = agslRenderer
        if (gpu != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && canvas.isHardwareAccelerated) {
            try {
                gpu.draw(
                    canvas = canvas,
                    bounds = boundsRect,
                    w = w,
                    h = h,
                    density = density,
                    t = t,
                    nowMs = nowMs,
                    mode = mode,
                    isPower = isPowerButton,
                    powerBlend = powerBlend,
                    intensityMul = intensityMul,
                    cornerRadiusPx = cornerRadiusDp * density,
                    ripples = ripples
                )
                if (animActive && mode != Mode.IDLE) {
                    scheduleNextFrame(offscreen = false)
                }
                return
            } catch (_: Throwable) {
                agslRenderer = null
                rebuildBorderPoints(w, h, cornerRadiusDp * density, max(1f, 1.0f * density))
            }
        }

        // 2) Оптимизированный CPU-путь (Android 7-12 или программный Canvas)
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
            scheduleNextFrame(offscreen = false)
        }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private class AgslRenderer {
        private val shader = RuntimeShader(AGSL_SOURCE)
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            this.shader = this@AgslRenderer.shader
        }

        fun draw(
            canvas: Canvas,
            bounds: RectF,
            w: Float,
            h: Float,
            density: Float,
            t: Float,
            nowMs: Long,
            mode: Mode,
            isPower: Boolean,
            powerBlend: Float,
            intensityMul: Float,
            cornerRadiusPx: Float,
            ripples: List<Ripple>
        ) {
            val darkR: Float; val darkG: Float; val darkB: Float
            val baseR: Float; val baseG: Float; val baseB: Float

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

            val stepPx = max(5.2f, (if (isPower) 2.8f else 2.6f) * density)
            val borderPx = max(1.2f, 1.0f * density)

            shader.setFloatUniform("uRes", w, h)
            shader.setFloatUniform("uTime", t)
            shader.setFloatUniform("uDark", darkR / 255f, darkG / 255f, darkB / 255f)
            shader.setFloatUniform("uBase", baseR / 255f, baseG / 255f, baseB / 255f)
            shader.setFloatUniform("uIntensity", intensityMul)
            shader.setFloatUniform("uStep", stepPx)
            shader.setFloatUniform("uCornerRadius", cornerRadiusPx)
            shader.setFloatUniform("uBorderWidth", borderPx)
            shader.setFloatUniform("uDensity", density)

            fun bindRipple(uName: String, idx: Int) {
                if (idx < ripples.size) {
                    val rp = ripples[idx]
                    val age = (nowMs - rp.t0Ms) * 0.001f
                    shader.setFloatUniform(uName, rp.x, rp.y, age, rp.strength)
                } else {
                    shader.setFloatUniform(uName, 0f, 0f, -1f, 0f)
                }
            }
            bindRipple("uR0", 0)
            bindRipple("uR1", 1)
            bindRipple("uR2", 2)
            bindRipple("uR3", 3)

            canvas.drawRoundRect(bounds, cornerRadiusPx, cornerRadiusPx, paint)
        }

        companion object {
            private const val AGSL_SOURCE = """
                uniform float2 uRes;
                uniform float uTime;
                uniform float3 uDark;
                uniform float3 uBase;
                uniform float uIntensity;
                uniform float uStep;
                uniform float uCornerRadius;
                uniform float uBorderWidth;
                uniform float uDensity;
                uniform float4 uR0;
                uniform float4 uR1;
                uniform float4 uR2;
                uniform float4 uR3;

                float waterWave(float2 p) {
                    float nx = p.x / max(uRes.x, 120.0);
                    float ny = p.y / max(uRes.y, 60.0);
                    float a = sin(nx * 3.4 - uTime * 1.25 + sin(ny * 2.6 + uTime * 0.75) * 0.85);
                    float b = sin((nx * 2.1 + ny * 3.2) + uTime * 0.95 + cos(nx * 2.5 - uTime * 0.6) * 0.6);
                    float c = cos((nx * 4.6 - ny * 2.4) - uTime * 1.1);
                    float v = clamp((a * 0.46 + b * 0.34 + c * 0.20) * 0.5 + 0.5, 0.0, 1.0);
                    return pow(v, 1.45);
                }

                float singleRipple(float2 p, float4 rp) {
                    if (rp.z < 0.0 || rp.z > 2.0) return 0.0;
                    float dist = length(p - rp.xy);
                    float speedPx = 190.0 * uDensity;
                    float sigma = 24.0 * uDensity;
                    float band = dist - rp.z * speedPx;
                    float env = exp(-(band * band) / (2.0 * sigma * sigma)) * exp(-rp.z * 1.35);
                    float freq = 0.16 / max(1.0, uDensity * 0.7);
                    return env * cos(band * freq) * rp.w * 0.85;
                }

                float totalRipple(float2 p) {
                    return singleRipple(p, uR0) + singleRipple(p, uR1) + singleRipple(p, uR2) + singleRipple(p, uR3);
                }

                float3 crtRainbow(float phase) {
                    return float3(
                        sin(phase) * 0.5 + 0.5,
                        sin(phase + 2.0944) * 0.5 + 0.5,
                        sin(phase + 4.1888) * 0.5 + 0.5
                    );
                }

                float3 evalColor(float2 p, float energy, float colIdx, float rowIdx, float useTriad) {
                    float whiteMix = pow(energy, 1.8);
                    float3 c = mix(mix(uDark, uBase, energy), float3(1.0), whiteMix);

                    float distFromCrest = pow(1.0 - energy, 1.05);
                    float visGate = min(1.0, energy * 2.8 + 0.28);
                    float mag = distFromCrest * visGate;

                    float nx = p.x / max(uRes.x, 120.0);
                    float ny = p.y / max(uRes.y, 60.0);
                    float magPhase = nx * 6.8 - ny * 4.9 + uTime * 0.85 + (1.0 - energy) * 4.2;
                    c = mix(c, crtRainbow(magPhase), mag * 0.78);

                    if (useTriad > 0.5) {
                        float triad = mod(mod(colIdx + rowIdx * 2.0, 3.0) + 3.0, 3.0);
                        float boost = mag * 0.45;
                        if (triad < 0.5) {
                            c.r += boost;
                            c.b -= boost * 0.3;
                        } else if (triad < 1.5) {
                            c.g += boost;
                            c.r -= boost * 0.3;
                        } else {
                            c.b += boost;
                            c.g -= boost * 0.3;
                        }
                    }
                    return clamp(c, 0.0, 1.0);
                }

                float sdRoundedBox(float2 p, float2 b, float r) {
                    float2 q = abs(p) - b + float2(r);
                    return min(max(q.x, q.y), 0.0) + length(max(q, 0.0)) - r;
                }

                half4 main(float2 fragCoord) {
                    float bgAlpha = 0.93 * uIntensity;
                    float3 outRgb = uDark;
                    float outAlpha = bgAlpha;

                    float rowH = uStep * 0.88;
                    float baseRow = floor(fragCoord.y / rowH + 0.5);

                    for (int dr = -1; dr <= 1; dr++) {
                        float row = baseRow + float(dr);
                        float yCenter = row * rowH;
                        float xOff = mod(abs(row), 2.0) >= 0.5 ? (uStep * 0.5) : 0.0;
                        float col = floor((fragCoord.x - xOff) / uStep + 0.5);
                        float2 center = float2(col * uStep + xOff, yCenter);

                        float energy = clamp(waterWave(center) + totalRipple(center), 0.0, 1.0) * uIntensity;
                        float radius = uStep * (0.11 + energy * 0.37);
                        float d = length(fragCoord - center);
                        float aa = 0.75;
                        float cov = 1.0 - smoothstep(radius - aa, radius + aa, d);
                        if (cov > 0.001) {
                            float3 dotRgb = evalColor(center, energy, col, row, 1.0);
                            float dotA = (0.28 + energy * 0.72) * uIntensity * cov;
                            outRgb = mix(outRgb, dotRgb, dotA);
                            outAlpha = max(outAlpha, dotA);
                        }
                    }

                    float rClamped = min(uCornerRadius, min(uRes.x, uRes.y) * 0.5);
                    float dEdge = sdRoundedBox(fragCoord - uRes * 0.5, uRes * 0.5, rClamped);
                    float borderMask = (1.0 - smoothstep(-0.5, 0.5, dEdge)) * smoothstep(-uBorderWidth - 0.6, -uBorderWidth + 0.4, dEdge);
                    if (borderMask > 0.001) {
                        float2 samplePt = fragCoord + (uRes * 0.5 - fragCoord) * 0.06;
                        float bEnergy = clamp(waterWave(samplePt) + totalRipple(samplePt), 0.0, 1.0) * uIntensity;
                        float3 bRgb = clamp(evalColor(samplePt, bEnergy, 0.0, 0.0, 0.0) * 1.15 + 0.06, 0.0, 1.0);
                        float bAlpha = min(1.0, (0.58 + bEnergy * 0.42) * max(0.5, uIntensity)) * borderMask;
                        outRgb = mix(outRgb, bRgb, bAlpha);
                        outAlpha = max(outAlpha, bAlpha);
                    }

                    return half4(half3(outRgb * outAlpha), half(outAlpha));
                }
            """
        }
    }

    companion object {
        private const val GPU_POWER_INTERVAL_MS = 25L   // ~40 FPS кнопка питания на GPU
        private const val GPU_TILE_INTERVAL_MS = 33L    // ~30 FPS плитки на GPU (вместо 60-120 Гц)
        private const val CPU_POWER_INTERVAL_MS = 42L   // ~24 FPS кнопка питания на CPU
        private const val CPU_TILE_INTERVAL_MS = 55L    // ~18 FPS плитки на CPU
        private const val OFFSCREEN_POLL_MS = 250L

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

            val stepPx = max(14f, (if (isPower) 7.4f else 8.2f) * density)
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
            val xs = ArrayList<Float>(36)
            val ys = ArrayList<Float>(36)
            val stepL = max(22f, 22f * density)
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
                for (i in 0 until 3) {
                    val a = a0 + (a1 - a0) * (i / 3f)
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
