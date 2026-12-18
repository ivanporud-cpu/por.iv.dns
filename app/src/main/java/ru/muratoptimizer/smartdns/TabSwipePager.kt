package ru.muratoptimizer.smartdns

import android.content.Context
import android.util.AttributeSet
import android.view.MotionEvent
import android.view.VelocityTracker
import android.view.ViewConfiguration
import android.view.ViewGroup
import android.view.animation.Interpolator
import android.widget.OverScroller
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Полноценный горизонтальный пейджер вкладок (как ViewPager2):
 * - Все вкладки лежат бок о бок и двигаются синхронно за пальцем 1:1 — при свайпе
 *   одновременно видно уходящий и выезжающий экраны.
 * - Поддерживает инерцию (VelocityTracker), плавную доводку (OverScroller) и мягкий упор на краях.
 * - Изолирует фокус D-pad на Android TV только в пределах активной вкладки.
 */
class TabSwipePager @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : ViewGroup(context, attrs, defStyleAttr) {

    companion object {
        const val SCROLL_STATE_IDLE = 0
        const val SCROLL_STATE_DRAGGING = 1
        const val SCROLL_STATE_SETTLING = 2
    }

    var onPageSelected: ((Int) -> Unit)? = null
    var onPageChanged: ((Int) -> Unit)? = null
    var onScrollStateChanged: ((Int) -> Unit)? = null

    private var currentPage: Int = 0
    private var scrollState: Int = SCROLL_STATE_IDLE
    private var lastMeasuredWidth: Int = -1
    private var lastMeasuredHeight: Int = -1
    private var lastLayoutWidth: Int = -1
    private var lastLayoutHeight: Int = -1
    private var lastFocusPage: Int = -1
    private var lastFocusChildCount: Int = -1
    private val touchSlop: Int
    private val minFlingVelocity: Int
    private val maxFlingVelocity: Int

    private val quinticInterpolator = Interpolator { t ->
        val f = t - 1f
        f * f * f * f * f + 1f
    }
    private val scroller = OverScroller(context, quinticInterpolator)
    private var velocityTracker: VelocityTracker? = null

    private var downX = 0f
    private var downY = 0f
    private var lastTouchX = 0f
    private var isDragging = false
    private var decidedVertical = false
    private var activePointerId = MotionEvent.INVALID_POINTER_ID

    init {
        val vc = ViewConfiguration.get(context)
        touchSlop = vc.scaledTouchSlop
        minFlingVelocity = vc.scaledMinimumFlingVelocity * 2
        maxFlingVelocity = vc.scaledMaximumFlingVelocity
    }

    fun getCurrentPage(): Int = currentPage

    private fun setScrollState(newState: Int) {
        if (scrollState != newState) {
            scrollState = newState
            onScrollStateChanged?.invoke(newState)
        }
    }

    fun setCurrentPage(index: Int, smooth: Boolean = true, notify: Boolean = true) {
        if (childCount == 0) return
        val clamped = index.coerceIn(0, childCount - 1)
        val changed = clamped != currentPage
        currentPage = clamped
        if (changed || lastFocusPage != clamped || lastFocusChildCount != childCount) {
            updateFocusabilityForCurrentPage()
        }

        val targetX = clamped * width
        if (width > 0) {
            if (!scroller.isFinished) {
                scroller.abortAnimation()
            }
            val dx = targetX - scrollX
            if (smooth && dx != 0) {
                val pagesDelta = (abs(dx).toFloat() / width.toFloat()).coerceIn(0.3f, 2.5f)
                val duration = (220f + pagesDelta * 90f).roundToInt().coerceIn(220, 420)
                scroller.startScroll(scrollX, 0, dx, 0, duration)
                setScrollState(SCROLL_STATE_SETTLING)
                postInvalidateOnAnimation()
            } else {
                if (scrollX != targetX) {
                    scrollTo(targetX, 0)
                }
                setScrollState(SCROLL_STATE_IDLE)
            }
        } else {
            setScrollState(SCROLL_STATE_IDLE)
        }
        if (changed) {
            onPageChanged?.invoke(clamped)
        }
        if (notify && changed) {
            onPageSelected?.invoke(clamped)
        }
    }

    private fun updateFocusabilityForCurrentPage() {
        if (lastFocusPage == currentPage && lastFocusChildCount == childCount) return
        for (i in 0 until childCount) {
            val child = getChildAt(i)
            if (child is ViewGroup) {
                child.descendantFocusability = if (i == currentPage) {
                    FOCUS_AFTER_DESCENDANTS
                } else {
                    FOCUS_BLOCK_DESCENDANTS
                }
            }
        }
        lastFocusPage = currentPage
        lastFocusChildCount = childCount
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val w = MeasureSpec.getSize(widthMeasureSpec)
        val h = MeasureSpec.getSize(heightMeasureSpec)
        setMeasuredDimension(w, h)

        val sizeChanged = (w != lastMeasuredWidth || h != lastMeasuredHeight)
        val childWSpec = MeasureSpec.makeMeasureSpec(w, MeasureSpec.EXACTLY)
        val childHSpec = MeasureSpec.makeMeasureSpec(h, MeasureSpec.EXACTLY)
        for (i in 0 until childCount) {
            val child = getChildAt(i)
            if (sizeChanged || child.isLayoutRequested || child.measuredWidth != w || child.measuredHeight != h) {
                child.measure(childWSpec, childHSpec)
            }
        }
        lastMeasuredWidth = w
        lastMeasuredHeight = h
    }

    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        val w = r - l
        val h = b - t
        val sizeChanged = changed || w != lastLayoutWidth || h != lastLayoutHeight
        for (i in 0 until childCount) {
            val child = getChildAt(i)
            val left = i * w
            if (sizeChanged || child.isLayoutRequested || child.left != left || child.right != left + w || child.top != 0 || child.bottom != h) {
                child.layout(left, 0, left + w, h)
            }
        }
        updateFocusabilityForCurrentPage()
        if (w > 0 && !isDragging && scroller.isFinished) {
            val expectedX = currentPage * w
            if (sizeChanged || scrollX != expectedX) {
                if (scrollX != expectedX) {
                    scrollTo(expectedX, 0)
                }
            }
        }
        lastLayoutWidth = w
        lastLayoutHeight = h
    }

    override fun onInterceptTouchEvent(ev: MotionEvent): Boolean {
        if (childCount <= 1 || width <= 0) return false
        val action = ev.actionMasked

        if (action == MotionEvent.ACTION_CANCEL || action == MotionEvent.ACTION_UP) {
            resetTouch()
            return false
        }

        if (action != MotionEvent.ACTION_DOWN && isDragging) {
            return true
        }

        when (action) {
            MotionEvent.ACTION_DOWN -> {
                activePointerId = ev.getPointerId(0)
                downX = ev.x
                downY = ev.y
                lastTouchX = downX
                decidedVertical = false
                isDragging = !scroller.isFinished
                if (isDragging) {
                    scroller.abortAnimation()
                    setScrollState(SCROLL_STATE_DRAGGING)
                }
                initVelocityTrackerIfNeeded()
                velocityTracker?.addMovement(ev)
            }
            MotionEvent.ACTION_MOVE -> {
                if (decidedVertical) return false
                val pIdx = ev.findPointerIndex(activePointerId)
                if (pIdx < 0) return false
                val x = ev.getX(pIdx)
                val y = ev.getY(pIdx)
                val dx = x - downX
                val dy = y - downY

                if (abs(dx) > touchSlop && abs(dx) > abs(dy) * 1.2f) {
                    isDragging = true
                    setScrollState(SCROLL_STATE_DRAGGING)
                    lastTouchX = x
                    parent?.requestDisallowInterceptTouchEvent(true)
                    initVelocityTrackerIfNeeded()
                    velocityTracker?.addMovement(ev)
                    return true
                } else if (abs(dy) > touchSlop && abs(dy) > abs(dx)) {
                    decidedVertical = true
                    return false
                }
            }
            MotionEvent.ACTION_POINTER_UP -> {
                onSecondaryPointerUp(ev)
            }
        }
        return isDragging
    }

    override fun onTouchEvent(ev: MotionEvent): Boolean {
        if (childCount <= 1 || width <= 0) return false
        initVelocityTrackerIfNeeded()
        velocityTracker?.addMovement(ev)

        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                if (!scroller.isFinished) {
                    scroller.abortAnimation()
                }
                activePointerId = ev.getPointerId(0)
                downX = ev.x
                downY = ev.y
                lastTouchX = downX
            }
            MotionEvent.ACTION_MOVE -> {
                val pIdx = ev.findPointerIndex(activePointerId)
                if (pIdx < 0) return false
                val x = ev.getX(pIdx)
                val deltaX = lastTouchX - x
                lastTouchX = x

                if (!isDragging && abs(x - downX) > touchSlop) {
                    isDragging = true
                    setScrollState(SCROLL_STATE_DRAGGING)
                    parent?.requestDisallowInterceptTouchEvent(true)
                }

                if (isDragging) {
                    val maxScroll = (childCount - 1) * width
                    val cur = scrollX
                    val dampedDelta = if ((cur <= 0 && deltaX < 0f) || (cur >= maxScroll && deltaX > 0f)) {
                        // Мягкое сопротивление на самом первом и последнем экране
                        deltaX * 0.25f
                    } else {
                        deltaX
                    }
                    val overscrollLimit = (width * 0.14f).roundToInt()
                    val nextX = (cur + dampedDelta.roundToInt()).coerceIn(-overscrollLimit, maxScroll + overscrollLimit)
                    scrollTo(nextX, 0)
                }
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                val idx = ev.actionIndex
                lastTouchX = ev.getX(idx)
                activePointerId = ev.getPointerId(idx)
            }
            MotionEvent.ACTION_POINTER_UP -> {
                onSecondaryPointerUp(ev)
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                if (isDragging) {
                    velocityTracker?.computeCurrentVelocity(1000, maxFlingVelocity.toFloat())
                    val vx = velocityTracker?.getXVelocity(activePointerId) ?: 0f
                    val targetPage = determineTargetPage(vx)
                    resetTouch()
                    setCurrentPage(targetPage, smooth = true, notify = true)
                } else {
                    resetTouch()
                    setScrollState(SCROLL_STATE_IDLE)
                }
            }
        }
        return true
    }

    private fun determineTargetPage(velocityX: Float): Int {
        val pageWidth = maxOf(1, width)
        val rawScroll = scrollX.coerceIn(0, (childCount - 1) * pageWidth)
        val offsetFromCurrent = rawScroll - currentPage * pageWidth

        return when {
            velocityX < -minFlingVelocity && currentPage < childCount - 1 -> currentPage + 1
            velocityX > minFlingVelocity && currentPage > 0 -> currentPage - 1
            offsetFromCurrent > pageWidth * 0.24f && currentPage < childCount - 1 -> currentPage + 1
            offsetFromCurrent < -pageWidth * 0.24f && currentPage > 0 -> currentPage - 1
            else -> ((rawScroll.toFloat() / pageWidth.toFloat()).roundToInt()).coerceIn(0, childCount - 1)
        }
    }

    override fun computeScroll() {
        if (scroller.computeScrollOffset()) {
            scrollTo(scroller.currX, 0)
            postInvalidateOnAnimation()
        } else if (!isDragging && scrollState == SCROLL_STATE_SETTLING) {
            setScrollState(SCROLL_STATE_IDLE)
        }
    }

    private fun onSecondaryPointerUp(ev: MotionEvent) {
        val pointerIndex = ev.actionIndex
        val pointerId = ev.getPointerId(pointerIndex)
        if (pointerId == activePointerId) {
            val newIndex = if (pointerIndex == 0) 1 else 0
            lastTouchX = ev.getX(newIndex)
            activePointerId = ev.getPointerId(newIndex)
            velocityTracker?.clear()
        }
    }

    private fun initVelocityTrackerIfNeeded() {
        if (velocityTracker == null) {
            velocityTracker = VelocityTracker.obtain()
        }
    }

    private fun resetTouch() {
        isDragging = false
        decidedVertical = false
        activePointerId = MotionEvent.INVALID_POINTER_ID
        velocityTracker?.recycle()
        velocityTracker = null
    }
}
