package ru.muratoptimizer.smartdns

import android.content.Context
import android.util.AttributeSet
import android.view.MotionEvent
import android.view.ViewConfiguration
import android.widget.ScrollView
import kotlin.math.abs

class SwipeTabScrollView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : ScrollView(context, attrs, defStyleAttr) {

    var onSwipeLeft: (() -> Unit)? = null
    var onSwipeRight: (() -> Unit)? = null

    private val touchSlop = ViewConfiguration.get(context).scaledTouchSlop
    private val minSwipeDistancePx = (56f * resources.displayMetrics.density)

    private var downX = 0f
    private var downY = 0f
    private var trackingHorizontal = false
    private var decidedVertical = false

    override fun onInterceptTouchEvent(ev: MotionEvent): Boolean {
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = ev.x
                downY = ev.y
                trackingHorizontal = false
                decidedVertical = false
            }
            MotionEvent.ACTION_MOVE -> {
                if (!decidedVertical && !trackingHorizontal) {
                    val dx = ev.x - downX
                    val dy = ev.y - downY
                    if (abs(dx) > touchSlop * 1.2f && abs(dx) > abs(dy) * 1.45f) {
                        trackingHorizontal = true
                        return true
                    } else if (abs(dy) > touchSlop) {
                        decidedVertical = true
                    }
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                trackingHorizontal = false
                decidedVertical = false
            }
        }
        return super.onInterceptTouchEvent(ev)
    }

    override fun onTouchEvent(ev: MotionEvent): Boolean {
        if (trackingHorizontal) {
            when (ev.actionMasked) {
                MotionEvent.ACTION_MOVE -> return true
                MotionEvent.ACTION_UP -> {
                    val dx = ev.x - downX
                    trackingHorizontal = false
                    decidedVertical = false
                    if (abs(dx) >= minSwipeDistancePx) {
                        if (dx < 0f) {
                            onSwipeLeft?.invoke()
                        } else {
                            onSwipeRight?.invoke()
                        }
                    }
                    return true
                }
                MotionEvent.ACTION_CANCEL -> {
                    trackingHorizontal = false
                    decidedVertical = false
                    return true
                }
            }
        }
        return super.onTouchEvent(ev)
    }
}
