package ru.muratoptimizer.smartdns

import android.app.Activity
import android.app.UiModeManager
import android.content.Context
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.transition.AutoTransition
import android.transition.TransitionManager
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.view.animation.OvershootInterpolator
import android.widget.ScrollView

/**
 * Утилиты плавных анимаций, скроллинга и детекции Android TV.
 * - На телефонах: блокировка альбомной ориентации, пружинные нажатия, плавное раздвигание блоков и плавный скроллинг.
 * - На Android TV: альбомная ориентация сохраняется, фоновые и пружинные анимации отключены для лёгкой работы на слабом железе.
 */
object UiMotionHelper {

    fun isTv(context: Context): Boolean {
        val pm = context.packageManager
        val uiModeMgr = context.getSystemService(UiModeManager::class.java)
        val isUiTv = uiModeMgr?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
        val hasLeanback = pm.hasSystemFeature(PackageManager.FEATURE_LEANBACK)
        val noTouch = !pm.hasSystemFeature(PackageManager.FEATURE_TOUCHSCREEN)
        return isUiTv || hasLeanback || noTouch
    }

    /** На телефонах жёстко фиксирует портретную ориентацию; на Android TV не трогает ориентацию. */
    fun enforcePortraitOnPhone(activity: Activity) {
        if (!isTv(activity)) {
            try {
                activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
            } catch (_: Exception) {
            }
        }
    }

    /** Плавный пружинный отклик кнопки при нажатии (только на телефонах). */
    fun attachSpringPress(view: View) {
        if (isTv(view.context)) return
        view.setOnTouchListener { v, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    v.animate().cancel()
                    v.animate()
                        .scaleX(0.965f)
                        .scaleY(0.965f)
                        .alpha(0.92f)
                        .setDuration(105L)
                        .setInterpolator(DecelerateInterpolator())
                        .start()
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    v.animate().cancel()
                    v.animate()
                        .scaleX(1f)
                        .scaleY(1f)
                        .alpha(1f)
                        .setDuration(220L)
                        .setInterpolator(OvershootInterpolator(1.5f))
                        .start()
                }
            }
            false
        }
    }

    /** Рекурсивно вешает пружинный отклик на все кликабельные кнопки внутри контейнера (только на телефонах). */
    fun attachSpringPressToButtons(root: View) {
        if (isTv(root.context)) return
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                attachSpringPressToButtons(root.getChildAt(i))
            }
        } else if (root.isClickable) {
            attachSpringPress(root)
        }
    }

    /** Плавное раздвигание / сворачивание / перестройка макета (только на телефонах). */
    fun animateLayoutChange(container: ViewGroup?, durationMs: Long = 230L) {
        if (container == null || isTv(container.context)) return
        try {
            val tr = AutoTransition().apply {
                duration = durationMs
                interpolator = DecelerateInterpolator(1.6f)
            }
            TransitionManager.beginDelayedTransition(container, tr)
        } catch (_: Exception) {
        }
    }

    /** Плавное появление блока или вкладки (только на телефонах). */
    fun animateEntrance(view: View?, offsetDp: Float = 14f, durationMs: Long = 220L) {
        if (view == null || isTv(view.context)) return
        val px = offsetDp * view.resources.displayMetrics.density
        view.animate().cancel()
        view.alpha = 0.25f
        view.translationY = px
        view.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(durationMs)
            .setInterpolator(DecelerateInterpolator(1.8f))
            .start()
    }

    /**
     * Настраивает плавную независимую прокрутку текстовой области (логов / чата) внутри прокручиваемого экрана:
     * родительский ScrollView не перехватывает жест, пока палец ведёт текст.
     */
    fun enableSmoothNestedScroll(scrollView: ScrollView) {
        scrollView.isSmoothScrollingEnabled = true
        scrollView.isVerticalScrollBarEnabled = true
        scrollView.isVerticalFadingEdgeEnabled = true
        scrollView.setFadingEdgeLength((18 * scrollView.resources.displayMetrics.density).toInt())
        scrollView.overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
        scrollView.isNestedScrollingEnabled = true
        scrollView.setOnTouchListener { v, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE -> {
                    v.parent?.requestDisallowInterceptTouchEvent(true)
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    v.parent?.requestDisallowInterceptTouchEvent(false)
                }
            }
            false
        }
    }

    /** Плавно прокручивает ScrollView к самому низу (к свежим строкам лога или сообщениям чата). */
    fun smoothScrollToBottom(scrollView: ScrollView?) {
        val sv = scrollView ?: return
        sv.post {
            val child = if (sv.childCount > 0) sv.getChildAt(0) else null
            if (child != null) {
                val targetY = (child.bottom - sv.height).coerceAtLeast(0)
                if (isTv(sv.context)) {
                    sv.scrollTo(0, targetY)
                } else {
                    sv.smoothScrollTo(0, targetY)
                }
            }
        }
    }
}
