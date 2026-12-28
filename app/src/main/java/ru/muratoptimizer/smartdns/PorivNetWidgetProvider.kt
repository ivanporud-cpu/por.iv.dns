package ru.muratoptimizer.smartdns

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.view.View
import android.widget.RemoteViews
import ru.muratoptimizer.smartdns.mirage.MirageVkPrefs
import ru.muratoptimizer.smartdns.vless.VlessStateBus
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/**
 * Живой масштабируемый виджет рабочего стола PorivNet (от 2x1 до 5x4).
 *
 * Оптимизации производительности (Пакет 4):
 * - Весь рендер Bitmap и IPC с AppWidgetManager перенесены на выделенный фоновый HandlerThread
 *   (нулевая нагрузка на главный UI-поток).
 * - Добавлен coalescing-debounce (900 мс для массовых обновлений плиток/статусов и 0 мс для кликов):
 *   вместо 12–200 полных перерисовок виджета подряд выполняется 1 итоговое обновление.
 * - Кэширование отрендеренных катафотных Bitmap по (w, h, mode, cornerRadius, density):
 *   каждый вариант кнопки/плитки рисуется 1 раз и переиспользуется без аллокаций и нагрузки на CPU.
 * - Кнопка БС в виджете теперь фиксирует ручное удержание (setVlessManualOverrideForTransport),
 *   чтобы автопереключение сети не откатывало выбор пользователя обратно.
 */
class PorivNetWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        val appCtx = context.applicationContext
        val idsCopy = appWidgetIds.copyOf()
        workerHandler.post {
            val mgr = AppWidgetManager.getInstance(appCtx) ?: return@post
            for (id in idsCopy) {
                try {
                    updateSingleWidget(appCtx, mgr, id)
                } catch (_: Throwable) {
                }
            }
        }
    }

    override fun onAppWidgetOptionsChanged(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetId: Int,
        newOptions: Bundle
    ) {
        val appCtx = context.applicationContext
        workerHandler.post {
            val mgr = AppWidgetManager.getInstance(appCtx) ?: return@post
            try {
                updateSingleWidget(appCtx, mgr, appWidgetId)
            } catch (_: Throwable) {
            }
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        val appCtx = context.applicationContext
        when (intent.action) {
            ACTION_TOGGLE_VPN -> {
                val mainWantedNow = MirageVkPrefs.isMainPorivNetWanted(appCtx)
                if (mainWantedNow) {
                    MirageVkPrefs.setMainPorivNetWanted(appCtx, false)
                    SmartDnsVpnService.syncIndependentState(appCtx)
                } else {
                    MirageVkPrefs.setMainPorivNetWanted(appCtx, true)
                    val prep = try { VpnService.prepare(appCtx) } catch (_: Exception) { null }
                    if (prep == null) {
                        SmartDnsVpnService.syncIndependentState(appCtx)
                    } else {
                        val open = Intent(appCtx, MainActivity::class.java).apply {
                            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                            putExtra("auto_start_vpn", true)
                        }
                        try { appCtx.startActivity(open) } catch (_: Exception) {}
                    }
                }
                SmartDnsTileService.requestTileRefresh(appCtx)
                PorivNetVkTurnTileService.requestTileRefresh(appCtx)
                requestUpdateAll(appCtx, immediate = true)
            }
            ACTION_TOGGLE_VLESS -> {
                val cur = AppSettings.load(appCtx)
                val nextVless = !cur.vlessEnabled
                val tKey = WifiProfileMonitor.queryCurrentNetwork(appCtx).transportKey()
                if (tKey.isNotEmpty()) {
                    AppSettings.setVlessManualOverrideForTransport(appCtx, tKey)
                }
                AppSettings.save(appCtx, cur.copy(vlessEnabled = nextVless))
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.reloadConfig(appCtx)
                } else if (nextVless) {
                    val prep = try { VpnService.prepare(appCtx) } catch (_: Exception) { null }
                    if (prep == null) {
                        SmartDnsVpnService.startService(appCtx)
                    }
                }
                PorivNetBsTileService.requestTileRefresh(appCtx)
                requestUpdateAll(appCtx, immediate = true)
            }
            ACTION_NEXT_VLESS -> {
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.switchVlessNextReserve(appCtx)
                }
                requestUpdateAll(appCtx, immediate = true)
            }
            ACTION_REFRESH_WIDGET -> {
                requestUpdateAll(appCtx, immediate = true)
            }
        }
    }

    companion object {
        const val ACTION_TOGGLE_VPN = "ru.muratoptimizer.smartdns.WIDGET_TOGGLE_VPN"
        const val ACTION_TOGGLE_VLESS = "ru.muratoptimizer.smartdns.WIDGET_TOGGLE_VLESS"
        const val ACTION_NEXT_VLESS = "ru.muratoptimizer.smartdns.WIDGET_NEXT_VLESS"
        const val ACTION_REFRESH_WIDGET = "ru.muratoptimizer.smartdns.WIDGET_REFRESH"

        private const val DEBOUNCE_UPDATE_MS = 900L
        private const val MAX_BITMAP_CACHE_SIZE = 32

        private val workerThread = HandlerThread("PorivNetWidgetWorker").apply {
            isDaemon = true
            start()
        }
        private val workerHandler = Handler(workerThread.looper)
        private val pendingUpdateRunnable = AtomicReference<Runnable?>(null)
        private val bitmapCache = ConcurrentHashMap<String, Bitmap>()

        // Живой кэш статусов плиток для отображения в виджете (state: 1=OK, -1=FAIL, 2=LOADING, 0=IDLE)
        @Volatile
        var tileStates: Map<String, Pair<Int, String>> = emptyMap()

        private val tileLock = Any()

        fun updateTileStatus(context: Context, key: String, state: Int, sub: String) {
            val newVal = state to sub
            val changed = synchronized(tileLock) {
                val cur = tileStates[key]
                if (cur == newVal) {
                    false
                } else {
                    val next = HashMap(tileStates)
                    next[key] = newVal
                    tileStates = next
                    true
                }
            }
            if (changed) {
                requestUpdateAll(context, immediate = false)
            }
        }

        @JvmOverloads
        fun requestUpdateAll(context: Context, immediate: Boolean = false) {
            val appCtx = context.applicationContext
            val task = Runnable {
                pendingUpdateRunnable.set(null)
                try {
                    val mgr = AppWidgetManager.getInstance(appCtx) ?: return@Runnable
                    val ids = mgr.getAppWidgetIds(ComponentName(appCtx, PorivNetWidgetProvider::class.java))
                    if (ids.isEmpty()) return@Runnable
                    for (id in ids) {
                        updateSingleWidget(appCtx, mgr, id)
                    }
                } catch (_: Throwable) {
                }
            }
            val prev = pendingUpdateRunnable.getAndSet(task)
            if (prev != null) {
                workerHandler.removeCallbacks(prev)
            }
            if (immediate) {
                workerHandler.post(task)
            } else {
                workerHandler.postDelayed(task, DEBOUNCE_UPDATE_MS)
            }
        }

        private fun getCachedCatafoteBitmap(
            widthPx: Int,
            heightPx: Int,
            density: Float,
            mode: CatafoteWaveView.Mode,
            cornerRadiusDp: Float,
            phaseSec: Float
        ): Bitmap {
            val dBucket = (density.coerceAtMost(2f) * 10f).toInt()
            val pBucket = (phaseSec * 10f).toInt()
            val cacheKey = "${widthPx}x${heightPx}_${dBucket}_${mode.name}_${cornerRadiusDp.toInt()}_$pBucket"
            bitmapCache[cacheKey]?.let { bmp ->
                if (!bmp.isRecycled) return bmp
            }
            if (bitmapCache.size >= MAX_BITMAP_CACHE_SIZE) {
                bitmapCache.clear()
            }
            val created = CatafoteWaveView.renderToBitmap(
                widthPx = widthPx,
                heightPx = heightPx,
                density = density.coerceAtMost(2f),
                mode = mode,
                cornerRadiusDp = cornerRadiusDp,
                phaseSec = phaseSec
            )
            bitmapCache[cacheKey] = created
            return created
        }

        private fun actionPendingIntent(context: Context, action: String, reqCode: Int): PendingIntent {
            val i = Intent(context, PorivNetWidgetProvider::class.java).apply { this.action = action }
            return PendingIntent.getBroadcast(
                context,
                reqCode,
                i,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        private fun openAppPendingIntent(context: Context): PendingIntent {
            val i = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            }
            return PendingIntent.getActivity(
                context,
                900,
                i,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        fun updateSingleWidget(context: Context, mgr: AppWidgetManager, widgetId: Int) {
            val opts = mgr.getAppWidgetOptions(widgetId)
            val minH = opts.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, 110)

            val views = RemoteViews(context.packageName, R.layout.widget_porivnet)
            val density = context.resources.displayMetrics.density

            val settings = AppSettings.load(context)
            val vpnSnap = VpnStateBus.snapshot()
            val vlessSnap = VlessStateBus.snapshot
            val running = vpnSnap.running

            // 1. Большая кнопка PORIVNET (кэшированный катафотный Bitmap)
            val pwrMode = if (running) CatafoteWaveView.Mode.POWER_ON else CatafoteWaveView.Mode.POWER_OFF
            val pwrBmp = getCachedCatafoteBitmap(360, 108, density, pwrMode, 16f, 1.2f)
            views.setImageViewBitmap(R.id.wPowerBg, pwrBmp)
            views.setTextViewText(R.id.wPowerTitle, if (settings.vlessEnabled) "PORIVNET · БС" else "PORIVNET")

            val pingTxt = if (settings.vlessEnabled && vlessSnap.lastPingMs in 1..8999) {
                "${vlessSnap.lastPingMs} мс"
            } else if (vpnSnap.avgDnsMs > 0) {
                "${vpnSnap.avgDnsMs} мс"
            } else {
                "—"
            }
            val subLine = if (running) {
                val nodeTag = if (settings.vlessEnabled && vlessSnap.exitCountry.isNotBlank()) " [${vlessSnap.exitCountry}]" else ""
                "● Активен$nodeTag · $pingTxt"
            } else {
                "Выключен · ${settings.activeEngineSummary()}"
            }
            views.setTextViewText(R.id.wPowerSub, subLine)

            // 2. Основные кнопки управления (показываем при высоте >= 95dp)
            val showControls = minH >= 95
            views.setViewVisibility(R.id.wControlsRow, if (showControls) View.VISIBLE else View.GONE)
            if (showControls) {
                val vlessMode = if (settings.vlessEnabled) CatafoteWaveView.Mode.OK else CatafoteWaveView.Mode.IDLE
                val vlessBmp = getCachedCatafoteBitmap(210, 64, density, vlessMode, 11f, 0.7f)
                views.setImageViewBitmap(R.id.wBtnVlessBg, vlessBmp)
                views.setTextViewText(R.id.wBtnVlessText, if (settings.vlessEnabled) "🛡 БС: ВКЛ" else "🛡 БС: ВЫКЛ")

                val nextBmp = getCachedCatafoteBitmap(130, 64, density, CatafoteWaveView.Mode.AMBER, 11f, 1.4f)
                views.setImageViewBitmap(R.id.wBtnNextBg, nextBmp)

                val refBmp = getCachedCatafoteBitmap(72, 64, density, CatafoteWaveView.Mode.LOADING, 11f, 2.1f)
                views.setImageViewBitmap(R.id.wBtnRefreshBg, refBmp)
            }

            // 3. Живые плитки сервисов
            val showRow1 = minH >= 165
            val showRow2 = minH >= 225
            val showRow3 = minH >= 285
            views.setViewVisibility(R.id.wTilesRow1, if (showRow1) View.VISIBLE else View.GONE)
            views.setViewVisibility(R.id.wTilesRow2, if (showRow2) View.VISIBLE else View.GONE)
            views.setViewVisibility(R.id.wTilesRow3, if (showRow3) View.VISIBLE else View.GONE)

            val snapTiles = tileStates
            val tileBindings = listOf(
                Triple("youtube", R.id.wTileYtBg, R.id.wTileYtSub),
                Triple("telegram", R.id.wTileTgBg, R.id.wTileTgSub),
                Triple("gemini", R.id.wTileGemBg, R.id.wTileGemSub),
                Triple("chatgpt", R.id.wTileGptBg, R.id.wTileGptSub),
                Triple("claude", R.id.wTileClaudeBg, R.id.wTileClaudeSub),
                Triple("grok", R.id.wTileGrokBg, R.id.wTileGrokSub)
            )
            tileBindings.forEachIndexed { idx, (key, bgId, subId) ->
                val need = (idx < 2 && showRow1) || (idx in 2..3 && showRow2) || (idx >= 4 && showRow3)
                if (need) {
                    val info = snapTiles[key]
                    val st = info?.first ?: if (running) 1 else 0
                    val sub = info?.second ?: if (running) "активен" else "выкл"
                    val tMode = when (st) {
                        1 -> CatafoteWaveView.Mode.OK
                        -1 -> CatafoteWaveView.Mode.FAIL
                        2 -> CatafoteWaveView.Mode.LOADING
                        else -> CatafoteWaveView.Mode.IDLE
                    }
                    // Используем 1 общий фазовый вариант на режим для компактности кэша Bitmap
                    val bmp = getCachedCatafoteBitmap(170, 68, density, tMode, 11f, 0.9f)
                    views.setImageViewBitmap(bgId, bmp)
                    views.setTextViewText(subId, sub)
                }
            }

            views.setOnClickPendingIntent(R.id.wPowerBox, actionPendingIntent(context, ACTION_TOGGLE_VPN, 901))
            views.setOnClickPendingIntent(R.id.wBtnVlessBox, actionPendingIntent(context, ACTION_TOGGLE_VLESS, 902))
            views.setOnClickPendingIntent(R.id.wBtnNextBox, actionPendingIntent(context, ACTION_NEXT_VLESS, 903))
            views.setOnClickPendingIntent(R.id.wBtnRefreshBox, actionPendingIntent(context, ACTION_REFRESH_WIDGET, 904))
            views.setOnClickPendingIntent(R.id.wRoot, openAppPendingIntent(context))

            mgr.updateAppWidget(widgetId, views)
        }
    }
}
