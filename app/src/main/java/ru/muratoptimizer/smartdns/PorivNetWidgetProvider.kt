package ru.muratoptimizer.smartdns

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.RemoteViews
import ru.muratoptimizer.smartdns.vless.VlessStateBus

/**
 * Живой масштабируемый виджет рабочего стола PorivNet (от 2x1 до 5x4):
 * - Большая кнопка PORIVNET (ВКЛ/ВЫКЛ) с катафотным фоном и живой рамкой
 * - Основные кнопки управления БС/VLESS, ⏭ Резерв и ⟳ Обновить
 * - Живые плитки сервисов (YouTube, Telegram, Gemini, ChatGPT, Claude, Grok) без ✓/✖
 */
class PorivNetWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        for (id in appWidgetIds) {
            updateSingleWidget(context, appWidgetManager, id)
        }
    }

    override fun onAppWidgetOptionsChanged(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetId: Int,
        newOptions: Bundle
    ) {
        updateSingleWidget(context, appWidgetManager, appWidgetId)
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        when (intent.action) {
            ACTION_TOGGLE_VPN -> {
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.stopService(context)
                } else {
                    val prep = VpnService.prepare(context)
                    if (prep == null) {
                        SmartDnsVpnService.startService(context)
                    } else {
                        val open = Intent(context, MainActivity::class.java).apply {
                            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                        }
                        context.startActivity(open)
                    }
                }
                requestUpdateAll(context)
            }
            ACTION_TOGGLE_VLESS -> {
                val cur = AppSettings.load(context)
                val next = cur.copy(vlessEnabled = !cur.vlessEnabled)
                AppSettings.save(context, next)
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.reloadConfig(context)
                }
                requestUpdateAll(context)
            }
            ACTION_NEXT_VLESS -> {
                if (VpnStateBus.isRunning()) {
                    SmartDnsVpnService.switchVlessNextReserve(context)
                }
                requestUpdateAll(context)
            }
            ACTION_REFRESH_WIDGET -> {
                requestUpdateAll(context)
            }
        }
    }

    companion object {
        const val ACTION_TOGGLE_VPN = "ru.muratoptimizer.smartdns.WIDGET_TOGGLE_VPN"
        const val ACTION_TOGGLE_VLESS = "ru.muratoptimizer.smartdns.WIDGET_TOGGLE_VLESS"
        const val ACTION_NEXT_VLESS = "ru.muratoptimizer.smartdns.WIDGET_NEXT_VLESS"
        const val ACTION_REFRESH_WIDGET = "ru.muratoptimizer.smartdns.WIDGET_REFRESH"

        // Живой кэш статусов плиток для отображения в виджете (state: 1=OK, -1=FAIL, 2=LOADING, 0=IDLE)
        @Volatile
        var tileStates: Map<String, Pair<Int, String>> = emptyMap()

        fun updateTileStatus(context: Context, key: String, state: Int, sub: String) {
            val next = HashMap(tileStates)
            next[key] = state to sub
            tileStates = next
            requestUpdateAll(context)
        }

        fun requestUpdateAll(context: Context) {
            try {
                val mgr = AppWidgetManager.getInstance(context) ?: return
                val ids = mgr.getAppWidgetIds(ComponentName(context, PorivNetWidgetProvider::class.java))
                if (ids.isEmpty()) return
                for (id in ids) {
                    updateSingleWidget(context, mgr, id)
                }
            } catch (_: Throwable) {
            }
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
            val minW = opts.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, 250)
            val minH = opts.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, 110)

            val views = RemoteViews(context.packageName, R.layout.widget_porivnet)
            val density = context.resources.displayMetrics.density
            val phaseSec = (System.currentTimeMillis() % 60000L) / 1000f

            val settings = AppSettings.load(context)
            val vpnSnap = VpnStateBus.snapshot()
            val vlessSnap = VlessStateBus.snapshot
            val running = vpnSnap.running

            // 1. Большая кнопка PORIVNET (катафотный Bitmap)
            val pwrMode = if (running) CatafoteWaveView.Mode.POWER_ON else CatafoteWaveView.Mode.POWER_OFF
            val pwrBmp = CatafoteWaveView.renderToBitmap(360, 108, density.coerceAtMost(2f), pwrMode, 16f, phaseSec)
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
                val vlessBmp = CatafoteWaveView.renderToBitmap(210, 64, density.coerceAtMost(2f), vlessMode, 11f, phaseSec + 0.7f)
                views.setImageViewBitmap(R.id.wBtnVlessBg, vlessBmp)
                views.setTextViewText(R.id.wBtnVlessText, if (settings.vlessEnabled) "🛡 БС: ВКЛ" else "🛡 БС: ВЫКЛ")

                val nextBmp = CatafoteWaveView.renderToBitmap(130, 64, density.coerceAtMost(2f), CatafoteWaveView.Mode.AMBER, 11f, phaseSec + 1.4f)
                views.setImageViewBitmap(R.id.wBtnNextBg, nextBmp)

                val refBmp = CatafoteWaveView.renderToBitmap(72, 64, density.coerceAtMost(2f), CatafoteWaveView.Mode.LOADING, 11f, phaseSec + 2.1f)
                views.setImageViewBitmap(R.id.wBtnRefreshBg, refBmp)
            }

            // 3. Живые плитки сервисов (показываем при высоте >= 165dp, и второй ряд при >= 225dp)
            val showRow1 = minH >= 165
            val showRow2 = minH >= 225
            val showRow3 = minH >= 285
            views.setViewVisibility(R.id.wTilesRow1, if (showRow1) View.VISIBLE else View.GONE)
            views.setViewVisibility(R.id.wTilesRow2, if (showRow2) View.VISIBLE else View.GONE)
            views.setViewVisibility(R.id.wTilesRow3, if (showRow3) View.VISIBLE else View.GONE)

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
                    val info = tileStates[key]
                    val st = info?.first ?: if (running) 1 else 0
                    val sub = info?.second ?: if (running) "активен" else "выкл"
                    val tMode = when (st) {
                        1 -> CatafoteWaveView.Mode.OK
                        -1 -> CatafoteWaveView.Mode.FAIL
                        2 -> CatafoteWaveView.Mode.LOADING
                        else -> CatafoteWaveView.Mode.IDLE
                    }
                    val bmp = CatafoteWaveView.renderToBitmap(170, 68, density.coerceAtMost(2f), tMode, 11f, phaseSec + idx * 0.9f)
                    views.setImageViewBitmap(bgId, bmp)
                    views.setTextViewText(subId, sub)
                }
            }

            // Клики
            views.setOnClickPendingIntent(R.id.wPowerBox, actionPendingIntent(context, ACTION_TOGGLE_VPN, 901))
            views.setOnClickPendingIntent(R.id.wBtnVlessBox, actionPendingIntent(context, ACTION_TOGGLE_VLESS, 902))
            views.setOnClickPendingIntent(R.id.wBtnNextBox, actionPendingIntent(context, ACTION_NEXT_VLESS, 903))
            views.setOnClickPendingIntent(R.id.wBtnRefreshBox, actionPendingIntent(context, ACTION_REFRESH_WIDGET, 904))
            views.setOnClickPendingIntent(R.id.wRoot, openAppPendingIntent(context))

            mgr.updateAppWidget(widgetId, views)
        }
    }
}
