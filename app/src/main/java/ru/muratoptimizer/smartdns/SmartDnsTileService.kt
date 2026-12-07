package ru.muratoptimizer.smartdns

import android.app.PendingIntent
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class SmartDnsTileService : TileService() {

    private val stateListener: (VpnRuntimeSnapshot) -> Unit = { snap ->
        syncTile(activeOverride = snap.running)
    }

    override fun onTileAdded() {
        super.onTileAdded()
        DiagLogger.i("TILE", "Плитка SmartDNS добавлена в шторку быстрых настроек")
        syncTile()
    }

    override fun onTileRemoved() {
        super.onTileRemoved()
        DiagLogger.i("TILE", "Плитка SmartDNS удалена из шторки быстрых настроек")
    }

    override fun onStartListening() {
        super.onStartListening()
        VpnStateBus.addListener(stateListener)
        syncTile()
    }

    override fun onStopListening() {
        VpnStateBus.removeListener(stateListener)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        if (VpnStateBus.isRunning()) {
            DiagLogger.i("TILE", "Выключение SmartDNS из шторки")
            syncTile(activeOverride = false, subtitleOverride = "Выключаю…")
            SmartDnsVpnService.stopService(this)
        } else {
            val prep = try {
                VpnService.prepare(this)
            } catch (_: Exception) {
                null
            }
            if (prep == null) {
                DiagLogger.i("TILE", "Включение SmartDNS из шторки")
                syncTile(activeOverride = true, subtitleOverride = "Включаю…")
                SmartDnsVpnService.startService(this)
            } else {
                DiagLogger.i("TILE", "Нет разрешения VPN — открываю приложение из шторки")
                val open = Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    .putExtra("auto_start_vpn", true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startActivityAndCollapse(
                        PendingIntent.getActivity(
                            this,
                            2,
                            open,
                            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                        )
                    )
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(open)
                }
            }
        }
    }

    private fun syncTile(activeOverride: Boolean? = null, subtitleOverride: String? = null) {
        val tile = qsTile ?: return
        val active = activeOverride ?: VpnStateBus.isRunning()
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "SmartDNS"
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile_smartdns)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitleOverride ?: if (active) {
                val cfg = AppSettings.load(this)
                when {
                    cfg.mode == AppSettings.MODE_ALL_EXCEPT_RU && cfg.excludeGeminiInAllMode -> "Зарубеж. (без Gemini)"
                    cfg.mode == AppSettings.MODE_ALL_EXCEPT_RU -> "Все зарубежные"
                    else -> "По списку"
                }
            } else {
                "Выключен"
            }
        }
        try {
            tile.updateTile()
        } catch (_: Exception) {
        }
    }

    companion object {
        fun requestTileRefresh(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, SmartDnsTileService::class.java))
            } catch (_: Exception) {
            }
        }

        /**
         * Android 13+ (API 33+): вызывает системное окно «Добавить плитку SmartDNS в быстрые настройки».
         * Возвращает true, если системный диалог поддержан и запущен; false на Android 7–12.
         */
        fun requestPinTileIfSupported(context: Context, onResult: (Int) -> Unit): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                requestTileRefresh(context)
                return false
            }
            return try {
                val sbm = context.getSystemService(StatusBarManager::class.java) ?: return false
                sbm.requestAddTileService(
                    ComponentName(context, SmartDnsTileService::class.java),
                    "SmartDNS",
                    Icon.createWithResource(context, R.drawable.ic_tile_smartdns),
                    context.mainExecutor
                ) { code -> onResult(code) }
                true
            } catch (exc: Exception) {
                DiagLogger.w("TILE", "requestAddTileService error: ${exc.message}")
                false
            }
        }
    }
}
