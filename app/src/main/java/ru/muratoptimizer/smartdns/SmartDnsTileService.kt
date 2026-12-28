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
import ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot
import ru.muratoptimizer.smartdns.mirage.MirageStateBus
import ru.muratoptimizer.smartdns.mirage.MirageVkPrefs

class SmartDnsTileService : TileService() {

    private val stateListener: (VpnRuntimeSnapshot) -> Unit = {
        syncTile()
    }
    private val mirageListener: (MirageRuntimeSnapshot) -> Unit = {
        syncTile()
    }

    override fun onTileAdded() {
        super.onTileAdded()
        DiagLogger.i("TILE", "Плитка PorivNet добавлена в шторку быстрых настроек")
        syncTile()
    }

    override fun onTileRemoved() {
        super.onTileRemoved()
        DiagLogger.i("TILE", "Плитка PorivNet удалена из шторки быстрых настроек")
    }

    override fun onStartListening() {
        super.onStartListening()
        VpnStateBus.addListener(stateListener)
        MirageStateBus.addListener(mirageListener)
        syncTile()
    }

    override fun onStopListening() {
        VpnStateBus.removeListener(stateListener)
        MirageStateBus.removeListener(mirageListener)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val currentlyWanted = MirageVkPrefs.isMainPorivNetWanted(this)
        if (currentlyWanted) {
            DiagLogger.i("TILE", "Выключение основного PorivNet из шторки (независимо от VK-TURN)")
            MirageVkPrefs.setMainPorivNetWanted(this, false)
            syncTile(activeOverride = false, subtitleOverride = "Выключен")
            SmartDnsVpnService.syncIndependentState(this)
            PorivNetVkTurnTileService.requestTileRefresh(this)
            PorivNetWidgetProvider.requestUpdateAll(this)
        } else {
            val prep = try { VpnService.prepare(this) } catch (_: Exception) { null }
            if (prep == null) {
                DiagLogger.i("TILE", "Включение основного PorivNet из шторки (независимо от VK-TURN)")
                MirageVkPrefs.setMainPorivNetWanted(this, true)
                syncTile(activeOverride = true, subtitleOverride = "Включаю…")
                SmartDnsVpnService.syncIndependentState(this)
                PorivNetVkTurnTileService.requestTileRefresh(this)
                PorivNetWidgetProvider.requestUpdateAll(this)
            } else {
                MirageVkPrefs.setMainPorivNetWanted(this, true)
                syncTile(activeOverride = true, subtitleOverride = "Разрешите VPN…")
                PorivNetVkTurnTileService.requestTileRefresh(this)
                val open = Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    .putExtra("auto_start_vpn", true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startActivityAndCollapse(
                        PendingIntent.getActivity(this, 2, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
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
        val mainWanted = activeOverride ?: MirageVkPrefs.isMainPorivNetWanted(this)
        val vkArmed = MirageVkPrefs.isVkTurnArmed(this)
        val vpnRunning = VpnStateBus.isRunning()
        val cfg = AppSettings.load(this)
        val vkRunningNow = vpnRunning && vkArmed && cfg.mirageEnabled && !cfg.vlessEnabled
        tile.state = if (mainWanted) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "PorivNet"
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile_smartdns)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitleOverride ?: when {
                !mainWanted && vkRunningNow -> "Выкл (работает VK-TURN)"
                !mainWanted -> "Выключен"
                vkRunningNow -> "Вкл · на LTE VK-TURN"
                vpnRunning -> cfg.activeEngineSummary()
                else -> "Включён"
            }
        }
        try { tile.updateTile() } catch (_: Exception) {}
    }

    companion object {
        fun requestTileRefresh(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, SmartDnsTileService::class.java))
            } catch (_: Exception) {}
        }

        fun requestPinTileIfSupported(context: Context, onResult: (Int) -> Unit): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                requestTileRefresh(context)
                return false
            }
            return try {
                val sbm = context.getSystemService(StatusBarManager::class.java) ?: return false
                sbm.requestAddTileService(
                    ComponentName(context, SmartDnsTileService::class.java),
                    "PorivNet",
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
