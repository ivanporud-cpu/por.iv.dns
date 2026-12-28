package ru.muratoptimizer.smartdns

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import ru.muratoptimizer.smartdns.mirage.MirageRuntimeSnapshot
import ru.muratoptimizer.smartdns.mirage.MirageStateBus
import ru.muratoptimizer.smartdns.mirage.MirageVkPrefs
import java.util.concurrent.atomic.AtomicBoolean

class PorivNetVkTurnTileService : TileService() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val busy = AtomicBoolean(false)
    private val stateListener: (VpnRuntimeSnapshot) -> Unit = { syncTile() }
    private val mirageListener: (MirageRuntimeSnapshot) -> Unit = { syncTile() }

    override fun onTileAdded() {
        super.onTileAdded()
        DiagLogger.i("TILE_TURN", "Плитка «VK-TURN» добавлена в шторку")
        syncTile()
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
        if (busy.get()) return
        val currentlyArmed = MirageVkPrefs.isVkTurnArmed(this)

        if (currentlyArmed) {
            DiagLogger.i("TILE_TURN", "Выключение VK-TURN (независимо от основного PorivNet)")
            MirageVkPrefs.setVkTurnArmed(this, false)
            syncTile(activeOverride = false, subtitleOverride = "Выключен")
            SmartDnsVpnService.syncIndependentState(this)
            SmartDnsTileService.requestTileRefresh(this)
            PorivNetWidgetProvider.requestUpdateAll(this)
            return
        }

        val prep = try { VpnService.prepare(this) } catch (_: Exception) { null }
        if (prep != null) {
            MirageVkPrefs.setVkTurnArmed(this, true)
            syncTile(activeOverride = true, subtitleOverride = "Разрешите VPN…")
            SmartDnsTileService.requestTileRefresh(this)
            val open = Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra("auto_start_vk_turn", true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startActivityAndCollapse(
                    PendingIntent.getActivity(this, 4, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                )
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(open)
            }
            return
        }

        DiagLogger.i("TILE_TURN", "Включение авто-VK-TURN (LTE=туннель, Wi-Fi=нативно, независимо от PorivNet)")
        MirageVkPrefs.setVkTurnArmed(this, true)
        syncTile(activeOverride = true, subtitleOverride = "Активация…")
        mainHandler.post {
            SmartDnsVpnService.syncIndependentState(this)
            SmartDnsTileService.requestTileRefresh(this)
            PorivNetWidgetProvider.requestUpdateAll(this)
        }
    }

    private fun syncTile(activeOverride: Boolean? = null, subtitleOverride: String? = null) {
        val tile = qsTile ?: return
        val armed = activeOverride ?: MirageVkPrefs.isVkTurnArmed(this)
        val mSnap = MirageStateBus.snapshot

        tile.label = if (armed && mSnap.activeSlotId > 0 && !mSnap.waitingForPc && !mSnap.wifiStandby) {
            "VK-TURN · S${mSnap.activeSlotId}"
        } else {
            "VK-TURN"
        }
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile_vk_turn)
        tile.state = if (armed) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitleOverride ?: when {
                !armed -> "Выключен"
                mSnap.wifiStandby -> "Авто · дома Wi-Fi"
                mSnap.waitingForPc -> "Жду ПК…"
                mSnap.activeSlotId > 0 && mSnap.lastSeq > 0L -> "Слот #${mSnap.activeSlotId} · ${mSnap.lastSeq} мс"
                mSnap.activeSlotId > 0 -> "Слот #${mSnap.activeSlotId}"
                else -> "Авто · активен"
            }
        }
        try { tile.updateTile() } catch (_: Exception) {}
    }

    companion object {
        fun requestTileRefresh(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, PorivNetVkTurnTileService::class.java))
            } catch (_: Exception) {}
        }
    }
}
