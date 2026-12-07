package ru.muratoptimizer.smartdns

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class SmartDnsTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        if (VpnStateBus.isRunning()) {
            SmartDnsVpnService.stopService(this)
        } else {
            val prep = VpnService.prepare(this)
            if (prep == null) {
                SmartDnsVpnService.startService(this)
            } else {
                val open = Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    .putExtra("auto_start_vpn", true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startActivityAndCollapse(
                        android.app.PendingIntent.getActivity(
                            this, 2, open,
                            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
                        )
                    )
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(open)
                }
            }
        }
        syncTile()
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val active = VpnStateBus.isRunning()
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (active) "SmartDNS ВКЛ" else "SmartDNS"
        tile.updateTile()
    }

    companion object {
        fun requestTileRefresh(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, SmartDnsTileService::class.java))
            } catch (_: Exception) {
            }
        }
    }
}
