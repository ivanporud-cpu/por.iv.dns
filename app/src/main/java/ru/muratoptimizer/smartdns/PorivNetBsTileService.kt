package ru.muratoptimizer.smartdns

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import ru.muratoptimizer.smartdns.vless.VlessStateBus

class PorivNetBsTileService : TileService() {

    private val stateListener: (VpnRuntimeSnapshot) -> Unit = { syncTile() }

    override fun onTileAdded() {
        super.onTileAdded()
        DiagLogger.i("TILE_BS", "Плитка «PorivNet · БС» добавлена в шторку")
        syncTile()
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
        val cur = AppSettings.load(this)
        val nextVless = !cur.vlessEnabled
        val netNow = WifiProfileMonitor.queryCurrentNetwork(this)
        val tKey = when (netNow.kind) {
            ActiveNetKind.WIFI, ActiveNetKind.ETHERNET -> "WIFI"
            ActiveNetKind.MOBILE -> "MOBILE"
            ActiveNetKind.NONE -> ""
        }
        if (tKey.isNotEmpty()) {
            AppSettings.setVlessManualOverrideForTransport(this, tKey)
        }
        AppSettings.save(this, cur.copy(vlessEnabled = nextVless))
        DiagLogger.i("TILE_BS", "Переключение БС/VLESS из шторки -> ${if (nextVless) "ВКЛ" else "ВЫКЛ"}")

        if (VpnStateBus.isRunning()) {
            SmartDnsVpnService.reloadConfig(this)
        } else if (nextVless) {
            val prep = try { VpnService.prepare(this) } catch (_: Exception) { null }
            if (prep == null) {
                SmartDnsVpnService.startService(this)
            } else {
                val open = Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    .putExtra("auto_start_vpn", true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startActivityAndCollapse(
                        PendingIntent.getActivity(this, 3, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                    )
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(open)
                }
            }
        }
        syncTile(vlessOverride = nextVless)
        PorivNetWidgetProvider.requestUpdateAll(this)
    }

    private fun syncTile(vlessOverride: Boolean? = null) {
        val tile = qsTile ?: return
        val cfg = AppSettings.load(this)
        val vlessOn = vlessOverride ?: cfg.vlessEnabled
        val running = VpnStateBus.isRunning() && cfg.vlessEnabled
        val snap = VlessStateBus.snapshot

        tile.label = "PorivNet · БС"
        tile.state = if (vlessOn) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                vlessOn && running && snap.lastPingMs in 1..8999 -> "БС · ${snap.lastPingMs} мс"
                vlessOn && running -> "БС/VLESS активен"
                vlessOn -> "БС/VLESS готов"
                else -> "SmartDNS + DPIOff"
            }
        }
        tile.updateTile()
    }

    companion object {
        fun requestTileRefresh(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, PorivNetBsTileService::class.java))
            } catch (_: Exception) {
            }
        }
    }
}
