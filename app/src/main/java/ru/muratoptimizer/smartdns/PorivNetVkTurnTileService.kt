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
import ru.muratoptimizer.smartdns.mirage.MirageStateBus
import ru.muratoptimizer.smartdns.mirage.MirageTurnInviteParser
import ru.muratoptimizer.smartdns.mirage.MirageVkPrefs
import java.util.concurrent.atomic.AtomicBoolean

class PorivNetVkTurnTileService : TileService() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val busy = AtomicBoolean(false)
    private val stateListener: (VpnRuntimeSnapshot) -> Unit = { syncTile() }

    override fun onTileAdded() {
        super.onTileAdded()
        DiagLogger.i("TILE_TURN", "Плитка «VK-TURN» добавлена в шторку")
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
        if (busy.get()) return
        val cur = AppSettings.load(this)
        val running = VpnStateBus.isRunning()
        val isVkTurnRunning = running && cur.mirageEnabled && !cur.vlessEnabled

        val netNow = WifiProfileMonitor.queryCurrentNetwork(this)
        val tKey = when (netNow.kind) {
            ActiveNetKind.WIFI, ActiveNetKind.ETHERNET -> "WIFI"
            ActiveNetKind.MOBILE -> "MOBILE"
            ActiveNetKind.NONE -> ""
        }
        if (tKey.isNotEmpty()) MirageVkPrefs.setManualOverrideTransport(this, tKey)

        if (isVkTurnRunning) {
            DiagLogger.i("TILE_TURN", "Выключение VK-TURN из шторки")
            syncTile(activeOverride = false, subtitleOverride = "Выключаю…")
            SmartDnsVpnService.stopService(this)
            return
        }

        val prep = try { VpnService.prepare(this) } catch (_: Exception) { null }
        if (prep != null) {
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

        busy.set(true)
        syncTile(activeOverride = true, subtitleOverride = "Инвайт Я.Диск…")
        Thread({
            try {
                val vkCfg = MirageVkPrefs.load(this)
                val tok = vkCfg.turnYadiskToken.trim().ifBlank { MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN }
                val path = vkCfg.turnYadiskPath.trim().ifBlank { MirageVkPrefs.DEFAULT_TURN_YADISK_PATH }
                var updatedVk = vkCfg.copy(
                    transport = MirageVkPrefs.TRANSPORT_VK_TURN,
                    turnYadiskToken = tok,
                    turnYadiskPath = path,
                    turnAutoSyncYadisk = true
                )
                try {
                    val devKey = MirageVkPrefs.getOrCreateDeviceKey(this)
                    val prefSlot = MirageVkPrefs.getPreferredSlotId(this)
                    val cands = MirageTurnInviteParser.fetchSlotCandidates(tok, path, preferredSlotId = prefSlot, deviceKey = devKey)
                    val top = cands.first()
                    updatedVk = updatedVk.copy(turnInvite = top.token)
                    MirageVkPrefs.saveCachedPoolCandidates(this, cands)
                    MirageVkPrefs.savePreferredSlotId(this, top.slotId)
                    MirageVkPrefs.markInviteSyncedNow(this)
                    DiagLogger.i("TILE_TURN", "☁ Пул (${top.source}) -> S${top.slotId}: ${top.cfg.host}:${top.cfg.port}")
                } catch (e: Exception) {
                    DiagLogger.w("TILE_TURN", "Не удалось скачать инвайт с Я.Диска (${e.message}) — пробую сохранённый")
                }
                MirageVkPrefs.save(this, updatedVk)

                val nextCfg = AppSettings.load(this).copy(
                    mirageEnabled = true,
                    vlessEnabled = false
                )
                AppSettings.save(this, nextCfg)

                mainHandler.post {
                    syncTile(activeOverride = true, subtitleOverride = "Подключение…")
                    if (VpnStateBus.isRunning()) {
                        SmartDnsVpnService.reloadConfig(this)
                    } else {
                        SmartDnsVpnService.startService(this)
                    }
                    PorivNetWidgetProvider.requestUpdateAll(this)
                }
            } finally {
                busy.set(false)
            }
        }, "PorivNetVkTurnTile").start()
    }

    private fun syncTile(activeOverride: Boolean? = null, subtitleOverride: String? = null) {
        val tile = qsTile ?: return
        val cfg = AppSettings.load(this)
        val running = VpnStateBus.isRunning()
        val active = activeOverride ?: (running && cfg.mirageEnabled && !cfg.vlessEnabled)

        tile.label = "VK-TURN"
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile_vk_turn)
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val mSnap = MirageStateBus.snapshot
            tile.subtitle = subtitleOverride ?: when {
                active && mSnap.lastSeq > 0L -> "Активен · ${mSnap.lastSeq} мс"
                active -> "VK-TURN активен"
                else -> "Выключен"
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
