package ru.muratoptimizer.smartdns

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == "android.intent.action.QUICKBOOT_POWERON") {
            val cfg = AppSettings.load(context)
            if (cfg.autoStartOnBoot && VpnService.prepare(context) == null) {
                SmartDnsVpnService.startService(context)
            }
        }
    }
}
