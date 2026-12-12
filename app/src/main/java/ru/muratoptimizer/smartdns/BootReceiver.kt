package ru.muratoptimizer.smartdns

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlin.concurrent.thread

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val supported = action == Intent.ACTION_BOOT_COMPLETED ||
            action == Intent.ACTION_LOCKED_BOOT_COMPLETED ||
            action == "android.intent.action.QUICKBOOT_POWERON" ||
            action == "com.htc.intent.action.QUICKBOOT_POWERON" ||
            action == Intent.ACTION_MY_PACKAGE_REPLACED
        if (!supported) return

        val appCtx = context.applicationContext
        val cfg = try {
            AppSettings.load(appCtx)
        } catch (_: Exception) {
            // До разблокировки Direct Boot хранилище может быть недоступно — дождёмся BOOT_COMPLETED
            return
        }
        if (!cfg.autoStartOnBoot) return

        AppSettings.logI("BOOT", "Получено событие $action — запускаю автоподключение SmartDNS + DPI")
        // Планируем страховочный Job на случай, если Wi-Fi на ТВ поднимется позже
        AutoStartHelper.scheduleBootNetworkRetryJob(appCtx, delayMs = 15_000L)

        val pending = goAsync()
        thread(name = "SmartDnsBootStarter", isDaemon = true) {
            try {
                // На Android TV сеть Wi-Fi/Ethernet часто поднимается через 3–10 сек после BOOT_COMPLETED
                val waitDeadline = System.currentTimeMillis() + 12_000L
                while (System.currentTimeMillis() < waitDeadline) {
                    if (AutoStartHelper.hasActiveNetwork(appCtx)) break
                    try { Thread.sleep(1500L) } catch (_: InterruptedException) { break }
                }
                AutoStartHelper.startVpnOrFallbackActivity(appCtx, action)
            } finally {
                try { pending.finish() } catch (_: Exception) {}
            }
        }
    }
}
