package ru.muratoptimizer.smartdns

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlin.concurrent.thread

/**
 * Автозапуск PorivNet при старте устройства/ТВ.
 * Исправлено: ограничение ожидания сети в goAsync() до 3.5 сек (убирает ANR по 10-сек лимиту BroadcastReceiver),
 * при отложенном появлении Wi-Fi срабатывает AutoStartJobService.
 */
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
            return
        }
        if (!cfg.autoStartOnBoot) return

        AppSettings.logI("BOOT", "Получено событие $action — планирую автоподключение PorivNet")
        // Планируем страховочный Job на случай, если Wi-Fi/LTE поднимется позже
        AutoStartHelper.scheduleBootNetworkRetryJob(appCtx, delayMs = 4_000L)

        val pending = goAsync()
        thread(name = "SmartDnsBootStarter", isDaemon = true) {
            try {
                // Ждём сеть не дольше 3.5 сек, чтобы гарантированно уложиться в 10-сек лимит BroadcastReceiver
                val waitDeadline = System.currentTimeMillis() + 3_500L
                while (System.currentTimeMillis() < waitDeadline) {
                    if (AutoStartHelper.hasActiveNetwork(appCtx)) break
                    try { Thread.sleep(500L) } catch (_: InterruptedException) { break }
                }
                if (AutoStartHelper.hasActiveNetwork(appCtx)) {
                    AutoStartHelper.startVpnOrFallbackActivity(appCtx, action)
                }
            } finally {
                try { pending.finish() } catch (_: Exception) {}
            }
        }
    }
}
