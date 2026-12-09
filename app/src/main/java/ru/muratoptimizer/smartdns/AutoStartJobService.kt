package ru.muratoptimizer.smartdns

import android.app.job.JobParameters
import android.app.job.JobService
import kotlin.concurrent.thread

/**
 * Страховочная задача после загрузки Android TV / устройства:
 * срабатывает, когда появляется сеть (Wi-Fi / Ethernet), если при BOOT_COMPLETED
 * сеть ещё не успела подняться или система задержала запуск VPN.
 */
class AutoStartJobService : JobService() {
    override fun onStartJob(params: JobParameters?): Boolean {
        val appCtx = applicationContext
        val cfg = try {
            AppSettings.load(appCtx)
        } catch (_: Exception) {
            return false
        }
        if (!cfg.autoStartOnBoot || VpnStateBus.isRunning()) {
            return false
        }
        thread(name = "AutoStartJobWorker", isDaemon = true) {
            try {
                AutoStartHelper.startVpnOrFallbackActivity(appCtx, "JOB_NETWORK")
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean = false
}
