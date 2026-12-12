package ru.muratoptimizer.smartdns

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.provider.Settings

data class AutoStartPermStatus(
    val vpnGranted: Boolean,
    val batteryIgnored: Boolean,
    val overlayGranted: Boolean,
    val hasBatteryScreen: Boolean,
    val hasOverlayScreen: Boolean,
    val hasVpnSettingsScreen: Boolean
) {
    fun needsOverlayForBackground(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && hasOverlayScreen

    fun isFullyReady(): Boolean {
        val overlayOk = !needsOverlayForBackground() || overlayGranted
        return vpnGranted && batteryIgnored && overlayOk
    }
}

object AutoStartHelper {
    private const val BOOT_RETRY_JOB_ID = 2042

    fun checkPermissions(context: Context): AutoStartPermStatus {
        val vpnGranted = try {
            VpnService.prepare(context) == null
        } catch (_: Exception) {
            false
        }
        val batteryIgnored = try {
            val pm = context.getSystemService(PowerManager::class.java)
            pm?.isIgnoringBatteryOptimizations(context.packageName) == true
        } catch (_: Exception) {
            true
        }
        val overlayGranted = try {
            Settings.canDrawOverlays(context)
        } catch (_: Exception) {
            false
        }

        val pm = context.packageManager
        val hasBatteryScreen = try {
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${context.packageName}"))
                .resolveActivity(pm) != null ||
                Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).resolveActivity(pm) != null
        } catch (_: Exception) {
            false
        }
        val hasOverlayScreen = try {
            Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:${context.packageName}"))
                .resolveActivity(pm) != null ||
                Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION).resolveActivity(pm) != null
        } catch (_: Exception) {
            false
        }
        val hasVpnSettingsScreen = try {
            Intent(Settings.ACTION_VPN_SETTINGS).resolveActivity(pm) != null
        } catch (_: Exception) {
            false
        }

        return AutoStartPermStatus(
            vpnGranted = vpnGranted,
            batteryIgnored = batteryIgnored,
            overlayGranted = overlayGranted,
            hasBatteryScreen = hasBatteryScreen,
            hasOverlayScreen = hasOverlayScreen,
            hasVpnSettingsScreen = hasVpnSettingsScreen
        )
    }

    fun buildBatterySettingsIntent(context: Context): Intent {
        val pm = context.packageManager
        val direct = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}")
        )
        if (direct.resolveActivity(pm) != null) return direct

        val listIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        if (listIntent.resolveActivity(pm) != null) return listIntent

        return buildAppDetailsIntent(context)
    }

    fun buildOverlayIntent(context: Context): Intent {
        val pm = context.packageManager
        val direct = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:${context.packageName}")
        )
        if (direct.resolveActivity(pm) != null) return direct

        val generic = Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION)
        if (generic.resolveActivity(pm) != null) return generic

        return buildAppDetailsIntent(context)
    }

    fun buildVpnSettingsIntent(context: Context): Intent {
        val pm = context.packageManager
        val vpnIntent = Intent(Settings.ACTION_VPN_SETTINGS)
        if (vpnIntent.resolveActivity(pm) != null) return vpnIntent
        return buildAppDetailsIntent(context)
    }

    fun buildAppDetailsIntent(context: Context): Intent {
        return Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:${context.packageName}")
        )
    }

    fun hasActiveNetwork(context: Context): Boolean {
        return try {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
            val net = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(net) ?: return false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }

    fun scheduleBootNetworkRetryJob(context: Context, delayMs: Long = 8_000L) {
        try {
            val js = context.getSystemService(JobScheduler::class.java) ?: return
            val comp = ComponentName(context, AutoStartJobService::class.java)
            val info = try {
                JobInfo.Builder(BOOT_RETRY_JOB_ID, comp)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setMinimumLatency(delayMs)
                    .setOverrideDeadline(120_000L)
                    .setPersisted(true)
                    .build()
            } catch (_: Exception) {
                JobInfo.Builder(BOOT_RETRY_JOB_ID, comp)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setMinimumLatency(delayMs)
                    .setOverrideDeadline(120_000L)
                    .build()
            }
            js.schedule(info)
        } catch (e: Exception) {
            AppSettings.logW("BOOT", "Не удалось запланировать AutoStartJob: ${e.message}")
        }
    }

    fun cancelBootNetworkRetryJob(context: Context) {
        try {
            val js = context.getSystemService(JobScheduler::class.java)
            js?.cancel(BOOT_RETRY_JOB_ID)
        } catch (_: Exception) {
        }
    }

    /**
     * Запускает SmartDnsVpnService напрямую в фоне; если система заблокировала фоновый старт
     * (или прошивка ТВ сбросила VPN-разрешение), открывает MainActivity с автоподключением и автосворачиванием.
     */
    fun startVpnOrFallbackActivity(context: Context, reason: String) {
        val cfg = try {
            AppSettings.load(context)
        } catch (e: Exception) {
            AppSettings.logW("BOOT", "Не удалось прочитать настройки ($reason): ${e.message}")
            return
        }
        if (!cfg.autoStartOnBoot) return
        if (VpnStateBus.isRunning()) {
            AppSettings.logD("BOOT", "Автозапуск ($reason): VPN уже активен")
            return
        }

        val prep = try {
            VpnService.prepare(context)
        } catch (e: Exception) {
            AppSettings.logW("BOOT", "VpnService.prepare error ($reason): ${e.message}")
            null
        }

        if (prep == null) {
            try {
                AppSettings.logI("BOOT", "Автоподключение VPN ($reason) напрямую через сервис")
                SmartDnsVpnService.startService(context)
                return
            } catch (t: Throwable) {
                AppSettings.logW("BOOT", "Прямой старт FGS не удался ($reason): ${t.javaClass.simpleName}: ${t.message} — пробую через MainActivity")
            }
        } else {
            AppSettings.logW("BOOT", "Требуется подтверждение VPN ($reason) — открываю MainActivity")
        }

        try {
            val actIntent = Intent(context, MainActivity::class.java).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                )
                putExtra("auto_start_vpn", true)
                putExtra("auto_minimize", true)
                putExtra("auto_start_reason", reason)
            }
            context.startActivity(actIntent)
            AppSettings.logI("BOOT", "Запущена MainActivity для автоподключения ($reason)")
        } catch (t: Throwable) {
            AppSettings.logE("BOOT", "Не удалось запустить MainActivity из фона ($reason): ${t.message}")
        }
    }
}
