package ru.muratoptimizer.smartdns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class SmartDnsVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var workerPool: ExecutorService? = null
    private val running = AtomicBoolean(false)
    private val writeLock = Any()

    @Volatile
    private var currentSettings: SettingsSnapshot? = null

    private lateinit var resolver: SmartDnsResolver

    override fun onCreate() {
        super.onCreate()
        resolver = SmartDnsResolver(
            protectSocket = { sock -> protect(sock) },
            protectDatagram = { dg -> protect(dg) }
        )
        currentSettings = AppSettings.load(this)
        resolver.updatePinnedRoutes(AppSettings.loadRankedRoutes(this))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                currentSettings = AppSettings.load(this)
                resolver.updatePinnedRoutes(AppSettings.loadRankedRoutes(this))
                resolver.clearCache()
                if (running.get()) {
                    updateNotification()
                }
                return START_STICKY
            }
            ACTION_CLEAR_CACHE -> {
                resolver.clearCache()
                return START_STICKY
            }
            else -> {
                currentSettings = AppSettings.load(this)
                resolver.updatePinnedRoutes(AppSettings.loadRankedRoutes(this))
                if (!running.get()) {
                    startVpn()
                } else {
                    resolver.clearCache()
                    updateNotification()
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startVpn() {
        startForegroundSafe()

        val builder = Builder()
            .setSession("SmartDNS Bypass")
            .setMtu(1500)
            .addAddress(VIRTUAL_CLIENT_IP, 32)
            .addDnsServer(VIRTUAL_DNS_1)
            .addDnsServer(VIRTUAL_DNS_2)
            // Перехватываем ТОЛЬКО 2 виртуальных DNS-адреса — весь HTTPS/видео трафик идёт напрямую ядром без потерь скорости!
            .addRoute(VIRTUAL_DNS_1, 32)
            .addRoute(VIRTUAL_DNS_2, 32)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        val pfd = try {
            builder.establish()
        } catch (_: Exception) {
            null
        }

        if (pfd == null) {
            stopVpn()
            return
        }

        tunInterface = pfd
        running.set(true)
        VpnStateBus.setRunning(true)
        SmartDnsTileService.requestTileRefresh(this)

        val pool = Executors.newFixedThreadPool(16)
        workerPool = pool

        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)

        readerThread = Thread({
            val buf = ByteArray(2048)
            while (running.get()) {
                val len = try {
                    inputStream.read(buf)
                } catch (_: Exception) {
                    -1
                }
                if (len <= 0) {
                    if (!running.get()) break
                    try {
                        Thread.sleep(10)
                    } catch (_: InterruptedException) {
                        break
                    }
                    continue
                }
                val parsed = Ipv4UdpPacket.parseUdpDns(buf, len) ?: continue
                pool.execute {
                    if (!running.get()) return@execute
                    val cfg = currentSettings ?: AppSettings.load(this)
                    val dnsResp = resolver.resolvePacket(parsed.dnsPayload, cfg)
                    val ipResp = Ipv4UdpPacket.buildUdpResponse(parsed, dnsResp)
                    synchronized(writeLock) {
                        if (running.get()) {
                            try {
                                outputStream.write(ipResp)
                            } catch (_: Exception) {
                            }
                        }
                    }
                }
            }
        }, "SmartDnsTunReader").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopVpn() {
        running.set(false)
        VpnStateBus.setRunning(false)
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        try {
            workerPool?.shutdownNow()
        } catch (_: Exception) {
        }
        workerPool = null
        readerThread = null
        SmartDnsTileService.requestTileRefresh(this)
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        stopSelf()
    }

    private fun startForegroundSafe() {
        val notif = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(NOTIF_ID, buildNotification())
    }

    private fun buildNotification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            nm?.createNotificationChannel(ch)
        }

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SmartDnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val cfg = currentSettings ?: AppSettings.load(this)
        val modeLabel = if (cfg.mode == AppSettings.MODE_ALL_EXCEPT_RU) "Все зарубежные" else "По списку"
        val provLabel = cfg.enabledProviderNames().joinToString(", ")

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_smartdns)
            .setContentTitle("SmartDNS Bypass активен")
            .setContentText("$provLabel · $modeLabel")
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Выключить", stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "ru.muratoptimizer.smartdns.START"
        const val ACTION_STOP = "ru.muratoptimizer.smartdns.STOP"
        const val ACTION_RELOAD = "ru.muratoptimizer.smartdns.RELOAD"
        const val ACTION_CLEAR_CACHE = "ru.muratoptimizer.smartdns.CLEAR_CACHE"

        private const val VIRTUAL_CLIENT_IP = "10.215.0.1"
        private const val VIRTUAL_DNS_1 = "10.215.0.2"
        private const val VIRTUAL_DNS_2 = "10.215.0.3"
        private const val CHANNEL_ID = "smartdns_vpn_channel"
        private const val NOTIF_ID = 1042

        fun startService(context: Context) {
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(i)
            } else {
                context.startService(i)
            }
        }

        fun stopService(context: Context) {
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_STOP)
            context.startService(i)
        }

        fun reloadConfig(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_RELOAD)
            context.startService(i)
        }

        fun clearCache(context: Context) {
            if (!VpnStateBus.isRunning()) return
            val i = Intent(context, SmartDnsVpnService::class.java).setAction(ACTION_CLEAR_CACHE)
            context.startService(i)
        }
    }
}
