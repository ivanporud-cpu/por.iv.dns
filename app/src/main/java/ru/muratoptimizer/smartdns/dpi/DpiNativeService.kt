package ru.muratoptimizer.smartdns.dpi

import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.Process
import android.util.Log
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

open class DpiNativeService : Service() {

    companion object {
        private const val TAG = "DpiNativeService"
        private val processUsed = AtomicBoolean(false)
    }

    private lateinit var handler: Handler
    private lateinit var messenger: Messenger
    private var client: Messenger? = null
    private var proxy: ByeDpiProxy? = null
    private var proxyThread: Thread? = null
    private var tunnelThread: Thread? = null
    private var tunPfd: ParcelFileDescriptor? = null
    private val stopping = AtomicBoolean(false)
    private val failed = AtomicBoolean(false)

    override fun onCreate() {
        super.onCreate()
        handler = Handler(mainLooper) { msg ->
            handleMessage(msg)
            true
        }
        messenger = Messenger(handler)
    }

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    override fun onUnbind(intent: Intent?): Boolean {
        stopAndTerminate()
        return false
    }

    override fun onDestroy() {
        stopAndTerminate()
        super.onDestroy()
    }

    private fun handleMessage(msg: Message) {
        when (msg.what) {
            DpiProtocol.MSG_HELLO -> {
                client = msg.replyTo
                sendReply(DpiProtocol.MSG_HELLO_ACK, Bundle().apply {
                    putInt(DpiProtocol.KEY_PID, Process.myPid())
                })
            }
            DpiProtocol.MSG_START -> {
                client = msg.replyTo ?: client
                handleStart(msg.data)
            }
            DpiProtocol.MSG_STOP -> {
                stopAndTerminate()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun handleStart(data: Bundle) {
        if (stopping.get()) return
        if (!processUsed.compareAndSet(false, true)) {
            sendFailure("Нативный процесс уже был использован, требуется перезапуск")
            return
        }

        val args = data.getStringArray(DpiProtocol.KEY_ARGS)
        val host = data.getString(DpiProtocol.KEY_HOST) ?: DpiProtocol.VPN_PROXY_HOST
        val port = data.getInt(DpiProtocol.KEY_PORT, DpiProtocol.VPN_PROXY_PORT)
        val dnsRedirectPort = data.getInt(DpiProtocol.KEY_DNS_REDIRECT_PORT, 0)
        val blockQuic = data.getBoolean(DpiProtocol.KEY_BLOCK_QUIC, false)
        val tgRelayPort = data.getInt(DpiProtocol.KEY_TG_RELAY_PORT, 0)
        val skipByeDpi = data.getBoolean(DpiProtocol.KEY_SKIP_BYEDPI, false)
        val tunMtu = data.getInt(DpiProtocol.KEY_TUN_MTU, 8500).coerceIn(1280, 9000)
        val pfd: ParcelFileDescriptor? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            data.getParcelable(DpiProtocol.KEY_TUN_FD, ParcelFileDescriptor::class.java)
        } else {
            data.getParcelable(DpiProtocol.KEY_TUN_FD)
        }

        if ((!skipByeDpi && args.isNullOrEmpty()) || port !in 1..65535) {
            try { pfd?.close() } catch (_: Exception) {}
            sendFailure("Некорректные параметры запуска нативного туннеля")
            return
        }

        tunPfd = pfd

        thread(name = "DpiBootstrap", isDaemon = true) {
            try {
                if (!skipByeDpi && !args.isNullOrEmpty()) {
                    val engine = ByeDpiProxy()
                    engine.setLocalDnsPort(dnsRedirectPort)
                    engine.setBlockQuic(blockQuic)
                    engine.setTelegramRelayPort(tgRelayPort)
                    proxy = engine

                    proxyThread = thread(name = "ByeDPI-Core", isDaemon = true) {
                        val rc = try {
                            engine.startProxy(args)
                        } catch (t: Throwable) {
                            Log.e(TAG, "DPIOff crashed", t)
                            -1
                        }
                        if (!stopping.get()) {
                            failed.set(true)
                            handler.post { sendFailure("DPIOff завершился с кодом $rc") }
                        }
                    }
                }

                val ready = awaitSocks5Ready(host, port, timeoutMs = 8000L)
                if (!ready) {
                    handler.post { sendFailure("DPIOff не открыл SOCKS5 порт $host:$port за 8 сек") }
                    return@thread
                }

                if (pfd != null) {
                    try {
                        applicationInfo?.nativeLibraryDir?.let { TProxyService.setNativeLibDir(it) }
                    } catch (_: Throwable) {
                    }
                    val tunnelConfig = buildString {
                        appendLine("tunnel:")
                        appendLine("  mtu: $tunMtu")
                        appendLine("misc:")
                        appendLine("  task-stack-size: 86016")
                        appendLine("  connect-timeout: 8000")
                        appendLine("  udp-read-write-timeout: 30000")
                        appendLine("socks5:")
                        appendLine("  address: $host")
                        appendLine("  port: $port")
                        appendLine("  udp: udp")
                    }
                    tunnelThread = thread(name = "HevTunnel", isDaemon = true) {
                        val rc = try {
                            TProxyService.startTunnel(tunnelConfig, pfd.fd)
                        } catch (t: Throwable) {
                            Log.e(TAG, "HEV tunnel crashed", t)
                            -1
                        }
                        if (!stopping.get()) {
                            failed.set(true)
                            val nativeErr = try {
                                TProxyService.getLastError().trim()
                            } catch (_: Throwable) {
                                ""
                            }
                            val suffix = if (nativeErr.isNotEmpty()) " ($nativeErr)" else ""
                            val errMsg = if (rc == -2) {
                                "HEV-туннель: отсутствует libhev-socks5-tunnel.so (код -2)$suffix"
                            } else {
                                "HEV-туннель завершился с кодом $rc$suffix"
                            }
                            handler.post { sendFailure(errMsg) }
                        }
                    }
                    repeat(16) {
                        if (stopping.get() || failed.get()) return@thread
                        try { Thread.sleep(25) } catch (_: InterruptedException) { return@thread }
                    }
                }

                if (!stopping.get() && !failed.get()) {
                    handler.post { sendReply(DpiProtocol.MSG_STARTED) }
                }
            } catch (t: Throwable) {
                Log.e(TAG, "Ошибка запуска нативного ядра", t)
                handler.post { sendFailure(t.message ?: t.javaClass.simpleName) }
            }
        }
    }

    private fun awaitSocks5Ready(host: String, port: Int, timeoutMs: Long): Boolean {
        val addr = if (host == "0.0.0.0") "127.0.0.1" else host
        val deadline = System.currentTimeMillis() + timeoutMs
        while (!stopping.get() && System.currentTimeMillis() < deadline) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(addr, port), 250)
                    s.soTimeout = 250
                    s.getOutputStream().write(byteArrayOf(5, 1, 0))
                    val inp = s.getInputStream()
                    if (inp.read() == 5 && inp.read() == 0) return true
                }
            } catch (_: IOException) {
            }
            try { Thread.sleep(45) } catch (_: InterruptedException) { break }
        }
        return false
    }

    private fun sendFailure(error: String) {
        sendReply(DpiProtocol.MSG_FAILED, Bundle().apply {
            putString(DpiProtocol.KEY_ERROR, error)
        })
        stopAndTerminate()
    }

    private fun sendReply(what: Int, data: Bundle = Bundle()) {
        try {
            client?.send(Message.obtain(null, what).apply { this.data = data })
        } catch (_: Exception) {
        }
    }

    private fun stopAndTerminate() {
        if (!stopping.compareAndSet(false, true)) return
        sendReply(DpiProtocol.MSG_STOPPING)
        handler.postDelayed({ Process.killProcess(Process.myPid()) }, 1200L)
        thread(name = "DpiStopper", isDaemon = true) {
            try {
                if (tunnelThread != null) {
                    try { TProxyService.stopTunnel() } catch (_: Throwable) {}
                }
                try { proxy?.stopProxy() } catch (_: Throwable) {}
                try { tunnelThread?.join(500) } catch (_: Exception) {}
                try { proxyThread?.join(500) } catch (_: Exception) {}
                try { tunPfd?.close() } catch (_: Exception) {}
            } finally {
                stopSelf()
                Process.killProcess(Process.myPid())
            }
        }
    }
}
