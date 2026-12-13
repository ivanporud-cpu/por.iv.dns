package ru.muratoptimizer.smartdns.dpi

import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.Process
import ru.muratoptimizer.smartdns.DiagLogger
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class DpiNativeClient(
    context: Context,
    private val serviceClass: Class<out DpiNativeService>,
    private val processSuffix: String
) {
    private val appCtx = context.applicationContext
    private val helloLatch = CountDownLatch(1)
    private val startLatch = CountDownLatch(1)
    private val closed = AtomicBoolean(false)
    private val errorRef = AtomicReference<String?>(null)

    @Volatile
    private var remote: Messenger? = null
    @Volatile
    private var remotePid: Int = 0
    @Volatile
    private var bound: Boolean = false

    var onUnexpectedExit: ((String) -> Unit)? = null

    private val replyMessenger = Messenger(Handler(Looper.getMainLooper()) { msg ->
        when (msg.what) {
            DpiProtocol.MSG_HELLO_ACK -> {
                remotePid = msg.data.getInt(DpiProtocol.KEY_PID, 0)
                helloLatch.countDown()
            }
            DpiProtocol.MSG_STARTED -> {
                startLatch.countDown()
            }
            DpiProtocol.MSG_FAILED -> {
                val err = msg.data.getString(DpiProtocol.KEY_ERROR) ?: "DPIOff завершился с ошибкой"
                errorRef.set(err)
                helloLatch.countDown()
                startLatch.countDown()
                if (!closed.get()) {
                    onUnexpectedExit?.invoke(err)
                }
            }
            DpiProtocol.MSG_STOPPING -> {
                if (!closed.get()) {
                    errorRef.compareAndSet(null, "Нативный процесс остановлен")
                    helloLatch.countDown()
                    startLatch.countDown()
                }
            }
        }
        true
    })

    private val conn = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            remote = Messenger(binder)
            try {
                sendMsg(DpiProtocol.MSG_HELLO)
            } catch (e: Exception) {
                errorRef.set(e.message ?: "IPC hello error")
                helloLatch.countDown()
            }
        }

        override fun onServiceDisconnected(name: ComponentName) {
            remote = null
            if (!closed.get()) {
                val err = errorRef.get() ?: "Нативный процесс $processSuffix аварийно завершился"
                errorRef.compareAndSet(null, err)
                helloLatch.countDown()
                startLatch.countDown()
                onUnexpectedExit?.invoke(err)
            }
        }
    }

    fun startBlocking(
        args: Array<String>,
        host: String,
        port: Int,
        dnsRedirectPort: Int = 0,
        blockQuic: Boolean = false,
        tgRelayPort: Int = 0,
        tunFd: ParcelFileDescriptor? = null,
        skipByeDpi: Boolean = false,
        tunMtu: Int = 8500,
        timeoutMs: Long = 10_000L
    ): Pair<Boolean, String> {
        killOrphanProcess(appCtx, processSuffix)

        val intent = Intent(appCtx, serviceClass)
        val okBind = try {
            appCtx.bindService(intent, conn, Context.BIND_AUTO_CREATE)
        } catch (e: Exception) {
            return false to "bindService error: ${e.message}"
        }
        if (!okBind) {
            return false to "Не удалось подключиться к $processSuffix"
        }
        bound = true

        if (!helloLatch.await(4500L, TimeUnit.MILLISECONDS)) {
            stopBlocking()
            return false to (errorRef.get() ?: "Таймаут запуска процесса $processSuffix")
        }
        errorRef.get()?.let {
            stopBlocking()
            return false to it
        }

        val bundle = Bundle().apply {
            putStringArray(DpiProtocol.KEY_ARGS, args)
            putString(DpiProtocol.KEY_HOST, host)
            putInt(DpiProtocol.KEY_PORT, port)
            putInt(DpiProtocol.KEY_DNS_REDIRECT_PORT, dnsRedirectPort)
            putBoolean(DpiProtocol.KEY_BLOCK_QUIC, blockQuic)
            putInt(DpiProtocol.KEY_TG_RELAY_PORT, tgRelayPort)
            putBoolean(DpiProtocol.KEY_SKIP_BYEDPI, skipByeDpi)
            putInt(DpiProtocol.KEY_TUN_MTU, tunMtu)
            if (tunFd != null) {
                putParcelable(DpiProtocol.KEY_TUN_FD, tunFd)
            }
        }

        try {
            sendMsg(DpiProtocol.MSG_START, bundle)
        } catch (e: Exception) {
            stopBlocking()
            return false to "Ошибка отправки конфигурации DPIOff: ${e.message}"
        }

        if (!startLatch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
            stopBlocking()
            return false to (errorRef.get() ?: "Таймаут инициализации DPIOff (${timeoutMs}мс)")
        }

        val err = errorRef.get()
        if (err != null) {
            stopBlocking()
            return false to err
        }
        return true to ""
    }

    fun stopBlocking() {
        closed.set(true)
        try {
            if (remote != null) {
                sendMsg(DpiProtocol.MSG_STOP)
            }
        } catch (_: Exception) {
        }
        if (bound) {
            bound = false
            try {
                appCtx.unbindService(conn)
            } catch (_: Exception) {
            }
        }
        val pid = remotePid
        if (pid > 0 && pid != Process.myPid()) {
            try { Thread.sleep(120) } catch (_: InterruptedException) {}
            try { Process.killProcess(pid) } catch (_: Exception) {}
        }
        killOrphanProcess(appCtx, processSuffix)
        remote = null
        remotePid = 0
    }

    private fun sendMsg(what: Int, data: Bundle = Bundle()) {
        val m = Message.obtain(null, what)
        m.replyTo = replyMessenger
        m.data = data
        remote?.send(m) ?: throw IllegalStateException("Remote messenger is null")
    }

    companion object {
        fun killOrphanProcess(context: Context, processSuffix: String) {
            try {
                val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return
                val targetName = "${context.packageName}$processSuffix"
                val myUid = Process.myUid()
                val myPid = Process.myPid()
                for (proc in am.runningAppProcesses.orEmpty()) {
                    if (proc.uid == myUid && proc.pid > 0 && proc.pid != myPid && proc.processName == targetName) {
                        Process.killProcess(proc.pid)
                        DiagLogger.d("DPI", "Завершён старый процесс $targetName (pid=${proc.pid})")
                    }
                }
            } catch (_: Exception) {
            }
        }
    }
}
