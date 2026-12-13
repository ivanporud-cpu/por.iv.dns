package ru.muratoptimizer.smartdns.plus

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import ru.muratoptimizer.smartdns.AppSettings
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

interface TgWsProxyLibrary : Library {
    fun StartProxy(host: String, port: Int, dcIps: String, secret: String, verbose: Int): Int
    fun StopProxy(): Int
    fun SetPoolSize(size: Int)
    fun SetBufferSizeKb(kb: Int)
    fun SetCfProxyCacheDir(cacheDir: String)
    fun SetCfProxyConfig(enabled: Int, priority: Int, userDomain: String)
    fun SetCfWorkerDomains(domains: String)
    fun SetFakeTlsDomain(domain: String)
    fun SetDisableSecure(v: Int)
    fun SetForceTestDc(v: Int)
    fun SetProxyProtocol(v: Int)
    fun SetSecret(secret: String)
    fun GetSecretWithPrefix(): Pointer?
    fun GetStats(): Pointer?
    fun FreeString(p: Pointer)
}

data class TgWsPlusState(
    val available: Boolean = false,
    val running: Boolean = false,
    val port: Int = 1443,
    val fullSecret: String = "",
    val activeDomain: String = "",
    val statsSummary: String = "",
    val lastError: String = ""
)

object TgWsPlusManager {
    private val CANDIDATE_PORTS = listOf(1443, 1082, 1444, 1445, 1086, 1087)
    private const val DEFAULT_DC_IPS = "1:149.154.175.50,2:149.154.167.51,3:149.154.175.100,4:149.154.167.91"
    private val HEX_32 = Regex("^[0-9a-f]{32}$")
    private val random = SecureRandom()

    @Volatile var lastLoadError: String = ""; private set
    private val library: TgWsProxyLibrary? by lazy {
        try {
            Native.load("tgwsproxy", TgWsProxyLibrary::class.java).also { lastLoadError = "" }
        } catch (t: Throwable) {
            lastLoadError = "${t.javaClass.simpleName}: ${t.message ?: "ABI не поддерживается"}"
            null
        }
    }

    private val running = AtomicBoolean(false)
    private val busy = AtomicBoolean(false)
    private val listeners = CopyOnWriteArrayList<(TgWsPlusState) -> Unit>()
    @Volatile var state: TgWsPlusState = TgWsPlusState(); private set

    fun isAvailable(): Boolean = library != null
    fun isRunning(): Boolean = running.get()
    fun addListener(l: (TgWsPlusState) -> Unit) { listeners.addIfAbsent(l) }
    fun removeListener(l: (TgWsPlusState) -> Unit) { listeners.remove(l) }
    private fun publish(next: TgWsPlusState) { state = next; for (l in listeners) { try { l(next) } catch (_: Exception) {} } }

    fun ensureSecret(context: Context): String {
        val prefs = context.getSharedPreferences("smartdns_prefs", Context.MODE_PRIVATE)
        val saved = (prefs.getString("plus_tgws_secret_v1", "") ?: "").trim().lowercase(Locale.ROOT)
        if (HEX_32.matches(saved)) return saved
        val bytes = ByteArray(16).also { random.nextBytes(it) }
        val hex = buildString(32) { for (b in bytes) append(String.format(Locale.ROOT, "%02x", b.toInt() and 0xFF)) }
        prefs.edit().putString("plus_tgws_secret_v1", hex).apply()
        return hex
    }

    fun buildFullSecret(secretHex: String, fakeTlsDomain: String): String {
        val clean = secretHex.trim().lowercase(Locale.ROOT)
        val dom = fakeTlsDomain.trim()
        if (dom.isEmpty()) return "dd$clean"
        val domHex = buildString(dom.length * 2) { for (b in dom.toByteArray(Charsets.UTF_8)) append(String.format(Locale.ROOT, "%02x", b.toInt() and 0xFF)) }
        return "ee$clean$domHex"
    }

    fun buildTelegramUri(context: Context): String {
        val cur = state
        val port = if (cur.port in 1024..65535) cur.port else 1443
        val sec = cur.fullSecret.ifBlank { buildFullSecret(ensureSecret(context), AppSettings.load(context).plusTgWsFakeTlsDomain) }
        return "tg://proxy?server=127.0.0.1&port=$port&secret=$sec"
    }

    fun startAsync(context: Context, onDone: ((Boolean, String) -> Unit)? = null) {
        val appCtx = context.applicationContext
        if (!busy.compareAndSet(false, true)) return
        thread(name = "PlusTgWsStart", isDaemon = true) {
            try {
                val (ok, msg) = startBlocking(appCtx)
                onDone?.invoke(ok, msg)
            } finally {
                busy.set(false)
            }
        }
    }

    fun startBlocking(context: Context): Pair<Boolean, String> {
        val lib = library ?: run {
            val err = "libtgwsproxy.so недоступна на этой архитектуре (только ARM/ARM64)"
            publish(TgWsPlusState(available = false, running = false, lastError = err))
            return false to err
        }
        if (running.get()) { refreshStats(context); return true to "Уже запущен на 127.0.0.1:${state.port}" }
        return try {
            val cfg = AppSettings.load(context)
            val secret = ensureSecret(context)
            val cacheDir = File(context.cacheDir, "plus_tgws_cache").apply { mkdirs() }
            val cfEnabled = cfg.plusTgWsCfEnabled
            val http80 = cfg.plusTgWsHttp80
            val fakeDom = cfg.plusTgWsFakeTlsDomain.trim()
            val dcIps = if (cfEnabled) "" else DEFAULT_DC_IPS

            lib.SetPoolSize(4); lib.SetBufferSizeKb(256)
            lib.SetCfProxyCacheDir(cacheDir.absolutePath)
            lib.SetCfProxyConfig(if (cfEnabled) 1 else 0, 1, "")
            lib.SetCfWorkerDomains(""); lib.SetFakeTlsDomain(fakeDom)
            lib.SetDisableSecure(if (http80) 1 else 0)
            lib.SetForceTestDc(0); lib.SetProxyProtocol(0); lib.SetSecret(secret)

            var chosenPort = 1443
            var rc = -3
            for (p in CANDIDATE_PORTS) {
                if (!isPortFree(p)) continue
                chosenPort = p
                rc = lib.StartProxy("127.0.0.1", p, dcIps, secret, 0)
                if (rc == -1) {
                    runCatching { lib.StopProxy() }
                    try { Thread.sleep(150L) } catch (_: InterruptedException) {}
                    rc = lib.StartProxy("127.0.0.1", p, dcIps, secret, 0)
                }
                if (rc == 0 || rc != -3) break
            }
            if (rc != 0) {
                val err = if (rc == -3) "Порты 1443/1082 заняты" else "Ошибка запуска TG WS (код $rc)"
                publish(TgWsPlusState(available = true, running = false, lastError = err))
                return false to err
            }
            running.set(true)
            val nativeSecret = readFreeString(lib, lib.GetSecretWithPrefix()).orEmpty().ifBlank { buildFullSecret(secret, fakeDom) }
            val activeDom = runCatching { File(cacheDir, "cfproxy-active-domain.txt").takeIf { it.isFile }?.readText()?.trim().orEmpty() }.getOrDefault("")
            val stats = readFreeString(lib, lib.GetStats()).orEmpty()
            publish(TgWsPlusState(true, true, chosenPort, nativeSecret, activeDom, stats, ""))
            true to "Запущен на 127.0.0.1:$chosenPort"
        } catch (t: Throwable) {
            val err = "${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
            publish(TgWsPlusState(available = true, running = false, lastError = err))
            false to err
        }
    }

    fun stopAsync(onDone: (() -> Unit)? = null) {
        thread(name = "PlusTgWsStop", isDaemon = true) { stopBlocking(); onDone?.invoke() }
    }

    fun stopBlocking() {
        val lib = library
        if (lib != null && running.getAndSet(false)) runCatching { lib.StopProxy() }
        publish(TgWsPlusState(available = isAvailable(), running = false))
    }

    fun refreshStats(context: Context) {
        val lib = library ?: return
        if (!running.get()) return
        val dom = runCatching { File(File(context.cacheDir, "plus_tgws_cache"), "cfproxy-active-domain.txt").takeIf { it.isFile }?.readText()?.trim().orEmpty() }.getOrDefault(state.activeDomain)
        val stats = runCatching { readFreeString(lib, lib.GetStats()).orEmpty() }.getOrDefault("")
        publish(state.copy(activeDomain = dom, statsSummary = stats))
    }

    fun openInTelegram(context: Context) {
        val uri = buildTelegramUri(context)
        try {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uri)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (_: Exception) {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("TG WS Proxy", uri))
            Toast.makeText(context, "Telegram не найден — ссылка скопирована в буфер", Toast.LENGTH_LONG).show()
        }
    }

    private fun readFreeString(lib: TgWsProxyLibrary, ptr: Pointer?): String? {
        if (ptr == null) return null
        return try { ptr.getString(0) } catch (_: Exception) { null } finally { runCatching { lib.FreeString(ptr) } }
    }

    private fun isPortFree(port: Int): Boolean = try {
        ServerSocket().use { s -> s.reuseAddress = true; s.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port)); true }
    } catch (_: Exception) { false }
}
