package ru.muratoptimizer.smartdns

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

data class DnsLogItem(
    val ts: String,
    val host: String,
    val qType: String,
    val route: String,
    val ip: String,
    val ms: Int,
    val ok: Boolean
)

data class VpnRuntimeSnapshot(
    val running: Boolean,
    val smartDnsHits: Int,
    val directHits: Int,
    val cacheHits: Int,
    val errors: Int,
    val logs: List<DnsLogItem>
)

object VpnStateBus {
    private val runningFlag = AtomicBoolean(false)
    private val smartHits = AtomicInteger(0)
    private val directHits = AtomicInteger(0)
    private val cacheHits = AtomicInteger(0)
    private val errCount = AtomicInteger(0)

    private val logsLock = Any()
    private val recentLogs = ArrayDeque<DnsLogItem>(40)
    private val listeners = CopyOnWriteArrayList<(VpnRuntimeSnapshot) -> Unit>()

    fun isRunning(): Boolean = runningFlag.get()

    fun setRunning(running: Boolean) {
        runningFlag.set(running)
        if (!running) {
            notifyListeners()
        } else {
            notifyListeners()
        }
    }

    fun resetStats() {
        smartHits.set(0)
        directHits.set(0)
        cacheHits.set(0)
        errCount.set(0)
        synchronized(logsLock) { recentLogs.clear() }
        notifyListeners()
    }

    fun recordEvent(
        host: String,
        qType: Int,
        route: String,
        ip: String,
        ms: Int,
        ok: Boolean,
        fromCache: Boolean = false
    ) {
        if (!ok) {
            errCount.incrementAndGet()
        } else if (fromCache) {
            cacheHits.incrementAndGet()
        } else if (route == "DIRECT") {
            directHits.incrementAndGet()
        } else {
            smartHits.incrementAndGet()
        }

        val typeStr = when (qType) {
            DnsCodec.TYPE_A -> "A"
            DnsCodec.TYPE_AAAA -> "AAAA"
            DnsCodec.TYPE_HTTPS -> "HTTPS"
            else -> "T$qType"
        }
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val item = DnsLogItem(ts, host, typeStr, route, ip, ms, ok)
        synchronized(logsLock) {
            recentLogs.addFirst(item)
            while (recentLogs.size > 25) {
                recentLogs.removeLast()
            }
        }
        notifyListeners()
    }

    fun snapshot(): VpnRuntimeSnapshot {
        val copy = synchronized(logsLock) { recentLogs.toList() }
        return VpnRuntimeSnapshot(
            running = runningFlag.get(),
            smartDnsHits = smartHits.get(),
            directHits = directHits.get(),
            cacheHits = cacheHits.get(),
            errors = errCount.get(),
            logs = copy
        )
    }

    fun addListener(cb: (VpnRuntimeSnapshot) -> Unit) {
        listeners.add(cb)
        cb(snapshot())
    }

    fun removeListener(cb: (VpnRuntimeSnapshot) -> Unit) {
        listeners.remove(cb)
    }

    private fun notifyListeners() {
        val snap = snapshot()
        for (l in listeners) {
            try {
                l(snap)
            } catch (_: Exception) {
            }
        }
    }
}
