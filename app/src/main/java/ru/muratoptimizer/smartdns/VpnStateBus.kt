package ru.muratoptimizer.smartdns

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

data class DnsLogItem(
    val ts: String,
    val host: String,
    val qType: String,
    val route: String,
    val ip: String,
    val ms: Int,
    val ok: Boolean,
    val fromCache: Boolean = false
)

data class VpnRuntimeSnapshot(
    val running: Boolean,
    val dpiActive: Boolean,
    val activeModeBanner: String,
    val lastError: String,
    val sessionStartedAtMs: Long,
    val smartDnsHits: Int,
    val directHits: Int,
    val cacheHits: Int,
    val errors: Int,
    val lastDnsMs: Int,
    val avgDnsMs: Int,
    val queriesPerMin: Int,
    val totalJournalCount: Int,
    val logs: List<DnsLogItem>
)

object VpnStateBus {
    private const val MAX_JOURNAL_ENTRIES = 3000
    private const val UI_RECENT_LIMIT = 25

    private val runningFlag = AtomicBoolean(false)
    private val dpiActiveFlag = AtomicBoolean(false)
    private val modeBannerRef = AtomicReference("Выключен")
    private val lastErrorRef = AtomicReference("")
    private val startedAtMs = AtomicLong(0L)
    private val smartHits = AtomicInteger(0)
    private val directHits = AtomicInteger(0)
    private val cacheHits = AtomicInteger(0)
    private val errCount = AtomicInteger(0)
    private val lastLatencyMs = AtomicInteger(0)

    private val logsLock = Any()
    private val fullJournal = ArrayDeque<DnsLogItem>(256)
    private val recentLatencies = ArrayDeque<Int>(40)
    private val recentQueryTimestamps = ArrayDeque<Long>(256)
    private val listeners = CopyOnWriteArrayList<(VpnRuntimeSnapshot) -> Unit>()

    fun isRunning(): Boolean = runningFlag.get()

    fun setRunning(running: Boolean, dpiActive: Boolean = false, banner: String = "", error: String = "") {
        val wasRunning = runningFlag.getAndSet(running)
        dpiActiveFlag.set(running && dpiActive)
        modeBannerRef.set(if (running) banner.ifBlank { if (dpiActive) "SmartDNS + DPIOff" else "SmartDNS" } else "Выключен")
        if (error.isNotBlank() || running) {
            lastErrorRef.set(error)
        }
        if (running && !wasRunning) {
            startedAtMs.set(System.currentTimeMillis())
        } else if (!running) {
            startedAtMs.set(0L)
        }
        notifyListeners()
    }

    fun resetStats() {
        smartHits.set(0)
        directHits.set(0)
        cacheHits.set(0)
        errCount.set(0)
        lastLatencyMs.set(0)
        synchronized(logsLock) {
            fullJournal.clear()
            recentLatencies.clear()
            recentQueryTimestamps.clear()
        }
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
        } else if (route == "DIRECT" || route.startsWith("DIRECT")) {
            directHits.incrementAndGet()
        } else {
            smartHits.incrementAndGet()
        }

        val nowMs = System.currentTimeMillis()
        if (ok && !fromCache && ms > 0) {
            lastLatencyMs.set(ms)
        }

        val typeStr = when (qType) {
            DnsCodec.TYPE_A -> "A"
            DnsCodec.TYPE_AAAA -> "AAAA"
            DnsCodec.TYPE_HTTPS -> "HTTPS"
            DnsCodec.TYPE_SVCB -> "SVCB"
            else -> "T$qType"
        }
        val ts = SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date())
        val item = DnsLogItem(ts, host, typeStr, route, ip, ms, ok, fromCache)
        synchronized(logsLock) {
            fullJournal.addFirst(item)
            while (fullJournal.size > MAX_JOURNAL_ENTRIES) {
                fullJournal.removeLast()
            }
            if (ok && !fromCache && ms > 0) {
                recentLatencies.addLast(ms)
                while (recentLatencies.size > 30) recentLatencies.removeFirst()
            }
            recentQueryTimestamps.addLast(nowMs)
            val cutoff = nowMs - 60_000L
            while (recentQueryTimestamps.isNotEmpty() && recentQueryTimestamps.first() < cutoff) {
                recentQueryTimestamps.removeFirst()
            }
        }
        notifyListeners()
    }

    fun allJournalEntriesChronological(): List<DnsLogItem> {
        return synchronized(logsLock) { fullJournal.toList().asReversed() }
    }

    fun snapshot(): VpnRuntimeSnapshot {
        val nowMs = System.currentTimeMillis()
        val cutoff = nowMs - 60_000L
        var recent: List<DnsLogItem>
        var total: Int
        var avgLat: Int
        var qpm: Int
        synchronized(logsLock) {
            recent = fullJournal.take(UI_RECENT_LIMIT)
            total = fullJournal.size
            avgLat = if (recentLatencies.isEmpty()) 0 else (recentLatencies.sum() / recentLatencies.size)
            while (recentQueryTimestamps.isNotEmpty() && recentQueryTimestamps.first() < cutoff) {
                recentQueryTimestamps.removeFirst()
            }
            qpm = recentQueryTimestamps.size
        }
        return VpnRuntimeSnapshot(
            running = runningFlag.get(),
            dpiActive = dpiActiveFlag.get(),
            activeModeBanner = modeBannerRef.get(),
            lastError = lastErrorRef.get(),
            sessionStartedAtMs = startedAtMs.get(),
            smartDnsHits = smartHits.get(),
            directHits = directHits.get(),
            cacheHits = cacheHits.get(),
            errors = errCount.get(),
            lastDnsMs = lastLatencyMs.get(),
            avgDnsMs = avgLat,
            queriesPerMin = qpm,
            totalJournalCount = total,
            logs = recent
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
