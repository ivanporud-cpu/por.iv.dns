package ru.muratoptimizer.smartdns

import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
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

/**
 * Шина состояния VPN и журнала DNS-запросов.
 *
 * Оптимизации производительности (Пакет 4):
 * - Коалесинг и троттлинг (400 мс) для частых событий recordEvent(): UI и плитки шторки
 *   больше не перерисовываются по 30–80 раз в секунду при загрузке тяжёлых страниц.
 * - Критические смены состояния (setRunning / resetStats) доставляются мгновенно.
 * - ThreadLocal<SimpleDateFormat> убирает аллокацию парсера/форматтера даты на каждый DNS-пакет.
 * - Инкрементальный подсчёт суммы задержек (latencySum) и addIfAbsent для подписчиков.
 */
object VpnStateBus {
    private const val MAX_JOURNAL_ENTRIES = 3000
    private const val UI_RECENT_LIMIT = 25
    private const val EVENT_NOTIFY_THROTTLE_MS = 400L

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
    private val recentLatencies = ArrayDeque<Int>(32)
    private var recentLatencySum: Long = 0L
    private val recentQueryTimestamps = ArrayDeque<Long>(256)
    private val listeners = CopyOnWriteArrayList<(VpnRuntimeSnapshot) -> Unit>()

    private val timeFmt = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    }

    private val notifyThread = HandlerThread("VpnStateBusNotify").apply {
        isDaemon = true
        start()
    }
    private val notifyHandler = Handler(notifyThread.looper)
    private val notifyScheduled = AtomicBoolean(false)
    private val lastNotifyUptimeMs = AtomicLong(0L)

    private val dispatchRunnable = Runnable {
        notifyScheduled.set(false)
        dispatchNow()
    }

    fun isRunning(): Boolean = runningFlag.get()

    fun setRunning(running: Boolean, dpiActive: Boolean = false, banner: String = "", error: String = "") {
        val wasRunning = runningFlag.getAndSet(running)
        dpiActiveFlag.set(running && dpiActive)
        modeBannerRef.set(
            if (running) banner.ifBlank { if (dpiActive) "SmartDNS + DPIOff" else "SmartDNS" } else "Выключен"
        )
        if (error.isNotBlank() || running) {
            lastErrorRef.set(error)
        }
        if (running && !wasRunning) {
            startedAtMs.set(System.currentTimeMillis())
        } else if (!running) {
            startedAtMs.set(0L)
        }
        notifyListenersImmediate()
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
            recentLatencySum = 0L
            recentQueryTimestamps.clear()
        }
        notifyListenersImmediate()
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
        val ts = timeFmt.get()?.format(Date(nowMs)) ?: ""
        val item = DnsLogItem(ts, host, typeStr, route, ip, ms, ok, fromCache)
        synchronized(logsLock) {
            fullJournal.addFirst(item)
            while (fullJournal.size > MAX_JOURNAL_ENTRIES) {
                fullJournal.removeLast()
            }
            if (ok && !fromCache && ms > 0) {
                recentLatencies.addLast(ms)
                recentLatencySum += ms
                while (recentLatencies.size > 30) {
                    recentLatencySum -= recentLatencies.removeFirst()
                }
            }
            recentQueryTimestamps.addLast(nowMs)
            val cutoff = nowMs - 60_000L
            while (recentQueryTimestamps.isNotEmpty() && recentQueryTimestamps.first() < cutoff) {
                recentQueryTimestamps.removeFirst()
            }
        }
        notifyListenersThrottled()
    }

    fun allJournalEntriesChronological(): List<DnsLogItem> {
        return synchronized(logsLock) { fullJournal.toList().asReversed() }
    }

    fun snapshot(): VpnRuntimeSnapshot {
        val nowMs = System.currentTimeMillis()
        val cutoff = nowMs - 60_000L
        val recent: List<DnsLogItem>
        val total: Int
        val avgLat: Int
        val qpm: Int
        synchronized(logsLock) {
            val takeCnt = minOf(UI_RECENT_LIMIT, fullJournal.size)
            recent = if (takeCnt == 0) {
                emptyList()
            } else {
                val list = ArrayList<DnsLogItem>(takeCnt)
                var i = 0
                for (entry in fullJournal) {
                    if (i++ >= takeCnt) break
                    list.add(entry)
                }
                list
            }
            total = fullJournal.size
            avgLat = if (recentLatencies.isEmpty()) 0 else (recentLatencySum / recentLatencies.size).toInt()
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
        listeners.addIfAbsent(cb)
        try {
            cb(snapshot())
        } catch (_: Exception) {
        }
    }

    fun removeListener(cb: (VpnRuntimeSnapshot) -> Unit) {
        listeners.remove(cb)
    }

    private fun notifyListenersImmediate() {
        if (listeners.isEmpty()) return
        notifyHandler.removeCallbacks(dispatchRunnable)
        notifyScheduled.set(false)
        dispatchNow()
    }

    private fun notifyListenersThrottled() {
        if (listeners.isEmpty()) return
        if (!notifyScheduled.compareAndSet(false, true)) return
        val elapsed = SystemClock.uptimeMillis() - lastNotifyUptimeMs.get()
        val delay = (EVENT_NOTIFY_THROTTLE_MS - elapsed).coerceAtLeast(0L)
        if (delay == 0L) {
            notifyHandler.post(dispatchRunnable)
        } else {
            notifyHandler.postDelayed(dispatchRunnable, delay)
        }
    }

    private fun dispatchNow() {
        if (listeners.isEmpty()) return
        lastNotifyUptimeMs.set(SystemClock.uptimeMillis())
        val snap = snapshot()
        for (l in listeners) {
            try {
                l(snap)
            } catch (_: Exception) {
            }
        }
    }
}
