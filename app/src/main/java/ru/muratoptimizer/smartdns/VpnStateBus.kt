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
    val ok: Boolean,
    val fromCache: Boolean = false
)

data class VpnRuntimeSnapshot(
    val running: Boolean,
    val smartDnsHits: Int,
    val directHits: Int,
    val cacheHits: Int,
    val errors: Int,
    val totalJournalCount: Int,
    val logs: List<DnsLogItem>
)

object VpnStateBus {
    private const val MAX_JOURNAL_ENTRIES = 3000
    private const val UI_RECENT_LIMIT = 25

    private val runningFlag = AtomicBoolean(false)
    private val smartHits = AtomicInteger(0)
    private val directHits = AtomicInteger(0)
    private val cacheHits = AtomicInteger(0)
    private val errCount = AtomicInteger(0)

    private val logsLock = Any()
    private val fullJournal = ArrayDeque<DnsLogItem>(256)
    private val listeners = CopyOnWriteArrayList<(VpnRuntimeSnapshot) -> Unit>()

    fun isRunning(): Boolean = runningFlag.get()

    fun setRunning(running: Boolean) {
        runningFlag.set(running)
        notifyListeners()
    }

    fun resetStats() {
        smartHits.set(0)
        directHits.set(0)
        cacheHits.set(0)
        errCount.set(0)
        synchronized(logsLock) { fullJournal.clear() }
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
        }
        notifyListeners()
    }

    /** Возвращает весь накопленный DNS-журнал в хронологическом порядке (от старых к новым) для экспорта в TXT. */
    fun allJournalEntriesChronological(): List<DnsLogItem> {
        return synchronized(logsLock) { fullJournal.toList().asReversed() }
    }

    fun snapshot(): VpnRuntimeSnapshot {
        val (recent, total) = synchronized(logsLock) {
            fullJournal.take(UI_RECENT_LIMIT) to fullJournal.size
        }
        return VpnRuntimeSnapshot(
            running = runningFlag.get(),
            smartDnsHits = smartHits.get(),
            directHits = directHits.get(),
            cacheHits = cacheHits.get(),
            errors = errCount.get(),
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
