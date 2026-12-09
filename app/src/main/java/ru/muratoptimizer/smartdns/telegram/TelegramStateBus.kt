package ru.muratoptimizer.smartdns.telegram

import java.util.concurrent.CopyOnWriteArrayList

object TelegramStateBus {
    private val listeners = CopyOnWriteArrayList<(TelegramRuntimeSnapshot) -> Unit>()

    @Volatile
    private var current: TelegramRuntimeSnapshot = TelegramRuntimeSnapshot()

    fun snapshot(): TelegramRuntimeSnapshot = current

    fun addListener(l: (TelegramRuntimeSnapshot) -> Unit) {
        listeners.add(l)
        l(current)
    }

    fun removeListener(l: (TelegramRuntimeSnapshot) -> Unit) {
        listeners.remove(l)
    }

    fun update(transform: (TelegramRuntimeSnapshot) -> TelegramRuntimeSnapshot) {
        current = transform(current)
        val snap = current
        for (l in listeners) {
            try { l(snap) } catch (_: Exception) {}
        }
    }
}
