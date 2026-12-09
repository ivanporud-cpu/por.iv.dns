package ru.muratoptimizer.smartdns.telegram

enum class TelegramProxyMode(val code: String, val label: String) {
    AUTO_VPN_TRANSPARENT("vpn_transparent", "Прозрачно через VPN (авто)"),
    LOCAL_BRIDGE("local_bridge", "Локальный мост 127.0.0.1:1082"),
    OFF("off", "Выключен");

    companion object {
        fun fromCode(raw: String?): TelegramProxyMode {
            val s = (raw ?: "").trim().lowercase()
            return values().firstOrNull { it.code == s } ?: AUTO_VPN_TRANSPARENT
        }
    }
}

enum class TelegramBotKind(val code: String, val label: String) {
    SOCKS5("socks5", "SOCKS5"),
    MTPROTO("mtproto", "MTProto");

    companion object {
        fun fromCode(raw: String?): TelegramBotKind {
            return if (raw.equals("mtproto", ignoreCase = true)) MTPROTO else SOCKS5
        }
    }
}

data class TelegramBotSource(
    val id: String,
    val name: String,
    val url: String,
    val kind: TelegramBotKind,
    val enabled: Boolean = true,
    val isCustom: Boolean = false
)

data class TelegramSocksProxy(
    val host: String,
    val port: Int,
    val pingMs: Int = 9999,
    val source: String = "",
    val lastCheckedMs: Long = System.currentTimeMillis(),
    val ok: Boolean = true
) {
    fun key(): String = "$host:$port"
    fun displayLabel(): String {
        val pingStr = if (pingMs in 1..8999) "${pingMs} мс" else "—"
        val srcShort = if (source.isNotBlank()) " · $source" else ""
        return "$host:$port ($pingStr$srcShort)"
    }
}

data class TelegramMtprotoProxy(
    val server: String,
    val port: Int,
    val secret: String,
    val pingMs: Int = 9999,
    val source: String = "",
    val ok: Boolean = true
) {
    fun key(): String = "$server:$port:${secret.take(12)}"
    fun toTgUri(): String = "tg://proxy?server=$server&port=$port&secret=$secret"
    fun displayLabel(): String {
        val pingStr = if (pingMs in 1..8999) "${pingMs} мс" else "—"
        val tlsTag = if (secret.startsWith("ee", ignoreCase = true)) "FakeTLS" else "MTProto"
        return "★ $server:$port · $pingStr · $tlsTag"
    }
}

data class TelegramRuntimeSnapshot(
    val relayRunning: Boolean = false,
    val mode: TelegramProxyMode = TelegramProxyMode.AUTO_VPN_TRANSPARENT,
    val activeSocks: TelegramSocksProxy? = null,
    val poolSize: Int = 0,
    val totalSwitches: Int = 0,
    val lastCheckMs: Long = 0L,
    val statusText: String = "Ожидание запуска",
    val isChecking: Boolean = false,
    val isConfirmed: Boolean = false
)
