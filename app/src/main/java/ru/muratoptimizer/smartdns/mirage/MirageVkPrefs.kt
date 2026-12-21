package ru.muratoptimizer.smartdns.mirage

import android.content.Context

data class MirageVkConfig(
    val transport: String = MirageVkPrefs.TRANSPORT_DISK,
    val tokenPhone: String = "",
    val groupId: Long = 244405883L,
    val userId: Long = 0L,
    val apiHost: String = MirageVkPrefs.DEFAULT_API_HOST
) {
    val isVkMode: Boolean get() = transport == MirageVkPrefs.TRANSPORT_VK_LP
    val isVkReady: Boolean get() = tokenPhone.startsWith("vk1.") && groupId > 0L && userId > 0L
}

object MirageVkPrefs {
    const val TRANSPORT_DISK = "disk"
    const val TRANSPORT_VK_LP = "vk_lp"
    const val DEFAULT_API_HOST = "api.vk.com"
    const val VK_TOKEN_SENTINEL = "__VK_LP__"

    private const val PREFS_NAME = "porivnet_mirage_vk_prefs"
    private const val KEY_TRANSPORT = "transport"
    private const val KEY_TOKEN_PHONE = "vk_token_phone"
    private const val KEY_GROUP_ID = "vk_group_id"
    private const val KEY_USER_ID = "vk_user_id"
    private const val KEY_API_HOST = "vk_api_host"

    fun load(context: Context): MirageVkConfig {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val tr = sp.getString(KEY_TRANSPORT, TRANSPORT_DISK).orEmpty().trim()
            .let { if (it == TRANSPORT_VK_LP) TRANSPORT_VK_LP else TRANSPORT_DISK }
        val host = sp.getString(KEY_API_HOST, DEFAULT_API_HOST).orEmpty().trim()
            .removePrefix("https://").removePrefix("http://").substringBefore('/')
            .ifEmpty { DEFAULT_API_HOST }
        return MirageVkConfig(
            transport = tr,
            tokenPhone = sp.getString(KEY_TOKEN_PHONE, "").orEmpty().trim(),
            groupId = sp.getLong(KEY_GROUP_ID, 244405883L),
            userId = sp.getLong(KEY_USER_ID, 0L),
            apiHost = host
        )
    }

    fun save(context: Context, cfg: MirageVkConfig) {
        val cleanHost = cfg.apiHost.trim()
            .removePrefix("https://").removePrefix("http://").substringBefore('/')
            .ifEmpty { DEFAULT_API_HOST }
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit()
            .putString(KEY_TRANSPORT, if (cfg.isVkMode) TRANSPORT_VK_LP else TRANSPORT_DISK)
            .putString(KEY_TOKEN_PHONE, cfg.tokenPhone.trim())
            .putLong(KEY_GROUP_ID, cfg.groupId.coerceAtLeast(0L))
            .putLong(KEY_USER_ID, cfg.userId.coerceAtLeast(0L))
            .putString(KEY_API_HOST, cleanHost)
            .apply()
    }
}
