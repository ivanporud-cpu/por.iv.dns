package ru.muratoptimizer.smartdns.mirage

import android.content.Context

data class VkGroupSlot(
    val token: String = "",
    val groupId: Long = 0L
) {
    val isReady: Boolean get() = token.startsWith("vk1.") && groupId > 0L
}

data class MirageVkConfig(
    val transport: String = MirageVkPrefs.TRANSPORT_DISK,
    val groups: List<VkGroupSlot> = listOf(
        VkGroupSlot(token = "", groupId = 244405883L),
        VkGroupSlot(),
        VkGroupSlot(),
        VkGroupSlot()
    ),
    val userId: Long = 0L,
    val apiHost: String = MirageVkPrefs.DEFAULT_API_HOST,
    val packetMode: String = MirageVkPrefs.PACKET_MODE_HYBRID,
    val maxDocKb: Int = 1024,
    val docThresholdKb: Int = 3,
    val vkRps: Float = 3.0f
) {
    val isVkMode: Boolean get() = transport == MirageVkPrefs.TRANSPORT_VK_LP
    val tokenPhone: String get() = groups.firstOrNull()?.token.orEmpty()
    val groupId: Long get() = groups.firstOrNull()?.groupId ?: 0L

    fun activeGroups(): List<VkGroupSlot> =
        groups.filter { it.isReady }.distinctBy { "${it.groupId}:${it.token}" }

    val isVkReady: Boolean get() = userId > 0L && activeGroups().isNotEmpty()
}

object MirageVkPrefs {
    const val MAX_GROUPS = 4
    const val TRANSPORT_DISK = "disk"
    const val TRANSPORT_VK_LP = "vk_lp"
    const val DEFAULT_API_HOST = "api.vk.com"
    const val VK_TOKEN_SENTINEL = "__VK_LP__"

    const val PACKET_MODE_HYBRID = "hybrid"
    const val PACKET_MODE_ANTIFLOOD = "docs_only"
    const val PACKET_MODE_TEXT_ONLY = "text_only"

    private const val PREFS_NAME = "porivnet_mirage_vk_prefs"
    private const val KEY_TRANSPORT = "transport"
    private const val KEY_TOKEN_PHONE = "vk_token_phone"
    private const val KEY_GROUP_ID = "vk_group_id"
    private const val KEY_USER_ID = "vk_user_id"
    private const val KEY_API_HOST = "vk_api_host"
    private const val KEY_PACKET_MODE = "vk_packet_mode"
    private const val KEY_MAX_DOC_KB = "vk_max_doc_kb"
    private const val KEY_DOC_THRESHOLD_KB = "vk_doc_threshold_kb"
    private const val KEY_VK_RPS = "vk_rps"

    fun normalizePacketMode(raw: String?): String = when (raw?.trim()) {
        PACKET_MODE_ANTIFLOOD -> PACKET_MODE_ANTIFLOOD
        PACKET_MODE_TEXT_ONLY -> PACKET_MODE_TEXT_ONLY
        else -> PACKET_MODE_HYBRID
    }

    fun extractTokensFromText(raw: String): List<String> {
        val out = ArrayList<String>()
        val cur = StringBuilder()
        for (rawLine in raw.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty()) {
                if (cur.isNotEmpty()) {
                    out.add(cur.toString())
                    cur.setLength(0)
                }
                continue
            }
            if (line.startsWith("vk1.")) {
                if (cur.isNotEmpty()) {
                    out.add(cur.toString())
                    cur.setLength(0)
                }
                cur.append(line)
            } else if (cur.isNotEmpty()) {
                cur.append(line)
            }
        }
        if (cur.isNotEmpty()) out.add(cur.toString())
        return out.filter { it.length > 40 }
    }

    fun load(context: Context): MirageVkConfig {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val tr = sp.getString(KEY_TRANSPORT, TRANSPORT_DISK).orEmpty().trim()
            .let { if (it == TRANSPORT_VK_LP) TRANSPORT_VK_LP else TRANSPORT_DISK }
        val host = sp.getString(KEY_API_HOST, DEFAULT_API_HOST).orEmpty().trim()
            .removePrefix("https://").removePrefix("http://").substringBefore('/')
            .ifEmpty { DEFAULT_API_HOST }
        val pMode = normalizePacketMode(sp.getString(KEY_PACKET_MODE, PACKET_MODE_HYBRID))
        val maxDoc = sp.getInt(KEY_MAX_DOC_KB, 1024).coerceIn(16, 1024)
        val thr = sp.getInt(KEY_DOC_THRESHOLD_KB, 3).coerceIn(1, 64)
        val rps = sp.getFloat(KEY_VK_RPS, 3.0f).coerceIn(0.5f, 12.0f)

        val g0Tok = sp.getString("vk_token_0", null) ?: sp.getString(KEY_TOKEN_PHONE, "").orEmpty()
        val g0Id = if (sp.contains("vk_group_id_0")) sp.getLong("vk_group_id_0", 0L) else sp.getLong(KEY_GROUP_ID, 244405883L)

        val slots = ArrayList<VkGroupSlot>(MAX_GROUPS)
        slots.add(VkGroupSlot(token = g0Tok.trim(), groupId = g0Id.coerceAtLeast(0L)))
        for (i in 1 until MAX_GROUPS) {
            val t = sp.getString("vk_token_$i", "").orEmpty().trim()
            val gid = sp.getLong("vk_group_id_$i", 0L).coerceAtLeast(0L)
            slots.add(VkGroupSlot(token = t, groupId = gid))
        }

        return MirageVkConfig(
            transport = tr,
            groups = slots,
            userId = sp.getLong(KEY_USER_ID, 0L).coerceAtLeast(0L),
            apiHost = host,
            packetMode = pMode,
            maxDocKb = maxDoc,
            docThresholdKb = thr,
            vkRps = rps
        )
    }

    fun save(context: Context, cfg: MirageVkConfig) {
        val cleanHost = cfg.apiHost.trim()
            .removePrefix("https://").removePrefix("http://").substringBefore('/')
            .ifEmpty { DEFAULT_API_HOST }
        val padded = List(MAX_GROUPS) { idx ->
            val g = cfg.groups.getOrNull(idx) ?: VkGroupSlot()
            VkGroupSlot(token = g.token.trim(), groupId = g.groupId.coerceAtLeast(0L))
        }
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val ed = sp.edit()
            .putString(KEY_TRANSPORT, if (cfg.isVkMode) TRANSPORT_VK_LP else TRANSPORT_DISK)
            .putString(KEY_TOKEN_PHONE, padded[0].token)
            .putLong(KEY_GROUP_ID, padded[0].groupId)
            .putLong(KEY_USER_ID, cfg.userId.coerceAtLeast(0L))
            .putString(KEY_API_HOST, cleanHost)
            .putString(KEY_PACKET_MODE, normalizePacketMode(cfg.packetMode))
            .putInt(KEY_MAX_DOC_KB, cfg.maxDocKb.coerceIn(16, 1024))
            .putInt(KEY_DOC_THRESHOLD_KB, cfg.docThresholdKb.coerceIn(1, 64))
            .putFloat(KEY_VK_RPS, cfg.vkRps.coerceIn(0.5f, 12.0f))

        for (i in 0 until MAX_GROUPS) {
            ed.putString("vk_token_$i", padded[i].token)
            ed.putLong("vk_group_id_$i", padded[i].groupId)
        }
        ed.apply()
    }
}
