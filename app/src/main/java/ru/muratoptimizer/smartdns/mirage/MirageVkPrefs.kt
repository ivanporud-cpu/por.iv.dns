package ru.muratoptimizer.smartdns.mirage

import android.content.Context

data class VkGroupSlot(
    val token: String = "",
    val groupId: Long = 0L
) {
    val isReady: Boolean get() = token.startsWith("vk1.") && groupId > 0L
}

data class MirageVkConfig(
    val transport: String = MirageVkPrefs.TRANSPORT_VK_TURN,
    val groups: List<VkGroupSlot> = listOf(
        VkGroupSlot(token = "", groupId = 244405883L),
        VkGroupSlot(),
        VkGroupSlot(),
        VkGroupSlot()
    ),
    val userId: Long = 0L,
    val apiHost: String = MirageVkPrefs.DEFAULT_API_HOST,
    val packetMode: String = MirageVkPrefs.PACKET_MODE_HYBRID,
    val maxDocKb: Int = 384,
    val docThresholdKb: Int = 3,
    val vkRps: Float = 0.7f,
    // --- VK-TURN (RTP Multi-Channel) ---
    val turnInvite: String = "",
    val turnTransportOverride: String = MirageVkPrefs.TURN_TR_AUTO,
    val turnYadiskToken: String = "",
    val turnYadiskPath: String = MirageVkPrefs.DEFAULT_TURN_YADISK_PATH,
    val turnAutoSyncYadisk: Boolean = true
) {
    val isTurnMode: Boolean get() = transport == MirageVkPrefs.TRANSPORT_VK_TURN
    val isVkMode: Boolean get() = transport == MirageVkPrefs.TRANSPORT_VK_LP
    val isDiskMode: Boolean get() = transport == MirageVkPrefs.TRANSPORT_DISK
    val tokenPhone: String get() = groups.firstOrNull()?.token.orEmpty()
    val groupId: Long get() = groups.firstOrNull()?.groupId ?: 0L

    fun activeGroups(): List<VkGroupSlot> =
        groups.filter { it.isReady }.distinctBy { "${it.groupId}:${it.token}" }

    val isVkReady: Boolean get() = userId > 0L && activeGroups().isNotEmpty()
    val isTurnReady: Boolean
        get() = turnInvite.isNotBlank() || (turnAutoSyncYadisk && turnYadiskToken.isNotBlank())
}

object MirageVkPrefs {
    const val MAX_GROUPS = 4
    const val TRANSPORT_DISK = "disk"
    const val TRANSPORT_VK_LP = "vk_lp"
    const val TRANSPORT_VK_TURN = "vk_turn"
    const val DEFAULT_API_HOST = "api.vk.com"
    const val VK_TOKEN_SENTINEL = "__VK_LP__"

    const val TURN_TR_AUTO = "auto"
    const val TURN_TR_UDP = "udp"
    const val TURN_TR_TLS = "tls"
    const val TURN_TR_TCP = "tcp"
    const val DEFAULT_TURN_YADISK_PATH = "/PorivNet/mirage_turn.json"
    const val DEFAULT_TURN_YADISK_TOKEN = "y0__wgBEKHshaAHGNuWAyCrjJiwGjDzmKv3CEjD4dkFXt1VI_TUsNJWhPd3koCW"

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

    private const val KEY_TURN_INVITE = "vk_turn_invite"
    private const val KEY_TURN_TR_OVERRIDE = "vk_turn_tr_override"
    private const val KEY_TURN_YADISK_TOKEN = "vk_turn_yadisk_token"
    private const val KEY_TURN_YADISK_PATH = "vk_turn_yadisk_path"
    private const val KEY_TURN_AUTO_SYNC = "vk_turn_auto_sync"
    private const val KEY_TURN_AUTO_MOBILE = "vk_turn_auto_mobile"
    private const val KEY_TURN_MANUAL_OVERRIDE = "vk_turn_manual_override"
    private const val KEY_OPTIMAL_DEFAULTS_V1114C = "vk_turn_optimal_defaults_v1114c"
    private const val KEY_OPTIMAL_DEFAULTS_V1114F = "vk_turn_optimal_defaults_v1114f"
    private const val KEY_LAST_YADISK_LOG_NAME = "vk_turn_last_yadisk_log_name"
    private const val KEY_LAST_YADISK_LOG_TS = "vk_turn_last_yadisk_log_ts"
    private const val KEY_LAST_INVITE_SYNC_MS = "vk_turn_last_invite_sync_ms"
    private const val KEY_DEVICE_KEY = "vk_turn_device_key"
    private const val KEY_PREFERRED_SLOT_ID = "vk_turn_preferred_slot_id"
    private const val KEY_LAST_YADISK_LOG_VIA = "vk_turn_last_yadisk_log_via"
    private const val KEY_CACHED_POOL_SLOTS = "vk_turn_cached_pool_slots_json"
    private const val KEY_VK_TURN_ARMED = "vk_turn_armed_independent_v1117"
    private const val KEY_MAIN_PORIVNET_WANTED = "main_porivnet_wanted_v1117"
    private const val KEY_VK_TURN_FORCE_WIFI = "vk_turn_force_wifi_v1117"
    private const val KEY_PRIORITY_SERVER = "vk_turn_priority_server_v1"
    private const val KEY_KNOWN_POOL_SERVERS = "vk_turn_known_pool_servers_v1"

    fun normalizeTransport(raw: String?): String = when (raw?.trim()) {
        TRANSPORT_VK_TURN -> TRANSPORT_VK_TURN
        TRANSPORT_VK_LP -> TRANSPORT_VK_LP
        else -> TRANSPORT_DISK
    }

    fun normalizeTurnOverride(raw: String?): String = when (raw?.trim()?.lowercase()) {
        TURN_TR_UDP -> TURN_TR_UDP
        TURN_TR_TLS -> TURN_TR_TLS
        TURN_TR_TCP -> TURN_TR_TCP
        else -> TURN_TR_AUTO
    }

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
        val tr = normalizeTransport(sp.getString(KEY_TRANSPORT, TRANSPORT_VK_TURN))
        val host = sp.getString(KEY_API_HOST, DEFAULT_API_HOST).orEmpty().trim()
            .removePrefix("https://").removePrefix("http://").substringBefore('/')
            .ifEmpty { DEFAULT_API_HOST }
        val pMode = normalizePacketMode(sp.getString(KEY_PACKET_MODE, PACKET_MODE_HYBRID))
        val maxDoc = sp.getInt(KEY_MAX_DOC_KB, 384).coerceIn(16, 1024)
        val thr = sp.getInt(KEY_DOC_THRESHOLD_KB, 3).coerceIn(1, 64)
        val rps = sp.getFloat(KEY_VK_RPS, 0.7f).coerceIn(0.2f, 12.0f)

        val g0Tok = sp.getString("vk_token_0", null) ?: sp.getString(KEY_TOKEN_PHONE, "").orEmpty()
        val g0Id = if (sp.contains("vk_group_id_0")) sp.getLong("vk_group_id_0", 0L) else sp.getLong(KEY_GROUP_ID, 244405883L)

        val slots = ArrayList<VkGroupSlot>(MAX_GROUPS)
        slots.add(VkGroupSlot(token = g0Tok.trim(), groupId = g0Id.coerceAtLeast(0L)))
        for (i in 1 until MAX_GROUPS) {
            val t = sp.getString("vk_token_$i", "").orEmpty().trim()
            val gid = sp.getLong("vk_group_id_$i", 0L).coerceAtLeast(0L)
            slots.add(VkGroupSlot(token = t, groupId = gid))
        }

        val turnInvite = sp.getString(KEY_TURN_INVITE, "").orEmpty().trim()
        val turnTr = normalizeTurnOverride(sp.getString(KEY_TURN_TR_OVERRIDE, TURN_TR_AUTO))
        val ydTok = sp.getString(KEY_TURN_YADISK_TOKEN, DEFAULT_TURN_YADISK_TOKEN).orEmpty().trim()
            .ifEmpty { DEFAULT_TURN_YADISK_TOKEN }
        val ydPath = sp.getString(KEY_TURN_YADISK_PATH, DEFAULT_TURN_YADISK_PATH).orEmpty().trim()
            .ifEmpty { DEFAULT_TURN_YADISK_PATH }
        val ydAuto = sp.getBoolean(KEY_TURN_AUTO_SYNC, true)

        return MirageVkConfig(
            transport = tr,
            groups = slots,
            userId = sp.getLong(KEY_USER_ID, 0L).coerceAtLeast(0L),
            apiHost = host,
            packetMode = pMode,
            maxDocKb = maxDoc,
            docThresholdKb = thr,
            vkRps = rps,
            turnInvite = turnInvite,
            turnTransportOverride = turnTr,
            turnYadiskToken = ydTok,
            turnYadiskPath = ydPath,
            turnAutoSyncYadisk = ydAuto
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
            .putString(KEY_TRANSPORT, normalizeTransport(cfg.transport))
            .putString(KEY_TOKEN_PHONE, padded[0].token)
            .putLong(KEY_GROUP_ID, padded[0].groupId)
            .putLong(KEY_USER_ID, cfg.userId.coerceAtLeast(0L))
            .putString(KEY_API_HOST, cleanHost)
            .putString(KEY_PACKET_MODE, normalizePacketMode(cfg.packetMode))
            .putInt(KEY_MAX_DOC_KB, cfg.maxDocKb.coerceIn(16, 1024))
            .putInt(KEY_DOC_THRESHOLD_KB, cfg.docThresholdKb.coerceIn(1, 64))
            .putFloat(KEY_VK_RPS, cfg.vkRps.coerceIn(0.2f, 12.0f))
            .putString(KEY_TURN_INVITE, cfg.turnInvite.trim())
            .putString(KEY_TURN_TR_OVERRIDE, normalizeTurnOverride(cfg.turnTransportOverride))
            .putString(KEY_TURN_YADISK_TOKEN, cfg.turnYadiskToken.trim())
            .putString(KEY_TURN_YADISK_PATH, cfg.turnYadiskPath.trim().ifEmpty { DEFAULT_TURN_YADISK_PATH })
            .putBoolean(KEY_TURN_AUTO_SYNC, cfg.turnAutoSyncYadisk)

        for (i in 0 until MAX_GROUPS) {
            ed.putString("vk_token_$i", padded[i].token)
            ed.putLong("vk_group_id_$i", padded[i].groupId)
        }
        ed.apply()
    }

    fun isAutoMobileEnabled(context: Context): Boolean {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getBoolean(KEY_TURN_AUTO_MOBILE, false)
    }

    fun setAutoMobileEnabled(context: Context, enabled: Boolean) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_TURN_AUTO_MOBILE, enabled).apply()
    }

    fun getManualOverrideTransport(context: Context): String {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getString(KEY_TURN_MANUAL_OVERRIDE, "").orEmpty()
    }

    fun setManualOverrideTransport(context: Context, transportKey: String) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putString(KEY_TURN_MANUAL_OVERRIDE, transportKey).apply()
    }

    fun clearManualOverrideTransport(context: Context) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().remove(KEY_TURN_MANUAL_OVERRIDE).apply()
    }

    fun hasAppliedOptimalDefaultsV1114c(context: Context): Boolean {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getBoolean(KEY_OPTIMAL_DEFAULTS_V1114C, false)
    }

    fun markOptimalDefaultsV1114cApplied(context: Context) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_OPTIMAL_DEFAULTS_V1114C, true).apply()
    }

    fun hasAppliedOptimalDefaultsV1114f(context: Context): Boolean {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getBoolean(KEY_OPTIMAL_DEFAULTS_V1114F, false)
    }

    fun markOptimalDefaultsV1114fApplied(context: Context) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_OPTIMAL_DEFAULTS_V1114F, true).apply()
    }

    fun saveLastUploadedLog(context: Context, fileName: String, tsMs: Long = System.currentTimeMillis()) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit()
            .putString(KEY_LAST_YADISK_LOG_NAME, fileName.trim())
            .putLong(KEY_LAST_YADISK_LOG_TS, tsMs)
            .apply()
    }

    fun getLastUploadedLog(context: Context): Pair<String, Long> {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val name = sp.getString(KEY_LAST_YADISK_LOG_NAME, "").orEmpty().trim()
        val ts = sp.getLong(KEY_LAST_YADISK_LOG_TS, 0L)
        return name to ts
    }

    fun markInviteSyncedNow(context: Context, tsMs: Long = System.currentTimeMillis()) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putLong(KEY_LAST_INVITE_SYNC_MS, tsMs).apply()
    }

    fun getLastInviteSyncMs(context: Context): Long {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getLong(KEY_LAST_INVITE_SYNC_MS, 0L)
    }

    fun getOrCreateDeviceKey(context: Context): String {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val cur = sp.getString(KEY_DEVICE_KEY, "").orEmpty().trim()
        if (cur.isNotEmpty()) return cur
        val model = (android.os.Build.MODEL ?: "android").trim().replace(Regex("[^A-Za-z0-9_-]+"), "_")
        val rnd = java.util.UUID.randomUUID().toString().replace("-", "").take(8)
        val created = "${model}_$rnd"
        sp.edit().putString(KEY_DEVICE_KEY, created).apply()
        return created
    }

    fun getPreferredSlotId(context: Context): Int {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getInt(KEY_PREFERRED_SLOT_ID, 0).coerceIn(0, 8)
    }

    fun savePreferredSlotId(context: Context, slotId: Int) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putInt(KEY_PREFERRED_SLOT_ID, slotId.coerceIn(0, 8)).apply()
    }

    fun saveLastUploadedLogVia(context: Context, via: String) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putString(KEY_LAST_YADISK_LOG_VIA, via.trim()).apply()
    }

    fun getLastUploadedLogVia(context: Context): String {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getString(KEY_LAST_YADISK_LOG_VIA, "").orEmpty().trim()
    }

    fun saveCachedPoolCandidates(context: Context, cands: List<MirageTurnInviteParser.SlotCandidate>) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val arr = org.json.JSONArray()
        for (c in cands) {
            val jo = org.json.JSONObject()
                .put("id", c.slotId)
                .put("tok", c.token)
                .put("src", c.source)
                .put("ts", c.poolTs)
                .put("cli", c.clients)
            if (c.serverName.isNotBlank()) jo.put("srv", c.serverName.trim())
            if (c.pcId.isNotBlank()) jo.put("pc", c.pcId.trim())
            arr.put(jo)
        }
        sp.edit().putString(KEY_CACHED_POOL_SLOTS, arr.toString()).apply()
    }

    fun loadCachedPoolCandidates(context: Context): List<MirageTurnInviteParser.SlotCandidate> {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val raw = sp.getString(KEY_CACHED_POOL_SLOTS, "").orEmpty().trim()
        if (raw.isEmpty()) return emptyList()
        val out = mutableListOf<MirageTurnInviteParser.SlotCandidate>()
        try {
            val arr = org.json.JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val sid = o.optInt("id", 0)
                val tok = o.optString("tok", "").trim()
                val src = o.optString("src", "кэш")
                val ts = o.optLong("ts", 0L)
                val cli = o.optInt("cli", 0)
                val srv = o.optString("srv", "").trim()
                val pc = o.optString("pc", "").trim()
                if (sid > 0 && tok.startsWith("mirage-turn://")) {
                    try {
                        val cfg = MirageTurnInviteParser.decodeInviteToken(tok)
                        val effSrv = srv.ifBlank { cfg.serverName }.ifBlank { pc }
                        out.add(MirageTurnInviteParser.SlotCandidate(cfg, tok, sid, src, ts, clients = cli, serverName = effSrv, pcId = pc))
                    } catch (_: Exception) {}
                }
            }
        } catch (_: Exception) {}
        return out
    }

    /** Имя приоритетного ПК-сервера (пустая строка = АВТО-режим). */
    fun getPriorityServer(context: Context): String {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getString(KEY_PRIORITY_SERVER, "").orEmpty().trim()
    }

    fun setPriorityServer(context: Context, serverName: String) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val clean = serverName.trim().take(40)
        if (clean.isEmpty()) {
            sp.edit().remove(KEY_PRIORITY_SERVER).apply()
        } else {
            sp.edit().putString(KEY_PRIORITY_SERVER, clean).apply()
        }
    }

    fun recordKnownPoolServers(context: Context, names: Collection<String>) {
        val cleanNew = names.map { it.trim().take(40) }.filter { it.isNotEmpty() }
        if (cleanNew.isEmpty()) return
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val merged = LinkedHashMap<String, String>()
        for (existing in loadKnownPoolServers(context)) {
            merged[existing.lowercase()] = existing
        }
        for (nm in cleanNew) {
            merged.putIfAbsent(nm.lowercase(), nm)
        }
        val arr = org.json.JSONArray()
        merged.values.sortedBy { it.lowercase() }.take(16).forEach { arr.put(it) }
        sp.edit().putString(KEY_KNOWN_POOL_SERVERS, arr.toString()).apply()
    }

    fun removeKnownPoolServer(context: Context, serverName: String) {
        val tgt = serverName.trim().lowercase()
        if (tgt.isEmpty()) return
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val kept = loadKnownPoolServers(context).filterNot { it.lowercase() == tgt }
        val arr = org.json.JSONArray()
        kept.forEach { arr.put(it) }
        val ed = sp.edit().putString(KEY_KNOWN_POOL_SERVERS, arr.toString())
        if (sp.getString(KEY_PRIORITY_SERVER, "").orEmpty().trim().lowercase() == tgt) {
            ed.remove(KEY_PRIORITY_SERVER)
        }
        ed.apply()
    }

    fun loadKnownPoolServers(context: Context): List<String> {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val raw = sp.getString(KEY_KNOWN_POOL_SERVERS, "").orEmpty().trim()
        if (raw.isEmpty()) return emptyList()
        val out = mutableListOf<String>()
        try {
            val arr = org.json.JSONArray(raw)
            for (i in 0 until arr.length()) {
                val nm = arr.optString(i, "").trim()
                if (nm.isNotEmpty()) out.add(nm)
            }
        } catch (_: Exception) {}
        return out
    }

    fun isVkTurnArmed(context: Context): Boolean {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getBoolean(KEY_VK_TURN_ARMED, false)
    }

    fun setVkTurnArmed(context: Context, armed: Boolean) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_VK_TURN_ARMED, armed).commit()
    }

    fun isMainPorivNetWanted(context: Context): Boolean {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return sp.getBoolean(KEY_MAIN_PORIVNET_WANTED, false)
    }

    fun setMainPorivNetWanted(context: Context, wanted: Boolean) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_MAIN_PORIVNET_WANTED, wanted).commit()
    }

    fun isVkTurnForceWifi(context: Context): Boolean {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (sp.contains(KEY_VK_TURN_FORCE_WIFI)) {
            return sp.getBoolean(KEY_VK_TURN_FORCE_WIFI, false)
        }
        // На Android TV нет мобильной сети LTE — по умолчанию разрешаем туннель VK-TURN по Wi-Fi / Ethernet!
        return ru.muratoptimizer.smartdns.UiMotionHelper.isTv(context)
    }

    fun setVkTurnForceWifi(context: Context, force: Boolean) {
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_VK_TURN_FORCE_WIFI, force).commit()
    }

    /** Читает человеческое/маркетинговое имя телефона из Android Settings (DEVICE_NAME), иначе Build.MODEL. */
    fun getFriendlyDeviceName(context: Context): String {
        val sysName = try {
            android.provider.Settings.Global.getString(context.contentResolver, android.provider.Settings.Global.DEVICE_NAME)
                .orEmpty().trim()
        } catch (_: Exception) { "" }
        val chosen = if (sysName.isNotBlank() && !sysName.equals("unknown", ignoreCase = true)) {
            sysName
        } else {
            (android.os.Build.MODEL ?: "Android").trim()
        }
        return chosen.replace(Regex("[\r\n\t|]+"), " ").trim().take(24).ifBlank { "Android" }
    }
}
