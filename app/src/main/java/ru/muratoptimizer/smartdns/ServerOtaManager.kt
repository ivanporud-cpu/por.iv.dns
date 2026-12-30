package ru.muratoptimizer.smartdns

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.view.KeyEvent
import android.view.View
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject
import ru.muratoptimizer.smartdns.mirage.MirageClient
import ru.muratoptimizer.smartdns.mirage.MirageVkPrefs
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * Нативный центр OTA-обновлений и откатов ПК-серверов Mirage VK-TURN Bridge
 * (вкладка «Сервер» в PorivNet Android).
 * Полная совместимость с протоколом Mirage Server Updater v1.1 (/PorivNet/ota/servers/<pc_id>/):
 * - Обнаружение нескольких ПК-серверов, статус онлайн/офлайн, слоты, маршруты, пульс
 * - Выбор .zip или отдельных .py/.bat/.txt файлов с проверкой целостности, SHA-256 и защитой конфигов
 * - Отправка на выбранный ПК или сразу на все онлайн-серверы (включая работу поверх VK-TURN)
 * - Ускоренный 2с-опрос во время установки, цветной баннер-отчёт, подробный диалог, откат до 5 бэкапов и рестарт
 */
class ServerOtaManager(
    private val activity: AppCompatActivity,
    private val rootView: View,
    private val onPickFirmwareRequested: () -> Unit
) {

    data class BackupRec(
        val id: String,
        val version: String,
        val createdAt: String,
        val sizeKb: Double,
        val target: String = "mirage"
    )

    data class ServerStatusRec(
        val pcId: String,
        val version: String,
        val ts: Double,
        val localIp: String,
        val slotsAlive: Int,
        val slotsTotal: Int,
        val clients: Int,
        val routes: String,
        val uptimeSec: Long,
        val inTray: Boolean,
        val otaState: String,
        val otaMessage: String,
        val lastCmdId: Long,
        val timeStr: String,
        val backups: List<BackupRec>,
        val lastReport: JSONObject?,
        val porivnetVersion: String = "",
        val guardianRunning: Boolean = false,
        val mirageRunning: Boolean = true
    )

    data class FirmwarePkg(
        val sourceLabel: String,
        val version: String,
        val files: List<String>,
        val skipped: List<String>,
        val zipBytes: ByteArray,
        val sha256: String,
        val pkgKind: String = "mirage"
    )

    data class PendingOp(
        val cmdId: Long,
        val action: String,
        val fromVer: String,
        val targetVer: String,
        val sentMs: Long,
        val sentAt: String
    )

    companion object {
        private const val PREFS_OTA = "porivnet_server_ota_v1"
        private const val KEY_BASE_DIR = "ota_base_dir"
        private const val KEY_SELECTED_PC = "ota_selected_pc"
        private const val KEY_ALIASES_JSON = "ota_pc_aliases_json"
        private const val KEY_KNOWN_SERVERS_JSON = "ota_known_servers_json"

        private const val POLL_INTERVAL_MS = 5_000L
        private const val FAST_POLL_INTERVAL_MS = 2_000L
        private const val OP_TIMEOUT_SEC = 95L
        private const val ONLINE_THRESHOLD_SEC = 55.0
        private const val WARN_THRESHOLD_SEC = 95.0

        private val ALLOWED_EXTS = listOf(".py", ".pyw", ".bat", ".ico", ".txt", ".sites", ".list", ".spec")
        private val FORBIDDEN_DIRS = setOf("bin", "__pycache__", "ota_backups", "ota_staging", "client_logs_cache", ".git", "chrome_cdp_profile")
        private val PROTECTED_FILES = setOf(
            "vk_turn_bridge_config.json",
            "known_devices.json",
            "firewall_rules.json",
            "route_rules.json",
            "mirage_autolog.log",
            "mirage_fault.log",
            "vk_turn_bridge_crash.log",
            "ota_runner.log"
        )
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val mainHandler = Handler(Looper.getMainLooper())

    private val directHttp: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(45, TimeUnit.SECONDS)
        .writeTimeout(60, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    private val vkTurnHttp: OkHttpClient = OkHttpClient.Builder()
        .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", MirageClient.LOCAL_MIRAGE_SOCKS_PORT)))
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val fake = MirageClient.allocateFakeIpForHost(hostname)
                if (fake != null) return listOf(fake)
                return Dns.SYSTEM.lookup(hostname)
            }
        })
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .writeTimeout(90, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    private val tvGlobalPill: TextView? = rootView.findViewById(R.id.tvServerOtaGlobalPill)
    private val btnRefresh: TextView? = rootView.findViewById(R.id.btnServerOtaRefresh)
    private val btnSettings: TextView? = rootView.findViewById(R.id.btnServerOtaSettings)

    private val cardBanner: LinearLayout? = rootView.findViewById(R.id.cardServerOtaBanner)
    private val tvRepTitle: TextView? = rootView.findViewById(R.id.tvServerOtaRepTitle)
    private val tvRepBody: TextView? = rootView.findViewById(R.id.tvServerOtaRepBody)
    private val btnRepDetails: TextView? = rootView.findViewById(R.id.btnServerOtaRepDetails)
    private val btnRepReset: TextView? = rootView.findViewById(R.id.btnServerOtaRepReset)

    private val btnRenamePc: TextView? = rootView.findViewById(R.id.btnServerOtaRename)
    private val btnRestartPc: TextView? = rootView.findViewById(R.id.btnServerOtaRestart)
    private val layoutPcList: LinearLayout? = rootView.findViewById(R.id.layoutServerOtaPcList)

    private val btnPickFiles: TextView? = rootView.findViewById(R.id.btnServerOtaPickFiles)
    private val tvPkgInfo: TextView? = rootView.findViewById(R.id.tvServerOtaPkgInfo)
    private val btnClearPkg: TextView? = rootView.findViewById(R.id.btnServerOtaClearPkg)
    private val btnSendOne: TextView? = rootView.findViewById(R.id.btnServerOtaSendOne)
    private val btnSendAll: TextView? = rootView.findViewById(R.id.btnServerOtaSendAll)

    private val spinnerBackups: Spinner? = rootView.findViewById(R.id.spinnerServerOtaBackups)
    private val btnRollback: TextView? = rootView.findViewById(R.id.btnServerOtaRollback)

    private val btnCopyLog: TextView? = rootView.findViewById(R.id.btnServerOtaCopyLog)
    private val btnClearLog: TextView? = rootView.findViewById(R.id.btnServerOtaClearLog)
    private val tvLog: TextView? = rootView.findViewById(R.id.tvServerOtaLog)
    private val svLog: android.widget.ScrollView? = rootView.findViewById(R.id.svServerOtaLog)
    private val statusBar: NeuralStatusBarView? = rootView.findViewById(R.id.serverOtaStatusBar)

    private var tabVisible: Boolean = false
    private var pollingNow: Boolean = false
    private var busySend: Boolean = false
    private var selectedPc: String = ""
    private var baseDir: String = "/PorivNet"
    private val pcAliases = LinkedHashMap<String, String>()
    private var servers: Map<String, ServerStatusRec> = emptyMap()
    private var loadedPkg: FirmwarePkg? = null
    private val pendingOps = LinkedHashMap<String, PendingOp>()
    private val lastLoggedOta = HashMap<String, String>()
    private var activeBannerReport: JSONObject? = null
    private var activeBannerPcId: String = ""
    private var currentBackupItems: List<BackupRec> = emptyList()
    private val logLines = ArrayDeque<String>()

    private val pollRunnable = Runnable { pollOnce() }
    private val pendingTickRunnable = object : Runnable {
        override fun run() {
            if (pendingOps.isEmpty()) return
            checkPendingTimeouts()
            refreshPendingBanner()
            if (pendingOps.isNotEmpty()) {
                mainHandler.postDelayed(this, 1000L)
            }
        }
    }

    init {
        loadPrefs()
        wireClicks()
        resetReportBanner()
        renderPkgState()
        updateActionButtons()
        appendLog("🛰 Центр OTA-обновлений ПК-серверов готов (Яндекс Диск: $baseDir/ota/servers/)")
    }

    fun setTabVisible(visible: Boolean) {
        tabVisible = visible
        if (visible) {
            schedulePoll(immediate = true)
            if (pendingOps.isNotEmpty()) {
                mainHandler.removeCallbacks(pendingTickRunnable)
                mainHandler.post(pendingTickRunnable)
            }
        } else if (pendingOps.isEmpty()) {
            mainHandler.removeCallbacks(pollRunnable)
            mainHandler.removeCallbacks(pendingTickRunnable)
        }
    }

    fun destroy() {
        tabVisible = false
        mainHandler.removeCallbacks(pollRunnable)
        mainHandler.removeCallbacks(pendingTickRunnable)
        scope.cancel()
    }

    private fun loadPrefs() {
        val sp = activity.getSharedPreferences(PREFS_OTA, Context.MODE_PRIVATE)
        val vkCfg = MirageVkPrefs.load(activity)
        val derivedBase = vkCfg.turnYadiskPath.trim().substringBeforeLast('/', "/PorivNet").ifBlank { "/PorivNet" }
        baseDir = sp.getString(KEY_BASE_DIR, derivedBase).orEmpty().trim().ifBlank { "/PorivNet" }
        selectedPc = sp.getString(KEY_SELECTED_PC, "").orEmpty().trim()
        pcAliases.clear()
        val rawAl = sp.getString(KEY_ALIASES_JSON, "").orEmpty().trim()
        if (rawAl.startsWith("{")) {
            try {
                val obj = JSONObject(rawAl)
                val it = obj.keys()
                while (it.hasNext()) {
                    val k = it.next()
                    val v = obj.optString(k, "").trim()
                    if (k.isNotBlank() && v.isNotBlank()) pcAliases[k] = v
                }
            } catch (_: Exception) {}
        }
    }

    private fun savePrefs() {
        val sp = activity.getSharedPreferences(PREFS_OTA, Context.MODE_PRIVATE)
        val obj = JSONObject()
        for ((k, v) in pcAliases) obj.put(k, v)
        val srvMapObj = JSONObject()
        for ((k, v) in servers) {
            srvMapObj.put(k, v.ts.toLong())
        }
        sp.edit()
            .putString(KEY_BASE_DIR, baseDir)
            .putString(KEY_SELECTED_PC, selectedPc)
            .putString(KEY_ALIASES_JSON, obj.toString())
            .putString(KEY_KNOWN_SERVERS_JSON, srvMapObj.toString())
            .apply()
    }

    private fun currentYadiskToken(): String {
        val vkCfg = MirageVkPrefs.load(activity)
        return vkCfg.turnYadiskToken.trim().ifBlank { MirageVkPrefs.DEFAULT_TURN_YADISK_TOKEN }
    }

    private fun wireClicks() {
        svLog?.let { UiMotionHelper.enableSmoothNestedScroll(it) }
        btnRefresh?.setOnClickListener {
            appendLog("🔄 Принудительный опрос серверов…")
            schedulePoll(immediate = true)
        }
        btnSettings?.setOnClickListener { showChannelSettingsDialog() }
        btnRepDetails?.setOnClickListener { showReportDetailsDialog(activeBannerReport, activeBannerPcId) }
        btnRepReset?.setOnClickListener { resetReportBanner() }
        btnRenamePc?.setOnClickListener { showRenameDialog() }
        btnRestartPc?.setOnClickListener { confirmAndSendRestart() }
        btnPickFiles?.setOnClickListener { onPickFirmwareRequested() }
        btnClearPkg?.setOnClickListener {
            loadedPkg = null
            renderPkgState()
            updateActionButtons()
        }
        btnSendOne?.setOnClickListener { confirmAndSendUpdate(allOnline = false) }
        btnSendAll?.setOnClickListener { confirmAndSendUpdate(allOnline = true) }
        btnRollback?.setOnClickListener { confirmAndSendRollback() }
        btnCopyLog?.setOnClickListener {
            val txt = logLines.joinToString("\n")
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("PorivNet_OTA_Log", txt))
            Toast.makeText(activity, "Журнал OTA скопирован", Toast.LENGTH_SHORT).show()
        }
        btnClearLog?.setOnClickListener {
            logLines.clear()
            tvLog?.text = "Журнал очищен."
        }
    }

    /** Приоритет — прямое соединение в обход туннелей (пакет исключён из VPN); VK-TURN только как резерв. */
    private fun executeHttp(req: Request): Response {
        return try {
            directHttp.newCall(req).execute()
        } catch (e: Exception) {
            if (MirageClient.isVkTurnRunning()) {
                try {
                    return vkTurnHttp.newCall(req).execute()
                } catch (e2: Exception) {
                    DiagLogger.w("OTA", "VK-TURN HTTP reserve failed: ${e2.message}")
                }
            }
            throw e
        }
    }

    private fun authHeader(token: String): String {
        val t = token.trim()
        require(t.isNotEmpty()) { "Не указан OAuth-токен Яндекс Диска" }
        return if (t.lowercase().startsWith("oauth ")) t else "OAuth $t"
    }

    private fun normPath(p: String): String {
        var r = p.trim().ifEmpty { "/PorivNet" }
        if (r.startsWith("disk:")) r = r.removePrefix("disk:")
        if (!r.startsWith("/") && !r.startsWith("app:/")) r = "/$r"
        return r
    }

    private fun ydEnsureFolderTree(token: String, folderPath: String) {
        val auth = authHeader(token)
        val segs = normPath(folderPath).trim('/').split('/').filter { it.isNotBlank() }
        var cur = ""
        for (seg in segs) {
            cur += "/$seg"
            try {
                val url = "https://cloud-api.yandex.net/v1/disk/resources?path=${URLEncoder.encode(cur, "UTF-8")}"
                val req = Request.Builder()
                    .url(url)
                    .header("Authorization", auth)
                    .put(ByteArray(0).toRequestBody(null))
                    .build()
                executeHttp(req).close()
            } catch (_: Exception) {}
        }
    }

    private fun ydListSubfolders(token: String, folderPath: String): List<String> {
        val auth = authHeader(token)
        val r = normPath(folderPath).trimEnd('/').ifEmpty { "/" }
        val url = "https://cloud-api.yandex.net/v1/disk/resources?path=${URLEncoder.encode(r, "UTF-8")}" +
            "&limit=30&fields=_embedded.items.name,_embedded.items.type&_t=${System.currentTimeMillis()}"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", auth)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-cache")
            .get()
            .build()
        executeHttp(req).use { resp ->
            if (resp.code == 404) return emptyList()
            if (!resp.isSuccessful) throw RuntimeException("Я.Диск HTTP ${resp.code}")
            val json = JSONObject(resp.body?.string().orEmpty())
            val items = json.optJSONObject("_embedded")?.optJSONArray("items") ?: return emptyList()
            val out = ArrayList<String>()
            for (i in 0 until items.length()) {
                val it = items.optJSONObject(i) ?: continue
                if (it.optString("type") == "dir") {
                    val nm = it.optString("name", "").trim()
                    if (nm.isNotEmpty()) out.add(nm)
                }
            }
            return out
        }
    }

    private fun ydDownloadJson(token: String, remotePath: String): JSONObject? {
        val auth = authHeader(token)
        val r = normPath(remotePath)
        val url = "https://cloud-api.yandex.net/v1/disk/resources/download?path=${URLEncoder.encode(r, "UTF-8")}&_t=${System.currentTimeMillis()}"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", auth)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-cache")
            .get()
            .build()
        val href = executeHttp(req).use { resp ->
            if (resp.code == 404) return null
            if (!resp.isSuccessful) throw RuntimeException("download href HTTP ${resp.code}")
            JSONObject(resp.body?.string().orEmpty()).optString("href", "").trim()
        }
        if (href.isEmpty()) return null
        val req2 = Request.Builder().url(href).header("Cache-Control", "no-cache").get().build()
        executeHttp(req2).use { r2 ->
            if (!r2.isSuccessful) throw RuntimeException("download HTTP ${r2.code}")
            val txt = r2.body?.string().orEmpty().trimStart('\uFEFF')
            if (txt.isBlank()) return null
            return JSONObject(txt)
        }
    }

    private fun ydUploadBytes(token: String, remotePath: String, data: ByteArray, contentType: String) {
        val auth = authHeader(token)
        val r = normPath(remotePath)
        val stripped = r.trimStart('/')
        if (stripped.contains('/')) {
            val parent = "/" + stripped.substringBeforeLast('/')
            ydEnsureFolderTree(token, parent)
        }
        val url = "https://cloud-api.yandex.net/v1/disk/resources/upload?path=${URLEncoder.encode(r, "UTF-8")}&overwrite=true&_t=${System.currentTimeMillis()}"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", auth)
            .header("Accept", "application/json")
            .get()
            .build()
        val href = executeHttp(req).use { resp ->
            if (!resp.isSuccessful) throw RuntimeException("upload href HTTP ${resp.code}")
            JSONObject(resp.body?.string().orEmpty()).optString("href", "").trim()
        }
        if (href.isEmpty()) throw RuntimeException("Я.Диск не вернул ссылку загрузки")
        val putReq = Request.Builder()
            .url(href)
            .put(data.toRequestBody(contentType.toMediaType()))
            .build()
        executeHttp(putReq).use { putResp ->
            if (putResp.code !in listOf(200, 201, 202)) {
                throw RuntimeException("Ошибка загрузки: HTTP ${putResp.code}")
            }
        }
    }

    private fun ydUploadJson(token: String, remotePath: String, obj: JSONObject) {
        ydUploadBytes(token, remotePath, obj.toString().toByteArray(Charsets.UTF_8), "application/json; charset=utf-8")
    }

    /**
     * Удаляет папку сервера с Яндекс Диска (DELETE /v1/disk/resources?path=...&permanently=true).
     * Поддерживает синхронный (204/404) и асинхронный (202 + опрос операции) ответы, а также фолбэк в Корзину.
     */
    private fun ydDeleteResource(token: String, remotePath: String) {
        val auth = authHeader(token)
        val r = normPath(remotePath).trimEnd('/')
        require(r.length > 1 && r.contains("/ota/servers/")) { "Небезопасный путь удаления: $r" }

        fun sendDelete(permanently: Boolean): Pair<Int, String> {
            val permQ = if (permanently) "&permanently=true" else ""
            val url = "https://cloud-api.yandex.net/v1/disk/resources?path=${URLEncoder.encode(r, "UTF-8")}$permQ&_t=${System.currentTimeMillis()}"
            val req = Request.Builder()
                .url(url)
                .header("Authorization", auth)
                .header("Accept", "application/json")
                .delete()
                .build()
            executeHttp(req).use { resp ->
                return resp.code to resp.body?.string().orEmpty()
            }
        }

        var (code, body) = sendDelete(permanently = true)
        if (code == 400 || code == 403) {
            // Фолбэк: перемещение в Корзину Я.Диска также мгновенно убирает папку из /ota/servers/
            val fb = sendDelete(permanently = false)
            code = fb.first
            body = fb.second
        }
        if (code == 204 || code == 404) return
        if (code == 202) {
            val opHref = try { JSONObject(body).optString("href", "").trim() } catch (_: Exception) { "" }
            if (opHref.isNotEmpty()) {
                val deadline = System.currentTimeMillis() + 12_000L
                while (System.currentTimeMillis() < deadline) {
                    try { Thread.sleep(500L) } catch (_: InterruptedException) { break }
                    val opReq = Request.Builder()
                        .url(opHref)
                        .header("Authorization", auth)
                        .header("Accept", "application/json")
                        .get()
                        .build()
                    val st = try {
                        executeHttp(opReq).use { opResp ->
                            if (opResp.isSuccessful) JSONObject(opResp.body?.string().orEmpty()).optString("status", "") else ""
                        }
                    } catch (_: Exception) { "" }
                    if (st == "success") return
                    if (st == "failed") throw RuntimeException("Яндекс Диск не смог завершить удаление папки")
                }
            }
            return
        }
        throw RuntimeException("Ошибка удаления на Я.Диске: HTTP $code")
    }

    private fun schedulePoll(immediate: Boolean = false) {
        mainHandler.removeCallbacks(pollRunnable)
        if (!tabVisible && pendingOps.isEmpty()) return
        val delay = when {
            immediate -> 150L
            pendingOps.isNotEmpty() -> FAST_POLL_INTERVAL_MS
            else -> POLL_INTERVAL_MS
        }
        mainHandler.postDelayed(pollRunnable, delay)
    }

    private fun pollOnce() {
        if (pollingNow || (!tabVisible && pendingOps.isEmpty())) return
        val tok = currentYadiskToken()
        val base = baseDir.trimEnd('/')
        if (tok.isBlank()) {
            tvGlobalPill?.text = "Нет токена"
            tvGlobalPill?.setTextColor(Color.parseColor("#F87171"))
            return
        }
        pollingNow = true
        if (servers.isEmpty()) statusBar?.showBusy("Считываю список ПК-серверов с Я.Диска…", NeuralStatusBarView.Mode.READING)
        scope.launch {
            try {
                val found = withContext(Dispatchers.IO) {
                    val root = "$base/ota/servers"
                    val ids = ydListSubfolders(tok, root)
                    val map = LinkedHashMap<String, ServerStatusRec>()
                    for (pid in ids) {
                        try {
                            val obj = ydDownloadJson(tok, "$root/$pid/status.json") ?: continue
                            map[pid] = parseServerStatus(pid, obj)
                        } catch (_: Exception) {}
                    }
                    map
                }
                servers = found
                savePrefs()
                if (found.isNotEmpty()) {
                    MirageVkPrefs.recordKnownPoolServers(activity, found.keys)
                }
                if (pendingOps.isEmpty()) statusBar?.hideBar()
                renderServers()
            } catch (e: Exception) {
                tvGlobalPill?.text = "Ошибка Я.Диска"
                tvGlobalPill?.setTextColor(Color.parseColor("#F87171"))
                statusBar?.showResult("✖ Ошибка опроса Я.Диска: ${e.message ?: e.javaClass.simpleName}", ok = false)
                appendLog("[ERR] Опрос Я.Диска: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                pollingNow = false
                schedulePoll(immediate = false)
            }
        }
    }

    private fun parseServerStatus(pcId: String, obj: JSONObject): ServerStatusRec {
        val bArr = obj.optJSONArray("backups") ?: JSONArray()
        val bkps = ArrayList<BackupRec>()
        for (i in 0 until bArr.length()) {
            val b = bArr.optJSONObject(i) ?: continue
            bkps.add(
                BackupRec(
                    id = b.optString("id", "").trim(),
                    version = b.optString("version", "?").trim(),
                    createdAt = b.optString("created_at", "").trim(),
                    sizeKb = b.optDouble("size_kb", 0.0),
                    target = b.optString("target", if (b.optString("id", "").lowercase().startsWith("porivnet")) "porivnet" else "mirage")
                )
            )
        }
        return ServerStatusRec(
            pcId = pcId,
            version = obj.optString("version", "?").trim(),
            ts = obj.optDouble("ts", 0.0),
            localIp = obj.optString("local_ip", "").trim(),
            slotsAlive = obj.optInt("slots_alive", 0),
            slotsTotal = obj.optInt("slots_total", 0),
            clients = obj.optInt("clients", 0),
            routes = obj.optString("routes", "").trim(),
            uptimeSec = obj.optLong("uptime_s", 0L),
            inTray = obj.optBoolean("in_tray", false),
            otaState = obj.optString("ota_state", "idle").trim(),
            otaMessage = obj.optString("ota_message", "").trim(),
            lastCmdId = obj.optLong("last_cmd_id", 0L),
            timeStr = obj.optString("time_str", "").trim(),
            backups = bkps,
            lastReport = obj.optJSONObject("last_report"),
            porivnetVersion = obj.optString("porivnet_version", "").trim(),
            guardianRunning = obj.optBoolean("guardian_running", false),
            mirageRunning = obj.optBoolean("mirage_running", true)
        )
    }

    private fun onlineState(rec: ServerStatusRec, nowSec: Double): Pair<String, Double> {
        val age = if (rec.ts > 0.0) (nowSec - rec.ts).coerceAtLeast(0.0) else 999999.0
        val st = when {
            age <= ONLINE_THRESHOLD_SEC -> "online"
            age <= WARN_THRESHOLD_SEC -> "warn"
            else -> "offline"
        }
        return st to age
    }

    private fun fmtAge(ageSec: Double): String {
        val s = ageSec.toLong().coerceAtLeast(0L)
        return when {
            s >= 86400L -> "${s / 86400L} д"
            s >= 3600L -> "${s / 3600L} ч"
            s >= 60L -> "${s / 60L} мин"
            else -> "${s} с"
        }
    }

    private fun displayPcName(pcId: String, rec: ServerStatusRec?): String {
        val al = pcAliases[pcId]?.trim().orEmpty()
        if (al.isNotEmpty()) return "$al ($pcId)"
        val ip = rec?.localIp.orEmpty()
        return if (ip.isNotEmpty()) "$pcId ($ip)" else pcId
    }

    private fun renderServers() {
        val nowSec = System.currentTimeMillis() / 1000.0
        val sortedIds = servers.keys.sortedWith(
            compareBy<String>({ if (onlineState(servers[it]!!, nowSec).first == "online") 0 else 1 }, { it.lowercase() })
        )

        for (pid in sortedIds) {
            val rec = servers[pid] ?: continue
            val sig = "${rec.otaState}|${rec.otaMessage}|${rec.version}"
            val prev = lastLoggedOta[pid]
            if (prev != null && prev != sig) {
                appendLog("📡 [${displayPcName(pid, rec)}] v${rec.version} · ${rec.otaState}: ${rec.otaMessage}")
            }
            lastLoggedOta[pid] = sig
        }

        if (selectedPc.isBlank() || !servers.containsKey(selectedPc)) {
            selectedPc = sortedIds.firstOrNull().orEmpty()
        }

        val container = layoutPcList ?: return
        container.removeAllViews()
        val dp = activity.resources.displayMetrics.density

        if (sortedIds.isEmpty()) {
            tvGlobalPill?.text = "Нет ПК"
            tvGlobalPill?.setTextColor(Color.parseColor("#FBBF24"))
            val empty = TextView(activity).apply {
                text = "Серверы v6.13+ пока не найдены в $baseDir/ota/servers/"
                setTextColor(Color.parseColor("#93A7C6"))
                textSize = 12f
                setPadding((10 * dp).toInt(), (12 * dp).toInt(), (10 * dp).toInt(), (12 * dp).toInt())
                setBackgroundResource(R.drawable.bg_panel_sub)
            }
            container.addView(empty)
        } else {
            var onlineCnt = 0
            for (pid in sortedIds) {
                val rec = servers[pid] ?: continue
                val (stK, age) = onlineState(rec, nowSec)
                if (stK == "online") onlineCnt++
                val isSel = pid == selectedPc

                val card = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setBackgroundResource(if (isSel) R.drawable.bg_seg_selected else R.drawable.bg_panel_sub)
                    setPadding((10 * dp).toInt(), (8 * dp).toInt(), (10 * dp).toInt(), (8 * dp).toInt())
                    isClickable = true
                    isFocusable = true
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = (6 * dp).toInt() }
                    setOnClickListener {
                        selectedPc = pid
                        savePrefs()
                        renderServers()
                    }
                }

                val stLabel = when (stK) {
                    "online" -> if (rec.inTray) "🟢 Онлайн (трей)" else "🟢 Онлайн"
                    "warn" -> "🟡 Задержка"
                    else -> "⚪ Офлайн"
                }
                val titleRow = LinearLayout(activity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = android.view.Gravity.CENTER_VERTICAL
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                }
                val pnVerTag = if (rec.porivnetVersion.isNotBlank()) " · Порыв v${rec.porivnetVersion}" else ""
                val tvTitle = TextView(activity).apply {
                    text = "${displayPcName(pid, rec)}  ·  v${rec.version}$pnVerTag"
                    setTextColor(Color.parseColor("#F4F6FA"))
                    textSize = 13f
                    setTypeface(null, Typeface.BOLD)
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                val btnOpenServer = TextView(activity).apply {
                    text = "Открыть →"
                    setTextColor(Color.parseColor("#EFF6FF"))
                    textSize = 11.5f
                    setTypeface(null, Typeface.BOLD)
                    gravity = android.view.Gravity.CENTER
                    setBackgroundResource(R.drawable.bg_btn_blue)
                    setPadding((11 * dp).toInt(), (6 * dp).toInt(), (11 * dp).toInt(), (6 * dp).toInt())
                    isClickable = true
                    isFocusable = true
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginStart = (8 * dp).toInt() }
                    setOnClickListener {
                        val tokNow = currentYadiskToken()
                        if (tokNow.isBlank()) {
                            Toast.makeText(activity, "Сначала укажите OAuth-токен Яндекс Диска", Toast.LENGTH_LONG).show()
                        } else {
                            ServerControlActivity.launch(activity, pid, displayPcName(pid, rec), baseDir, tokNow)
                        }
                    }
                }
                val btnDeleteServer = TextView(activity).apply {
                    text = "🗑"
                    setTextColor(Color.parseColor("#FEF2F2"))
                    textSize = 12f
                    setTypeface(null, Typeface.BOLD)
                    gravity = android.view.Gravity.CENTER
                    setBackgroundResource(R.drawable.bg_btn_red)
                    setPadding((9 * dp).toInt(), (6 * dp).toInt(), (9 * dp).toInt(), (6 * dp).toInt())
                    isClickable = true
                    isFocusable = true
                    contentDescription = "Удалить сервер $pid"
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginStart = (6 * dp).toInt() }
                    setOnClickListener { confirmAndDeleteServer(pid, rec) }
                    setOnKeyListener { view, keyCode, event ->
                        if (event.action == KeyEvent.ACTION_UP &&
                            (keyCode == KeyEvent.KEYCODE_DPAD_CENTER || keyCode == KeyEvent.KEYCODE_ENTER || keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER)
                        ) {
                            view.performClick(); true
                        } else false
                    }
                }
                btnOpenServer.setOnKeyListener { view, keyCode, event ->
                    if (event.action == KeyEvent.ACTION_UP &&
                        (keyCode == KeyEvent.KEYCODE_DPAD_CENTER || keyCode == KeyEvent.KEYCODE_ENTER || keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER)
                    ) {
                        view.performClick(); true
                    } else false
                }
                UiMotionHelper.attachSpringPress(btnOpenServer)
                UiMotionHelper.attachSpringPress(btnDeleteServer)
                titleRow.addView(tvTitle)
                titleRow.addView(btnOpenServer)
                titleRow.addView(btnDeleteServer)

                val upMin = rec.uptimeSec / 60L
                val routePart = if (rec.routes.isNotBlank()) " · ${rec.routes.replace("→", "->")}" else ""
                val mirStopTag = if (!rec.mirageRunning) " · ⛔ Mirage закрыт (Агент онлайн)" else ""
                val tvMeta = TextView(activity).apply {
                    text = "$stLabel$mirStopTag · Слоты ${rec.slotsAlive}/${rec.slotsTotal} (${rec.clients} кл.) · Пульс ${fmtAge(age)} · Аптайм ${upMin}м$routePart"
                    setTextColor(Color.parseColor("#9CA3AF"))
                    textSize = 11f
                    setPadding(0, (4 * dp).toInt(), 0, 0)
                }
                val otaIco = when (rec.otaState.lowercase()) {
                    "ok" -> "✅ "
                    "rolled_back" -> "⏪ "
                    "error" -> "❌ "
                    "downloading" -> "⬇ "
                    "verifying" -> "🔍 "
                    "applying" -> "⚙ "
                    else -> ""
                }
                val tvOta = TextView(activity).apply {
                    text = if (rec.otaMessage.isNotBlank()) "$otaIco${rec.otaMessage}" else "Статус OTA: ${rec.otaState}"
                    setTextColor(Color.parseColor("#CBD5E1"))
                    textSize = 11f
                    setPadding(0, (3 * dp).toInt(), 0, 0)
                }
                card.addView(titleRow)
                card.addView(tvMeta)
                card.addView(tvOta)
                container.addView(card)
            }
            tvGlobalPill?.text = "ПК: $onlineCnt/${sortedIds.size}"
            tvGlobalPill?.setTextColor(Color.parseColor(if (onlineCnt > 0) "#34D399" else "#FBBF24"))
        }

        checkPendingCompletion()
        renderSelectedDetails()
        updateActionButtons()
    }

    private fun renderSelectedDetails() {
        val rec = servers[selectedPc]
        val prevSelectedId = currentBackupItems.getOrNull(spinnerBackups?.selectedItemPosition ?: -1)?.id.orEmpty()
        currentBackupItems = rec?.backups.orEmpty()
        val labels = if (currentBackupItems.isEmpty()) {
            listOf("Бэкапов пока нет (появятся после обновления)")
        } else {
            currentBackupItems.map { b ->
                val tag = if (b.target == "porivnet") "[Порыв] " else "[Mirage] "
                "${tag}v${b.version} · ${b.createdAt} (${"%.0f".format(Locale.US, b.sizeKb)} КБ)"
            }
        }
        spinnerBackups?.let { sp ->
            val adapter = ArrayAdapter(activity, R.layout.item_spinner_dark, labels)
            adapter.setDropDownViewResource(R.layout.item_spinner_dropdown_dark)
            sp.adapter = adapter
            val restoreIdx = currentBackupItems.indexOfFirst { it.id == prevSelectedId }
            if (restoreIdx >= 0) sp.setSelection(restoreIdx)
            sp.isEnabled = currentBackupItems.isNotEmpty()
        }

        if (pendingOps.isNotEmpty()) {
            refreshPendingBanner()
        } else if (rec?.lastReport != null) {
            val st = rec.lastReport.optString("status", "").lowercase()
            if (st in listOf("ok", "rolled_back", "error")) {
                val (kind, title, body) = formatReport(selectedPc, rec.lastReport, rec)
                setReportBanner(kind, title, body, rec.lastReport, selectedPc)
            }
        }
    }

    private fun updateActionButtons() {
        val hasPkg = loadedPkg != null
        val hasPc = selectedPc.isNotBlank() && servers.containsKey(selectedPc)
        val nowSec = System.currentTimeMillis() / 1000.0
        val onlineIds = servers.keys.filter { onlineState(servers[it]!!, nowSec).first == "online" }

        setBtnEnabled(btnRenamePc, hasPc && !busySend)
        setBtnEnabled(btnRestartPc, hasPc && !busySend)
        setBtnEnabled(btnSendOne, hasPkg && hasPc && !busySend)
        btnSendAll?.text = if (onlineIds.isNotEmpty()) "🚀 На ВСЕ онлайн (${onlineIds.size})" else "🚀 На ВСЕ онлайн"
        setBtnEnabled(btnSendAll, hasPkg && onlineIds.isNotEmpty() && !busySend)
        setBtnEnabled(btnRollback, hasPc && currentBackupItems.isNotEmpty() && !busySend)
        setBtnEnabled(btnRepDetails, activeBannerReport != null)
    }

    private fun setBtnEnabled(v: View?, enabled: Boolean) {
        v ?: return
        v.isEnabled = enabled
        v.alpha = if (enabled) 1.0f else 0.42f
    }

    private fun setReportBanner(kind: String, title: String, body: String, repObj: JSONObject?, pcId: String) {
        tvRepTitle?.text = title
        tvRepBody?.text = body
        when (kind) {
            "ok" -> statusBar?.showResult(title, ok = true)
            "error" -> statusBar?.showResult(title, ok = false)
            "pending" -> statusBar?.showBusy(title, NeuralStatusBarView.Mode.WORKING)
        }
        activeBannerReport = repObj
        activeBannerPcId = pcId
        val bgRes = when (kind) {
            "ok" -> R.drawable.bg_tile_ok
            "warn" -> R.drawable.bg_tile_warn
            "err" -> R.drawable.bg_tile_fail
            "progress" -> R.drawable.bg_seg_selected
            else -> R.drawable.bg_panel
        }
        cardBanner?.setBackgroundResource(bgRes)
        setBtnEnabled(btnRepDetails, repObj != null)
    }

    private fun resetReportBanner() {
        setReportBanner(
            kind = "idle",
            title = "🛰 ОТЧЁТ ОБНОВЛЕНИЯ: ожидание действий",
            body = "После отправки прошивки или отката здесь появится отчёт ПК-сервера (успех, время, бэкап или причина автоотката).",
            repObj = null,
            pcId = ""
        )
    }

    private fun formatReport(pcId: String, rep: JSONObject, rec: ServerStatusRec?): Triple<String, String, String> {
        val pcLbl = displayPcName(pcId, rec)
        val st = rep.optString("status", "ok").lowercase()
        val act = rep.optString("action", "update").lowercase()
        val vFrom = rep.optString("from_version", "?")
        val vTo = rep.optString("to_version", rec?.version ?: "?")
        val vFail = rep.optString("failed_version", "")
        val msg = rep.optString("message", "").trim()
        val fcnt = rep.optInt("files_count", 0)
        val bkp = rep.optString("backup_name", "").trim()
        val elS = rep.optDouble("elapsed_s", -1.0)
        val tStr = rep.optString("time_str", "").trim()

        val meta = ArrayList<String>()
        if (fcnt > 0) meta.add("файлов: $fcnt")
        if (bkp.isNotEmpty()) meta.add("бэкап: $bkp")
        if (elS > 0.0) meta.add("за ${"%.1f".format(Locale.US, elS)}с")
        if (tStr.isNotEmpty()) meta.add(tStr)
        val metaS = meta.joinToString(" · ")

        return when (st) {
            "ok" -> {
                val verb = when (act) {
                    "update" -> "ОБНОВЛЕНИЕ УСПЕШНО"
                    "rollback" -> "ОТКАТ ВЫПОЛНЕН"
                    else -> "СЕРВЕР ПЕРЕЗАПУЩЕН"
                }
                Triple("ok", "✅ $verb · $pcLbl: v$vFrom -> v$vTo", listOf(msg, metaS).filter { it.isNotBlank() }.joinToString(" | "))
            }
            "rolled_back" -> {
                val failTag = if (vFail.isNotBlank()) " (сбой v$vFail)" else ""
                Triple("warn", "⏪ СБОЙ — АВТООТКАТ · $pcLbl: остался на v$vTo$failTag", listOf(msg, metaS).filter { it.isNotBlank() }.joinToString(" | "))
            }
            else -> {
                Triple("err", "❌ ОШИБКА OTA (${act.uppercase()}) · $pcLbl (v$vTo)", listOf(msg.ifBlank { "Неизвестная ошибка" }, metaS).filter { it.isNotBlank() }.joinToString(" | "))
            }
        }
    }

    private fun refreshPendingBanner() {
        if (pendingOps.isEmpty()) return
        val pid = if (pendingOps.containsKey(selectedPc)) selectedPc else pendingOps.keys.first()
        val op = pendingOps[pid] ?: return
        val rec = servers[pid]
        val el = ((System.currentTimeMillis() - op.sentMs) / 1000L).coerceAtLeast(0L)
        val stage = rec?.otaMessage?.ifBlank { null } ?: "ожидание подхвата сервером (до 5с)…"
        val verb = when (op.action) {
            "update" -> "ОБНОВЛЕНИЕ В ПРОЦЕССЕ"
            "rollback" -> "ОТКАТ В ПРОЦЕССЕ"
            else -> "ПЕРЕЗАПУСК СЕРВЕРА"
        }
        val verPart = if (op.action != "restart") "v${op.fromVer} -> v${op.targetVer}" else "v${op.fromVer}"
        setReportBanner(
            kind = "progress",
            title = "⏳ $verb · ${displayPcName(pid, rec)}: $verPart (${el}с)",
            body = "Этап на сервере: $stage · Опрос каждые 2с (Boot Guard 30с)",
            repObj = null,
            pcId = pid
        )
    }

    private fun checkPendingCompletion() {
        val nowMs = System.currentTimeMillis()
        for (pid in pendingOps.keys.toList()) {
            val op = pendingOps[pid] ?: continue
            val rec = servers[pid] ?: continue
            val rep = rec.lastReport
            var matched: JSONObject? = null

            if (rep != null && rep.optLong("cmd_id", 0L) >= op.cmdId) {
                matched = JSONObject(rep.toString()).put("pc_id", pid)
            } else {
                val oSt = rec.otaState.lowercase()
                val elS = (nowMs - op.sentMs) / 1000.0
                if (rec.lastCmdId >= op.cmdId && oSt in listOf("ok", "rolled_back", "error")) {
                    matched = JSONObject().apply {
                        put("pc_id", pid)
                        put("cmd_id", op.cmdId)
                        put("action", op.action)
                        put("status", oSt)
                        put("from_version", op.fromVer)
                        put("to_version", rec.version)
                        put("failed_version", if (oSt != "ok") op.targetVer else "")
                        put("elapsed_s", elS)
                        put("message", rec.otaMessage.ifBlank { "v${op.fromVer} -> v${rec.version}" })
                        put("time_str", rec.timeStr.ifBlank { nowDateTimeStr() })
                    }
                } else if (op.action == "update" && op.targetVer != "?" && op.targetVer != op.fromVer && rec.version == op.targetVer && elS >= 3.0) {
                    matched = JSONObject().apply {
                        put("pc_id", pid)
                        put("cmd_id", op.cmdId)
                        put("action", "update")
                        put("status", "ok")
                        put("from_version", op.fromVer)
                        put("to_version", rec.version)
                        put("elapsed_s", elS)
                        put("message", rec.otaMessage.ifBlank { "Сервер успешно обновился до v${rec.version}" })
                        put("time_str", rec.timeStr.ifBlank { nowDateTimeStr() })
                    }
                }
            }

            if (matched != null) {
                pendingOps.remove(pid)
                val (kind, title, body) = formatReport(pid, matched, rec)
                setReportBanner(kind, title, body, matched, pid)
                appendLog("$title — $body")
                Toast.makeText(activity, title, Toast.LENGTH_LONG).show()
                if (tabVisible) showReportDetailsDialog(matched, pid)
            }
        }
    }

    private fun checkPendingTimeouts() {
        val nowMs = System.currentTimeMillis()
        for (pid in pendingOps.keys.toList()) {
            val op = pendingOps[pid] ?: continue
            val el = (nowMs - op.sentMs) / 1000L
            if (el >= OP_TIMEOUT_SEC) {
                pendingOps.remove(pid)
                val rec = servers[pid]
                val msg = "Сервер не прислал итоговый отчёт за ${OP_TIMEOUT_SEC}с (проверьте связь с ПК)."
                val repTo = JSONObject().apply {
                    put("pc_id", pid)
                    put("status", "error")
                    put("action", op.action)
                    put("cmd_id", op.cmdId)
                    put("from_version", op.fromVer)
                    put("to_version", rec?.version ?: op.fromVer)
                    put("failed_version", op.targetVer)
                    put("message", msg)
                    put("elapsed_s", OP_TIMEOUT_SEC)
                    put("time_str", nowDateTimeStr())
                }
                appendLog("⚠ [${displayPcName(pid, rec)}] Таймаут ожидания отчёта OTA (${OP_TIMEOUT_SEC}с)!")
                setReportBanner("warn", "⏳ НЕТ ОТЧЁТА ОТ СЕРВЕРА · ${displayPcName(pid, rec)}", msg, repTo, pid)
            }
        }
    }

    fun onFirmwareUrisSelected(uris: List<Uri>) {
        if (uris.isEmpty()) return
        tvPkgInfo?.text = "🔍 Проверяю файлы и считаю SHA-256…"
        tvPkgInfo?.setTextColor(Color.parseColor("#38BDF8"))
        scope.launch {
            try {
                val pkg = withContext(Dispatchers.IO) { prepareFirmwarePackage(uris) }
                loadedPkg = pkg
                renderPkgState()
                val szKb = "%.1f".format(Locale.US, pkg.zipBytes.size / 1024.0)
                appendLog("📦 Загружена прошивка v${pkg.version}: ${pkg.files.joinToString(", ")} ($szKb КБ, SHA256=${pkg.sha256.take(12)}…)")
                if (pkg.skipped.isNotEmpty()) {
                    appendLog("ℹ Пропущены защищённые/сторонние файлы: ${pkg.skipped.take(6).joinToString(", ")}")
                }
            } catch (e: Exception) {
                loadedPkg = null
                tvPkgInfo?.text = "❌ ${e.message ?: "Ошибка прошивки"}"
                tvPkgInfo?.setTextColor(Color.parseColor("#F87171"))
                appendLog("[ERR] Прошивка отклонена: ${e.message ?: e.javaClass.simpleName}")
            }
            updateActionButtons()
        }
    }

    private fun renderPkgState() {
        val pkg = loadedPkg
        if (pkg == null) {
            tvPkgInfo?.text = "Выберите .zip архив ПК-сервера (Mirage_VK_TURN_Bridge_PC_*.zip) или отдельные .py/.bat файлы.\nКонфиги и логи защищены, Android-архивы (.kt) отклоняются автоматически."
            tvPkgInfo?.setTextColor(Color.parseColor("#93A7C6"))
        } else {
            val szKb = "%.1f".format(Locale.US, pkg.zipBytes.size / 1024.0)
            tvPkgInfo?.text = "✅ Готово: v${pkg.version} (${pkg.sourceLabel} · $szKb КБ)\n" +
                "Файлы (${pkg.files.size}): ${pkg.files.joinToString(", ")}\n" +
                "SHA-256: ${pkg.sha256.take(20)}…"
            tvPkgInfo?.setTextColor(Color.parseColor("#34D399"))
        }
    }

    private fun queryFileName(uri: Uri): String {
        try {
            activity.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val nm = c.getString(0)?.trim().orEmpty()
                    if (nm.isNotEmpty()) return nm
                }
            }
        } catch (_: Exception) {}
        return uri.lastPathSegment?.substringAfterLast('/')?.substringAfterLast(':')?.trim().orEmpty().ifEmpty { "file.bin" }
    }

    private fun readUriBytes(uri: Uri): ByteArray {
        return activity.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            ?: throw IllegalStateException("Не удалось прочитать выбранный файл")
    }

    private fun prepareFirmwarePackage(uris: List<Uri>): FirmwarePkg {
        val fileMap = LinkedHashMap<String, ByteArray>()
        val skipped = ArrayList<String>()
        val firstName = queryFileName(uris[0])
        val sourceLabel: String

        if (uris.size == 1 && firstName.lowercase().endsWith(".zip")) {
            sourceLabel = firstName
            val rawZip = readUriBytes(uris[0])
            val rawEntries = ArrayList<Pair<String, ByteArray>>()
            ZipInputStream(ByteArrayInputStream(rawZip)).use { zis ->
                var ent: ZipEntry? = zis.nextEntry
                while (ent != null) {
                    if (!ent.isDirectory) {
                        rawEntries.add(ent.name to zis.readBytes())
                    }
                    zis.closeEntry()
                    ent = zis.nextEntry
                }
            }
            require(rawEntries.isNotEmpty()) { "ZIP-архив пуст или повреждён" }
            if (rawEntries.any { (n, _) -> n.lowercase().endsWith(".kt") || n.lowercase().endsWith("androidmanifest.xml") }) {
                throw IllegalArgumentException("Это архив Android-клиента (.kt), а не ПК-сервера! Выберите Mirage_VK_TURN_Bridge_PC_*.zip.")
            }
            var mapped = rawEntries.map { (name, data) ->
                val parts = name.replace('\\', '/').trimStart('/').split('/').filter { it.isNotEmpty() }
                if (parts.contains("..")) throw IllegalArgumentException("Небезопасный путь в ZIP: $name")
                parts to data
            }
            if (mapped.isNotEmpty() && mapped.all { it.first.size >= 2 } && mapped.map { it.first[0] }.toSet().size == 1) {
                mapped = mapped.map { it.first.drop(1) to it.second }
            }
            for ((parts, data) in mapped) {
                val lowParts = parts.map { it.lowercase() }
                if (lowParts.dropLast(1).any { it in FORBIDDEN_DIRS || it.contains("копия") }) {
                    skipped.add(parts.joinToString("/"))
                    continue
                }
                val relPath = parts.joinToString("/")
                val fn = parts.last()
                val fl = fn.lowercase()
                if (fl in PROTECTED_FILES || fl == "config.json" || ALLOWED_EXTS.none { fl.endsWith(it) }) {
                    skipped.add(relPath)
                    continue
                }
                fileMap[relPath] = data
            }
        } else {
            sourceLabel = "${uris.size} файл(ов)"
            for (u in uris) {
                val fn = queryFileName(u)
                val fl = fn.lowercase()
                if (fl.endsWith(".zip")) {
                    throw IllegalArgumentException("Выберите либо один .zip архив, либо отдельные .py/.bat файлы (не смешивайте).")
                }
                if (fl.endsWith(".kt") || fl == "androidmanifest.xml") {
                    throw IllegalArgumentException("Файл $fn относится к Android-приложению, а не к ПК-серверу.")
                }
                if (fl in PROTECTED_FILES || ALLOWED_EXTS.none { fl.endsWith(it) }) {
                    skipped.add(fn)
                    continue
                }
                fileMap[fn] = readUriBytes(u)
            }
        }

        val validNames = fileMap.keys.sorted()
        require(validNames.isNotEmpty()) { "Нет допустимых файлов сервера (.py / .bat / .txt)" }
        val pyNames = validNames.filter { it.lowercase().endsWith(".py") || it.lowercase().endsWith(".pyw") }
        require(pyNames.isNotEmpty()) { "В выбранной прошивке нет ни одного .py файла сервера" }

        val utf8Dec = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        for (fn in pyNames) {
            val bytes = fileMap[fn]!!
            require(bytes.isNotEmpty()) { "Файл $fn пуст" }
            if (bytes.any { it == 0.toByte() }) throw IllegalArgumentException("Файл $fn содержит бинарные нулевые байты")
            try {
                utf8Dec.reset()
                utf8Dec.decode(ByteBuffer.wrap(bytes))
            } catch (_: Exception) {
                throw IllegalArgumentException("Файл $fn не в кодировке UTF-8")
            }
        }

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            for (fn in validNames) {
                zos.putNextEntry(ZipEntry(fn))
                zos.write(fileMap[fn]!!)
                zos.closeEntry()
            }
        }
        val zipBytes = baos.toByteArray()
        val sha256 = MessageDigest.getInstance("SHA-256").digest(zipBytes).joinToString("") { "%02x".format(it) }
        val ver = detectVersion(fileMap, sourceLabel)
        val hasSrcPy = validNames.any { it.lowercase().startsWith("src/") && it.lowercase().endsWith(".py") }
        val hasMirageCore = validNames.any { it.lowercase() in setOf("vk_turn_bridge_pc.py", "mirage_turn_core.py", "mirage_ai_guardian.py") }
        val hasCarrier = validNames.any { it.lowercase() == "porivnet_ota_payload.py" }
        val pkgKind = when {
            hasSrcPy && hasMirageCore -> "Mirage + Порыв"
            hasSrcPy || hasCarrier -> "PorivNet PC"
            else -> "Mirage PC"
        }

        return FirmwarePkg(
            sourceLabel = sourceLabel,
            version = ver,
            files = validNames,
            skipped = skipped,
            zipBytes = zipBytes,
            sha256 = sha256,
            pkgKind = pkgKind
        )
    }

    private fun detectVersion(fileMap: Map<String, ByteArray>, hintName: String): String {
        val pats = listOf(
            Regex("""APP_VERSION\s*=\s*["']([0-9]+(?:\.[0-9]+)+)["']"""),
            Regex("""CORE_VERSION\s*=\s*["']([0-9]+(?:\.[0-9]+)+)["']"""),
            Regex("""Mirage VK-TURN Bridge PC v([0-9]+(?:\.[0-9]+)+)"""),
            Regex("""Mirage VK-TURN Core v([0-9]+(?:\.[0-9]+)+)"""),
            Regex("\"version\"\\s*:\\s*\"([0-9]+(?:\\.[0-9]+)+)\"")
        )
        for (target in listOf("vk_turn_bridge_pc.py", "mirage_turn_core.py", "src/__init__.py", "porivnet_ota_payload.py")) {
            val raw = fileMap[target] ?: fileMap.entries.firstOrNull { it.key.lowercase().endsWith("/$target") }?.value ?: continue
            val txt = String(raw, Charsets.UTF_8)
            for (re in pats) {
                val m = re.find(txt)
                if (m != null) return m.groupValues[1]
            }
        }
        val fm = Regex("""v([0-9]+)[._]([0-9]+)""", RegexOption.IGNORE_CASE).find(hintName)
        if (fm != null) return "${fm.groupValues[1]}.${fm.groupValues[2]}"
        return "?"
    }

    private fun confirmAndSendUpdate(allOnline: Boolean) {
        val pkg = loadedPkg ?: return
        if (busySend) return
        val nowSec = System.currentTimeMillis() / 1000.0
        val targets = if (allOnline) {
            servers.keys.filter { onlineState(servers[it]!!, nowSec).first == "online" }
        } else {
            listOfNotNull(selectedPc.takeIf { it.isNotBlank() && servers.containsKey(it) })
        }
        if (targets.isEmpty()) return

        val msg = if (allOnline) {
            val list = targets.joinToString("\n") { p -> "• ${displayPcName(p, servers[p])} (v${servers[p]?.version ?: "?"})" }
            "Отправить v${pkg.version} (${pkg.files.size} ф.) сразу на ${targets.size} ПК?\n\n$list"
        } else {
            val pid = targets[0]
            val rec = servers[pid]
            val curV = rec?.version ?: "?"
            val warn = buildString {
                if (curV == pkg.version && curV != "?") append("\n⚠ На сервере уже v$curV — перепрошить повторно?")
                if (rec != null && onlineState(rec, nowSec).first == "offline") append("\n⚠ Сервер сейчас ОФЛАЙН — применится при выходе в сеть.")
            }
            "Обновить «${displayPcName(pid, rec)}»:\nv$curV -> v${pkg.version} (${pkg.files.size} ф.)?$warn"
        }

        AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("Отправка прошивки v${pkg.version}")
            .setMessage(msg)
            .setPositiveButton("Отправить") { _, _ -> dispatchUpdate(targets, pkg) }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun dispatchUpdate(targets: List<String>, pkg: FirmwarePkg) {
        val tok = currentYadiskToken()
        val base = baseDir.trimEnd('/')
        busySend = true
        statusBar?.showBusy("Загрузка OTA-пакета [${pkg.pkgKind}] v${pkg.version} на Я.Диск…", NeuralStatusBarView.Mode.LOADING)
        updateActionButtons()

        scope.launch {
            try {
                for (pid in targets) {
                    val srvDir = "$base/ota/servers/$pid"
                    val pkgRemote = "$srvDir/update_pkg.zip"
                    val cmdRemote = "$srvDir/cmd.json"
                    val szKb = "%.1f".format(Locale.US, pkg.zipBytes.size / 1024.0)
                    appendLog("⬆ [$pid] Загружаю update_pkg.zip (v${pkg.version}, $szKb КБ)…")

                    val cmdId = System.currentTimeMillis()
                    val sentAt = nowDateTimeStr()
                    val senderName = MirageVkPrefs.getFriendlyDeviceName(activity)
                    val cmdObj = JSONObject().apply {
                        put("cmd_id", cmdId)
                        put("action", "update")
                        put("target_pc", pid)
                        put("package_path", pkgRemote)
                        put("sha256", pkg.sha256)
                        put("expected_version", pkg.version)
                        put("sender", "PorivNet:$senderName")
                        put("sent_at", sentAt)
                    }
                    withContext(Dispatchers.IO) {
                        ydUploadBytes(tok, pkgRemote, pkg.zipBytes, "application/zip")
                        ydUploadJson(tok, cmdRemote, cmdObj)
                    }
                    val fromV = servers[pid]?.version ?: "?"
                    pendingOps[pid] = PendingOp(cmdId, "update", fromV, pkg.version, System.currentTimeMillis(), sentAt)
                    appendLog("🚀 [$pid] Команда v$fromV -> v${pkg.version} отправлена (cmd=$cmdId)! Опрос каждые 2с…")
                }
                refreshPendingBanner()
                mainHandler.removeCallbacks(pendingTickRunnable)
                mainHandler.post(pendingTickRunnable)
                schedulePoll(immediate = true)
            } catch (e: Exception) {
                appendLog("[ERR] Ошибка отправки: ${e.message ?: e.javaClass.simpleName}")
                Toast.makeText(activity, "Ошибка отправки: ${e.message}", Toast.LENGTH_LONG).show()
            } finally {
                busySend = false
                updateActionButtons()
            }
        }
    }

    private fun confirmAndSendRollback() {
        if (busySend) return
        val pid = selectedPc
        val rec = servers[pid] ?: return
        val bkp = currentBackupItems.getOrNull(spinnerBackups?.selectedItemPosition ?: -1) ?: return
        if (bkp.id.isBlank()) return

        AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("Откат прошивки")
            .setMessage("Откатить «${displayPcName(pid, rec)}» (сейчас v${rec.version}) на бэкап v${bkp.version} (${bkp.createdAt})?")
            .setPositiveButton("Откатить") { _, _ -> sendSimpleCmd(pid, "rollback", bkp.id, bkp.version) }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun confirmAndSendRestart() {
        if (busySend) return
        val pid = selectedPc
        val rec = servers[pid] ?: return

        AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("Перезапуск ПК-сервера")
            .setMessage("Перезапустить «${displayPcName(pid, rec)}» без смены прошивки?")
            .setPositiveButton("Перезапустить") { _, _ -> sendSimpleCmd(pid, "restart", "", rec.version) }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun sendSimpleCmd(pid: String, action: String, backupId: String, targetVer: String) {
        val tok = currentYadiskToken()
        val base = baseDir.trimEnd('/')
        val fromV = servers[pid]?.version ?: "?"
        busySend = true
        updateActionButtons()

        scope.launch {
            try {
                val cmdId = System.currentTimeMillis()
                val sentAt = nowDateTimeStr()
                val senderName = MirageVkPrefs.getFriendlyDeviceName(activity)
                val cmdObj = JSONObject().apply {
                    put("cmd_id", cmdId)
                    put("action", action)
                    put("target_pc", pid)
                    if (backupId.isNotBlank()) put("backup_id", backupId)
                    put("sender", "PorivNet:$senderName")
                    put("sent_at", sentAt)
                }
                withContext(Dispatchers.IO) {
                    ydUploadJson(tok, "$base/ota/servers/$pid/cmd.json", cmdObj)
                }
                pendingOps[pid] = PendingOp(cmdId, action, fromV, targetVer, System.currentTimeMillis(), sentAt)
                refreshPendingBanner()
                mainHandler.removeCallbacks(pendingTickRunnable)
                mainHandler.post(pendingTickRunnable)
                val ico = if (action == "rollback") "⏪" else "🔄"
                appendLog("$ico [$pid] Команда $action отправлена (cmd=$cmdId).")
                schedulePoll(immediate = true)
            } catch (e: Exception) {
                appendLog("[ERR] Ошибка $action: ${e.message ?: e.javaClass.simpleName}")
                Toast.makeText(activity, "Ошибка: ${e.message}", Toast.LENGTH_LONG).show()
            } finally {
                busySend = false
                updateActionButtons()
            }
        }
    }

    private fun confirmAndDeleteServer(pid: String, rec: ServerStatusRec) {
        if (busySend) {
            Toast.makeText(activity, "Дождитесь завершения текущей операции…", Toast.LENGTH_SHORT).show()
            return
        }
        val tok = currentYadiskToken()
        if (tok.isBlank()) {
            Toast.makeText(activity, "Не указан OAuth-токен Яндекс Диска", Toast.LENGTH_LONG).show()
            return
        }
        val nowSec = System.currentTimeMillis() / 1000.0
        val (stK, _) = onlineState(rec, nowSec)
        val disp = displayPcName(pid, rec)
        val remoteDir = "${baseDir.trimEnd('/')}/ota/servers/$pid"
        val warnOnline = if (stK == "online") {
            "⚠ ВНИМАНИЕ: сервер сейчас ОНЛАЙН! Если Mirage или агент на нём продолжают работать, через 20 секунд ПК снова создаст папку и появится в списке.\n\n"
        } else ""

        AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("🗑 Удалить сервер из списка?")
            .setMessage(
                "${warnOnline}Удалить «$disp»?\n\n" +
                    "Папка $remoteDir будет удалена с Яндекс Диска — сервер исчезнет сразу и в мобильном приложении, и в ПК-загрузчике."
            )
            .setPositiveButton("Удалить") { _, _ ->
                busySend = true
                updateActionButtons()
                statusBar?.showBusy("Удаляю папку сервера $pid на Я.Диске…", NeuralStatusBarView.Mode.WORKING)
                appendLog("🗑 Удаляю сервер $disp ($remoteDir) с Яндекс Диска…")
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) {
                            ydDeleteResource(tok, remoteDir)
                        }
                        pcAliases.remove(pid)
                        MirageVkPrefs.removeKnownPoolServer(activity, pid)
                        pendingOps.remove(pid)
                        lastLoggedOta.remove(pid)
                        val updatedMap = LinkedHashMap(servers)
                        updatedMap.remove(pid)
                        servers = updatedMap
                        if (selectedPc == pid) {
                            selectedPc = servers.keys.firstOrNull().orEmpty()
                        }
                        savePrefs()
                        renderServers()
                        statusBar?.showResult("✓ Сервер $pid удалён с Я.Диска (исчезнет и в ПК-загрузчике)", ok = true)
                        appendLog("✅ Сервер $disp удалён с Яндекс Диска ($remoteDir)")
                        Toast.makeText(activity, "Сервер $pid удалён", Toast.LENGTH_SHORT).show()
                        schedulePoll(immediate = true)
                    } catch (e: Exception) {
                        val err = e.message ?: e.javaClass.simpleName
                        statusBar?.showResult("✖ Ошибка удаления $pid: $err", ok = false)
                        appendLog("[ERR] Удаление $pid: $err")
                        Toast.makeText(activity, "Ошибка удаления: $err", Toast.LENGTH_LONG).show()
                    } finally {
                        busySend = false
                        updateActionButtons()
                    }
                }
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showRenameDialog() {
        val pid = selectedPc
        if (pid.isBlank()) return
        val et = EditText(activity).apply {
            setText(pcAliases[pid].orEmpty())
            hint = "Например: Домашний ПК (пусто — сбросить)"
            setTextColor(Color.parseColor("#F3F7FF"))
            setHintTextColor(Color.parseColor("#667B9C"))
        }
        AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("Имя для $pid")
            .setView(et)
            .setPositiveButton("Сохранить") { _, _ ->
                val v = et.text.toString().trim().take(32)
                if (v.isEmpty()) pcAliases.remove(pid) else pcAliases[pid] = v
                savePrefs()
                renderServers()
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showChannelSettingsDialog() {
        val dp = activity.resources.displayMetrics.density
        val box = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((16 * dp).toInt(), (10 * dp).toInt(), (16 * dp).toInt(), (4 * dp).toInt())
        }
        val lbl1 = TextView(activity).apply {
            text = "Папка на Яндекс Диске (общая с ПК-серверами):"
            setTextColor(Color.parseColor("#93A7C6"))
            textSize = 12f
        }
        val etDir = EditText(activity).apply {
            setText(baseDir)
            setTextColor(Color.parseColor("#F3F7FF"))
        }
        val lbl2 = TextView(activity).apply {
            text = "Токен Я.Диска берётся автоматически из настроек VK-TURN (${currentYadiskToken().take(10)}…)."
            setTextColor(Color.parseColor("#667B9C"))
            textSize = 11f
            setPadding(0, (8 * dp).toInt(), 0, 0)
        }
        box.addView(lbl1)
        box.addView(etDir)
        box.addView(lbl2)

        AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle("Канал OTA (Яндекс Диск)")
            .setView(box)
            .setPositiveButton("Сохранить") { _, _ ->
                baseDir = etDir.text.toString().trim().ifBlank { "/PorivNet" }
                savePrefs()
                appendLog("💾 Базовая папка OTA: $baseDir")
                schedulePoll(immediate = true)
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showReportDetailsDialog(rep: JSONObject?, pcId: String) {
        val r = rep ?: return
        val pid = pcId.ifBlank { r.optString("pc_id", selectedPc) }
        val rec = servers[pid]
        val (_, title, _) = formatReport(pid, r, rec)
        val sb = StringBuilder()
        sb.appendLine("Сервер (ПК):  ${displayPcName(pid, rec)}")
        sb.appendLine("Операция:     ${r.optString("action", "update")} (cmd=${r.optLong("cmd_id", 0L)})")
        sb.appendLine("Результат:    ${r.optString("status", "?")}")
        val fv = r.optString("failed_version", "")
        sb.appendLine("Версия:       v${r.optString("from_version", "?")} -> v${r.optString("to_version", "?")}" + if (fv.isNotBlank()) " (упала v$fv)" else "")
        val el = r.optDouble("elapsed_s", 0.0)
        sb.appendLine("Время:        ${r.optString("time_str", "—")}" + if (el > 0.0) " (${"%.1f".format(Locale.US, el)}с)" else "")
        sb.appendLine("Бэкап на ПК:  ${r.optString("backup_name", "—").ifBlank { "—" }}")
        val fArr = r.optJSONArray("applied_files")
        if (fArr != null && fArr.length() > 0) {
            val fl = (0 until fArr.length()).mapNotNull { fArr.optString(it, "").takeIf { s -> s.isNotBlank() } }
            sb.appendLine("Файлы (${fl.size}): ${fl.joinToString(", ")}")
        }
        sb.appendLine()
        sb.appendLine("Сообщение сервера:")
        sb.append(r.optString("message", "—"))
        val fullText = sb.toString()

        AlertDialog.Builder(activity, R.style.TvDarkDialog)
            .setTitle(title)
            .setMessage(fullText)
            .setPositiveButton("OK", null)
            .setNeutralButton("Копировать") { _, _ ->
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("PorivNet_OTA_Report", fullText))
                Toast.makeText(activity, "Отчёт скопирован", Toast.LENGTH_SHORT).show()
            }
            .show()
    }

    private fun appendLog(msg: String) {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        logLines.addLast("[$ts] $msg")
        while (logLines.size > 120) logLines.removeFirst()
        tvLog?.text = logLines.joinToString("\n")
        UiMotionHelper.smoothScrollToBottom(svLog)
    }

    private fun nowDateTimeStr(): String =
        SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.US).format(Date())
}
