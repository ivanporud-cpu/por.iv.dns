package ru.muratoptimizer.smartdns

import kotlinx.coroutines.delay
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject
import ru.muratoptimizer.smartdns.mirage.MirageClient
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URLEncoder
import java.util.concurrent.TimeUnit

/**
 * Изолированный клиент удалённого управления КОНКРЕТНЫМ ПК-сервером через Яндекс Диск.
 * Работает В ОБХОД ТУННЕЛЕЙ:
 * - Android SmartDnsVpnService исключает свой пакет из VPN (addDisallowedApplication),
 *   поэтому directHttp идёт напрямую в интернет, даже если VK-TURN или PorivNet на ПК упали.
 * - На ПК Guardian v3.8 ходит на Я.Диск через DIRECT_NET (физ. IPv4, мимо Wintun TUN).
 * - Все пути жёстко привязаны к /PorivNet/ota/servers/<pcId>/ и target_pc = pcId.
 */
class ServerRemoteClient(
    val pcId: String,
    private val baseDir: String,
    private val yadiskToken: String
) {
    data class CmdReply(
        val ok: Boolean,
        val cmdId: Long,
        val elapsedSec: Double = 0.0,
        val result: JSONObject = JSONObject(),
        val error: String = ""
    )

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
        .writeTimeout(60, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    private fun serverDir(): String {
        var r = baseDir.trim().ifEmpty { "/PorivNet" }
        if (r.startsWith("disk:")) r = r.removePrefix("disk:")
        if (!r.startsWith("/") && !r.startsWith("app:/")) r = "/$r"
        return "${r.trimEnd('/')}/ota/servers/$pcId"
    }

    private fun authHeader(): String {
        val t = yadiskToken.trim()
        require(t.isNotEmpty()) { "Не указан OAuth-токен Яндекс Диска" }
        return if (t.lowercase().startsWith("oauth ")) t else "OAuth $t"
    }

    /** Приоритет — ПРЯМОЕ соединение (в обход туннеля); VK-TURN только как резерв при недоступности прямой сети. */
    private fun executeHttp(req: Request): Response {
        return try {
            directHttp.newCall(req).execute()
        } catch (e: Exception) {
            if (MirageClient.isVkTurnRunning()) {
                try {
                    return vkTurnHttp.newCall(req).execute()
                } catch (_: Exception) {
                }
            }
            throw e
        }
    }

    private fun ydEnsureFolder(folderPath: String) {
        val auth = authHeader()
        val segs = folderPath.trim('/').split('/').filter { it.isNotBlank() }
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
            } catch (_: Exception) {
            }
        }
    }

    fun downloadTextFile(remotePath: String): String? {
        val auth = authHeader()
        val r = if (remotePath.startsWith("/") || remotePath.startsWith("app:/")) remotePath else "/$remotePath"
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
            if (!resp.isSuccessful) throw RuntimeException("Я.Диск download href HTTP ${resp.code}")
            JSONObject(resp.body?.string().orEmpty()).optString("href", "").trim()
        }
        if (href.isEmpty()) return null
        val req2 = Request.Builder().url(href).header("Cache-Control", "no-cache").get().build()
        executeHttp(req2).use { r2 ->
            if (!r2.isSuccessful) throw RuntimeException("Я.Диск download HTTP ${r2.code}")
            return r2.body?.string().orEmpty().trimStart('\uFEFF')
        }
    }

    private fun downloadJson(remotePath: String): JSONObject? {
        val txt = downloadTextFile(remotePath) ?: return null
        if (txt.isBlank()) return null
        return JSONObject(txt)
    }

    private fun uploadJson(remotePath: String, obj: JSONObject) {
        val auth = authHeader()
        val r = if (remotePath.startsWith("/") || remotePath.startsWith("app:/")) remotePath else "/$remotePath"
        val stripped = r.trimStart('/')
        if (stripped.contains('/')) {
            ydEnsureFolder("/" + stripped.substringBeforeLast('/'))
        }
        val url = "https://cloud-api.yandex.net/v1/disk/resources/upload?path=${URLEncoder.encode(r, "UTF-8")}&overwrite=true&_t=${System.currentTimeMillis()}"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", auth)
            .header("Accept", "application/json")
            .get()
            .build()
        val href = executeHttp(req).use { resp ->
            if (!resp.isSuccessful) throw RuntimeException("Я.Диск upload href HTTP ${resp.code}")
            JSONObject(resp.body?.string().orEmpty()).optString("href", "").trim()
        }
        if (href.isEmpty()) throw RuntimeException("Я.Диск не вернул ссылку загрузки")
        val data = obj.toString().toByteArray(Charsets.UTF_8)
        val putReq = Request.Builder()
            .url(href)
            .put(data.toRequestBody("application/json; charset=utf-8".toMediaType()))
            .build()
        executeHttp(putReq).use { putResp ->
            if (putResp.code !in listOf(200, 201, 202)) {
                throw RuntimeException("Я.Диск upload HTTP ${putResp.code}")
            }
        }
    }

    /** Удаляет папку /PorivNet/ota/servers/<pcId> с Яндекс Диска (сервер исчезает и в приложении, и в ПК-загрузчике). */
    fun deleteServerFolder() {
        val auth = authHeader()
        val sd = serverDir().trimEnd('/')
        require(sd.length > 1 && sd.contains("/ota/servers/")) { "Небезопасный путь удаления: $sd" }

        fun sendDelete(permanently: Boolean): Pair<Int, String> {
            val permQ = if (permanently) "&permanently=true" else ""
            val url = "https://cloud-api.yandex.net/v1/disk/resources?path=${URLEncoder.encode(sd, "UTF-8")}$permQ&_t=${System.currentTimeMillis()}"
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
                    if (st == "failed") throw RuntimeException("Яндекс Диск не смог удалить папку сервера")
                }
            }
            return
        }
        throw RuntimeException("Я.Диск DELETE HTTP $code")
    }

    /** Читает полный срез remote_state.json этого сервера (с фолбэком на status.json если Guardian < v3.8). */
    fun fetchState(): JSONObject? {
        val sd = serverDir()
        val full = try { downloadJson("$sd/remote_state.json") } catch (_: Exception) { null }
        if (full != null) return full
        val st = try { downloadJson("$sd/status.json") } catch (_: Exception) { null } ?: return null
        return JSONObject().apply {
            put("schema", 1)
            put("legacy_only", true)
            put("pc_id", pcId)
            put("hostname", st.optString("hostname", pcId))
            put("alias", st.optString("alias", pcId))
            put("ts", st.optLong("ts", 0L))
            put("time_str", st.optString("time_str", ""))
            put("physical_ip", st.optString("local_ip", ""))
            put("mirage_running", st.optBoolean("mirage_running", true))
            put("guardian_version", st.optString("guardian_version", "<3.8"))
            put("mirage", st)
            put("porivnet", JSONObject().apply {
                put("online", false)
                put("error", "Обновите Mirage на этом ПК до v6.56 (Guardian v3.8) для полного управления")
            })
        }
    }

    /** Отправляет изолированную команду строго в папку этого сервера и ждёт remote_reply_<cmdId>.json. */
    suspend fun sendCommand(
        action: String,
        params: JSONObject = JSONObject(),
        timeoutSec: Int = 45
    ): CmdReply {
        val sd = serverDir()
        val cmdId = System.currentTimeMillis()
        val cmdObj = JSONObject().apply {
            put("cmd_id", cmdId)
            put("target_pc", pcId)
            put("action", action)
            put("params", params)
            put("ts", cmdId / 1000L)
            put("source", "porivnet_android_ctrl")
        }
        uploadJson("$sd/remote_cmd.json", cmdObj)

        val deadline = System.currentTimeMillis() + timeoutSec * 1000L
        val replyPath = "$sd/remote_reply_$cmdId.json"
        while (System.currentTimeMillis() < deadline) {
            delay(1_150L)
            val rep = try { downloadJson(replyPath) } catch (_: Exception) { null }
            if (rep != null && rep.optLong("cmd_id", 0L) == cmdId) {
                val inner = rep.optJSONObject("result") ?: JSONObject()
                val ok = inner.optBoolean("ok", true)
                val err = inner.optString("error", "")
                return CmdReply(
                    ok = ok,
                    cmdId = cmdId,
                    elapsedSec = rep.optDouble("elapsed_s", 0.0),
                    result = inner,
                    error = err
                )
            }
        }
        return CmdReply(
            ok = false,
            cmdId = cmdId,
            error = "Таймаут ответа от агента ($timeoutSec с). Убедитесь, что на $pcId запущен Mirage v6.56 / Guardian v3.8."
        )
    }

    /** Резервный прямой запрос в DeepSeek с телефона (если задан локальный ключ, а агент на ПК недоступен). */
    fun askDeepSeekDirectFallback(
        apiKey: String,
        userPrompt: String,
        stateSnapshot: JSONObject?,
        history: List<Pair<String, String>>
    ): String {
        val key = apiKey.trim()
        require(key.startsWith("sk-")) { "Укажите корректный ключ DeepSeek (sk-...)" }
        val msgs = JSONArray()
        val sys = buildString {
            append(ServerAgentPrompt.MASSIVE_SYSTEM_PROMPT)
            append("\n\nРежим: офлайн-анализ последнего снимка сервера $pcId (прямой запрос из приложения).\n")
            if (stateSnapshot != null) {
                append("Последний снимок состояния сервера:\n")
                append(stateSnapshot.toString().take(8000))
            }
        }
        msgs.put(JSONObject().put("role", "system").put("content", sys))
        for ((r, c) in history.takeLast(8)) {
            msgs.put(JSONObject().put("role", r).put("content", c.take(2000)))
        }
        msgs.put(JSONObject().put("role", "user").put("content", userPrompt))

        val payload = JSONObject().apply {
            put("model", "deepseek-chat")
            put("temperature", 0.25)
            put("max_tokens", 1800)
            put("messages", msgs)
        }
        val req = Request.Builder()
            .url("https://api.deepseek.com/v1/chat/completions")
            .header("Authorization", "Bearer $key")
            .header("Content-Type", "application/json")
            .post(payload.toString().toByteArray(Charsets.UTF_8).toRequestBody("application/json; charset=utf-8".toMediaType()))
            .build()
        executeHttp(req).use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) throw RuntimeException("DeepSeek HTTP ${resp.code}: ${raw.take(200)}")
            val j = JSONObject(raw)
            val content = j.optJSONArray("choices")
                ?.optJSONObject(0)
                ?.optJSONObject("message")
                ?.optString("content", "")
                .orEmpty()
                .trim()
            return content.ifBlank { "Пустой ответ от DeepSeek." }
        }
    }
}
