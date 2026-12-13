package ru.muratoptimizer.smartdns.plus

import android.content.Context
import okhttp3.OkHttpClient
import okhttp3.Request
import ru.muratoptimizer.smartdns.AppSettings
import java.io.File
import java.util.Locale
import java.util.concurrent.TimeUnit

data class FlowsealSyncResult(val ok: Boolean, val googleDomains: Int, val generalDomains: Int, val blobsUpdated: Int, val error: String = "")

object PlusBlobAndFlowsealManager {

    const val BASE_RAW_URL = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main"
    private const val BLOBS_ASSET_DIR = "blobs"
    private const val BLOBS_FILES_DIR = "blobs"
    private const val FLOWSEAL_LISTS_DIR = "flowseal_lists"
    private const val MAX_BLOB_BYTES = 16 * 1024
    private val syncLock = Any()

    val BLOB_ALIASES: Map<String, String> = linkedMapOf(
        "active_discord" to "ACTIVE_DISCORD_UDP.bin",
        "active_game" to "ACTIVE_GAME_UDP.bin",
        "quic_4pda" to "quic_initial_4pda_to.bin",
        "quic_5ka" to "quic_initial_5ka_ru.bin",
        "quic_lemana" to "quic_initial_lemana_pro.bin",
        "quic_rutube" to "quic_initial_rutube_ru.bin",
        "quic_steam_chat" to "quic_initial_steam_chat_com.bin",
        "quic_steamcomm" to "quic_initial_steamcommunity_com.bin",
        "quic_steamstatic" to "quic_initial_steamstatic_com.bin",
        "quic_tencent" to "quic_initial_tencent_com.bin",
        "quic_google" to "quic_initial_www_google_com.bin",
        "quic_google2" to "quic_initial_www_google_com_2.bin",
        "quic_google3" to "quic_initial_www_google_com_3.bin",
        "stun" to "stun.bin",
        "stun2" to "stun2.bin",
        "tls_4pda" to "tls_clienthello_4pda_to.bin",
        "tls_5ka" to "tls_clienthello_5ka_ru.bin",
        "tls_awswaf" to "tls_clienthello_awswaf_com.bin",
        "tls_max" to "tls_clienthello_max_ru.bin",
        "tls_onetrust" to "tls_clienthello_max_ru.bin",
        "tls_sochi_park" to "tls_clienthello_sochi_park.bin",
        "tls_steam_chat" to "tls_clienthello_steam_chat_com.bin",
        "tls_steamstatic" to "tls_clienthello_steamstatic_com.bin",
        "tls_teamspeak" to "tls_clienthello_teamspeak_com.bin",
        "tls_google" to "tls_clienthello_www_google_com.bin",
        "tls_google2" to "tls_clienthello_www_google_com_2.bin",
        "tls_google3" to "tls_clienthello_www_google_com_3.bin",
        "tls_sferum" to "tls_clienthello_www_sferum_ru.bin"
    )

    /**
     * Рекомендуемая универсальная мульти-групповая стратегия ciadpi 17.3-max:
     * - Таймеры только на рукопожатие (-T1.5:16384 -W0.8:2:16384) — YouTube не зависает при паузе/перемотке.
     * - Отсечение QUIC UDP:443 (--drop-quic + --rst) и обход Discord UDP (-Kd -l {blob:active_discord}).
     * - Параллельный перебор TLS-групп + RFC 7685 padding (--tls-pad 1500) + .bin-блоб Google.
     */
    const val RECOMMENDED_CIADPI_MAX_STRATEGY: String =
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 -An -Kh -V80 -Mh -s1+h -An -Kt -o1 -s1+s -d3+s -r1+sl -At,s -Kt -r1+sl -d1 -s3+s -At,s -Kt -d1 -s3+s -At,s -Kt -o1 -r1+sl -At,s -Kt -n google.com -Qr,d -l {blob:tls_google} --tls-pad 1500 -r1+sl -f-1 -t6"

    /**
     * Полный набор из 24 стратегий ciadpi 17.3-max (Happy Eyeballs, --autottl, --tls-pad, --disorder-ttl,
     * --drop-quic, --quic-rand, --quic-upgrade, Discord UDP и 27 бинарных .bin-блобов).
     * Добавляется к списку DPI при включении тумблера «Блобы .bin и стратегии ciadpi-max» в Настройки -> Plus.
     */
    val PLUS_BLOB_STRATEGIES: List<String> = listOf(
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 -An -Kh -V80 -Mh -s1+h -An -Kt -o1 -s1+s -d3+s -r1+sl -At,s -Kt -r1+sl -d1 -s3+s -At,s -Kt -d1 -s3+s -At,s -Kt -o1 -r1+sl -At,s -Kt -n google.com -Qr,d -l {blob:tls_google} --tls-pad 1500 -r1+sl -f-1 -t6",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 -An -Kh -V80 -Mh -s1+h -An -Kt -r1+sl -d1 -s3+s -At,s -Kt -d1 -s3+s -At,s -Kt -o1 -s1+s -d3+s -r1+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 -An -Kh -V80 -Mh -s1+h -An -Kt -d1 -s3+s -At,s -Kt -r1+sl -d1 -d0+sl",
        "-T3 -W2:2 -Kq --udp-ttl 0 --quic-rand -l {blob:quic_google2} -a4 --quic-upgrade --udp-pad 32:1200:1300 -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 --fake-data2 {blob:quic_google2} --udp-fake2 3 -An -Kh -V80 -Mh -s1+h -An -Kt -r1+sl -d1 -d0+sl -At,r,s,c -Ls -Kt -n www.google.com -Qr,d -l {blob:tls_google} -f-1 --autottl 2:3-12 -t6 -r1+sl -s0+sl -At,r,s,c -Ls -Kt -n www.google.com -Qr,h -s0+s -f0+se --autottl 2:3-12 -t6 -At,r,s,c -Ls -Kt -o1 -r-5+se",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 -An -Kh -V80 -Mh -s1+h -An -Kt -r1+sl -s0+sd -s3+sd -s-1+se -At,s -Kt -d1 -s3+s -At,s -Kt -n {sni} -Qr,d -l {blob:tls_sochi_park} -f-1 --autottl 2:3-10 -t5 -d1 -d0+sl --disorder-ttl 2",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 -An -Kh -V80 -Mh -s1+h -An -Kt -n {sni} -Qr,h -s0+s -f0+se --autottl 2:3-10 -t5 -At,s -Kt -n {sni} -Qr,d -l {blob:tls_google} --tls-pad 1500 -f-1 --autottl 2:3-12 -t6 -r1+sl -s0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 -An -Kh -V80 -Mh -s1+h -An -Kt -n {sni} -Qr,d -l {blob:tls_google} --tls-pad 1500 -f-1 -t6 -r1+sl -d1 -d0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --udp-ttl 0 --quic-rand -l {blob:quic_rutube} -a5 --quic-upgrade -An -Kd --udp-ttl 0 -l {blob:active_discord} -a6 -An -Kh -V80 -Mh -s1+h -An -Kt -n {sni} -Qr,d -l {blob:tls_sferum} -f-1 --autottl 2:3-12 -t6 -d1 -d0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -r1+sl -d1 -d0+sl --disorder-ttl 2",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -r1+sl -d1 -d0+sl --disorder-ttl 3",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -d1 -d2+sd -d2+sl -d-3+se --disorder-ttl 2",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -o1 -r1+sl -s0+sl -d0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -q1 -r1+sl -s0+sl --disorder-ttl 2",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -n {sni} -Qr,d -l {blob:tls_max} -f-1 -t5 -r1+sl -s0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -n {sni} -Qr,d -l {blob:tls_max} -f-1 -t8 -r1+sl -s0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -n {sni} -Qr,d -l {blob:tls_google} -f-1 -t4 -d1 -d0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -n {sni} -Qr,d -l {blob:tls_google} -f-1 -t7 -d1 -d0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -n {sni} -Qr,d -l {blob:tls_google3} -f-1 --autottl 2:3-12 -t6 -r1+sl -s0+sd -s3+sd -s-1+se",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -n {sni} -Qr,d -l {blob:tls_sochi_park} -f-1 -t6 -o1 -r1+sl -s0+sl",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -n {sni} -Qr,d -l {blob:tls_4pda} -f-1 -t5 -d1 -d0+sl --disorder-ttl 2",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -n {sni} -Qr,d -l {blob:tls_sferum} -f-1 -t5 -s0+sd -s3+sd -s-1+se",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -r1+sl -s1 -s0+sl -o2+sl -f-1 -t6 -n {sni} -Qr,d",
        "-T1.5:16384 -W0.8:2:16384 -Kq --udp-ttl 0 -l {blob:quic_google2} -a4 --fake-data2 {blob:quic_google3} --udp-fake2 1 --udp-pad 32:1200:1300 -An -Kt -r1+sl -s0+sl -s-1+se",
        "-T1.5:16384 -W0.8:2:16384 -Kq --drop-quic -An -Ku -V443 --rst -An -Kt -o1 -r-5+se -At,s -Kt -d1 -s3+s"
    )

    private val blobPlaceholderRegex = Regex("""\{blob:([^}]+)\}""", RegexOption.IGNORE_CASE)
    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder().connectTimeout(7, TimeUnit.SECONDS).readTimeout(10, TimeUnit.SECONDS).followRedirects(true).build()
    }

    fun ensureBlobsExtracted(context: Context): Int {
        synchronized(syncLock) {
            val outDir = File(context.filesDir, BLOBS_FILES_DIR).apply { mkdirs() }
            var count = 0
            try {
                val assetFiles = context.assets.list(BLOBS_ASSET_DIR)?.filter { it.endsWith(".bin") }.orEmpty()
                for (fn in assetFiles) {
                    val dst = File(outDir, fn)
                    if (!dst.isFile || dst.length() == 0L) {
                        context.assets.open("$BLOBS_ASSET_DIR/$fn").use { inp -> dst.outputStream().use { out -> inp.copyTo(out) } }
                    }
                    if (dst.isFile && dst.length() > 0L) count++
                }
            } catch (e: Exception) {
                AppSettings.logW("PLUS_BLOB", "Ошибка распаковки блобов: ${e.message}")
            }
            return count
        }
    }

    fun resolveBlobPath(context: Context, aliasOrName: String): String? {
        ensureBlobsExtracted(context)
        val clean = aliasOrName.trim()
        if (clean.isEmpty() || clean.contains('/') || clean.contains('\\') || clean.contains("..")) return null
        val key = clean.lowercase(Locale.ROOT)
        val fileName = BLOB_ALIASES[key] ?: BLOB_ALIASES[key.removeSuffix(".bin")]
            ?: if (clean.endsWith(".bin", ignoreCase = true)) clean else "$clean.bin"
        val outDir = File(context.filesDir, BLOBS_FILES_DIR)
        val f = File(outDir, fileName)
        if (f.isFile && f.length() > 0L) return f.absolutePath
        return outDir.listFiles()?.firstOrNull { it.name.equals(fileName, ignoreCase = true) }?.absolutePath
    }

    fun expandBlobPlaceholders(context: Context, command: String): String {
        if (!command.contains("{blob:", ignoreCase = true)) return command
        return blobPlaceholderRegex.replace(command) { m ->
            val path = resolveBlobPath(context, m.groupValues.getOrNull(1).orEmpty())
            if (path != null) (if (path.contains(' ')) "\"$path\"" else path) else m.value
        }
    }

    fun loadFlowsealDomains(context: Context, kind: String, maxSites: Int = 25): List<String> {
        val fileName = if (kind == "google") "list-google.txt" else "list-general.txt"
        val assetName = if (kind == "google") "proxytest_flowseal_google.sites" else "proxytest_flowseal_general.sites"
        val localFile = File(File(context.filesDir, FLOWSEAL_LISTS_DIR), fileName)
        val raw = try {
            if (localFile.isFile && localFile.length() > 0L) localFile.readText()
            else context.assets.open(assetName).bufferedReader().use { it.readText() }
        } catch (_: Exception) { "" }
        return parseFlowsealDomainList(raw).take(maxSites)
    }

    fun parseFlowsealDomainList(raw: String): List<String> {
        val out = LinkedHashSet<String>()
        for (rawLine in raw.lineSequence()) {
            var line = rawLine.removePrefix("\uFEFF").trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";") || line.startsWith("!")) continue
            line = line.substringBefore('#').trim().trim('^').trim().trimEnd('.')
            if (line.isEmpty() || line.any { it.isWhitespace() } || line.contains('/') || line.contains('\\')) continue
            out.add(line.lowercase(Locale.ROOT))
        }
        return out.toList()
    }

    fun updateFlowsealFromGithub(context: Context, onProgress: ((done: Int, total: Int, label: String) -> Unit)? = null): FlowsealSyncResult {
        ensureBlobsExtracted(context)
        val listsDir = File(context.filesDir, FLOWSEAL_LISTS_DIR).apply { mkdirs() }
        val blobsDir = File(context.filesDir, BLOBS_FILES_DIR).apply { mkdirs() }
        val uniqueBlobs = BLOB_ALIASES.values.distinct()
        val total = 2 + uniqueBlobs.size
        var done = 0
        var googleCnt = 0
        var generalCnt = 0
        var blobsOk = 0

        onProgress?.invoke(0, total, "Flowseal list-google.txt…")
        fetchBytes("$BASE_RAW_URL/lists/list-google.txt")?.let { bytes ->
            val parsed = parseFlowsealDomainList(String(bytes, Charsets.UTF_8))
            if (parsed.isNotEmpty()) { File(listsDir, "list-google.txt").writeText(parsed.joinToString("\n")); googleCnt = parsed.size }
        }
        done++
        onProgress?.invoke(done, total, "Flowseal list-general.txt…")
        fetchBytes("$BASE_RAW_URL/lists/list-general.txt")?.let { bytes ->
            val parsed = parseFlowsealDomainList(String(bytes, Charsets.UTF_8))
            if (parsed.isNotEmpty()) { File(listsDir, "list-general.txt").writeText(parsed.joinToString("\n")); generalCnt = parsed.size }
        }
        done++
        for (blobName in uniqueBlobs) {
            onProgress?.invoke(done, total, "Блоб: $blobName ($done/$total)")
            val bytes = fetchBytes("$BASE_RAW_URL/bin/$blobName")
            if (bytes != null && bytes.isNotEmpty() && bytes.size <= MAX_BLOB_BYTES) {
                try { File(blobsDir, blobName).writeBytes(bytes); blobsOk++ } catch (_: Exception) {}
            }
            done++
        }
        val ok = googleCnt > 0 || generalCnt > 0 || blobsOk > 0
        return FlowsealSyncResult(ok, googleCnt, generalCnt, blobsOk, if (ok) "" else "Не удалось подключиться к GitHub (Flowseal)")
    }

    private fun fetchBytes(url: String): ByteArray? = try {
        httpClient.newCall(Request.Builder().url(url).header("User-Agent", "SmartDNS-Plus/2.6").get().build()).execute().use { r ->
            if (r.isSuccessful) r.body?.bytes() else null
        }
    } catch (_: Exception) { null }

    /**
     * Возвращает путь к файлу кэша автообучения доменов (--host-cache-file) для ciadpi 17.3-max.
     * Имя файла привязано к CRC32-отпечатку профиля и команды стратегии, чтобы после смены
     * стратегии старые индексы групп автоматически удалялись и не портили маршрутизацию.
     */
    fun resolveHostCacheFilePath(context: Context, profileId: String, command: String): String? {
        return try {
            val cacheDir = File(context.filesDir, "host_cache")
            if (!cacheDir.exists() && !cacheDir.mkdirs()) return null
            val safeProf = profileId.replace(Regex("""[^a-zA-Z0-9_-]"""), "_").ifEmpty { "default" }
            val crc = java.util.zip.CRC32()
            crc.update("$safeProf\u0000${command.trim()}".toByteArray(Charsets.UTF_8))
            val fp = java.lang.Long.toHexString(crc.value)
            val fileName = "host_cache_${safeProf}_$fp.txt"
            cacheDir.listFiles()?.forEach { stale ->
                val n = stale.name
                if (n != fileName && n.startsWith("host_cache_${safeProf}_")) {
                    try { stale.delete() } catch (_: Exception) {}
                }
            }
            File(cacheDir, fileName).absolutePath
        } catch (_: Exception) {
            null
        }
    }

    fun countHostCacheEntries(context: Context): Int {
        return try {
            val cacheDir = File(context.filesDir, "host_cache")
            if (!cacheDir.isDirectory) return 0
            var total = 0
            cacheDir.listFiles()?.forEach { f ->
                if (f.isFile && f.name.endsWith(".txt")) {
                    total += f.readLines().count { it.isNotBlank() && !it.startsWith("#") }
                }
            }
            total
        } catch (_: Exception) {
            0
        }
    }

    fun clearHostCache(context: Context): Int {
        return try {
            val cacheDir = File(context.filesDir, "host_cache")
            if (!cacheDir.isDirectory) return 0
            var removed = 0
            cacheDir.listFiles()?.forEach { f ->
                if (f.isFile && f.delete()) removed++
            }
            removed
        } catch (_: Exception) {
            0
        }
    }
}
