package ru.muratoptimizer.smartdns.telegram

import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import ru.muratoptimizer.smartdns.DiagLogger
import java.net.Socket
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

object TelegramProxyCatalog {

    const val LOCAL_SOCKS5_BRIDGE_PORT = 1082
    const val LOCAL_TRANSPARENT_ROUTER_PORT = 1083

    // Известные пакеты Telegram-клиентов для быстрого выбора в белом списке
    val KNOWN_TELEGRAM_PACKAGES: List<String> = listOf(
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "org.telegram.plus",
        "org.thunderdog.challegram",
        "nekox.messenger",
        "tw.nekomimi.nekogram",
        "app.nicegram",
        "org.vidogram.messenger",
        "com.iMe.android",
        "org.forkclient.messenger",
        "com.exteragram.messenger"
    )

    // Тестовые дата-центры Telegram (DC2 / DC4 — основные для Европы/РФ)
    val TELEGRAM_TEST_DCS: List<Pair<String, Int>> = listOf(
        "149.154.167.50" to 443,
        "149.154.167.99" to 443,
        "149.154.167.51" to 443
    )

    val DEFAULT_BOT_SOURCES: List<TelegramBotSource> = listOf(
        // --- SOCKS5 боты (для прозрачного авто-прокси через VPN и локального моста) ---
        TelegramBotSource(
            id = "socks_thespeedx",
            name = "TheSpeedX SOCKS5",
            url = "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
            kind = TelegramBotKind.SOCKS5
        ),
        TelegramBotSource(
            id = "socks_hookzof",
            name = "hookzof SOCKS5",
            url = "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
            kind = TelegramBotKind.SOCKS5
        ),
        TelegramBotSource(
            id = "socks_monosans",
            name = "monosans SOCKS5",
            url = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
            kind = TelegramBotKind.SOCKS5
        ),
        TelegramBotSource(
            id = "socks_proxifly",
            name = "proxifly SOCKS5",
            url = "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
            kind = TelegramBotKind.SOCKS5
        ),
        TelegramBotSource(
            id = "socks_vakhov",
            name = "vakhov Fresh SOCKS5",
            url = "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt",
            kind = TelegramBotKind.SOCKS5
        ),
        // --- MTProto боты (для 1-клик подключения в клиенте Telegram) ---
        TelegramBotSource(
            id = "mt_tgmtproxy",
            name = "tgmtproxy (FakeTLS)",
            url = "https://raw.githubusercontent.com/tgmtproxy/telegram-mtproto-proxy-list/main/proxies.txt",
            kind = TelegramBotKind.MTPROTO
        ),
        TelegramBotSource(
            id = "mt_solispirit",
            name = "SoliSpirit MTProto",
            url = "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
            kind = TelegramBotKind.MTPROTO
        ),
        TelegramBotSource(
            id = "mt_0xradikal",
            name = "0xRadikal Top100",
            url = "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/top100.txt",
            kind = TelegramBotKind.MTPROTO
        ),
        TelegramBotSource(
            id = "mt_aliilapro",
            name = "ALIILAPRO MTProto",
            url = "https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/main/mtproto.txt",
            kind = TelegramBotKind.MTPROTO
        )
    )

    private val SOCKS5_CANDIDATE_FILES = listOf(
        "socks5.txt",
        "proxy.txt",
        "proxies/socks5.txt",
        "proxies/protocols/socks5/data.txt",
        "SOCKS5.txt"
    )

    private val MTPROTO_CANDIDATE_FILES = listOf(
        "proxies.txt",
        "all_proxies.txt",
        "mtproto.txt",
        "top100.txt",
        "mtproto_proxies.txt"
    )

    private fun buildClient(protectSocket: ((Socket) -> Boolean)? = null): OkHttpClient {
        val b = OkHttpClient.Builder()
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .writeTimeout(6, TimeUnit.SECONDS)
            .followRedirects(true)
        if (protectSocket != null) {
            b.socketFactory(object : SocketFactory() {
                private val d = SocketFactory.getDefault()
                override fun createSocket(): Socket = d.createSocket().also { protectSocket(it) }
                override fun createSocket(h: String?, p: Int): Socket = createSocket().apply { connect(java.net.InetSocketAddress(h ?: "", p), 6000) }
                override fun createSocket(h: String?, p: Int, lh: java.net.InetAddress?, lp: Int): Socket = createSocket().apply {
                    if (lh != null) bind(java.net.InetSocketAddress(lh, lp))
                    connect(java.net.InetSocketAddress(h ?: "", p), 6000)
                }
                override fun createSocket(h: java.net.InetAddress?, p: Int): Socket = createSocket().apply { connect(java.net.InetSocketAddress(h, p), 6000) }
                override fun createSocket(a: java.net.InetAddress?, p: Int, la: java.net.InetAddress?, lp: Int): Socket = createSocket().apply {
                    if (la != null) bind(java.net.InetSocketAddress(la, lp))
                    connect(java.net.InetSocketAddress(a, p), 6000)
                }
            })
        }
        return b.build()
    }

    /**
     * Специальный поиск свежих ботов/репозиториев с прокси на GitHub через GitHub Search API.
     * Находит недавно обновлённые репозитории SOCKS5 и MTProto, проверяет наличие живых raw-файлов
     * и возвращает список новых источников для добавления.
     */
    fun discoverFreshBotsFromInternet(
        existing: List<TelegramBotSource>,
        onProgress: ((String) -> Unit)? = null
    ): List<TelegramBotSource> {
        val client = buildClient()
        val existingUrls = existing.map { it.url.trim().lowercase() }.toHashSet()
        val discovered = mutableListOf<TelegramBotSource>()

        val queries = listOf(
            TelegramBotKind.SOCKS5 to "https://api.github.com/search/repositories?q=socks5+proxy+list+in:name,description&sort=updated&order=desc&per_page=10",
            TelegramBotKind.MTPROTO to "https://api.github.com/search/repositories?q=mtproto+proxy+list+in:name,description&sort=updated&order=desc&per_page=10"
        )

        for ((kind, apiUrl) in queries) {
            onProgress?.invoke("Поиск свежих ${kind.label}-ботов на GitHub…")
            DiagLogger.i("TG_BOTS", "Поиск ботов ${kind.label}: $apiUrl")
            try {
                val req = Request.Builder()
                    .url(apiUrl)
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "SmartDNS-ByeDPI-BotDiscovery/2.1")
                    .get()
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        DiagLogger.w("TG_BOTS", "GitHub Search HTTP ${resp.code} для ${kind.label}")
                        return@use
                    }
                    val root = JSONObject(resp.body?.string().orEmpty())
                    val items = root.optJSONArray("items") ?: return@use
                    val candidateFiles = if (kind == TelegramBotKind.SOCKS5) SOCKS5_CANDIDATE_FILES else MTPROTO_CANDIDATE_FILES

                    for (i in 0 until items.length()) {
                        val repoObj = items.optJSONObject(i) ?: continue
                        val fullName = repoObj.optString("full_name", "").trim()
                        val branch = repoObj.optString("default_branch", "main").trim().ifEmpty { "main" }
                        if (fullName.isEmpty()) continue

                        for (filePath in candidateFiles) {
                            val rawUrl = "https://raw.githubusercontent.com/$fullName/$branch/$filePath"
                            if (existingUrls.contains(rawUrl.lowercase())) continue
                            if (probeBotFeedValid(client, rawUrl, kind)) {
                                existingUrls.add(rawUrl.lowercase())
                                val shortName = "$fullName (${kind.label})"
                                val bot = TelegramBotSource(
                                    id = "auto_${kind.code}_${fullName.replace('/', '_').lowercase()}",
                                    name = shortName,
                                    url = rawUrl,
                                    kind = kind,
                                    enabled = true,
                                    isCustom = true
                                )
                                discovered.add(bot)
                                DiagLogger.i("TG_BOTS", "✓ Найден живой бот: $shortName -> $rawUrl")
                                onProgress?.invoke("Найден бот: $shortName")
                                break
                            }
                        }
                        if (discovered.count { it.kind == kind } >= 4) break
                    }
                }
            } catch (e: Exception) {
                DiagLogger.w("TG_BOTS", "Ошибка поиска ботов ${kind.label}: ${e.message}")
            }
        }
        return discovered
    }

    private fun probeBotFeedValid(client: OkHttpClient, url: String, kind: TelegramBotKind): Boolean {
        return try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "SmartDNS-ByeDPI/2.1")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return false
                val text = resp.body?.string()?.take(12_000).orEmpty()
                if (kind == TelegramBotKind.SOCKS5) {
                    TelegramProxyTester.parseSocks5Lines(text, "probe").size >= 3
                } else {
                    TelegramProxyTester.parseMtprotoLines(text, "probe").isNotEmpty()
                }
            }
        } catch (_: Exception) {
            false
        }
    }
}
