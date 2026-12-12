package ru.muratoptimizer.smartdns

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.Locale
import java.util.zip.GZIPInputStream

enum class RemoteServerTransport(val wireName: String, val label: String) {
    SOCKS5("socks5", "SOCKS5"),
    HTTP("http", "HTTP"),
    HTTPS("https", "HTTPS");

    companion object {
        fun fromWire(raw: String?): RemoteServerTransport {
            return when ((raw ?: "").trim().lowercase(Locale.ROOT)) {
                "socks5", "socks", "socks4" -> SOCKS5
                "https" -> HTTPS
                else -> HTTP
            }
        }
    }
}

data class RemoteVpnServer(
    val id: String,
    val name: String,
    val country: String,
    val countryCode: String,
    val host: String,
    val port: Int,
    val transport: RemoteServerTransport,
    val username: String = "",
    val password: String = "",
    val premium: Boolean = false,
    val pingMs: Int = -1,
    val isCustom: Boolean = false
) {
    fun displayLabel(rank: Int? = null): String {
        val prefix = if (rank != null) "$rank. " else ""
        val flag = countryCodeToEmoji(countryCode)
        val badge = if (premium) " [PRO]" else ""
        val ping = if (pingMs in 1..15_000) " · ${pingMs} мс" else ""
        return "$prefix$flag $name (${transport.label})$badge$ping"
    }

    fun detailSummary(): String {
        val auth = if (username.isNotBlank()) " · auth" else ""
        val pStr = if (pingMs in 1..15_000) "${pingMs} мс" else "не проверен"
        return "${transport.label} $host:$port$auth · пинг: $pStr"
    }

    companion object {
        fun countryCodeToEmoji(code: String): String {
            val c = code.trim().uppercase(Locale.US)
            if (c.length != 2 || !c[0].isLetter() || !c[1].isLetter()) return "🌐"
            val first = Character.codePointAt(c, 0) - 'A'.code + 0x1F1E6
            val second = Character.codePointAt(c, 1) - 'A'.code + 0x1F1E6
            return String(Character.toChars(first)) + String(Character.toChars(second))
        }
    }
}

data class RemoteServerFetchOutcome(
    val ok: Boolean,
    val servers: List<RemoteVpnServer>,
    val sourceUsed: String,
    val error: String = ""
)

object RemoteVpnServerCatalog {
    const val DEFAULT_API_ENDPOINTS_CSV =
        "https://api.plantago.online/api,https://boost-verta.b-cdn.net/api,https://boost-orco.b-cdn.net/api,https://huan-li.b-cdn.net/api,https://gigi-indi.b-cdn.net/api"

    val BUILTIN_SAMPLE_SERVERS: List<RemoteVpnServer> = listOf(
        RemoteVpnServer(
            id = "sample_nl_1",
            name = "Amsterdam Node #1",
            country = "Netherlands",
            countryCode = "NL",
            host = "nl1.edge-node.invalid",
            port = 1080,
            transport = RemoteServerTransport.SOCKS5,
            premium = false
        ),
        RemoteVpnServer(
            id = "sample_de_1",
            name = "Frankfurt Node #1",
            country = "Germany",
            countryCode = "DE",
            host = "de1.edge-node.invalid",
            port = 8080,
            transport = RemoteServerTransport.HTTP,
            premium = false
        ),
        RemoteVpnServer(
            id = "sample_fi_1",
            name = "Helsinki Node #1",
            country = "Finland",
            countryCode = "FI",
            host = "fi1.edge-node.invalid",
            port = 1080,
            transport = RemoteServerTransport.SOCKS5,
            premium = false
        ),
        RemoteVpnServer(
            id = "sample_us_1",
            name = "Virginia Node #1",
            country = "United States",
            countryCode = "US",
            host = "us1.edge-node.invalid",
            port = 1080,
            transport = RemoteServerTransport.SOCKS5,
            premium = true
        )
    )

    fun parseEndpoints(csv: String): List<String> {
        return csv.split(',', ';', '\n', ' ')
            .map { it.trim().trimEnd('/') }
            .filter { it.startsWith("https://") || it.startsWith("http://") }
            .distinct()
    }

    fun fetchRemoteServers(endpointsCsv: String): RemoteServerFetchOutcome {
        val bases = parseEndpoints(endpointsCsv).ifEmpty { parseEndpoints(DEFAULT_API_ENDPOINTS_CSV) }
        val collected = LinkedHashMap<String, RemoteVpnServer>()
        var okEndpoint: String? = null
        var lastErr = "Серверы не ответили"

        for (base in bases) {
            val urlStr = "$base/proxy/servers"
            try {
                val bodyText = httpGetText(urlStr, timeoutMs = 6500)
                if (bodyText != null) {
                    val parsed = parseServersJson(bodyText)
                    if (parsed.isNotEmpty()) {
                        for (srv in parsed) {
                            collected[srv.id] = srv
                        }
                        okEndpoint = base
                        break
                    } else {
                        lastErr = "Ответ $urlStr не содержит списка серверов"
                    }
                } else {
                    lastErr = "Нет ответа от $urlStr"
                }
            } catch (e: Exception) {
                lastErr = "${e.javaClass.simpleName}: ${e.message?.take(45)}"
            }
        }

        val list = collected.values.toList()
        return if (list.isNotEmpty()) {
            RemoteServerFetchOutcome(ok = true, servers = list, sourceUsed = okEndpoint ?: bases.first())
        } else {
            RemoteServerFetchOutcome(ok = false, servers = emptyList(), sourceUsed = bases.first(), error = lastErr)
        }
    }

    fun parseImportedServersFromText(raw: String): List<RemoteVpnServer> {
        val text = raw.trim()
        if (text.isEmpty()) return emptyList()

        val out = LinkedHashMap<String, RemoteVpnServer>()
        fun addServer(srv: RemoteVpnServer) {
            if (srv.host.isBlank() || srv.port !in 1..65535) return
            val key = "${srv.transport.wireName}://${srv.host.lowercase(Locale.ROOT)}:${srv.port}"
            if (!out.containsKey(key)) {
                out[key] = srv
            }
        }

        val jsonCandidate = if (text.startsWith("[") || text.startsWith("{")) {
            text
        } else {
            val bArr = text.indexOf('[')
            val bObj = text.indexOf('{')
            val indices = listOf(bArr, bObj).filter { it >= 0 }
            val start = if (indices.isEmpty()) -1 else indices.minOrNull()!!
            if (start >= 0) text.substring(start) else ""
        }
        if (jsonCandidate.isNotEmpty()) {
            for (s in parseServersJson(jsonCandidate)) {
                addServer(s.copy(isCustom = true))
            }
        }

        val uriRegex = Regex("""(socks5|socks4|socks|https?)://(?:([^:@\s]+):([^@\s]+)@)?([A-Za-z0-9._-]+|\[[0-9a-fA-F:]+\]):(\d{1,5})""", RegexOption.IGNORE_CASE)
        for ((lineIdx, rawLine) in text.lines().withIndex()) {
            var line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
            line = line.removePrefix("- ").removePrefix("* ").trim().trimEnd(',')

            if (line.contains("|")) {
                val cols = line.trim('|').split('|').map { it.trim() }
                if (cols.size >= 5) {
                    val port = cols.getOrNull(4)?.toIntOrNull() ?: 0
                    val host = cols.getOrNull(3).orEmpty()
                    if (host.isNotEmpty() && port in 1..65535) {
                        val tr = RemoteServerTransport.fromWire(cols.getOrNull(5))
                        val cc = (cols.getOrNull(2).orEmpty().ifBlank { "UN" }).uppercase(Locale.US).take(2)
                        val name = cols.getOrNull(1).orEmpty().ifBlank { "$cc · $host:$port" }
                        addServer(
                            RemoteVpnServer(
                                id = cols.getOrNull(0).orEmpty().ifBlank { "imp_${lineIdx}_${host}_$port" },
                                name = name,
                                country = cc,
                                countryCode = cc,
                                host = host,
                                port = port,
                                transport = tr,
                                username = cols.getOrNull(6).orEmpty(),
                                password = cols.getOrNull(7).orEmpty(),
                                isCustom = true
                            )
                        )
                        continue
                    }
                }
            }

            val um = uriRegex.find(line)
            if (um != null) {
                val tr = RemoteServerTransport.fromWire(um.groupValues[1])
                val user = um.groupValues[2].trim()
                val pass = um.groupValues[3]
                val host = um.groupValues[4].trim().trim('[', ']')
                val port = um.groupValues[5].toIntOrNull() ?: 0
                val labelPart = line.substringAfter('#', "").trim()
                val name = labelPart.ifBlank { "${tr.label} $host:$port" }
                addServer(
                    RemoteVpnServer(
                        id = "uri_${lineIdx}_${host}_$port",
                        name = name,
                        country = "Imported",
                        countryCode = "UN",
                        host = host,
                        port = port,
                        transport = tr,
                        username = user,
                        password = pass,
                        isCustom = true
                    )
                )
                continue
            }

            val parts = line.split(':')
            if (parts.size >= 2) {
                val host = parts[0].trim()
                val port = parts[1].trim().toIntOrNull() ?: 0
                if (host.matches(Regex("""[A-Za-z0-9._-]+""")) && !host.all { it.isDigit() } && port in 1..65535) {
                    val tr = if (parts.size >= 3) RemoteServerTransport.fromWire(parts[2]) else RemoteServerTransport.SOCKS5
                    val user = parts.getOrNull(3)?.trim().orEmpty()
                    val pass = parts.getOrNull(4).orEmpty()
                    addServer(
                        RemoteVpnServer(
                            id = "hp_${lineIdx}_${host}_$port",
                            name = "${tr.label} $host:$port",
                            country = "Imported",
                            countryCode = "UN",
                            host = host,
                            port = port,
                            transport = tr,
                            username = user,
                            password = pass,
                            isCustom = true
                        )
                    )
                }
            }
        }

        return out.values.toList()
    }

    fun parseServersJson(raw: String): List<RemoteVpnServer> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return emptyList()
        val arr: JSONArray = try {
            if (trimmed.startsWith("[")) {
                JSONArray(trimmed)
            } else {
                val obj = JSONObject(trimmed)
                obj.optJSONArray("servers")
                    ?: obj.optJSONArray("data")
                    ?: obj.optJSONArray("nodes")
                    ?: JSONArray()
            }
        } catch (_: Exception) {
            return emptyList()
        }

        val out = mutableListOf<RemoteVpnServer>()
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val proxyObj = item.optJSONObject("proxy")
            val host = (
                item.optString("host", "").ifBlank {
                    item.optString("ip", "").ifBlank {
                        proxyObj?.optString("host", "")?.ifBlank { proxyObj.optString("ip", "") } ?: ""
                    }
                }
                ).trim()
            val port = item.optInt("port", 0).let { p ->
                if (p in 1..65535) p else (proxyObj?.optInt("port", 0) ?: 0)
            }
            if (host.isEmpty() || port !in 1..65535) continue

            val schemeRaw = item.optString("scheme", "").ifBlank {
                item.optString("protocol", "").ifBlank {
                    item.optString("type", "").ifBlank {
                        proxyObj?.optString("scheme", "") ?: "http"
                    }
                }
            }
            val transport = RemoteServerTransport.fromWire(schemeRaw)
            val countryCode = item.optString("countryCode", "").ifBlank {
                item.optString("country_code", "").ifBlank {
                    proxyObj?.optString("countryCode", "") ?: "UN"
                }
            }.trim().uppercase(Locale.US).take(2).ifEmpty { "UN" }

            val country = item.optString("country", "").ifBlank {
                proxyObj?.optString("country", "") ?: countryCode
            }.trim()

            val id = item.optString("id", "").ifBlank {
                item.optString("serverId", "").ifBlank { "${countryCode}_${host}_${port}_${i}" }
            }.trim()

            val name = item.optString("name", "").ifBlank {
                item.optString("label", "").ifBlank { "$country · $host:$port" }
            }.trim()

            val username = item.optString("username", "").ifBlank {
                proxyObj?.optString("username", "") ?: ""
            }.trim()
            val password = item.optString("password", "").ifBlank {
                proxyObj?.optString("password", "") ?: ""
            }.trim()
            val premium = item.optBoolean("premium", false) || (proxyObj?.optBoolean("premium", false) == true)

            out.add(
                RemoteVpnServer(
                    id = id,
                    name = name,
                    country = country,
                    countryCode = countryCode,
                    host = host,
                    port = port,
                    transport = transport,
                    username = username,
                    password = password,
                    premium = premium,
                    isCustom = false
                )
            )
        }
        return out
    }

    fun measureServerTcpPingMs(host: String, port: Int, timeoutMs: Int = 2500): Int {
        if (host.isBlank() || port !in 1..65535) return -1
        val resolved = resolveIpv4(host) ?: host
        val t0 = System.nanoTime()
        return try {
            Socket().use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(resolved, port), timeoutMs)
                maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
            }
        } catch (_: Exception) {
            -1
        }
    }

    private fun resolveIpv4(host: String): String? {
        try {
            val all = InetAddress.getAllByName(host)
            val v4 = all.firstOrNull { it is Inet4Address }
            if (v4 != null) return v4.hostAddress
        } catch (_: Exception) {
        }
        for (dns in listOf("8.8.8.8", "1.1.1.1")) {
            val ip = queryUdpDnsA(dns, host, 900)
            if (ip != null) return ip
        }
        return null
    }

    private fun queryUdpDnsA(dnsServer: String, domain: String, timeoutMs: Int): String? {
        return try {
            val out = ByteArrayOutputStream(64)
            out.write(0x4B); out.write(0x1E)
            out.write(0x01); out.write(0x00)
            out.write(0x00); out.write(0x01)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            for (part in domain.split('.')) {
                if (part.isEmpty()) continue
                val b = part.toByteArray(Charsets.US_ASCII)
                out.write(b.size)
                out.write(b)
            }
            out.write(0x00)
            out.write(0x00); out.write(0x01)
            out.write(0x00); out.write(0x01)
            val pkt = out.toByteArray()
            DatagramSocket().use { ds ->
                ds.soTimeout = timeoutMs
                ds.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(dnsServer), 53))
                val rx = ByteArray(512)
                val rp = DatagramPacket(rx, rx.size)
                ds.receive(rp)
                if (rp.length < 16) return null
                val anCount = ((rx[6].toInt() and 0xFF) shl 8) or (rx[7].toInt() and 0xFF)
                if (anCount <= 0) return null
                var pos = 12
                while (pos < rp.length) {
                    val l = rx[pos].toInt() and 0xFF
                    if (l == 0) { pos++; break }
                    if ((l and 0xC0) == 0xC0) { pos += 2; break }
                    pos += 1 + l
                }
                pos += 4
                for (i in 0 until anCount) {
                    if (pos >= rp.length) break
                    while (pos < rp.length) {
                        val l = rx[pos].toInt() and 0xFF
                        if (l == 0) { pos++; break }
                        if ((l and 0xC0) == 0xC0) { pos += 2; break }
                        pos += 1 + l
                    }
                    if (pos + 10 > rp.length) break
                    val rType = ((rx[pos].toInt() and 0xFF) shl 8) or (rx[pos + 1].toInt() and 0xFF)
                    val rdLen = ((rx[pos + 8].toInt() and 0xFF) shl 8) or (rx[pos + 9].toInt() and 0xFF)
                    pos += 10
                    if (pos + rdLen > rp.length) break
                    if (rType == 1 && rdLen == 4) {
                        return "${rx[pos].toInt() and 0xFF}.${rx[pos + 1].toInt() and 0xFF}.${rx[pos + 2].toInt() and 0xFF}.${rx[pos + 3].toInt() and 0xFF}"
                    }
                    pos += rdLen
                }
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun httpGetText(urlStr: String, timeoutMs: Int): String? {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "SmartDNS-ByeDPI/2.3")
            setRequestProperty("Accept", "application/json, text/plain, */*")
            setRequestProperty("Accept-Encoding", "gzip")
        }
        return try {
            val code = conn.responseCode
            if (code !in 200..299) return null
            val rawStream = conn.inputStream ?: return null
            val isGzip = "gzip".equals(conn.contentEncoding, ignoreCase = true)
            val readerStream = if (isGzip) GZIPInputStream(rawStream) else rawStream
            readerStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }
}
