package ru.muratoptimizer.smartdns.plus

import ru.muratoptimizer.smartdns.AppSettings
import ru.muratoptimizer.smartdns.DnsCodec
import ru.muratoptimizer.smartdns.SmartDnsResolver
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class CustomDotSpec(val host: String, val port: Int, val bootstrapIps: List<String> = emptyList())
data class DotProbeResult(val ok: Boolean, val serverLabel: String, val rttMs: Int, val resolvedIps: List<String>, val detail: String)

object PlusDotResolver {

    const val MALW_DOT_HOST = "dns.malw.link"
    const val MALW_DOT_PORT = 853
    val MALW_DOT_BOOTSTRAP_IPS: List<String> = listOf("164.5.224.81", "179.254.166.171", "172.64.33.141")

    fun parseCustomDotSpec(raw: String?): CustomDotSpec? {
        val s = (raw ?: "").trim()
        if (s.isEmpty() || s.startsWith("https://", ignoreCase = true) || s.startsWith("http://", ignoreCase = true)) return null
        val parts = s.split('|', limit = 2)
        val mainPart = parts[0].trim()
        val bs = if (parts.size > 1) parts[1].replace(';', ',').split(',').map { it.trim() }.filter { it.isNotEmpty() } else emptyList()
        val withScheme = if (mainPart.startsWith("tls://", ignoreCase = true)) mainPart else "tls://$mainPart"
        return try {
            val uri = URI(withScheme)
            val host = uri.host?.trim()?.lowercase().orEmpty()
            if (host.isEmpty() || !host.contains('.')) return null
            val port = if (uri.port in 1..65535) uri.port else 853
            CustomDotSpec(host = host, port = port, bootstrapIps = bs)
        } catch (_: Exception) {
            null
        }
    }

    fun queryDotOnce(
        targetIpOrHost: String,
        port: Int,
        sniHost: String,
        queryWire: ByteArray,
        protectSocket: ((Socket) -> Boolean)? = null,
        timeoutMs: Int = 2600
    ): ByteArray? {
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            rawSock = Socket()
            rawSock.tcpNoDelay = true
            protectSocket?.invoke(rawSock)
            rawSock.connect(InetSocketAddress(targetIpOrHost, port), timeoutMs)
            rawSock.soTimeout = timeoutMs

            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = sf.createSocket(rawSock, sniHost, port, true) as SSLSocket
            sslSock.soTimeout = timeoutMs
            try {
                val params = sslSock.sslParameters
                params.serverNames = listOf(SNIHostName(sniHost))
                params.endpointIdentificationAlgorithm = "HTTPS"
                sslSock.sslParameters = params
            } catch (_: Exception) {}
            sslSock.startHandshake()

            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(sniHost, sslSock.session)) return null

            val out = DataOutputStream(sslSock.outputStream)
            out.writeShort(queryWire.size)
            out.write(queryWire)
            out.flush()

            val inp = DataInputStream(sslSock.inputStream)
            val respLen = inp.readUnsignedShort()
            if (respLen < 12 || respLen > 65535) return null
            val resp = ByteArray(respLen)
            inp.readFully(resp)
            resp
        } catch (e: Exception) {
            AppSettings.logW("PLUS_DOT", "DoT $sniHost ($targetIpOrHost:$port): ${e.javaClass.simpleName}: ${e.message}")
            null
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { rawSock?.close() } catch (_: Exception) {}
        }
    }

    fun resolveAiOverDot(
        queryWire: ByteArray,
        customEndpoint: String,
        protectSocket: ((Socket) -> Boolean)?
    ): Pair<ByteArray, String>? {
        val customDot = parseCustomDotSpec(customEndpoint)
        if (customDot != null) {
            val targets = if (customDot.bootstrapIps.isNotEmpty()) customDot.bootstrapIps else listOf(customDot.host)
            for (t in targets) {
                val ans = queryDotOnce(t, customDot.port, customDot.host, queryWire, protectSocket, timeoutMs = 2600)
                if (ans != null) {
                    val ips = DnsCodec.parseAnswerIpv4s(ans)
                    if (ips.isEmpty() || ips.any { !SmartDnsResolver.isBogusSinkholeIp(it) }) {
                        return ans to "Plus-DoT(${customDot.host})"
                    }
                }
            }
        }
        for (ip in MALW_DOT_BOOTSTRAP_IPS) {
            val ans = queryDotOnce(ip, MALW_DOT_PORT, MALW_DOT_HOST, queryWire, protectSocket, timeoutMs = 2400)
            if (ans != null) {
                val ips = DnsCodec.parseAnswerIpv4s(ans)
                if (ips.isEmpty() || ips.any { !SmartDnsResolver.isBogusSinkholeIp(it) }) {
                    return ans to "Plus-DoT(malw.link)"
                }
            }
        }
        return null
    }

    fun probeMalwDotLive(customEndpoint: String = ""): DotProbeResult {
        val t0 = System.nanoTime()
        val qWire = DnsCodec.buildQueryPacket("gemini.google.com", DnsCodec.TYPE_A)
        val res = resolveAiOverDot(qWire, customEndpoint, protectSocket = null)
        val ms = maxOf(1, ((System.nanoTime() - t0) / 1_000_000L).toInt())
        if (res == null) {
            return DotProbeResult(false, customEndpoint.ifBlank { "$MALW_DOT_HOST:$MALW_DOT_PORT" }, ms, emptyList(), "Не удалось установить TLS:853")
        }
        val (wire, label) = res
        val ips = DnsCodec.parseAnswerIpv4s(wire)
        val isSub = ips.isNotEmpty() && ips.none { SmartDnsResolver.looksGoogle(it) }
        val detail = when {
            ips.isEmpty() -> "Ответ без IPv4"
            isSub -> "✓ Подмена SmartDNS работает (${ips.joinToString(", ")})"
            else -> "⚠ Вернул прямой IP Google (${ips.joinToString(", ")})"
        }
        return DotProbeResult(ips.isNotEmpty(), label, ms, ips, detail)
    }
}
