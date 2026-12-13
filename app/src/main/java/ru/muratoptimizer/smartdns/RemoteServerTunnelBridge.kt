package ru.muratoptimizer.smartdns

import android.util.Base64
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLSocketFactory

class RemoteServerTunnelBridge(
    private val server: RemoteVpnServer,
    private val listenPort: Int = 1091,
    private val maxSessionMinutes: Int = 59,
    private val protectSocket: (Socket) -> Boolean,
    private val onSessionLimitReached: ((RemoteVpnServer) -> Unit)? = null
) {
    private val running = AtomicBoolean(false)
    private val sessionLimitFired = AtomicBoolean(false)
    private var sessionStartedAtMs: Long = 0L
    private var serverSocket: ServerSocket? = null
    private var pool: ExecutorService? = null

    fun isSessionExpired(): Boolean {
        if (maxSessionMinutes <= 0 || sessionStartedAtMs <= 0L) return false
        val limitMs = maxSessionMinutes.toLong() * 60_000L
        return (System.currentTimeMillis() - sessionStartedAtMs) >= limitMs
    }

    fun start(): Boolean {
        if (running.getAndSet(true)) return true
        sessionLimitFired.set(false)
        sessionStartedAtMs = System.currentTimeMillis()
        return try {
            val loopback = InetAddress.getByName("127.0.0.1")
            val srv = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(loopback, listenPort), 32)
                soTimeout = 1000
            }
            val exec = Executors.newCachedThreadPool()
            serverSocket = srv
            pool = exec
            exec.execute { acceptLoop(srv, exec) }
            AppSettings.logI("SRV_VPN", "Мост удалённого сервера запущен на 127.0.0.1:$listenPort -> ${server.displayLabel()} (${server.host}:${server.port})")
            true
        } catch (e: Exception) {
            AppSettings.logE("SRV_VPN", "Ошибка запуска моста 127.0.0.1:$listenPort: ${e.message}")
            stop()
            false
        }
    }

    fun stop() {
        running.set(false)
        try { serverSocket?.close() } catch (_: Exception) {}
        try { pool?.shutdownNow() } catch (_: Exception) {}
        serverSocket = null
        pool = null
    }

    private fun acceptLoop(srv: ServerSocket, exec: ExecutorService) {
        while (running.get()) {
            if (isSessionExpired() && sessionLimitFired.compareAndSet(false, true)) {
                AppSettings.logI("SRV_VPN", "Достигнут лимит сессии ($maxSessionMinutes мин) для ${server.name} — автопереподключение к тому же серверу")
                try { srv.close() } catch (_: Exception) {}
                onSessionLimitReached?.invoke(server)
                break
            }
            try {
                val client = srv.accept()
                if (isSessionExpired()) {
                    try { client.close() } catch (_: Exception) {}
                    continue
                }
                exec.execute { handleClient(client) }
            } catch (_: java.net.SocketTimeoutException) {
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private fun handleClient(client: Socket) {
        var upstream: Socket? = null
        try {
            client.tcpNoDelay = true
            client.soTimeout = 30_000
            val cIn = DataInputStream(client.getInputStream())
            val cOut = client.getOutputStream()

            val ver = cIn.readUnsignedByte()
            if (ver != 0x05) return
            val nMethods = cIn.readUnsignedByte()
            val methods = ByteArray(nMethods)
            cIn.readFully(methods)
            cOut.write(byteArrayOf(0x05, 0x00))
            cOut.flush()

            val rVer = cIn.readUnsignedByte()
            val cmd = cIn.readUnsignedByte()
            cIn.readUnsignedByte()
            val atyp = cIn.readUnsignedByte()
            if (rVer != 0x05 || cmd != 0x01) {
                sendSocks5Reply(cOut, 0x07)
                return
            }

            val dstHost: String
            val dstAtyp: Int
            val dstAddrBytes: ByteArray
            when (atyp) {
                0x01 -> {
                    dstAddrBytes = ByteArray(4)
                    cIn.readFully(dstAddrBytes)
                    dstHost = InetAddress.getByAddress(dstAddrBytes).hostAddress ?: ""
                    dstAtyp = 0x01
                }
                0x03 -> {
                    val len = cIn.readUnsignedByte()
                    dstAddrBytes = ByteArray(len)
                    cIn.readFully(dstAddrBytes)
                    dstHost = String(dstAddrBytes, Charsets.US_ASCII)
                    dstAtyp = 0x03
                }
                0x04 -> {
                    dstAddrBytes = ByteArray(16)
                    cIn.readFully(dstAddrBytes)
                    dstHost = InetAddress.getByAddress(dstAddrBytes).hostAddress ?: ""
                    dstAtyp = 0x04
                }
                else -> {
                    sendSocks5Reply(cOut, 0x08)
                    return
                }
            }
            val dstPort = cIn.readUnsignedShort()
            if (isSessionExpired() || dstHost.isEmpty() || dstPort !in 1..65535) {
                sendSocks5Reply(cOut, 0x01)
                return
            }

            upstream = connectToUpstreamServer(server)
            upstream.tcpNoDelay = true
            upstream.soTimeout = 30_000

            when (server.transport) {
                RemoteServerTransport.SOCKS5 -> {
                    performUpstreamSocks5Handshake(upstream, dstAtyp, dstAddrBytes, dstHost, dstPort, server.username, server.password)
                }
                RemoteServerTransport.HTTP, RemoteServerTransport.HTTPS -> {
                    performUpstreamHttpConnect(upstream, dstHost, dstPort, server.username, server.password)
                }
            }

            sendSocks5Reply(cOut, 0x00)

            val uIn = upstream.getInputStream()
            val uOut = upstream.getOutputStream()
            val tDown = Thread({ pipeStreams(uIn, cOut, client, upstream) }, "SrvDown")
            tDown.isDaemon = true
            tDown.start()
            pipeStreams(cIn, uOut, upstream, client)
            try { tDown.join(1500) } catch (_: InterruptedException) {}
        } catch (_: Exception) {
            try { client.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) } catch (_: Exception) {}
        } finally {
            try { client.close() } catch (_: Exception) {}
            try { upstream?.close() } catch (_: Exception) {}
        }
    }

    private fun connectToUpstreamServer(srv: RemoteVpnServer): Socket {
        val raw = Socket()
        raw.tcpNoDelay = true
        protectSocket(raw)
        val ipStr = resolveIpv4ForServer(srv.host) ?: srv.host
        raw.connect(InetSocketAddress(ipStr, srv.port), 6000)
        if (srv.transport == RemoteServerTransport.HTTPS) {
            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = sf.createSocket(raw, srv.host, srv.port, true)
            ssl.soTimeout = 30_000
            return ssl
        }
        return raw
    }

    private fun resolveIpv4ForServer(host: String): String? {
        try {
            val all = InetAddress.getAllByName(host)
            all.firstOrNull { it is Inet4Address }?.hostAddress?.let { return it }
        } catch (_: Exception) {
        }
        for (dns in listOf("8.8.8.8", "1.1.1.1")) {
            val ip = queryUdpA(dns, host, 900)
            if (ip != null) return ip
        }
        return null
    }

    private fun queryUdpA(dnsServer: String, domain: String, timeoutMs: Int): String? {
        return try {
            val out = ByteArrayOutputStream(64)
            out.write(0x51); out.write(0x2C)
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
            var resolvedIp: String? = null
            DatagramSocket().use { ds ->
                ds.soTimeout = timeoutMs
                ds.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(dnsServer), 53))
                val rx = ByteArray(512)
                val rp = DatagramPacket(rx, rx.size)
                ds.receive(rp)
                if (rp.length >= 16) {
                    val anCount = ((rx[6].toInt() and 0xFF) shl 8) or (rx[7].toInt() and 0xFF)
                    if (anCount > 0) {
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
                                resolvedIp = "${rx[pos].toInt() and 0xFF}.${rx[pos + 1].toInt() and 0xFF}.${rx[pos + 2].toInt() and 0xFF}.${rx[pos + 3].toInt() and 0xFF}"
                                break
                            }
                            pos += rdLen
                        }
                    }
                }
            }
            resolvedIp
        } catch (_: Exception) {
            null
        }
    }

    private fun performUpstreamSocks5Handshake(
        sock: Socket,
        atyp: Int,
        addrBytes: ByteArray,
        host: String,
        port: Int,
        user: String,
        pass: String
    ) {
        val out = sock.getOutputStream()
        val inp = DataInputStream(sock.getInputStream())
        val hasAuth = user.isNotEmpty() || pass.isNotEmpty()

        if (hasAuth) {
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
        } else {
            out.write(byteArrayOf(0x05, 0x01, 0x00))
        }
        out.flush()

        val ver = inp.readUnsignedByte()
        val method = inp.readUnsignedByte()
        if (ver != 0x05 || method == 0xFF) {
            throw IOException("SOCKS5 handshake rejected (method=$method)")
        }
        if (method == 0x02) {
            val uBytes = user.toByteArray(Charsets.UTF_8)
            val pBytes = pass.toByteArray(Charsets.UTF_8)
            val authBuf = ByteArray(3 + uBytes.size + pBytes.size)
            authBuf[0] = 0x01
            authBuf[1] = uBytes.size.toByte()
            System.arraycopy(uBytes, 0, authBuf, 2, uBytes.size)
            authBuf[2 + uBytes.size] = pBytes.size.toByte()
            System.arraycopy(pBytes, 0, authBuf, 3 + uBytes.size, pBytes.size)
            out.write(authBuf)
            out.flush()
            val aVer = inp.readUnsignedByte()
            val aStatus = inp.readUnsignedByte()
            if ((aVer != 0x01 && aVer != 0x05) || aStatus != 0x00) {
                throw IOException("SOCKS5 auth failed ($aStatus)")
            }
        } else if (method != 0x00) {
            throw IOException("Unsupported SOCKS5 auth method $method")
        }

        val req = buildSocks5ConnectPacket(atyp, addrBytes, host, port)
        out.write(req)
        out.flush()

        val rVer = inp.readUnsignedByte()
        val rRep = inp.readUnsignedByte()
        inp.readUnsignedByte()
        val rAtyp = inp.readUnsignedByte()
        if (rVer != 0x05 || rRep != 0x00) {
            throw IOException("SOCKS5 CONNECT failed (rep=$rRep)")
        }
        when (rAtyp) {
            0x01 -> inp.readFully(ByteArray(6))
            0x04 -> inp.readFully(ByteArray(18))
            0x03 -> {
                val l = inp.readUnsignedByte()
                inp.readFully(ByteArray(l + 2))
            }
        }
    }

    private fun buildSocks5ConnectPacket(
        atyp: Int,
        addrBytes: ByteArray,
        host: String,
        port: Int
    ): ByteArray {
        val portHi = ((port shr 8) and 0xFF).toByte()
        val portLo = (port and 0xFF).toByte()
        return when (atyp) {
            0x01 -> byteArrayOf(0x05, 0x01, 0x00, 0x01, addrBytes[0], addrBytes[1], addrBytes[2], addrBytes[3], portHi, portLo)
            0x04 -> {
                val b = ByteArray(4 + 16 + 2)
                b[0] = 0x05; b[1] = 0x01; b[2] = 0x00; b[3] = 0x04
                System.arraycopy(addrBytes, 0, b, 4, 16)
                b[20] = portHi; b[21] = portLo
                b
            }
            else -> {
                val hb = host.toByteArray(Charsets.US_ASCII)
                val b = ByteArray(5 + hb.size + 2)
                b[0] = 0x05; b[1] = 0x01; b[2] = 0x00; b[3] = 0x03
                b[4] = hb.size.toByte()
                System.arraycopy(hb, 0, b, 5, hb.size)
                b[5 + hb.size] = portHi; b[6 + hb.size] = portLo
                b
            }
        }
    }

    private fun performUpstreamHttpConnect(
        sock: Socket,
        host: String,
        port: Int,
        user: String,
        pass: String
    ) {
        val sb = StringBuilder()
        sb.append("CONNECT $host:$port HTTP/1.1\r\n")
        sb.append("Host: $host:$port\r\n")
        sb.append("User-Agent: SmartDNS-ByeDPI/2.4\r\n")
        if (user.isNotEmpty() || pass.isNotEmpty()) {
            val token = Base64.encodeToString("$user:$pass".toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
            sb.append("Proxy-Authorization: Basic $token\r\n")
        }
        sb.append("Connection: keep-alive\r\n\r\n")

        val out = BufferedOutputStream(sock.getOutputStream())
        out.write(sb.toString().toByteArray(Charsets.US_ASCII))
        out.flush()

        val inp = sock.getInputStream()
        val statusLine = readLineCrLf(inp)
        if (!statusLine.startsWith("HTTP/1.1 200") && !statusLine.startsWith("HTTP/1.0 200")) {
            throw IOException("HTTP CONNECT failed: $statusLine")
        }
        while (true) {
            val hLine = readLineCrLf(inp)
            if (hLine.isEmpty()) break
        }
    }

    private fun readLineCrLf(inp: InputStream): String {
        val sb = StringBuilder()
        while (sb.length < 1024) {
            val b = inp.read()
            if (b < 0) break
            if (b == 10) break
            if (b != 13) sb.append(b.toChar())
        }
        return sb.toString()
    }

    private fun sendSocks5Reply(out: OutputStream, rep: Byte) {
        out.write(byteArrayOf(0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        out.flush()
    }

    private fun pipeStreams(src: InputStream, dst: OutputStream, closeA: Socket, closeB: Socket) {
        val buf = ByteArray(16_384)
        try {
            while (true) {
                val n = src.read(buf)
                if (n <= 0) break
                dst.write(buf, 0, n)
                dst.flush()
            }
        } catch (_: Exception) {
        } finally {
            try { closeA.close() } catch (_: Exception) {}
            try { closeB.close() } catch (_: Exception) {}
        }
    }
}
