package ru.muratoptimizer.smartdns

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Локальный UDP + TCP DNS-сервер на 127.0.0.1:1053.
 * Используется в режиме одновременной работы SmartDNS + ByeDPI:
 * C-обёртка в byedpi-jni.c прозрачно перенаправляет все DNS-запросы (10.215.0.2/3:53)
 * сюда на 127.0.0.1:1053, где их обрабатывает SmartDnsResolver (DoH/UDP/пины/кэш).
 */
class SmartDnsLocalDnsServer(
    private val port: Int,
    private val resolver: SmartDnsResolver,
    private val settingsProvider: () -> SettingsSnapshot
) {
    private val running = AtomicBoolean(false)
    private var udpSocket: DatagramSocket? = null
    private var tcpServer: ServerSocket? = null
    private var pool: ExecutorService? = null

    fun start(): Boolean {
        if (running.getAndSet(true)) return true
        return try {
            val loopback = InetAddress.getByName("127.0.0.1")
            val udp = DatagramSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(loopback, port))
            }
            val tcp = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(loopback, port), 32)
            }
            val workers = Executors.newFixedThreadPool(16)
            udpSocket = udp
            tcpServer = tcp
            pool = workers

            Thread({ runUdpLoop(udp, workers) }, "SmartDnsLocalUdp").apply {
                isDaemon = true
                start()
            }
            Thread({ runTcpLoop(tcp, workers) }, "SmartDnsLocalTcp").apply {
                isDaemon = true
                start()
            }
            DiagLogger.i("LOCAL_DNS", "Локальный SmartDNS-сервер (UDP+TCP) запущен на 127.0.0.1:$port")
            true
        } catch (exc: Exception) {
            DiagLogger.e("LOCAL_DNS", "Ошибка запуска 127.0.0.1:$port: ${exc.message}")
            stop()
            false
        }
    }

    private fun runUdpLoop(sock: DatagramSocket, workers: ExecutorService) {
        val buf = ByteArray(2048)
        while (running.get()) {
            try {
                val pkt = DatagramPacket(buf, buf.size)
                sock.receive(pkt)
                val query = buf.copyOf(pkt.length)
                val clientAddr = pkt.address
                val clientPort = pkt.port
                workers.execute {
                    if (!running.get()) return@execute
                    try {
                        val resp = resolver.resolvePacket(query, settingsProvider())
                        val outPkt = DatagramPacket(resp, resp.size, clientAddr, clientPort)
                        sock.send(outPkt)
                    } catch (_: Exception) {
                    }
                }
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private fun runTcpLoop(server: ServerSocket, workers: ExecutorService) {
        while (running.get()) {
            try {
                val client = server.accept()
                workers.execute { handleTcpClient(client) }
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private fun handleTcpClient(client: Socket) {
        try {
            client.soTimeout = 4000
            client.use { s ->
                val inp = DataInputStream(s.getInputStream())
                val out = DataOutputStream(s.getOutputStream())
                val len = inp.readUnsignedShort()
                if (len in 12..4096) {
                    val query = ByteArray(len)
                    inp.readFully(query)
                    val resp = resolver.resolvePacket(query, settingsProvider())
                    out.writeShort(resp.size)
                    out.write(resp)
                    out.flush()
                }
            }
        } catch (_: Exception) {
        }
    }

    fun stop() {
        running.set(false)
        try { udpSocket?.close() } catch (_: Exception) {}
        try { tcpServer?.close() } catch (_: Exception) {}
        try { pool?.shutdownNow() } catch (_: Exception) {}
        udpSocket = null
        tcpServer = null
        pool = null
    }
}
