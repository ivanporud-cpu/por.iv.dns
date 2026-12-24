package ru.muratoptimizer.smartdns

import ru.muratoptimizer.smartdns.dpi.DpiProtocol
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Локальный UDP + TCP DNS-сервер на 127.0.0.1:1053 (с авто-резервом портов).
 *
 * Исправления:
 * - Публикует реальный порт в companion `activeBoundPort`, чтобы VlessXrayEngine и
 *   проуберы не теряли локальный DNS, если порт 1053 был временно занят.
 * - Использует ограниченный ThreadPoolExecutor с защитой от RejectedExecutionException
 *   и переполнения очереди при всплесках DNS-запросов.
 */
class SmartDnsLocalDnsServer(
    private val port: Int,
    private val resolver: SmartDnsResolver,
    private val settingsProvider: () -> SettingsSnapshot
) {
    companion object {
        @Volatile
        var activeBoundPort: Int = DpiProtocol.LOCAL_SMARTDNS_PORT
            private set
    }

    private val running = AtomicBoolean(false)
    @Volatile private var udpSocket: DatagramSocket? = null
    @Volatile private var tcpServer: ServerSocket? = null
    @Volatile private var pool: ExecutorService? = null
    private val activeTcpClients = ConcurrentHashMap.newKeySet<Socket>()
    private val mirageFastDnsHits = AtomicLong(0L)

    private fun resolvePacketFast(query: ByteArray): ByteArray {
        val instant = ru.muratoptimizer.smartdns.mirage.MirageClient.resolveInstantDnsIfActive(query)
        if (instant != null) {
            val cnt = mirageFastDnsHits.incrementAndGet()
            if (cnt == 1L || cnt == 20L) {
                DiagLogger.i("LOCAL_DNS", "⚡ VK-TURN 0-мс FakeIP-DNS (:1053) обслужил $cnt запросов без операторского DNS")
            }
            return instant
        }
        return resolver.resolvePacket(query, settingsProvider())
    }

    @Volatile
    var boundPort: Int = port
        private set

    fun isAlive(): Boolean = running.get() && udpSocket != null && tcpServer != null

    fun start(): Boolean {
        if (running.getAndSet(true)) return true
        var lastErr: Exception? = null
        val candidates = if (port > 0) {
            listOf(port, port, 1054, 1055, 5354, 0)
        } else {
            listOf(0, 1053, 1054)
        }
        for ((idx, candPort) in candidates.withIndex()) {
            var udp: DatagramSocket? = null
            var tcp: ServerSocket? = null
            try {
                val loopback = InetAddress.getByName("127.0.0.1")
                udp = DatagramSocket(null).apply {
                    reuseAddress = true
                    bind(InetSocketAddress(loopback, candPort))
                }
                val actualPort = udp.localPort
                tcp = ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(loopback, actualPort), 48)
                }
                val seq = AtomicInteger(1)
                val workers = ThreadPoolExecutor(
                    16,
                    32,
                    30L,
                    TimeUnit.SECONDS,
                    ArrayBlockingQueue(256),
                    ThreadFactory { r ->
                        Thread(r, "SmartDnsWorker-${seq.getAndIncrement()}").apply { isDaemon = true }
                    },
                    ThreadPoolExecutor.DiscardOldestPolicy()
                ).apply {
                    allowCoreThreadTimeOut(true)
                }

                boundPort = actualPort
                activeBoundPort = actualPort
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
                DiagLogger.i("LOCAL_DNS", "Локальный SmartDNS-сервер (UDP+TCP) запущен на 127.0.0.1:$actualPort")
                return true
            } catch (exc: Exception) {
                lastErr = exc
                try { udp?.close() } catch (_: Exception) {}
                try { tcp?.close() } catch (_: Exception) {}
                if (idx == 0 && port > 0) {
                    try { Thread.sleep(150L) } catch (_: InterruptedException) { break }
                }
            }
        }
        DiagLogger.e("LOCAL_DNS", "Ошибка запуска 127.0.0.1:$port: ${lastErr?.message}")
        stop()
        return false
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
                try {
                    workers.execute {
                        if (!running.get()) return@execute
                        try {
                            val resp = resolvePacketFast(query)
                            val outPkt = DatagramPacket(resp, resp.size, clientAddr, clientPort)
                            sock.send(outPkt)
                        } catch (_: Exception) {
                        }
                    }
                } catch (_: RejectedExecutionException) {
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
                if (!running.get()) {
                    try { client.close() } catch (_: Exception) {}
                    break
                }
                try {
                    workers.execute { handleTcpClient(client) }
                } catch (_: RejectedExecutionException) {
                    try { client.close() } catch (_: Exception) {}
                }
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private fun handleTcpClient(client: Socket) {
        activeTcpClients.add(client)
        try {
            client.soTimeout = 4000
            client.use { s ->
                val inp = DataInputStream(s.getInputStream())
                val out = DataOutputStream(s.getOutputStream())
                val len = inp.readUnsignedShort()
                if (len in 12..4096) {
                    val query = ByteArray(len)
                    inp.readFully(query)
                    val resp = resolvePacketFast(query)
                    out.writeShort(resp.size)
                    out.write(resp)
                    out.flush()
                }
            }
        } catch (_: Exception) {
        } finally {
            activeTcpClients.remove(client)
        }
    }

    fun stop() {
        running.set(false)
        try { udpSocket?.close() } catch (_: Exception) {}
        try { tcpServer?.close() } catch (_: Exception) {}
        for (c in activeTcpClients.toList()) {
            try { c.close() } catch (_: Exception) {}
        }
        activeTcpClients.clear()
        try { pool?.shutdownNow() } catch (_: Exception) {}
        udpSocket = null
        tcpServer = null
        pool = null
    }
}
