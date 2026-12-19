package ru.muratoptimizer.smartdns

import java.io.ByteArrayOutputStream
import java.net.IDN
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ThreadLocalRandom

data class DnsQuestion(
    val txId: Int,
    val qName: String,
    val qType: Int,
    val qClass: Int,
    val questionEndOffset: Int
)

object DnsCodec {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65
    const val TYPE_SVCB = 64

    fun parseQuestion(packet: ByteArray): DnsQuestion? {
        if (packet.size < 12) return null
        val txId = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val sb = StringBuilder()
        var pos = 12
        var jumps = 0
        while (pos < packet.size) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) {
                pos += 1
                break
            }
            if ((len and 0xC0) != 0) return null // в вопросе указатель не ожидается
            pos += 1
            if (pos + len > packet.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(packet, pos, len, Charsets.US_ASCII))
            pos += len
            jumps++
            if (jumps > 128) return null
        }
        if (pos + 4 > packet.size) return null
        val qType = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
        val qClass = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
        return DnsQuestion(txId, sb.toString().lowercase(), qType, qClass, pos + 4)
    }

    private fun skipName(packet: ByteArray, startOffset: Int): Int {
        var pos = startOffset
        var jumps = 0
        while (pos < packet.size) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) {
                return if (pos + 2 <= packet.size) pos + 2 else -1
            }
            if ((len and 0xC0) != 0) return -1
            pos += 1 + len
            jumps++
            if (jumps > 128) return -1
        }
        return -1
    }

    fun parseAnswerIpv4s(packet: ByteArray): List<String> {
        if (packet.size < 12) return emptyList()
        val rcode = packet[3].toInt() and 0x0F
        if (rcode != 0) return emptyList()
        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        val anCount = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
        var pos = 12
        for (i in 0 until qdCount) {
            pos = skipName(packet, pos)
            if (pos < 0 || pos + 4 > packet.size) return emptyList()
            pos += 4
        }
        val ips = mutableListOf<String>()
        for (i in 0 until anCount) {
            pos = skipName(packet, pos)
            if (pos < 0 || pos + 10 > packet.size) break
            val rType = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val rClass = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
            val rdLen = ((packet[pos + 8].toInt() and 0xFF) shl 8) or (packet[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLen > packet.size) break
            if (rClass == 1 && rType == TYPE_A && rdLen == 4) {
                val b0 = packet[pos].toInt() and 0xFF
                val b1 = packet[pos + 1].toInt() and 0xFF
                val b2 = packet[pos + 2].toInt() and 0xFF
                val b3 = packet[pos + 3].toInt() and 0xFF
                val ip = "$b0.$b1.$b2.$b3"
                if (ip != "0.0.0.0" && ip != "127.0.0.1" && !ips.contains(ip)) {
                    ips.add(ip)
                }
            }
            pos += rdLen
        }
        return ips
    }

    fun getRcode(packet: ByteArray?): Int {
        return if (packet == null || packet.size < 12) -1 else (packet[3].toInt() and 0x0F)
    }

    fun hasSinkholeARecord(packet: ByteArray?): Boolean {
        if (packet == null || packet.size < 12 || getRcode(packet) != 0) return false
        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        val anCount = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
        var pos = 12
        for (i in 0 until qdCount) {
            pos = skipName(packet, pos)
            if (pos < 0 || pos + 4 > packet.size) return false
            pos += 4
        }
        for (i in 0 until anCount) {
            pos = skipName(packet, pos)
            if (pos < 0 || pos + 10 > packet.size) break
            val rType = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val rClass = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
            val rdLen = ((packet[pos + 8].toInt() and 0xFF) shl 8) or (packet[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLen > packet.size) break
            if (rClass == 1 && rType == TYPE_A && rdLen == 4) {
                val b0 = packet[pos].toInt() and 0xFF
                val b1 = packet[pos + 1].toInt() and 0xFF
                val b2 = packet[pos + 2].toInt() and 0xFF
                val b3 = packet[pos + 3].toInt() and 0xFF
                if (b0 == 0 || b0 == 127 || (b0 == 255 && b1 == 255 && b2 == 255 && b3 == 255)) {
                    return true
                }
            }
            pos += rdLen
        }
        return false
    }

    fun buildQueryPacket(domain: String, qType: Int = TYPE_A): ByteArray {
        val out = ByteArrayOutputStream()
        val txId = ThreadLocalRandom.current().nextInt(1, 65534)
        out.write((txId shr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01) // RD=1
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x00) // ARCOUNT=0

        val ascii = IDN.toASCII(domain.trim().trimEnd('.'))
        for (label in ascii.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            if (bytes.isEmpty() || bytes.size > 63) continue
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qType shr 8) and 0xFF)
        out.write(qType and 0xFF)
        out.write(0x00); out.write(0x01) // IN
        return out.toByteArray()
    }

    fun buildEmptyNoErrorResponse(query: ByteArray): ByteArray {
        val q = parseQuestion(query) ?: return buildServFailResponse(query)
        val out = ByteArray(q.questionEndOffset)
        System.arraycopy(query, 0, out, 0, q.questionEndOffset)
        val rd = query[2].toInt() and 0x01
        out[2] = (0x80 or rd).toByte() // QR=1, RD preserved
        out[3] = 0x80.toByte()         // RA=1, RCODE=0 (NOERROR)
        out[4] = 0x00; out[5] = 0x01   // QDCOUNT=1
        out[6] = 0x00; out[7] = 0x00   // ANCOUNT=0
        out[8] = 0x00; out[9] = 0x00
        out[10] = 0x00; out[11] = 0x00
        return out
    }

    fun buildServFailResponse(query: ByteArray): ByteArray {
        val len = parseQuestion(query)?.questionEndOffset ?: minOf(query.size, 12)
        val out = ByteArray(maxOf(12, len))
        System.arraycopy(query, 0, out, 0, minOf(query.size, out.size))
        val rd = if (query.size > 2) (query[2].toInt() and 0x01) else 0x01
        out[2] = (0x80 or rd).toByte()
        out[3] = 0x82.toByte() // RA=1, RCODE=2 (SERVFAIL)
        out[6] = 0x00; out[7] = 0x00
        out[8] = 0x00; out[9] = 0x00
        out[10] = 0x00; out[11] = 0x00
        return out
    }

    fun buildSyntheticAResponse(query: ByteArray, ipv4List: List<String>, ttlSec: Int = 120): ByteArray {
        val q = parseQuestion(query) ?: return buildServFailResponse(query)
        val validAddrs = ipv4List.mapNotNull { ip ->
            try {
                val a = InetAddress.getByName(ip)
                if (a is Inet4Address) a.address else null
            } catch (_: Exception) {
                null
            }
        }
        if (validAddrs.isEmpty()) return buildEmptyNoErrorResponse(query)

        val out = ByteArrayOutputStream(q.questionEndOffset + validAddrs.size * 16)
        val headerAndQ = query.copyOfRange(0, q.questionEndOffset)
        val rd = query[2].toInt() and 0x01
        headerAndQ[2] = (0x80 or rd).toByte()
        headerAndQ[3] = 0x80.toByte()
        headerAndQ[4] = 0x00; headerAndQ[5] = 0x01
        headerAndQ[6] = ((validAddrs.size shr 8) and 0xFF).toByte()
        headerAndQ[7] = (validAddrs.size and 0xFF).toByte()
        headerAndQ[8] = 0x00; headerAndQ[9] = 0x00
        headerAndQ[10] = 0x00; headerAndQ[11] = 0x00
        out.write(headerAndQ)

        for (addrBytes in validAddrs) {
            out.write(0xC0); out.write(0x0C) // pointer to QNAME at offset 12
            out.write(0x00); out.write(0x01) // TYPE A
            out.write(0x00); out.write(0x01) // CLASS IN
            out.write((ttlSec shr 24) and 0xFF)
            out.write((ttlSec shr 16) and 0xFF)
            out.write((ttlSec shr 8) and 0xFF)
            out.write(ttlSec and 0xFF)
            out.write(0x00); out.write(0x04) // RDLENGTH=4
            out.write(addrBytes)
        }
        return out.toByteArray()
    }

    fun rewriteTxId(response: ByteArray, origQuery: ByteArray): ByteArray {
        if (response.size < 2 || origQuery.size < 2) return response
        val copy = response.copyOf()
        copy[0] = origQuery[0]
        copy[1] = origQuery[1]
        return copy
    }
}
