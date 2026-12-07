package ru.muratoptimizer.smartdns

data class ParsedUdpDnsPacket(
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray
)

object Ipv4UdpPacket {
    fun parseUdpDns(raw: ByteArray, length: Int): ParsedUdpDnsPacket? {
        if (length < 28) return null
        val version = (raw[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (raw[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val protocol = raw[9].toInt() and 0xFF
        if (protocol != 17) return null // UDP only

        val srcIp = raw.copyOfRange(12, 16)
        val dstIp = raw.copyOfRange(16, 20)
        val srcPort = ((raw[ihl].toInt() and 0xFF) shl 8) or (raw[ihl + 1].toInt() and 0xFF)
        val dstPort = ((raw[ihl + 2].toInt() and 0xFF) shl 8) or (raw[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val udpLen = ((raw[ihl + 4].toInt() and 0xFF) shl 8) or (raw[ihl + 5].toInt() and 0xFF)
        val payloadLen = minOf(udpLen - 8, length - (ihl + 8))
        if (payloadLen < 12) return null

        val payload = raw.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
        return ParsedUdpDnsPacket(srcIp, dstIp, srcPort, dstPort, payload)
    }

    fun buildUdpResponse(req: ParsedUdpDnsPacket, dnsResponse: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + dnsResponse.size
        val totalLen = ipHeaderLen + udpLen
        val pkt = ByteArray(totalLen)

        // IPv4 header
        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = 0x00; pkt[5] = 0x00
        pkt[6] = 0x40.toByte(); pkt[7] = 0x00 // Don't Fragment
        pkt[8] = 64.toByte()                  // TTL
        pkt[9] = 17.toByte()                  // UDP
        pkt[10] = 0x00; pkt[11] = 0x00        // checksum placeholder
        // Swap src <-> dst IP
        System.arraycopy(req.dstIp, 0, pkt, 12, 4)
        System.arraycopy(req.srcIp, 0, pkt, 16, 4)

        val ipCsum = onesComplementChecksum(pkt, 0, ipHeaderLen)
        pkt[10] = ((ipCsum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipCsum and 0xFF).toByte()

        // UDP header (swap src <-> dst port)
        pkt[20] = ((req.dstPort ushr 8) and 0xFF).toByte()
        pkt[21] = (req.dstPort and 0xFF).toByte()
        pkt[22] = ((req.srcPort ushr 8) and 0xFF).toByte()
        pkt[23] = (req.srcPort and 0xFF).toByte()
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        pkt[26] = 0x00; pkt[27] = 0x00

        System.arraycopy(dnsResponse, 0, pkt, 28, dnsResponse.size)

        val udpCsum = computeUdpIpv4Checksum(req.dstIp, req.srcIp, pkt, 20, udpLen)
        pkt[26] = ((udpCsum ushr 8) and 0xFF).toByte()
        pkt[27] = (udpCsum and 0xFF).toByte()
        return pkt
    }

    private fun onesComplementChecksum(buf: ByteArray, offset: Int, len: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + len
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun computeUdpIpv4Checksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpSegment: ByteArray,
        offset: Int,
        udpLen: Int
    ): Int {
        var sum = 0
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += 17 // protocol UDP
        sum += udpLen

        var i = offset
        val end = offset + udpLen
        while (i + 1 < end) {
            sum += ((udpSegment[i].toInt() and 0xFF) shl 8) or (udpSegment[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (udpSegment[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val res = sum.inv() and 0xFFFF
        return if (res == 0) 0xFFFF else res
    }
}
