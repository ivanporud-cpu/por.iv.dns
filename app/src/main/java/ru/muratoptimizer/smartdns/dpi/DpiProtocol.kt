package ru.muratoptimizer.smartdns.dpi

object DpiProtocol {
    const val MSG_HELLO = 1
    const val MSG_START = 2
    const val MSG_STOP = 3
    const val MSG_HELLO_ACK = 4
    const val MSG_STARTED = 5
    const val MSG_FAILED = 6
    const val MSG_STOPPING = 7

    const val KEY_PID = "pid"
    const val KEY_ARGS = "args"
    const val KEY_HOST = "host"
    const val KEY_PORT = "port"
    const val KEY_DNS_REDIRECT_PORT = "dns_redirect_port"
    const val KEY_BLOCK_QUIC = "block_quic"
    const val KEY_TG_RELAY_PORT = "tg_relay_port"
    const val KEY_TUN_FD = "tun_fd"
    const val KEY_ERROR = "error"
    const val KEY_SKIP_BYEDPI = "skip_byedpi"
    const val KEY_TUN_MTU = "tun_mtu"

    const val VPN_PROXY_HOST = "127.0.0.1"
    const val VPN_PROXY_PORT = 1080
    const val TEST_PROXY_HOST = "127.0.0.1"
    const val TEST_PROXY_PORT = 1081
    const val LOCAL_SMARTDNS_PORT = 1053
}
