package ru.muratoptimizer.smartdns.dpi

object TProxyService {
    init {
        System.loadLibrary("byedpi")
        try {
            System.loadLibrary("hev-socks5-tunnel")
        } catch (_: Throwable) {
        }
    }

    external fun setNativeLibDir(dir: String)

    external fun getLastError(): String

    external fun startTunnel(config: String, fd: Int): Int

    external fun stopTunnel()
}
