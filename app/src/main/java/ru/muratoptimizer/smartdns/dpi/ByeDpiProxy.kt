package ru.muratoptimizer.smartdns.dpi

class ByeDpiProxy {
    companion object {
        init {
            System.loadLibrary("byedpi")
        }
    }

    fun setLocalDnsPort(port: Int) {
        jniSetLocalDnsPort(port)
    }

    fun setBlockQuic(enabled: Boolean) {
        jniSetBlockQuic(enabled)
    }

    fun setTelegramRelayPort(port: Int) {
        jniSetTelegramRelayPort(port)
    }

    fun startProxy(args: Array<String>): Int = jniStartProxy(args)

    fun stopProxy(): Int = jniStopProxy()

    private external fun jniSetLocalDnsPort(port: Int)
    private external fun jniSetBlockQuic(enabled: Boolean)
    private external fun jniSetTelegramRelayPort(port: Int)
    private external fun jniStartProxy(args: Array<String>): Int
    fun getCoreVersion(): String = try {
        jniGetCoreVersion().ifBlank { "unknown" }
    } catch (_: Throwable) {
        "unavailable"
    }

    private external fun jniStopProxy(): Int
    private external fun jniGetCoreVersion(): String
}
