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

    fun startProxy(args: Array<String>): Int = jniStartProxy(args)

    fun stopProxy(): Int = jniStopProxy()

    private external fun jniSetLocalDnsPort(port: Int)
    private external fun jniStartProxy(args: Array<String>): Int
    private external fun jniStopProxy(): Int
}
