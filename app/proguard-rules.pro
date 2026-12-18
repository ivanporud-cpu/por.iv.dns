-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,Exceptions
-keep class kotlin.Metadata { *; }

-keep class ru.muratoptimizer.smartdns.** { *; }
-keep class ru.muratoptimizer.smartdns.MainActivity { *; }
-keep class ru.muratoptimizer.smartdns.SmartDnsVpnService { *; }
-keep class ru.muratoptimizer.smartdns.dpi.DpiNativeService { *; }
-keep class ru.muratoptimizer.smartdns.dpi.DpiTestProxyService { *; }
-keep class ru.muratoptimizer.smartdns.SmartDnsTileService { *; }
-keep class ru.muratoptimizer.smartdns.PorivNetBsTileService { *; }
-keep class ru.muratoptimizer.smartdns.AutoStartJobService { *; }
-keep class ru.muratoptimizer.smartdns.BootReceiver { *; }
-keep class ru.muratoptimizer.smartdns.PorivNetWidgetProvider { *; }
-keep class ru.muratoptimizer.smartdns.dpi.ByeDpiProxy { *; }
-keep class ru.muratoptimizer.smartdns.dpi.TProxyService { *; }

-keep class okhttp3.** { *; }
-dontwarn okhttp3.**
-dontwarn okio.**

-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-dontwarn com.sun.jna.**
-keep interface ru.muratoptimizer.smartdns.plus.TgWsProxyLibrary { *; }

-keep class org.json.** { *; }
-dontwarn org.json.**

-keep class kotlinx.coroutines.** { *; }
-dontwarn kotlinx.coroutines.**
