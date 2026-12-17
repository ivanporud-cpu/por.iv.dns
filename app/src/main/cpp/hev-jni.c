#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#define HEV_TAG "HevTunnelJNI"
#define HEV_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, HEV_TAG, __VA_ARGS__)

static pthread_mutex_t tunnel_mutex = PTHREAD_MUTEX_INITIALIZER;
static int tunnel_loaded = 0;
static int (*tunnel_main)(const unsigned char *, unsigned int, int) = NULL;
static void (*tunnel_quit)(void) = NULL;
static char g_last_err[256] = "";
static char g_lib_dir[512] = "";

static void set_last_err(const char *msg) {
    if (!msg) {
        g_last_err[0] = '\0';
        return;
    }
    snprintf(g_last_err, sizeof(g_last_err), "%s", msg);
}

static void load_tunnel_locked(void) {
    if (tunnel_loaded && tunnel_main && tunnel_quit) {
        return;
    }

    dlerror();
    void *library = dlopen("libhev-socks5-tunnel.so", RTLD_NOW | RTLD_NOLOAD);
    if (!library) {
        library = dlopen("libhev-socks5-tunnel.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (!library && g_lib_dir[0] != '\0') {
        char full_path[640];
        snprintf(full_path, sizeof(full_path), "%s/libhev-socks5-tunnel.so", g_lib_dir);
        library = dlopen(full_path, RTLD_NOW | RTLD_LOCAL);
    }
    if (!library) {
        const char *err = dlerror();
        snprintf(g_last_err, sizeof(g_last_err), "dlopen: %s", err ? err : "unknown");
        HEV_LOGE("failed to load libhev-socks5-tunnel.so: %s", g_last_err);
        return;
    }

    dlerror();
    tunnel_main = (int (*)(const unsigned char *, unsigned int, int)) dlsym(library, "hev_socks5_tunnel_main_from_str");
    tunnel_quit = (void (*)(void)) dlsym(library, "hev_socks5_tunnel_quit");
    if (!tunnel_main || !tunnel_quit) {
        const char *derr = dlerror();
        snprintf(g_last_err, sizeof(g_last_err), "dlsym failed%s%s",
                 derr ? ": " : "", derr ? derr : "");
        HEV_LOGE("%s", g_last_err);
        tunnel_main = NULL;
        tunnel_quit = NULL;
        return;
    }

    tunnel_loaded = 1;
    g_last_err[0] = '\0';
}

JNIEXPORT void JNICALL
Java_ru_muratoptimizer_smartdns_dpi_TProxyService_setNativeLibDir(
        JNIEnv *env,
        __attribute__((unused)) jobject thiz,
        jstring dir) {
    if (!dir) return;
    const char *dir_str = (*env)->GetStringUTFChars(env, dir, NULL);
    if (dir_str) {
        pthread_mutex_lock(&tunnel_mutex);
        snprintf(g_lib_dir, sizeof(g_lib_dir), "%s", dir_str);
        pthread_mutex_unlock(&tunnel_mutex);
        (*env)->ReleaseStringUTFChars(env, dir, dir_str);
    }
}

JNIEXPORT jstring JNICALL
Java_ru_muratoptimizer_smartdns_dpi_TProxyService_getLastError(
        JNIEnv *env,
        __attribute__((unused)) jobject thiz) {
    char copy[256];
    pthread_mutex_lock(&tunnel_mutex);
    snprintf(copy, sizeof(copy), "%s", g_last_err);
    pthread_mutex_unlock(&tunnel_mutex);
    return (*env)->NewStringUTF(env, copy);
}

JNIEXPORT jint JNICALL
Java_ru_muratoptimizer_smartdns_dpi_TProxyService_startTunnel(
        JNIEnv *env,
        __attribute__((unused)) jobject thiz,
        jstring config,
        jint fd) {
    int (*fn_main)(const unsigned char *, unsigned int, int) = NULL;
    void (*fn_quit)(void) = NULL;

    pthread_mutex_lock(&tunnel_mutex);
    if (!tunnel_loaded) {
        load_tunnel_locked();
    }
    fn_main = tunnel_main;
    fn_quit = tunnel_quit;
    pthread_mutex_unlock(&tunnel_mutex);

    if (!fn_main || !fn_quit) {
        HEV_LOGE("tunnel entry points unavailable: %s", g_last_err);
        return -2;
    }

    const char *config_str = (*env)->GetStringUTFChars(env, config, NULL);
    if (!config_str) {
        pthread_mutex_lock(&tunnel_mutex);
        set_last_err("GetStringUTFChars failed");
        pthread_mutex_unlock(&tunnel_mutex);
        return -1;
    }
    unsigned int config_len = (unsigned int) (*env)->GetStringUTFLength(env, config);
    int result = fn_main((const unsigned char *) config_str, config_len, fd);
    (*env)->ReleaseStringUTFChars(env, config, config_str);
    if (result < 0) {
        pthread_mutex_lock(&tunnel_mutex);
        snprintf(g_last_err, sizeof(g_last_err), "hev_socks5_tunnel_main_from_str rc=%d", result);
        pthread_mutex_unlock(&tunnel_mutex);
    }
    return result;
}

JNIEXPORT void JNICALL
Java_ru_muratoptimizer_smartdns_dpi_TProxyService_stopTunnel(
        __attribute__((unused)) JNIEnv *env,
        __attribute__((unused)) jobject thiz) {
    void (*fn_quit)(void) = NULL;
    pthread_mutex_lock(&tunnel_mutex);
    if (!tunnel_loaded) {
        load_tunnel_locked();
    }
    fn_quit = tunnel_quit;
    pthread_mutex_unlock(&tunnel_mutex);
    if (fn_quit) {
        fn_quit();
    }
}
