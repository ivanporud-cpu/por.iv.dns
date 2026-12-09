#include <arpa/inet.h>
#include <errno.h>
#include <jni.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "byedpi/error.h"
#include "main.h"

extern int server_fd;
static pthread_mutex_t proxy_mutex = PTHREAD_MUTEX_INITIALIZER;
static int proxy_started = 0;
static int proxy_running = 0;

/* Local SmartDNS UDP/TCP port (0 = disabled, 1053 when DNS+DPI simultaneous mode is active) */
static volatile int g_local_dns_port = 0;
/* Drop outbound UDP:443 (QUIC) so YouTube / Chrome fall back to TCP:443 where ByeDPI TLS desync works */
static volatile int g_block_quic = 0;

#define MAX_TRACKED_FDS 4096
static volatile uint8_t g_fd_dns_octet[MAX_TRACKED_FDS];

extern ssize_t __real_sendto(int fd, const void *buf, size_t n, int flags,
                             const struct sockaddr *addr, socklen_t addr_len);
extern ssize_t __real_recvfrom(int fd, void *buf, size_t n, int flags,
                               struct sockaddr *addr, socklen_t *addr_len);
extern int __real_connect(int fd, const struct sockaddr *addr, socklen_t addr_len);

static int is_virtual_dns_ipv4_bytes(const uint8_t *b, uint8_t *out_last_octet) {
    if (b[0] == 10 && b[1] == 215 && b[2] == 0 && (b[3] == 2 || b[3] == 3)) {
        if (out_last_octet) *out_last_octet = b[3];
        return 1;
    }
    return 0;
}

static int is_v4_mapped_v6(const struct in6_addr *a) {
    static const uint8_t prefix[12] = {0,0,0,0, 0,0,0,0, 0,0,0xff,0xff};
    return memcmp(a->s6_addr, prefix, 12) == 0;
}

static int rewrite_dns_outbound(int fd, const struct sockaddr *addr, socklen_t addr_len,
                                struct sockaddr_storage *out_ss, socklen_t *out_len) {
    int dns_port = g_local_dns_port;
    if (dns_port <= 0 || !addr) return 0;

    if (addr->sa_family == AF_INET && addr_len >= (socklen_t) sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in4 = (const struct sockaddr_in *) addr;
        uint8_t last = 2;
        if (ntohs(in4->sin_port) == 53 &&
            is_virtual_dns_ipv4_bytes((const uint8_t *) &in4->sin_addr.s_addr, &last)) {
            struct sockaddr_in *dst = (struct sockaddr_in *) out_ss;
            memset(dst, 0, sizeof(*dst));
            dst->sin_family = AF_INET;
            dst->sin_port = htons((uint16_t) dns_port);
            dst->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            *out_len = (socklen_t) sizeof(struct sockaddr_in);
            if (fd >= 0 && fd < MAX_TRACKED_FDS) g_fd_dns_octet[fd] = last;
            return 1;
        }
    } else if (addr->sa_family == AF_INET6 && addr_len >= (socklen_t) sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) addr;
        uint8_t last = 2;
        if (ntohs(in6->sin6_port) == 53 &&
            is_v4_mapped_v6(&in6->sin6_addr) &&
            is_virtual_dns_ipv4_bytes(in6->sin6_addr.s6_addr + 12, &last)) {
            struct sockaddr_in6 *dst6 = (struct sockaddr_in6 *) out_ss;
            memcpy(dst6, in6, sizeof(*dst6));
            dst6->sin6_port = htons((uint16_t) dns_port);
            dst6->sin6_addr.s6_addr[12] = 127;
            dst6->sin6_addr.s6_addr[13] = 0;
            dst6->sin6_addr.s6_addr[14] = 0;
            dst6->sin6_addr.s6_addr[15] = 1;
            *out_len = (socklen_t) sizeof(struct sockaddr_in6);
            if (fd >= 0 && fd < MAX_TRACKED_FDS) g_fd_dns_octet[fd] = last;
            return 1;
        }
    }
    return 0;
}

static void rewrite_dns_inbound(int fd, struct sockaddr *addr, socklen_t *addr_len) {
    int dns_port = g_local_dns_port;
    if (dns_port <= 0 || !addr || !addr_len) return;

    uint8_t last = 2;
    if (fd >= 0 && fd < MAX_TRACKED_FDS && (g_fd_dns_octet[fd] == 2 || g_fd_dns_octet[fd] == 3)) {
        last = g_fd_dns_octet[fd];
    }

    if (addr->sa_family == AF_INET && *addr_len >= (socklen_t) sizeof(struct sockaddr_in)) {
        struct sockaddr_in *in4 = (struct sockaddr_in *) addr;
        if (ntohs(in4->sin_port) == (uint16_t) dns_port &&
            in4->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
            uint8_t *b = (uint8_t *) &in4->sin_addr.s_addr;
            b[0] = 10; b[1] = 215; b[2] = 0; b[3] = last;
            in4->sin_port = htons(53);
        }
    } else if (addr->sa_family == AF_INET6 && *addr_len >= (socklen_t) sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *) addr;
        if (ntohs(in6->sin6_port) == (uint16_t) dns_port &&
            is_v4_mapped_v6(&in6->sin6_addr) &&
            in6->sin6_addr.s6_addr[12] == 127 &&
            in6->sin6_addr.s6_addr[13] == 0 &&
            in6->sin6_addr.s6_addr[14] == 0 &&
            in6->sin6_addr.s6_addr[15] == 1) {
            in6->sin6_addr.s6_addr[12] = 10;
            in6->sin6_addr.s6_addr[13] = 215;
            in6->sin6_addr.s6_addr[14] = 0;
            in6->sin6_addr.s6_addr[15] = last;
            in6->sin6_port = htons(53);
        }
    }
}

static int is_udp_quic_443(int fd, const struct sockaddr *addr, socklen_t addr_len) {
    if (!g_block_quic || !addr) return 0;
    uint16_t port = 0;
    if (addr->sa_family == AF_INET && addr_len >= (socklen_t) sizeof(struct sockaddr_in)) {
        port = ntohs(((const struct sockaddr_in *) addr)->sin_port);
    } else if (addr->sa_family == AF_INET6 && addr_len >= (socklen_t) sizeof(struct sockaddr_in6)) {
        port = ntohs(((const struct sockaddr_in6 *) addr)->sin6_port);
    } else {
        return 0;
    }
    if (port != 443) return 0;
    int stype = 0;
    socklen_t slen = (socklen_t) sizeof(stype);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) == 0 && stype == SOCK_DGRAM) {
        return 1;
    }
    return 0;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t n, int flags,
                      const struct sockaddr *addr, socklen_t addr_len) {
    if (is_udp_quic_443(fd, addr, addr_len)) {
        errno = ECONNREFUSED;
        return -1;
    }
    struct sockaddr_storage ss;
    socklen_t new_len = 0;
    if (rewrite_dns_outbound(fd, addr, addr_len, &ss, &new_len)) {
        return __real_sendto(fd, buf, n, flags, (const struct sockaddr *) &ss, new_len);
    }
    return __real_sendto(fd, buf, n, flags, addr, addr_len);
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t n, int flags,
                        struct sockaddr *addr, socklen_t *addr_len) {
    ssize_t r = __real_recvfrom(fd, buf, n, flags, addr, addr_len);
    if (r > 0 && addr && addr_len) {
        rewrite_dns_inbound(fd, addr, addr_len);
    }
    return r;
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t addr_len) {
    if (is_udp_quic_443(fd, addr, addr_len)) {
        errno = ECONNREFUSED;
        return -1;
    }
    struct sockaddr_storage ss;
    socklen_t new_len = 0;
    if (rewrite_dns_outbound(fd, addr, addr_len, &ss, &new_len)) {
        return __real_connect(fd, (const struct sockaddr *) &ss, new_len);
    }
    return __real_connect(fd, addr, addr_len);
}

int __wrap_daemon(__attribute__((unused)) int nochdir, __attribute__((unused)) int noclose) {
    LOG(LOG_S, "daemon mode is not supported in the native worker");
    errno = EPERM;
    return -1;
}

JNIEXPORT void JNICALL
Java_ru_muratoptimizer_smartdns_dpi_ByeDpiProxy_jniSetLocalDnsPort(
        __attribute__((unused)) JNIEnv *env,
        __attribute__((unused)) jobject thiz,
        jint port) {
    g_local_dns_port = (port > 0 && port <= 65535) ? (int) port : 0;
    LOG(LOG_S, "SmartDNS local redirect port set to %d", (int) g_local_dns_port);
}

JNIEXPORT void JNICALL
Java_ru_muratoptimizer_smartdns_dpi_ByeDpiProxy_jniSetBlockQuic(
        __attribute__((unused)) JNIEnv *env,
        __attribute__((unused)) jobject thiz,
        jboolean enabled) {
    g_block_quic = enabled ? 1 : 0;
    LOG(LOG_S, "QUIC (UDP:443) block set to %d", (int) g_block_quic);
}

JNIEXPORT jint JNICALL
Java_ru_muratoptimizer_smartdns_dpi_ByeDpiProxy_jniStartProxy(
        JNIEnv *env,
        __attribute__((unused)) jobject thiz,
        jobjectArray args) {
    pthread_mutex_lock(&proxy_mutex);
    if (proxy_started) {
        pthread_mutex_unlock(&proxy_mutex);
        LOG(LOG_S, "proxy process already used");
        return -1;
    }
    proxy_started = 1;
    pthread_mutex_unlock(&proxy_mutex);

    int argc = (*env)->GetArrayLength(env, args);
    char **argv = calloc((size_t) argc + 1, sizeof(char *));
    int result = -1;
    if (!argv) {
        return result;
    }

    for (int i = 0; i < argc; i++) {
        jstring arg = (jstring) (*env)->GetObjectArrayElement(env, args, i);
        if (!arg) {
            goto cleanup;
        }
        const char *arg_str = (*env)->GetStringUTFChars(env, arg, NULL);
        if (arg_str) {
            argv[i] = strdup(arg_str);
            (*env)->ReleaseStringUTFChars(env, arg, arg_str);
        }
        (*env)->DeleteLocalRef(env, arg);
        if (!argv[i]) {
            goto cleanup;
        }
    }

    LOG(LOG_S, "starting byedpi proxy with %d args (dnsRedirectPort=%d)", argc, (int) g_local_dns_port);
    pthread_mutex_lock(&proxy_mutex);
    server_fd = -1;
    proxy_running = 1;
    pthread_mutex_unlock(&proxy_mutex);

    result = main(argc, argv);

    pthread_mutex_lock(&proxy_mutex);
    proxy_running = 0;
    pthread_mutex_unlock(&proxy_mutex);
    LOG(LOG_S, "byedpi proxy return code %d", result);

cleanup:
    for (int i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    return result;
}

JNIEXPORT jint JNICALL
Java_ru_muratoptimizer_smartdns_dpi_ByeDpiProxy_jniStopProxy(
        __attribute__((unused)) JNIEnv *env,
        __attribute__((unused)) jobject thiz) {
    LOG(LOG_S, "send shutdown to byedpi proxy");
    pthread_mutex_lock(&proxy_mutex);
    int result = proxy_running && server_fd >= 0 ? shutdown(server_fd, SHUT_RDWR) : -1;
    pthread_mutex_unlock(&proxy_mutex);
    return result;
}
