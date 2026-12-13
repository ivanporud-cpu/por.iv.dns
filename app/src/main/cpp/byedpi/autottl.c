#define _GNU_SOURCE

#include "autottl.h"

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>

#ifdef __linux__
    #include <pthread.h>
    #include <unistd.h>
    #include <fcntl.h>
    #include <poll.h>
    #include <arpa/inet.h>
    #include <netinet/in.h>
    #include <sys/socket.h>
    #include <sys/time.h>
    #include <sys/un.h>

    #ifndef IP_RECVTTL
    #define IP_RECVTTL 12
    #endif
    #ifndef IPV6_RECVHOPLIMIT
    #define IPV6_RECVHOPLIMIT 51
    #endif
    #ifndef IPV6_HOPLIMIT
    #define IPV6_HOPLIMIT 52
    #endif
#endif

#include "params.h"
#include "error.h"

#define AUTOTTL_SETS 128
#define AUTOTTL_WAYS 4
#define AUTOTTL_CACHE_TTL 600
#define AUTOTTL_NEG_TTL 60
#define AUTOTTL_QUEUE_SIZE 64
#define AUTOTTL_MAX_PENDING 16
#define AUTOTTL_PROBE_TIMEOUT_MS 1500

struct autottl_entry {
    uint8_t valid;
    uint8_t family;
    uint8_t ip[16];
    int in_ttl;
    time_t expire_at;
};

struct autottl_target {
    uint8_t family;
    uint8_t ip[16];
};

static struct autottl_entry at_cache[AUTOTTL_SETS][AUTOTTL_WAYS];
static volatile size_t at_pos_count = 0;

#ifdef __linux__
static pthread_mutex_t at_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t at_cond = PTHREAD_COND_INITIALIZER;
static pthread_t at_thread;
static bool at_started = false;
static bool at_stop = false;
static bool at_disabled = false;
static int at_wake_pipe[2] = { -1, -1 };

static struct autottl_target at_queue[AUTOTTL_QUEUE_SIZE];
static int at_q_head = 0;
static int at_q_tail = 0;
static int at_q_count = 0;

#define AT_LOCK()   pthread_mutex_lock(&at_mutex)
#define AT_UNLOCK() pthread_mutex_unlock(&at_mutex)
#else
#define AT_LOCK()   ((void)0)
#define AT_UNLOCK() ((void)0)
#endif


int calc_autottl(int in_ttl, int delta, int min_ttl, int max_ttl)
{
    if (in_ttl <= 0 || in_ttl > 255) {
        return 0;
    }
    int init_ttl = (in_ttl <= 64) ? 64 : (in_ttl <= 128 ? 128 : 255);
    int hops = init_ttl - in_ttl;
    int ttl = hops - delta;
    if (min_ttl > 0 && ttl < min_ttl) {
        ttl = min_ttl;
    }
    if (max_ttl > 0 && ttl > max_ttl) {
        ttl = max_ttl;
    }
    if (ttl < 1) {
        ttl = 1;
    }
    if (ttl > 255) {
        ttl = 255;
    }
    return ttl;
}


static uint32_t hash_ip(uint8_t family, const uint8_t ip[16])
{
    uint32_t h = 2166136261u;
    h ^= (uint32_t)family;
    h *= 16777619u;
    size_t len = (family == AF_INET) ? 4u : 16u;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint32_t)ip[i];
        h *= 16777619u;
    }
    return h;
}


static bool normalize_ip(const struct sockaddr *sa, uint8_t *family, uint8_t ip[16])
{
    if (!sa) {
        return false;
    }
    memset(ip, 0, 16);
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        memcpy(ip, &s4->sin_addr, 4);
        *family = AF_INET;
        return true;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        static const uint8_t v4map[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
        };
        if (memcmp(&s6->sin6_addr, v4map, 12) == 0) {
            memcpy(ip, ((const uint8_t *)&s6->sin6_addr) + 12, 4);
            *family = AF_INET;
        } else {
            memcpy(ip, &s6->sin6_addr, 16);
            *family = AF_INET6;
        }
        return true;
    }
    return false;
}


#ifdef __linux__
static bool is_unprobeable_ip(uint8_t family, const uint8_t ip[16])
{
    if (family == AF_INET) {
        if (ip[0] == 0 || ip[0] == 127) {
            return true;
        }
        return false;
    }
    bool all_zero = true;
    for (int i = 0; i < 15; i++) {
        if (ip[i] != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero && (ip[15] == 0 || ip[15] == 1)) {
        return true;
    }
    return false;
}
#endif


static bool cache_lookup_locked(uint8_t family, const uint8_t ip[16],
        time_t now, int *in_ttl_out)
{
    uint32_t set = hash_ip(family, ip) & (AUTOTTL_SETS - 1u);
    size_t len = (family == AF_INET) ? 4u : 16u;

    for (int w = 0; w < AUTOTTL_WAYS; w++) {
        struct autottl_entry *e = &at_cache[set][w];
        if (!e->valid) {
            continue;
        }
        if (e->family == family && memcmp(e->ip, ip, len) == 0) {
            if (now >= e->expire_at) {
                if (e->in_ttl > 0 && at_pos_count > 0) {
                    at_pos_count--;
                }
                e->valid = 0;
                return false;
            }
            *in_ttl_out = e->in_ttl;
            return true;
        }
    }
    return false;
}


static void cache_put_locked(uint8_t family, const uint8_t ip[16],
        int in_ttl, time_t now)
{
    uint32_t set = hash_ip(family, ip) & (AUTOTTL_SETS - 1u);
    size_t len = (family == AF_INET) ? 4u : 16u;
    struct autottl_entry *victim = NULL;
    time_t oldest_exp = 0;

    for (int w = 0; w < AUTOTTL_WAYS; w++) {
        struct autottl_entry *e = &at_cache[set][w];
        if (e->valid && e->family == family && memcmp(e->ip, ip, len) == 0) {
            victim = e;
            break;
        }
        if (!e->valid || now >= e->expire_at) {
            if (e->valid && e->in_ttl > 0 && at_pos_count > 0) {
                at_pos_count--;
            }
            e->valid = 0;
            if (!victim || victim->valid) {
                victim = e;
            }
            continue;
        }
        if (!victim || (victim->valid && e->expire_at < oldest_exp)) {
            if (!victim || victim->valid) {
                victim = e;
                oldest_exp = e->expire_at;
            }
        }
    }
    if (!victim) {
        victim = &at_cache[set][0];
    }
    if (victim->valid && victim->in_ttl > 0 && at_pos_count > 0) {
        at_pos_count--;
    }
    victim->valid = 1;
    victim->family = family;
    memset(victim->ip, 0, 16);
    memcpy(victim->ip, ip, len);
    victim->in_ttl = in_ttl;
    victim->expire_at = now + (in_ttl > 0 ? AUTOTTL_CACHE_TTL : AUTOTTL_NEG_TTL);
    if (in_ttl > 0) {
        at_pos_count++;
    }
}


#ifdef __linux__
struct pending_probe {
    uint8_t active;
    uint8_t family;
    uint8_t ip[16];
    uint16_t seq;
    int64_t sent_ms;
};


static int64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}


static uint16_t icmp_checksum(const uint8_t *buf, size_t len)
{
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += (uint32_t)buf[i] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}


static int autottl_protect_fd(int conn_fd, const char *path)
{
    if (!path || !*path) {
        return 0;
    }
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    size_t plen = strlen(path);
    if (plen >= sizeof(sa.sun_path)) {
        return -1;
    }
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, plen + 1);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    char one = '1';
    struct iovec io;
    io.iov_base = &one;
    io.iov_len = 1;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &conn_fd, sizeof(int));
    msg.msg_controllen = CMSG_SPACE(sizeof(int));

    int res = 0;
    if (sendmsg(fd, &msg, 0) < 0 || recv(fd, &one, 1, 0) < 1) {
        res = -1;
    }
    close(fd);
    return res;
}


static int open_icmp_socket(int family, const char *protect_path)
{
    int proto = (family == AF_INET) ? IPPROTO_ICMP : IPPROTO_ICMPV6;
    int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK, proto);
    if (fd < 0) {
        return -1;
    }
    int on = 1;
    if (family == AF_INET) {
        if (setsockopt(fd, IPPROTO_IP, IP_RECVTTL, &on, sizeof(on)) < 0) {
            close(fd);
            return -1;
        }
    } else {
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on)) < 0) {
            close(fd);
            return -1;
        }
    }
    if (protect_path && *protect_path) {
        if (autottl_protect_fd(fd, protect_path) < 0) {
            LOG(LOG_E, "autottl: protect_fd failed\n");
            close(fd);
            return -1;
        }
    }
    return fd;
}


static int send_icmp_probe(int fd, uint8_t family, const uint8_t ip[16], uint16_t seq)
{
    uint8_t pkt[16];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = (family == AF_INET) ? 8u : 128u;
    pkt[1] = 0u;
    pkt[6] = (uint8_t)((seq >> 8) & 0xffu);
    pkt[7] = (uint8_t)(seq & 0xffu);
    pkt[8]  = 'B'; pkt[9]  = 'B'; pkt[10] = 'D'; pkt[11] = 'P';
    pkt[12] = 'I'; pkt[13] = 'T'; pkt[14] = 'T'; pkt[15] = 'L';

    if (family == AF_INET) {
        uint16_t cs = icmp_checksum(pkt, sizeof(pkt));
        pkt[2] = (uint8_t)((cs >> 8) & 0xffu);
        pkt[3] = (uint8_t)(cs & 0xffu);

        struct sockaddr_in dst4;
        memset(&dst4, 0, sizeof(dst4));
        dst4.sin_family = AF_INET;
        memcpy(&dst4.sin_addr, ip, 4);
        ssize_t r = sendto(fd, pkt, sizeof(pkt), 0,
                (const struct sockaddr *)&dst4, sizeof(dst4));
        return r < 0 ? -1 : 0;
    } else {
        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof(dst6));
        dst6.sin6_family = AF_INET6;
        memcpy(&dst6.sin6_addr, ip, 16);
        ssize_t r = sendto(fd, pkt, sizeof(pkt), 0,
                (const struct sockaddr *)&dst6, sizeof(dst6));
        return r < 0 ? -1 : 0;
    }
}


static void drain_icmp_replies(int fd, uint8_t family,
        struct pending_probe *pending, int max_pending)
{
    for (;;) {
        uint8_t rbuf[128];
        union sockaddr_u from;
        memset(&from, 0, sizeof(from));

        union {
            char buf[128];
            struct cmsghdr align;
        } ctrl;
        memset(&ctrl, 0, sizeof(ctrl));

        struct iovec iov;
        iov.iov_base = rbuf;
        iov.iov_len = sizeof(rbuf);

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &from;
        msg.msg_namelen = sizeof(from);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.buf;
        msg.msg_controllen = sizeof(ctrl.buf);

        ssize_t n = recvmsg(fd, &msg, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n < 8) {
            continue;
        }
        uint8_t expected_type = (family == AF_INET) ? 0u : 129u;
        if (rbuf[0] != expected_type) {
            continue;
        }

        int in_ttl = 0;
        for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
                cmsg != NULL;
                cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (family == AF_INET && cmsg->cmsg_level == IPPROTO_IP
                    && (cmsg->cmsg_type == IP_TTL || cmsg->cmsg_type == IP_RECVTTL)) {
                if (cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    memcpy(&in_ttl, CMSG_DATA(cmsg), sizeof(int));
                } else if (cmsg->cmsg_len >= CMSG_LEN(1)) {
                    uint8_t b = 0;
                    memcpy(&b, CMSG_DATA(cmsg), 1);
                    in_ttl = (int)b;
                }
                break;
            }
            if (family == AF_INET6 && cmsg->cmsg_level == IPPROTO_IPV6
                    && cmsg->cmsg_type == IPV6_HOPLIMIT) {
                if (cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    memcpy(&in_ttl, CMSG_DATA(cmsg), sizeof(int));
                }
                break;
            }
        }

        if (in_ttl <= 0 || in_ttl > 255) {
            continue;
        }

        uint8_t rfam = 0;
        uint8_t rip[16];
        if (!normalize_ip(&from.sa, &rfam, rip)) {
            continue;
        }
        size_t iplen = (rfam == AF_INET) ? 4u : 16u;

        for (int i = 0; i < max_pending; i++) {
            if (pending[i].active && pending[i].family == rfam
                    && memcmp(pending[i].ip, rip, iplen) == 0) {
                pending[i].active = 0;
            }
        }

        time_t now = time(0);
        AT_LOCK();
        cache_put_locked(rfam, rip, in_ttl, now);
        AT_UNLOCK();

        LOG(LOG_S, "autottl: probe reply in_ttl=%d\n", in_ttl);
    }
}


static void *autottl_worker(void *arg)
{
    (void)arg;
    const char *protect_path = params.protect_path;
    int fd4 = open_icmp_socket(AF_INET, protect_path);
    int fd6 = open_icmp_socket(AF_INET6, protect_path);

    if (fd4 < 0 && fd6 < 0) {
        LOG(LOG_E, "autottl: unprivileged ICMP sockets unavailable, disabling\n");
        AT_LOCK();
        at_disabled = true;
        at_q_head = at_q_tail = at_q_count = 0;
        AT_UNLOCK();
        return NULL;
    }

    struct pending_probe pending[AUTOTTL_MAX_PENDING];
    memset(pending, 0, sizeof(pending));
    uint16_t next_seq = 1;

    for (;;) {
        int active_count = 0;
        for (int i = 0; i < AUTOTTL_MAX_PENDING; i++) {
            if (pending[i].active) {
                active_count++;
            }
        }

        struct autottl_target batch[AUTOTTL_MAX_PENDING];
        int batch_n = 0;
        int wake_rfd = -1;

        AT_LOCK();
        while (!at_stop && at_q_count == 0 && active_count == 0) {
            pthread_cond_wait(&at_cond, &at_mutex);
        }
        if (at_stop) {
            AT_UNLOCK();
            break;
        }
        while (at_q_count > 0 && (active_count + batch_n) < AUTOTTL_MAX_PENDING) {
            batch[batch_n++] = at_queue[at_q_head];
            at_q_head = (at_q_head + 1) % AUTOTTL_QUEUE_SIZE;
            at_q_count--;
        }
        wake_rfd = at_wake_pipe[0];
        AT_UNLOCK();

        int64_t now_ms = monotonic_ms();
        time_t now_s = time(0);

        for (int b = 0; b < batch_n; b++) {
            size_t iplen = (batch[b].family == AF_INET) ? 4u : 16u;
            bool dup = false;
            int free_slot = -1;
            for (int i = 0; i < AUTOTTL_MAX_PENDING; i++) {
                if (pending[i].active) {
                    if (pending[i].family == batch[b].family
                            && memcmp(pending[i].ip, batch[b].ip, iplen) == 0) {
                        dup = true;
                        break;
                    }
                } else if (free_slot < 0) {
                    free_slot = i;
                }
            }
            if (dup || free_slot < 0) {
                continue;
            }
            int sfd = (batch[b].family == AF_INET) ? fd4 : fd6;
            if (sfd < 0 || send_icmp_probe(sfd, batch[b].family, batch[b].ip, next_seq) < 0) {
                AT_LOCK();
                cache_put_locked(batch[b].family, batch[b].ip, -1, now_s);
                AT_UNLOCK();
                continue;
            }
            pending[free_slot].active = 1;
            pending[free_slot].family = batch[b].family;
            memcpy(pending[free_slot].ip, batch[b].ip, 16);
            pending[free_slot].seq = next_seq++;
            pending[free_slot].sent_ms = now_ms;
            active_count++;
        }

        if (active_count == 0) {
            continue;
        }

        struct pollfd pfds[3];
        int nfds = 0;
        int idx4 = -1, idx6 = -1, idxw = -1;
        if (fd4 >= 0) {
            idx4 = nfds;
            pfds[nfds].fd = fd4;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (fd6 >= 0) {
            idx6 = nfds;
            pfds[nfds].fd = fd6;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (wake_rfd >= 0) {
            idxw = nfds;
            pfds[nfds].fd = wake_rfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int pr = poll(pfds, (nfds_t)nfds, 100);
        if (pr > 0) {
            if (idx4 >= 0 && (pfds[idx4].revents & POLLIN)) {
                drain_icmp_replies(fd4, AF_INET, pending, AUTOTTL_MAX_PENDING);
            }
            if (idx6 >= 0 && (pfds[idx6].revents & POLLIN)) {
                drain_icmp_replies(fd6, AF_INET6, pending, AUTOTTL_MAX_PENDING);
            }
            if (idxw >= 0 && (pfds[idxw].revents & POLLIN)) {
                char drain[32];
                ssize_t r = read(wake_rfd, drain, sizeof(drain));
                (void)r;
            }
        }

        now_ms = monotonic_ms();
        now_s = time(0);
        for (int i = 0; i < AUTOTTL_MAX_PENDING; i++) {
            if (pending[i].active && (now_ms - pending[i].sent_ms) >= AUTOTTL_PROBE_TIMEOUT_MS) {
                pending[i].active = 0;
                AT_LOCK();
                int existing_ttl = 0;
                if (!cache_lookup_locked(pending[i].family, pending[i].ip, now_s, &existing_ttl)) {
                    cache_put_locked(pending[i].family, pending[i].ip, -1, now_s);
                }
                AT_UNLOCK();
            }
        }
    }

    if (fd4 >= 0) {
        close(fd4);
    }
    if (fd6 >= 0) {
        close(fd6);
    }
    return NULL;
}


static void autottl_enqueue_locked(uint8_t family, const uint8_t ip[16])
{
    if (at_stop || at_disabled || is_unprobeable_ip(family, ip)) {
        return;
    }
    if (!at_started) {
        if (pipe(at_wake_pipe) == 0) {
            fcntl(at_wake_pipe[0], F_SETFL, O_NONBLOCK);
            fcntl(at_wake_pipe[1], F_SETFL, O_NONBLOCK);
        } else {
            at_wake_pipe[0] = -1;
            at_wake_pipe[1] = -1;
        }
        if (pthread_create(&at_thread, NULL, autottl_worker, NULL) != 0) {
            if (at_wake_pipe[0] >= 0) {
                close(at_wake_pipe[0]);
                close(at_wake_pipe[1]);
                at_wake_pipe[0] = -1;
                at_wake_pipe[1] = -1;
            }
            at_disabled = true;
            return;
        }
        at_started = true;
    }
    if (at_q_count >= AUTOTTL_QUEUE_SIZE) {
        return;
    }
    size_t iplen = (family == AF_INET) ? 4u : 16u;
    for (int i = 0; i < at_q_count; i++) {
        int idx = (at_q_head + i) % AUTOTTL_QUEUE_SIZE;
        if (at_queue[idx].family == family
                && memcmp(at_queue[idx].ip, ip, iplen) == 0) {
            return;
        }
    }
    at_queue[at_q_tail].family = family;
    memset(at_queue[at_q_tail].ip, 0, 16);
    memcpy(at_queue[at_q_tail].ip, ip, iplen);
    at_q_tail = (at_q_tail + 1) % AUTOTTL_QUEUE_SIZE;
    at_q_count++;

    pthread_cond_signal(&at_cond);
    if (at_wake_pipe[1] >= 0) {
        char b = 1;
        ssize_t r = write(at_wake_pipe[1], &b, 1);
        (void)r;
    }
}
#endif


int autottl_get(const struct sockaddr *dst, int delta,
        int min_ttl, int max_ttl, bool enqueue_on_miss)
{
    if (!dst || delta <= 0) {
        return 0;
    }
    uint8_t family = 0;
    uint8_t ip[16];
    if (!normalize_ip(dst, &family, ip)) {
        return 0;
    }

    time_t now = time(0);
    int in_ttl = 0;
    bool hit = false;

    AT_LOCK();
    hit = cache_lookup_locked(family, ip, now, &in_ttl);
    #ifdef __linux__
    if (!hit && enqueue_on_miss) {
        autottl_enqueue_locked(family, ip);
    }
    #else
    (void)enqueue_on_miss;
    #endif
    AT_UNLOCK();

    if (hit && in_ttl > 0) {
        return calc_autottl(in_ttl, delta, min_ttl, max_ttl);
    }
    return 0;
}


void autottl_cache_put(const struct sockaddr *dst, int in_ttl)
{
    if (!dst) {
        return;
    }
    uint8_t family = 0;
    uint8_t ip[16];
    if (!normalize_ip(dst, &family, ip)) {
        return;
    }
    time_t now = time(0);
    AT_LOCK();
    cache_put_locked(family, ip, in_ttl, now);
    AT_UNLOCK();
}


size_t autottl_cache_count(void)
{
    AT_LOCK();
    size_t c = at_pos_count;
    AT_UNLOCK();
    return c;
}


void autottl_stop(void)
{
    #ifdef __linux__
    AT_LOCK();
    at_stop = true;
    bool was_started = at_started;
    int wfd = at_wake_pipe[1];
    pthread_cond_broadcast(&at_cond);
    AT_UNLOCK();

    if (wfd >= 0) {
        char b = 1;
        ssize_t r = write(wfd, &b, 1);
        (void)r;
    }
    if (was_started) {
        pthread_join(at_thread, NULL);
    }

    AT_LOCK();
    if (at_wake_pipe[0] >= 0) {
        close(at_wake_pipe[0]);
        at_wake_pipe[0] = -1;
    }
    if (at_wake_pipe[1] >= 0) {
        close(at_wake_pipe[1]);
        at_wake_pipe[1] = -1;
    }
    at_started = false;
    at_stop = false;
    at_disabled = false;
    at_q_head = 0;
    at_q_tail = 0;
    at_q_count = 0;
    memset(at_cache, 0, sizeof(at_cache));
    at_pos_count = 0;
    AT_UNLOCK();
    #else
    memset(at_cache, 0, sizeof(at_cache));
    at_pos_count = 0;
    #endif
}
