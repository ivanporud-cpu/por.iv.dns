#include "extend.h"

#ifdef _WIN32
    #include <ws2tcpip.h>
    
    #ifndef TCP_MAXRT
    #define TCP_MAXRT 5
    #endif
#else
    #include <arpa/inet.h>
    #include <netinet/tcp.h>
    #include <sys/un.h>
    #include <sys/time.h>
    #include <pthread.h>
#endif

#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>

#include "proxy.h"
#include "error.h"
#include "params.h"

#include "desync.h"
#include "packets.h"


#ifndef _WIN32
static pthread_mutex_t g_params_mutex = PTHREAD_MUTEX_INITIALIZER;
void params_lock(void) { pthread_mutex_lock(&g_params_mutex); }
void params_unlock(void) { pthread_mutex_unlock(&g_params_mutex); }
#else
void params_lock(void) { }
void params_unlock(void) { }
#endif


#define HOST_CACHE_SETS 256
#define HOST_CACHE_WAYS 8
#define HOST_CACHE_MAX  (HOST_CACHE_SETS * HOST_CACHE_WAYS)

static struct host_cache_entry *hc_table = NULL;
static volatile size_t hc_count = 0;
static bool hc_dirty = false;
static time_t hc_last_save = 0;


static uint32_t hc_hash(const char *s, int len)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < len; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}


static bool hc_is_ipv4(const char *s, int len)
{
    int dots = 0;
    for (int i = 0; i < len; i++) {
        if (s[i] == '.') {
            dots++;
        } else if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return dots == 3;
}


static int hc_normalize_host(const char *host, int host_len, char out[256])
{
    if (!host || host_len <= 0) {
        return 0;
    }
    int len = host_len;
    while (len > 0 && host[len - 1] == '.') {
        len--;
    }
    if (len < 3 || len > 253) {
        return 0;
    }
    for (int i = 0; i < len; i++) {
        unsigned char c = (unsigned char)host[i];
        if (c >= 'A' && c <= 'Z') {
            c = (unsigned char)(c + ('a' - 'A'));
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                || c == '-' || c == '.' || c == '_')) {
            return 0;
        }
        out[i] = (char)c;
    }
    out[len] = '\0';
    if (hc_is_ipv4(out, len)) {
        return 0;
    }
    return len;
}


static bool hc_extract_parent(const char *norm, int len,
        const char **parent_out, int *parent_len_out)
{
    int sld_off = 0, sld_len = 0;
    find_sld(norm, len, &sld_off, &sld_len);
    if (sld_off > 0 && sld_len > 0 && sld_off < len) {
        *parent_out = norm + sld_off;
        *parent_len_out = len - sld_off;
        return true;
    }
    return false;
}


static const struct host_cache_entry *hc_lookup_one(
        const char *norm, int len, time_t now)
{
    if (!hc_table) {
        return NULL;
    }
    uint32_t set = hc_hash(norm, len) & (HOST_CACHE_SETS - 1u);
    struct host_cache_entry *bucket = hc_table + (size_t)set * HOST_CACHE_WAYS;

    for (int w = 0; w < HOST_CACHE_WAYS; w++) {
        struct host_cache_entry *e = &bucket[w];
        if (!e->used || e->host_len != len) {
            continue;
        }
        if (memcmp(e->host, norm, (size_t)len) == 0) {
            if (e->dp && e->dp->cache_ttl > 0
                    && now > e->time + e->dp->cache_ttl) {
                e->used = 0;
                if (__atomic_load_n(&hc_count, __ATOMIC_RELAXED) > 0) {
                    __atomic_fetch_sub(&hc_count, 1u, __ATOMIC_RELAXED);
                }
                hc_dirty = true;
                return NULL;
            }
            return e;
        }
    }
    return NULL;
}


static int hc_put_one(const char *norm, int len,
        struct desync_params *dp, int dp_id,
        uint64_t dp_mask, int detect, time_t now)
{
    if (!hc_table) {
        hc_table = calloc(HOST_CACHE_MAX, sizeof(*hc_table));
        if (!hc_table) {
            return -1;
        }
    }
    uint32_t set = hc_hash(norm, len) & (HOST_CACHE_SETS - 1u);
    struct host_cache_entry *bucket = hc_table + (size_t)set * HOST_CACHE_WAYS;
    struct host_cache_entry *victim = NULL;
    time_t oldest_time = 0;

    for (int w = 0; w < HOST_CACHE_WAYS; w++) {
        struct host_cache_entry *e = &bucket[w];
        if (e->used && e->host_len == len
                && memcmp(e->host, norm, (size_t)len) == 0) {
            victim = e;
            break;
        }
        if (!e->used) {
            if (!victim || victim->used) {
                victim = e;
            }
            continue;
        }
        if (e->dp && e->dp->cache_ttl > 0
                && now > e->time + e->dp->cache_ttl) {
            e->used = 0;
            if (__atomic_load_n(&hc_count, __ATOMIC_RELAXED) > 0) {
                __atomic_fetch_sub(&hc_count, 1u, __ATOMIC_RELAXED);
            }
            if (!victim || victim->used) {
                victim = e;
            }
            continue;
        }
        if (!victim || (victim->used && e->time < oldest_time)) {
            if (!victim || victim->used) {
                victim = e;
                oldest_time = e->time;
            }
        }
    }
    if (!victim) {
        victim = &bucket[0];
    }
    if (!victim->used) {
        __atomic_fetch_add(&hc_count, 1u, __ATOMIC_RELAXED);
    }
    memcpy(victim->host, norm, (size_t)len);
    victim->host[len] = '\0';
    victim->host_len = len;
    victim->dp_id = dp_id;
    victim->dp = dp;
    victim->dp_mask = dp_mask;
    victim->detect = detect;
    victim->time = now;
    victim->used = 1;
    hc_dirty = true;
    return 0;
}


int host_cache_put(const char *host, int host_len,
        struct desync_params *dp, int dp_id,
        uint64_t dp_mask, int detect, time_t now)
{
    char norm[256];
    int len = hc_normalize_host(host, host_len, norm);
    if (len <= 0) {
        return -1;
    }
    if (hc_put_one(norm, len, dp, dp_id, dp_mask, detect, now) < 0) {
        return -1;
    }
    const char *parent = NULL;
    int plen = 0;
    if (hc_extract_parent(norm, len, &parent, &plen)) {
        hc_put_one(parent, plen, dp, dp_id, dp_mask, detect, now);
    }
    return 0;
}


const struct host_cache_entry *host_cache_lookup(
        const char *host, int host_len, time_t now)
{
    char norm[256];
    int len = hc_normalize_host(host, host_len, norm);
    if (len <= 0) {
        return NULL;
    }
    const struct host_cache_entry *e = hc_lookup_one(norm, len, now);
    if (e) {
        return e;
    }
    const char *parent = NULL;
    int plen = 0;
    if (hc_extract_parent(norm, len, &parent, &plen)) {
        return hc_lookup_one(parent, plen, now);
    }
    return NULL;
}


static void hc_delete_one(const char *norm, int len,
        const struct desync_params *match_dp)
{
    if (!hc_table || len <= 0) {
        return;
    }
    uint32_t set = hc_hash(norm, len) & (HOST_CACHE_SETS - 1u);
    struct host_cache_entry *bucket = hc_table + (size_t)set * HOST_CACHE_WAYS;
    for (int w = 0; w < HOST_CACHE_WAYS; w++) {
        struct host_cache_entry *e = &bucket[w];
        if (!e->used || e->host_len != len) {
            continue;
        }
        if (memcmp(e->host, norm, (size_t)len) == 0) {
            if (!match_dp || e->dp == match_dp) {
                e->used = 0;
                if (__atomic_load_n(&hc_count, __ATOMIC_RELAXED) > 0) {
                    __atomic_fetch_sub(&hc_count, 1u, __ATOMIC_RELAXED);
                }
                hc_dirty = true;
            }
            return;
        }
    }
}


void host_cache_delete(const char *host, int host_len,
        const struct desync_params *match_dp)
{
    char norm[256];
    int len = hc_normalize_host(host, host_len, norm);
    if (len <= 0) {
        return;
    }
    hc_delete_one(norm, len, NULL);
    const char *parent = NULL;
    int plen = 0;
    if (hc_extract_parent(norm, len, &parent, &plen)) {
        hc_delete_one(parent, plen, match_dp);
    }
}


int host_cache_save(const char *path)
{
    if (!path || !*path) {
        return -1;
    }
    size_t plen = strlen(path);
    char *tmp = malloc(plen + 5u);
    if (!tmp) {
        return -1;
    }
    memcpy(tmp, path, plen);
    memcpy(tmp + plen, ".tmp", 5u);

    FILE *f = fopen(tmp, "w");
    if (!f) {
        free(tmp);
        return -1;
    }
    time_t now = time(0);
    if (hc_table) {
        for (size_t i = 0; i < HOST_CACHE_MAX; i++) {
            const struct host_cache_entry *e = &hc_table[i];
            if (!e->used || e->host_len <= 0) {
                continue;
            }
            if (e->dp && e->dp->cache_ttl > 0
                    && now > e->time + e->dp->cache_ttl) {
                continue;
            }
            fprintf(f, "%d %llx %d %jd %.*s\n",
                    e->dp_id,
                    (unsigned long long)e->dp_mask,
                    e->detect,
                    (intmax_t)e->time,
                    e->host_len, e->host);
        }
    }
    int io_err = ferror(f);
    if (fflush(f) != 0) {
        io_err = 1;
    }
    if (fclose(f) != 0) {
        io_err = 1;
    }
    if (io_err) {
        remove(tmp);
        free(tmp);
        return -1;
    }
    #ifdef _WIN32
    remove(path);
    #endif
    if (rename(tmp, path) != 0) {
        remove(tmp);
        free(tmp);
        return -1;
    }
    free(tmp);
    hc_dirty = false;
    hc_last_save = now;
    return 0;
}


int host_cache_load(const char *path, struct desync_params *dp_list)
{
    if (!path || !*path) {
        return -1;
    }
    FILE *f = fopen(path, "r");
    if (!f) {
        return -1;
    }
    time_t now = time(0);
    char line[512];
    int loaded = 0;

    while (fgets(line, sizeof(line), f)) {
        int dp_id = 0;
        unsigned long long mask_ull = 0;
        int detect = 0;
        long long ts_ll = 0;
        char hbuf[256];
        if (sscanf(line, "%d %llx %d %lld %255s",
                &dp_id, &mask_ull, &detect, &ts_ll, hbuf) != 5) {
            continue;
        }
        struct desync_params *dp = NULL;
        if (dp_list) {
            for (struct desync_params *p = dp_list; p; p = p->next) {
                if (p->id == dp_id) {
                    dp = p;
                    break;
                }
            }
            if (!dp) {
                continue;
            }
            if (dp->cache_ttl > 0 && now > (time_t)ts_ll + dp->cache_ttl) {
                continue;
            }
        }
        char norm[256];
        int nlen = hc_normalize_host(hbuf, (int)strlen(hbuf), norm);
        if (nlen <= 0) {
            continue;
        }
        uint64_t masked = params.dp_full_mask
            ? ((uint64_t)mask_ull & params.dp_full_mask)
            : (uint64_t)mask_ull;
        if (hc_put_one(norm, nlen, dp, dp_id,
                masked, detect, (time_t)ts_ll) == 0) {
            loaded++;
        }
    }
    fclose(f);
    hc_dirty = false;
    hc_last_save = now;
    return loaded;
}


size_t host_cache_count(void)
{
    return __atomic_load_n(&hc_count, __ATOMIC_RELAXED);
}


void host_cache_clear(void)
{
    free(hc_table);
    hc_table = NULL;
    __atomic_store_n(&hc_count, 0u, __ATOMIC_RELAXED);
    hc_dirty = false;
    hc_last_save = 0;
}


static void host_cache_maybe_save(void)
{
    if (!params.host_cache_file || !hc_dirty) {
        return;
    }
    time_t now = time(0);
    if (hc_last_save == 0 || now - hc_last_save >= 5) {
        if (host_cache_save(params.host_cache_file) < 0) {
            LOG(LOG_E, "host cache periodic save failed\n");
            hc_last_save = now;
        }
    }
}


static int set_timeout(int fd, unsigned int s)
{
    #ifdef __linux__
    if (setsockopt(fd, IPPROTO_TCP,
            TCP_USER_TIMEOUT, (char *)&s, sizeof(s))) {
        uniperror("setsockopt TCP_USER_TIMEOUT");
        return -1;
    }
    #else
    #ifdef _WIN32
    unsigned int sec = s / 1e3;
    if (setsockopt(fd, IPPROTO_TCP,
            TCP_MAXRT, (char *)&sec, sizeof(sec))) {
        uniperror("setsockopt TCP_MAXRT");
        return -1;
    }
    #endif
    #endif
    return 0;
}


static ssize_t serialize_addr(const union sockaddr_u *dst,
        struct cache_key *out)
{
    out->port = dst->in.sin_port;
    out->family = dst->sa.sa_family;
    static const ssize_t c = offsetof(struct cache_key, ip.v4);
    
    if (dst->sa.sa_family == AF_INET) {
        out->ip.v4 = dst->in.sin_addr;
        return c + sizeof(out->ip.v4);
    } 
    else {
        out->ip.v6 = dst->in6.sin6_addr;
        return c + sizeof(out->ip.v6);
    }
}


static int eq_bitlen(const char *a, const char *b, int n)
{
    int by = 0, bi = 0;
    for (; by < n && a[by] == b[by]; by++) {
    }
    if (by != n) {
        for (; bi < 8 
            && (a[by] >> bi) != (b[by] >> bi); bi++) {}
    }
    return by * 8 + 8 - bi;
}


static struct elem_i *cache_get(const union sockaddr_u *dst)
{
    struct cache_key key = { 0 };
    int len = serialize_addr(dst, &key);
    
    struct elem_i *val = mem_get(params.mempool, (char *)&key, len * 8);
    if (!val) {
        return 0;
    }
    struct desync_params *dp = val->dp;
    
    time_t t = time(0);
    if (dp->cache_ttl && t > val->time + dp->cache_ttl) {
        LOG(LOG_S, "time=%jd, now=%jd, ignore\n", (intmax_t)val->time, (intmax_t)t);
        mem_delete(params.mempool, (char *)&key, len);
        return 0;
    }
    return val;
}


static struct elem_i *cache_add(
        const union sockaddr_u *dst, char **host, int host_len)
{
    struct cache_key key = { 0 };
    int bytes = serialize_addr(dst, &key);
    int cmp_len = bytes * 8;
    time_t t = time(0);
    
    if (dst->sa.sa_family == AF_INET && params.cache_pre) {
        struct elem_i *val = mem_get(
            params.mempool, (char *)&key, cmp_len - params.cache_pre);
        if (val) {
            cmp_len = eq_bitlen((char *)&key, val->main.data, bytes);
        }
    }
    struct cache_key *data = calloc(1, bytes);
    if (!data) {
        return 0;
    }
    memcpy(data, &key, bytes);
    
    struct elem_i *val = mem_add(params.mempool, (char *)data, cmp_len, sizeof(struct elem_i));
    if (!val) {
        uniperror("mem_add");
        free(data);
        return 0;
    }
    val->time = t;
    if (!val->extra && *host) {
        val->extra_len = host_len;
        val->extra = *host;
        *host = 0;
    }
    return val;
}


static int on_socks_recv(struct poolhd *pool, struct eval *val, int t)
{
    struct s5_req r = { 0 };
    evcb_t ret = val->after_conn_cb;
    
    ssize_t n = recv(val->fd, (char *)&r, sizeof(r), 0);
    if (n < 2) {
        uniperror("socks recv");
        return (ret)(pool, val, POLLERR);
    }
    if (r.ver != S_VER5 || r.cmd != S_ER_OK) {
        LOG(LOG_E, "socks answer: %d\n", r.cmd);
        return (ret)(pool, val, POLLERR);
    }
    if (val->conn_state != FLAG_S5) {
        r.cmd = S_CMD_CONN;
        int len = s5_set_addr((char *)&r, sizeof(r), &val->addr, 0);
        
        if (send(val->fd, (char *)&r, len, 0) < 0) {
            uniperror("socks send");
            return (ret)(pool, val, POLLERR);
        }
        val->conn_state = FLAG_S5;
        return 0;
    }
    val->cb = ret;
    return (ret)(pool, val, POLLOUT);
}


static int on_socks_conn(struct poolhd *pool, struct eval *val, int t)
{
    static const char data[] = { S_VER5, 0x01, S_AUTH_NONE };
    
    if (send(val->fd, (char *)data, sizeof(data), 0) < 0) {
        uniperror("socks send");
        return (val->after_conn_cb)(pool, val, POLLERR);
    }
    if (mod_etype(pool, val, POLLIN)) {
        uniperror("mod_etype");
        return -1;
    }
    val->cb = &on_socks_recv;
    return 0;
}


int socket_mod(int fd)
{
    if (params.custom_ttl) {
        if (setttl(fd, params.def_ttl) < 0) {
            return -1;
        }
    }
    if (params.protect_path) {
        return protect(fd, params.protect_path);
    }
    return 0;
}


static int reconnect(struct poolhd *pool, struct eval *val)
{
    assert(val->flag == FLAG_CONN);
    struct eval *client = val->pair;

    if (client->tv_type == TV_RACE) {
        remove_timer(pool, client);
    }
    if (client->racer) {
        struct eval *r = client->racer;
        client->racer = 0;
        r->racer = 0;
        del_event(pool, r);
    }
    client->used_fake = 0;
    client->race_tried = 0;
    
    if (client->sq_buff) {
        if (!client->buff) {
            client->buff = buff_pop(pool, client->sq_buff->size);
        }
        client->buff->lock = client->sq_buff->lock;
        memcpy(client->buff->data, client->sq_buff->data, client->buff->lock);
        
        client->buff->offset = 0;
    }
    client->round_sent = 0;
    client->part_sent = 0;
    client->last_tx_ms = 0;
    
    if (connect_hook(pool, client, &val->addr, &on_connect)) {
        return -1;
    }
    val->pair = 0;
    del_event(pool, val);
    return 0;
}


static bool check_host(
        struct mphdr *hosts, const char *buffer, ssize_t n)
{
    char *host = 0;
    int len;
    if (!(len = parse_tls(buffer, n, &host))) {
        len = parse_http(buffer, n, &host, 0);
    }
    assert(len == 0 || host != 0);
    if (len <= 0) {
        return 0;
    }
    struct elem *v = mem_get(hosts, host, len);
    return v && v->len <= len;
}


static bool check_ip(
        struct mphdr *ipset, const union sockaddr_u *dst)
{
    int len = sizeof(dst->in.sin_addr);
    const char *data = (const char *)&dst->in.sin_addr;
    
    if (dst->sa.sa_family == AF_INET6) {
        len = sizeof(dst->in6.sin6_addr);
        data = (const char *)&dst->in6.sin6_addr;
    }
    if (mem_get(ipset, data, len * 8)) {
        return 1;
    }
    return 0;
}


static bool check_proto_tcp(int proto, const char *buffer, ssize_t n)
{
    if (!(proto & ~IS_IPV4)) {
        return 1;
    }
    else if ((proto & IS_HTTP) && 
            is_http(buffer, n)) {
        return 1;
    }
    else if ((proto & IS_HTTPS) && 
            is_tls_chello(buffer, n)) {
        return 1;
    }
    return 0;
}


static bool check_proto_udp(int proto, const char *buffer, ssize_t n)
{
    int mask = proto & (IS_QUIC | IS_DISCORD);
    if (!mask) {
        return 1;
    }
    if ((mask & IS_QUIC) && is_quic_initial(buffer, (size_t)n)) {
        return 1;
    }
    if ((mask & IS_DISCORD) && is_discord_stun(buffer, (size_t)n)) {
        return 1;
    }
    return 0;
}


static bool check_l34(struct desync_params *dp, int st, const union sockaddr_u *dst)
{
    if ((dp->proto & IS_UDP) && (st != SOCK_DGRAM)) {
        return 0;
    }
    if ((dp->proto & IS_TCP) && (st != SOCK_STREAM)) {
        return 0;
    }
    if (dp->proto & IS_IPV4) {
        static const char *pat = "\0\0\0\0\0\0\0\0\0\0\xff\xff";
        
        if (dst->sa.sa_family != AF_INET 
                && memcmp(&dst->in6.sin6_addr, pat, 12)) {
            return 0;
        }
    }
    if (dp->pf[0] && 
            (dst->in.sin_port < dp->pf[0] || dst->in.sin_port > dp->pf[1])) {
        return 0;
    }
    if (dp->ipset && !check_ip(dp->ipset, dst)) {
        return 0;
    }
    return 1;
}


static bool check_round(const int *nr, int r)
{
    return (!nr[1] && r <= 1) || (r >= nr[0] && r <= nr[1]);
}


static void swop_groups(struct desync_params *dpc, struct desync_params *dpn)
{
    LOG(LOG_S, "swop: %d <-> %d\n", dpc->id, dpn->id);
    params_lock();
    
    struct desync_params dpc_cp = *dpc;
    dpc->next = dpn->next;
    dpc->prev = dpn->prev;
    
    dpn->prev = dpc_cp.prev;
    dpn->next = dpc_cp.next;
    
    if (dpn->prev) 
        dpn->prev->next = dpn;
    
    if (dpc->next)
        dpc->next->prev = dpc;
    
    if (dpc_cp.next != dpn) {
        dpn->next->prev = dpn;
        dpc->prev->next = dpc;
    } 
    else {
        dpc->prev = dpn;
        dpn->next = dpc;
    }
    dpc->detect = dpn->detect;
    dpc->auto_level = dpn->auto_level;
    dpn->detect = dpc_cp.detect;
    dpn->auto_level = dpc_cp.auto_level;
    
    if (params.dp == dpc) params.dp = dpn;
    params_unlock();
}


int on_trigger(int type, struct poolhd *pool, struct eval *val, bool client_alive)
{
    struct eval *lav = val->pair;
    
    bool before_req = !lav->recv_count && !val->recv_count;
    
    bool can_reconn = ((lav->sq_buff || before_req) && client_alive);

    char saved_host[256];
    int saved_host_len = 0;
    if (lav->host && lav->host_len > 0) {
        saved_host_len = lav->host_len < (int)sizeof(saved_host) - 1
            ? lav->host_len : (int)sizeof(saved_host) - 1;
        memcpy(saved_host, lav->host, (size_t)saved_host_len);
        saved_host[saved_host_len] = '\0';
    }
    
    struct elem_i *cache = cache_add(&val->addr, &lav->host, lav->host_len);
    if (!cache) {
        return -1;
    }
    __atomic_fetch_add(&lav->dp->fail_count, 1, __ATOMIC_RELAXED);
    lav->dp_mask |= lav->dp->bit;
    lav->detect = type;
    
    uint64_t uncheked = lav->dp_mask;
    struct desync_params *dp = params.dp, *next = 0;
    
    for (; dp; dp = dp->next) {
        if (!uncheked && !dp->detect) {
            break;
        }
        if (!(dp->bit & lav->dp_mask)
                && (!dp->detect || (dp->detect & type))
                && (!(dp->auto_level & AUTO_ONRECONN) || can_reconn)) {
            next = dp;
            break;
        }
        uncheked &= ~dp->bit;
        lav->dp_mask |= dp->bit;
    }
    if (!(lav->dp->bit & cache->dp_mask)) 
    {
        if (next && (next->auto_level & AUTO_SORT)
                && lav->dp->pri > next->pri
                && !(lav->dp->bit & uncheked)) {
            swop_groups(lav->dp, next);
        }
        __atomic_fetch_add(&lav->dp->pri, 1, __ATOMIC_RELAXED);
    }
    if (!next) {
        LOG(LOG_S, "unreach ip: %s\n", straddr(val->addr).s);
        cache->dp_mask = 0;
        cache->detect = 0;
        cache->dp = params.dp;
        if (params.host_cache && saved_host_len > 0) {
            host_cache_delete(saved_host, saved_host_len, lav->dp);
            host_cache_maybe_save();
        }
        return -1;
    }
    LOG(LOG_S, "save: ip=%s, id=%d\n", straddr(val->addr).s, next->id);
    
    cache->dp_mask |= lav->dp_mask;
    cache->detect = lav->detect;
    cache->dp = dp;

    if (params.host_cache && saved_host_len > 0) {
        host_cache_put(saved_host, saved_host_len, next, next->id,
                lav->dp_mask, lav->detect, time(0));
        host_cache_maybe_save();
    }
    
    if (!(next->auto_level & AUTO_NORECONN) && can_reconn) {
        return reconnect(pool, val);
    }
    return -1;
}


static int on_torst(struct poolhd *pool, struct eval *val)
{
    if (on_trigger(DETECT_TORST, pool, val, 1) == 0) {
        return 0;
    }
    struct linger l = { .l_onoff = 1 };
    if (setsockopt(val->pair->fd, SOL_SOCKET,
            SO_LINGER, (char *)&l, sizeof(l)) < 0) {
        uniperror("setsockopt SO_LINGER");
    }
    return -1;
}


int on_timeout(struct poolhd *pool, struct eval *val) {
    /* Zero bytes received from server = DPI blackhole: fail fast on first tick.
       Keep multi-tick grace only when partial TLS bytes are already arriving. */
    if (!val->recv_count || ++val->to_count >= params.tls_to_count_lim) {
        return on_torst(pool, val);
    }
    set_timer(pool, val, params.tls_timeout, TV_TIMEOUT);
    return 0;
}


int on_connerr(struct poolhd *pool, struct eval *val)
{
    return on_trigger(DETECT_CONNECT, pool, val, 1);
}


static int on_response(struct poolhd *pool, struct eval *val, 
        const char *resp, ssize_t sn)
{
    struct desync_params *dp = params.dp;
    
    char *req = val->pair->sq_buff->data;
    ssize_t qn = val->pair->sq_buff->size;
    
    val->pair->dp_mask |= val->pair->dp->bit;
    
    for (; dp; dp = dp->next) {
        if (dp->bit & val->pair->dp_mask) {
            continue;
        }
        if ((dp->detect & DETECT_HTTP_LOCAT)
                && is_http_redirect(req, qn, resp, sn)) {
            break;
        }
        else if ((dp->detect & DETECT_TLS_ERR)
                && ((is_tls_chello(req, qn) && !is_tls_shello(resp, sn))
                    || neq_tls_sid(req, qn, resp, sn))) {
            break;
        }
    }
    if (dp) {
        return on_trigger(dp->detect, pool, val, 1);
    }
    return -1;
}


static int try_set_tls_timer(struct poolhd *pool, 
        struct eval *val, const char *buff, ssize_t n)
{
    ssize_t pos = 0;
    /* Disarm TLS handshake watchdog once handshake completes (default 16 KB or
       round >= 2), so mid-stream Application Data pauses (e.g. YouTube DASH
       buffering) cannot trigger false -W timeouts and kill healthy streams. */
    ssize_t byte_lim = params.tls_to_bytes_lim ? params.tls_to_bytes_lim : 16384;
    if (val->recv_count > byte_lim
            || (!params.tls_to_bytes_lim && val->round_count >= 2)) {
        remove_timer(pool, val);
        return -1;
    }
    do {
        if (val->tls_rec_pos < 5) {
            val->tls_rec[val->tls_rec_pos] = buff[pos];
            val->tls_rec_pos++; pos++;
            continue;
        }
        else if (val->tls_rec_pos == 5) {
            val->tls_rec_size = ANTOHS(val->tls_rec, 3) + 5;
            uint8_t t = val->tls_rec[0];
            
            if (t < 0x14 || t > 0x18) {
                LOG(LOG_E, "unknown record type: 0x%x\n", t);
                return -1;
            }
        }
        else if (val->tls_rec_pos == val->tls_rec_size) {
            val->tls_rec_pos = 0;
            val->tls_rec_size = 0;
            continue;
        }
        ssize_t end = val->tls_rec_size - val->tls_rec_pos;
        if (end <= 0)  {
            LOG(LOG_E, "invalid record size: %zd\n", val->tls_rec_size);
            return -1;
        }
        if (pos + end > n) end = n - pos;
        
        val->tls_rec_pos += end; pos += end;
    } while (pos < n);
    
    if (params.tls_timeout) {
        remove_timer(pool, val);
        if (val->tls_rec_pos != val->tls_rec_size) {
            set_timer(pool, val, params.tls_timeout, TV_TIMEOUT);
        }
    }
    return 0;
}


static inline void free_first_req(struct poolhd *pool, struct eval *client)
{
    buff_push(pool, client->sq_buff);
    client->sq_buff = 0;
}


static void save_hostname(struct eval *client, const char *buffer, ssize_t n)
{
    if (client->host) {
        return;
    }
    char *host = 0;
    int len = parse_tls(buffer, n, &host);
    if (!len) {
        if (!(len = parse_http(buffer, n, &host, 0))) {
            return;
        }
    }
    if (!(client->host = malloc(len))) {
        return;
    }
    memcpy(client->host, host, len);
    client->host_len = len;
}


static struct desync_params *find_dp(struct eval *client, 
        const char *buff, ssize_t n, const union sockaddr_u *dst)
{
    if (!buff && client->buff) {
        buff = client->buff->data;
        n = client->buff->lock;
    }
    struct desync_params *dp = client->dp, *init_dp = dp;
    
    for (; ; dp = dp->next) {
        if (!dp) dp = params.dp;
        if ((client->dp_mask & params.dp_full_mask) == params.dp_full_mask) {
            break;
        }
        if (!(dp->bit & client->dp_mask) 
                && (dp == init_dp || !dp->detect || (client->detect & dp->detect))
                && (check_l34(dp, SOCK_STREAM, dst))
                && (!dp->proto || !buff || check_proto_tcp(dp->proto, buff, n))
                && (!dp->hosts || !buff || check_host(dp->hosts, buff, n))) {
            return dp;
        }
        client->dp_mask |= dp->bit;
    }
    return 0;
}


static int recv_and_connect(struct poolhd *pool, struct eval *val, int t)
{
    if (!(val->buff = buff_pop(pool, params.bfsize))) {
        return -1;
    }
    val->buff->lock = tcp_recv_hook(pool, val, val->buff);
    if (val->buff->lock <= 0) {
        return -1;
    }
    return connect_hook(pool, val, &val->addr, &on_connect);
}


int connect_hook(struct poolhd *pool, struct eval *val, 
        const union sockaddr_u *dst, evcb_t next)
{
    if (!val->dp) {
        struct elem_i *e = cache_get(dst);
        if (e) {
            val->dp_mask = e->dp_mask;
            val->detect = e->detect;
            val->dp = e->dp;
            val->dp_from_cache = 1;
        }
    }
    struct desync_params *dp = find_dp(val, 0, 0, dst);
    if (!dp) {
        LOG(LOG_E, "drop connection (addr=%s)\n", straddr(*dst).s);
        return -1;
    }
    val->dp = dp;
    
    bool need_rcvbuf_delay = (dp->rcvbuf > 0);
    if (!need_rcvbuf_delay && !val->buff) {
        for (struct desync_params *it = dp->next; it && !it->detect; it = it->next) {
            if (it->rcvbuf > 0 && check_l34(it, SOCK_STREAM, dst)) {
                need_rcvbuf_delay = true;
                break;
            }
        }
    }
    if ((dp->hosts || dp->proto) && !val->buff && (params.delay_conn || need_rcvbuf_delay)) {
        if (resp_error(val->fd, 0, val->flag) < 0) {
            uniperror("send");
            return -1;
        }
        val->cb = &recv_and_connect;
        val->addr = *dst;
        return 0;
    }
    if (dp->rst) {
        LOG(LOG_S, "drop connection (addr=%s)\n", straddr(*dst).s);
        return -1;
    }
    union sockaddr_u *bind_addr = dp->bind ? &dp->baddr : &params.baddr;
    
    if (dp->out_type) {
        union sockaddr_u out_addr = dp->out_addr;
        
        if (!out_addr.in.sin_port) {
            out_addr.in.sin_port = dst->in.sin_port;
        }
        if (!out_addr.in.sin_family) {
            out_addr.in6.sin6_family = dst->in6.sin6_family;
            memcpy(&out_addr.in.sin_addr, &dst->in.sin_addr, 
                sizeof(out_addr) - offsetof(union sockaddr_u, in.sin_addr));
        }
        int e = create_conn(pool, val, bind_addr, &out_addr, 
            dp->out_type == MODE_SOCKS5 ? &on_socks_conn : next);
        if (!e) {
            val->pair->after_conn_cb = next;
            val->pair->addr = *dst;
        }
        return e;
    }
    return create_conn(pool, val, bind_addr, dst, next);
}


static int setup_conn(struct eval *client, const char *buffer, ssize_t n)
{
    save_hostname(client, buffer, n);

    struct desync_params *dp = 0;
    if (params.host_cache && client->host && client->host_len > 0
            && (!client->dp_from_cache || client->dp == params.dp)
            && !client->detect) {
        const struct host_cache_entry *he =
                host_cache_lookup(client->host, client->host_len, time(0));
        if (he && he->dp) {
            struct desync_params *orig_dp = client->dp;
            uint64_t orig_mask = client->dp_mask;
            int orig_detect = client->detect;

            client->dp = he->dp;
            client->dp_mask = he->dp_mask & ~he->dp->bit;
            client->detect = he->detect;

            dp = find_dp(client, buffer, n, &client->pair->addr);
            if (dp == he->dp) {
                client->dp_from_cache = 1;
                __atomic_fetch_add(&params.stats.host_cache_hits, 1u, __ATOMIC_RELAXED);
                LOG(LOG_S, "host cache hit: %.*s -> group=%d\n",
                        client->host_len, client->host, dp->id);
            } else {
                dp = 0;
                client->dp = orig_dp;
                client->dp_mask = orig_mask;
                client->detect = orig_detect;
            }
        }
    }
    if (params.host_cache) {
        host_cache_maybe_save();
    }
    if (!dp) {
        dp = find_dp(client, buffer, n, &client->pair->addr);
    }
    if (!dp) {
        LOG(LOG_E, "drop connection\n");
        return -1;
    }
    client->mark = is_tls_chello(buffer, n);
    client->dp = dp;
    __atomic_fetch_add(&dp->calls, 1, __ATOMIC_RELAXED);
    
    if (params.timeout 
            && set_timeout(client->pair->fd, params.timeout)) {
        return -1;
    }
    if (pre_desync(client->pair->fd, client->dp)) {
        return -1;
    }
    return 0;
}


static int cancel_setup(struct eval *remote)
{
    if (post_desync(remote->fd, remote->pair->dp)) {
        return -1;
    }
    return 0;
}


#define RACE_STAGGER_MS 280

static int on_race_tunnel(struct poolhd *pool, struct eval *racer, int etype)
{
    struct eval *client = racer->racer;
    if (!client || client->fd < 0 || !client->pair) {
        return -1;
    }
    if (etype == POLLTIMEOUT && racer->tv_type == TV_TIMEOUT) {
        LOG(LOG_S, "race timeout: group=%d, fd=%d\n",
            racer->dp ? racer->dp->id : -1, racer->fd);
        return -1;
    }
    if (racer->buff) {
        bool wait = false;
        ssize_t sn = desync(pool, racer, racer->buff, &racer->buff->lock, &wait);
        if (sn < 0) {
            return -1;
        }
        racer->round_sent += sn;
        ssize_t rem = racer->buff->lock - (ssize_t)racer->buff->offset;
        if (sn < rem || wait) {
            racer->buff->offset += (unsigned int)sn;
            if (mod_etype(pool, racer, wait ? 0 : POLLOUT)) {
                return -1;
            }
            return 0;
        }
        buff_push(pool, racer->buff);
        racer->buff = 0;
        if (mod_etype(pool, racer, POLLIN)) {
            return -1;
        }
        remove_timer(pool, racer);
        set_timer(pool, racer, params.tls_timeout ? params.tls_timeout : 2000, TV_TIMEOUT);
        return 0;
    }
    if ((etype & (POLLERR | POLLHUP | POLLRDHUP)) && !(etype & POLLIN)) {
        return -1;
    }
    if (!(etype & POLLIN)) {
        return 0;
    }
    struct buffer *rb = buff_pop(pool, params.bfsize);
    if (!rb) {
        return -1;
    }
    ssize_t n = recv(racer->fd, rb->data, rb->size, 0);
    if (n < 0 && get_e() == EAGAIN) {
        buff_push(pool, rb);
        return 0;
    }
    if (n <= 0) {
        buff_push(pool, rb);
        return -1;
    }
    const char *req = client->sq_buff ? client->sq_buff->data : 0;
    ssize_t qn = client->sq_buff ? client->sq_buff->lock : 0;
    if (!is_tls_shello(rb->data, (size_t)n)
            || (req && qn > 0 && neq_tls_sid(req, (size_t)qn, rb->data, (size_t)n))) {
        LOG(LOG_S, "race reject non-ServerHello: group=%d, fd=%d, n=%zd\n",
            racer->dp ? racer->dp->id : -1, racer->fd, n);
        buff_push(pool, rb);
        return -1;
    }

    LOG(LOG_S, "race WIN: group=%d beat group=%d (%.*s, fd=%d)\n",
        racer->dp ? racer->dp->id : -1,
        client->dp ? client->dp->id : -1,
        client->host_len, client->host ? client->host : "",
        racer->fd);

    /* Unlink race relationship before mutating primary pair */
    client->racer = 0;
    racer->racer = 0;
    racer->is_racer = 0;
    remove_timer(pool, client);
    remove_timer(pool, racer);

    if (client->buff) {
        buff_push(pool, client->buff);
        client->buff = 0;
    }
    struct eval *old_remote = client->pair;
    if (old_remote) {
        old_remote->pair = 0;
        client->pair = 0;
        del_event(pool, old_remote);
    }

    /* Promote winning racer to active remote socket */
    client->pair = racer;
    racer->pair = client;
    racer->cb = &on_tunnel;
    racer->flag = FLAG_CONN;
    racer->recv_count = n;
    racer->round_count = 1;
    racer->round_sent = 0;
    client->dp = racer->dp;
    client->dp_mask = racer->dp_mask;
    client->detect = racer->detect;
    client->used_fake = racer->used_fake;
    client->round_sent = 0;
    client->part_sent = 0;
    client->last_tx_ms = 0;
    if (racer->dp) {
        __atomic_fetch_add(&racer->dp->calls, 1, __ATOMIC_RELAXED);
    }

    /* Persist winning group for IP and host/parent domain */
    char saved_host[256];
    int saved_host_len = 0;
    if (client->host && client->host_len > 0) {
        saved_host_len = client->host_len < (int)sizeof(saved_host) - 1
            ? client->host_len : (int)sizeof(saved_host) - 1;
        memcpy(saved_host, client->host, (size_t)saved_host_len);
        saved_host[saved_host_len] = '\0';
    }
    char *cache_host = 0;
    if (saved_host_len > 0) {
        cache_host = malloc((size_t)saved_host_len);
        if (cache_host) {
            memcpy(cache_host, saved_host, (size_t)saved_host_len);
        }
    }
    struct elem_i *ce = cache_add(&racer->addr, &cache_host, cache_host ? saved_host_len : 0);
    if (cache_host) {
        free(cache_host);
    }
    if (ce) {
        ce->dp_mask |= racer->dp_mask;
        ce->detect = racer->detect;
        ce->dp = racer->dp;
    }
    if (params.host_cache && saved_host_len > 0 && racer->dp) {
        host_cache_put(saved_host, saved_host_len, racer->dp, racer->dp->id,
                racer->dp_mask, racer->detect, time(0));
        host_cache_maybe_save();
    }

    if (client->sq_buff) {
        free_first_req(pool, client);
    }
    if (racer->dp && check_round(racer->dp->rounds, 1)
            && !check_round(racer->dp->rounds, 2)) {
        cancel_setup(racer);
    }
    if (client->mark && try_set_tls_timer(pool, racer, rb->data, n)) {
        client->mark = 0;
    }
    {
        ssize_t tcp_lim = params.tcp_to_bytes_lim ? params.tcp_to_bytes_lim : 16384;
        if (racer->to_count >= 0 && params.timeout && racer->recv_count > tcp_lim) {
            set_timeout(racer->fd, 0);
            racer->to_count = -1;
        }
    }
    if (!racer->rcvbuf_restored && racer->dp
            && racer->dp->rcvbuf > 0 && racer->dp->rcvbuf_restore > 0
            && racer->recv_count > 2048) {
        int rb_sz = racer->dp->rcvbuf_restore;
        if (setsockopt(racer->fd, SOL_SOCKET,
                SO_RCVBUF, (char *)&rb_sz, sizeof(rb_sz)) == 0) {
            LOG(LOG_S, "restore SO_RCVBUF=%d (fd=%d)\n", rb_sz, racer->fd);
        }
        racer->rcvbuf_restored = 1;
    }

    ssize_t sn = send(client->fd, rb->data, (size_t)n, 0);
    if (sn < 0 && get_e() != EAGAIN) {
        buff_push(pool, rb);
        return -1;
    }
    if (sn < 0) {
        sn = 0;
    }
    racer->round_sent += sn;
    if (sn < n) {
        rb->lock = n;
        rb->offset = (unsigned int)sn;
        racer->buff = rb;
        if (mod_etype(pool, racer, 0) || mod_etype(pool, client, POLLOUT)) {
            return -1;
        }
        return 0;
    }
    buff_push(pool, rb);
    if (mod_etype(pool, racer, POLLIN) || mod_etype(pool, client, POLLIN)) {
        return -1;
    }
    return 0;
}


static int on_race_connect(struct poolhd *pool, struct eval *racer, int et)
{
    struct eval *client = racer->racer;
    if (et == POLLTIMEOUT || !client || client->fd < 0
            || !client->pair || !client->sq_buff || client->sq_buff->lock <= 0) {
        return -1;
    }
    if (et & (POLLERR | POLLHUP)) {
        return -1;
    }
    int error = 0;
    socklen_t len = sizeof(error);
    if (getsockopt(racer->fd, SOL_SOCKET, SO_ERROR, (char *)&error, &len) || error != 0) {
        return -1;
    }
    remove_timer(pool, racer);
    if (params.timeout && set_timeout(racer->fd, params.timeout)) {
        return -1;
    }
    if (pre_desync(racer->fd, racer->dp)) {
        return -1;
    }
    struct buffer *buf = buff_pop(pool, client->sq_buff->size);
    if (!buf) {
        return -1;
    }
    buf->lock = client->sq_buff->lock;
    buf->offset = 0;
    memcpy(buf->data, client->sq_buff->data, (size_t)buf->lock);
    racer->buff = buf;
    racer->round_sent = 0;
    racer->part_sent = 0;
    racer->cb = &on_race_tunnel;
    return on_race_tunnel(pool, racer, POLLOUT);
}


int on_race_start(struct poolhd *pool, struct eval *client)
{
    if (!client || client->is_racer || client->racer || client->race_tried
            || !client->pair || client->pair->recv_count > 0
            || !client->sq_buff || client->sq_buff->lock <= 0
            || !client->dp || !params.auto_reconnect) {
        return 0;
    }
    client->race_tried = 1;

    struct eval *remote = client->pair;
    const char *req = client->sq_buff->data;
    ssize_t qn = client->sq_buff->lock;
    uint64_t tried_mask = client->dp_mask | client->dp->bit;

    struct desync_params *next = 0;
    for (struct desync_params *dp = client->dp->next; dp; dp = dp->next) {
        if (!dp->detect) {
            break;
        }
        if (dp->bit & tried_mask) {
            continue;
        }
        if ((dp->detect & (DETECT_TORST | DETECT_TLS_ERR))
                && !(dp->auto_level & AUTO_NORECONN)
                && !dp->out_type && !dp->rst
                && check_l34(dp, SOCK_STREAM, &remote->addr)
                && (!dp->proto || check_proto_tcp(dp->proto, req, qn))
                && (!dp->hosts || check_host(dp->hosts, req, qn))) {
            next = dp;
            break;
        }
        tried_mask |= dp->bit;
    }
    if (!next) {
        return 0;
    }
    union sockaddr_u *bind_addr = next->bind ? &next->baddr : &params.baddr;
    if (create_racer_conn(pool, client, bind_addr, &remote->addr,
            next, tried_mask, &on_race_connect) == 0 && client->racer) {
        set_timer(pool, client->racer,
            params.tls_timeout ? params.tls_timeout : 2000, TV_TIMEOUT);
    }
    return 0;
}


static int handle_err(struct poolhd *pool, struct eval *val, int e)
{
    LOG(LOG_E, "recv: %s (addr=%s)\n", strerr(get_e()).s, straddr(val->addr).s);
    switch (e) {
        case ECONNRESET:
        case ECONNREFUSED:
        case ETIMEDOUT: 
        case EHOSTUNREACH:
            if (val->flag == FLAG_CONN)
                return on_torst(pool, val);
    }
    return -1;
}


ssize_t tcp_send_hook(struct poolhd *pool, 
        struct eval *remote, struct buffer *buff, ssize_t *n, bool *wait)
{
    ssize_t sn = -1;
    int skip = remote->flag != FLAG_CONN; 
    size_t off = buff->offset;
    
    if (!skip) {
        struct eval *client = remote->pair;
    
        if (client->recv_count == *n 
                && setup_conn(client, buff->data, *n) < 0) {
            return -1;
        }
        int r = client->round_count;
        if (!check_round(client->dp->rounds, r)) {
            skip = 1;
        }
        else {
            LOG(LOG_S, "desync TCP: group=%d, round=%d, fd=%d\n", client->dp->id, r, remote->fd);
            sn = desync(pool, remote, buff, n, wait);
        }
    }
    if (skip) {
        sn = send(remote->fd, buff->data + off, *n - off, 0);
        if (sn < 0 && get_e() == EAGAIN) {
            return 0;
        }
    }
    else if (remote->pair->mark && !remote->recv_count) {
        if (params.tls_timeout) {
            set_timer(pool, remote, params.tls_timeout, TV_TIMEOUT);
        }
        if (params.auto_reconnect && remote->pair->sq_buff
                && !remote->pair->dp_from_cache
                && !remote->pair->racer && !remote->pair->race_tried) {
            set_timer(pool, remote->pair, RACE_STAGGER_MS, TV_RACE);
        }
    }
    if (sn < 0) {
        return handle_err(pool, remote, get_e());
    }
    remote->pair->round_sent += sn;
    return sn;
}


ssize_t tcp_recv_hook(struct poolhd *pool, 
        struct eval *val, struct buffer *buff)
{
    ssize_t n = recv(val->fd, buff->data, buff->size, 0);
    if (n < 1) {
        if (!n) {
            if (val->flag == FLAG_CONN && !val->recv_count
                    && val->pair && val->pair->sq_buff) {
                LOG(LOG_S, "0-byte EOF before reply: group=%d, host=%.*s, addr=%s\n",
                    val->pair->dp ? val->pair->dp->id : -1,
                    val->pair->host_len, val->pair->host ? val->pair->host : "",
                    straddr(val->addr).s);
                return on_torst(pool, val);
            }
            return -1;
        }
        if (get_e() == EAGAIN) {
            return 0;
        }
        return handle_err(pool, val, get_e());
    }
    val->recv_count += n;
    
    if (val->round_sent == 0) {
        val->round_count++;
        if (val->pair) {
            val->pair->round_sent = 0;
            val->pair->part_sent = 0;
        }
    }
    if (val->flag == FLAG_CONN && !val->round_sent) {
        int *nr = val->pair->dp->rounds;
        
        if (check_round(nr, val->round_count)
                && !check_round(nr, val->round_count + 1)
                && cancel_setup(val)) {
            return -1;
        }
    }
    //
    if (val->flag == FLAG_CONN) {
        if (val->pair && val->pair->tv_type == TV_RACE) {
            remove_timer(pool, val->pair);
        }
        if (val->pair->mark 
                && try_set_tls_timer(pool, val, buff->data, n)) {
            val->pair->mark = 0;
        }
        {
            ssize_t tcp_lim = params.tcp_to_bytes_lim ? params.tcp_to_bytes_lim : 16384;
            if (val->to_count >= 0 && params.timeout && val->recv_count > tcp_lim) {
                set_timeout(val->fd, 0);
                val->to_count = -1;
            }
        }
        if (!val->rcvbuf_restored && val->pair && val->pair->dp
                && val->pair->dp->rcvbuf > 0
                && val->pair->dp->rcvbuf_restore > 0
                && val->recv_count > 2048) {
            int rb = val->pair->dp->rcvbuf_restore;
            if (setsockopt(val->fd, SOL_SOCKET,
                    SO_RCVBUF, (char *)&rb, sizeof(rb)) == 0) {
                LOG(LOG_S, "restore SO_RCVBUF=%d (fd=%d)\n", rb, val->fd);
            }
            val->rcvbuf_restored = 1;
        }
        if (LOG_ENABLED && val->pair && val->pair->last_tx_ms) {
            uint64_t now = conev_now_ms();
            uint64_t dt = now >= val->pair->last_tx_ms ? now - val->pair->last_tx_ms : 0;
            val->pair->last_tx_ms = 0;
            if (dt >= 2000 && val->pair->host) {
                LOG(LOG_S, "slow reply: fd=%d, host=%.*s, round=%u, dt=%llums, recv=%zd\n",
                    val->fd, val->pair->host_len, val->pair->host,
                    val->round_count, (unsigned long long)dt, val->recv_count);
            }
        }
        if (LOG_ENABLED && val->pair && val->pair->host) {
            ssize_t prev = val->recv_count - n;
            if ((prev < 16384 && val->recv_count >= 16384)
                    || (prev < 65536 && val->recv_count >= 65536)
                    || (prev < 262144 && val->recv_count >= 262144)
                    || (prev < 1048576 && val->recv_count >= 1048576)) {
                LOG(LOG_S, "flow milestone: fd=%d, host=%.*s, recv=%zd\n",
                    val->fd, val->pair->host_len, val->pair->host, val->recv_count);
            }
        }
        //
        if (val->pair->sq_buff) {
            if (on_response(pool, val, buff->data, n) == 0) {
                return 0;
            }
            free_first_req(pool, val->pair);
        }
        if (val->pair && val->pair->racer) {
            struct eval *r = val->pair->racer;
            val->pair->racer = 0;
            r->racer = 0;
            del_event(pool, r);
        }
    }
    else {
        if (LOG_ENABLED && !val->last_tx_ms
                && !(val->round_count == 2 && n <= 96)) {
            val->last_tx_ms = conev_now_ms();
        }
        if (val->used_fake && val->round_count == 2
                && val->pair && val->pair->flag == FLAG_CONN
                && val->pair->recv_count > 0
                && is_tls_client_alert(buff->data, (size_t)n)) {
            LOG(LOG_S, "client TLS alert after fake: group=%d, host=%.*s\n",
                val->dp ? val->dp->id : -1,
                val->host_len, val->host ? val->host : "");
            val->used_fake = 0;
            on_trigger(DETECT_TLS_ERR, pool, val->pair, false);
        }
        if (params.auto_reconnect
                && (val->sq_buff || val->recv_count == n))
        {
            if (!val->sq_buff) {
                if (!(val->sq_buff = buff_pop(pool, buff->size))) {
                    return -1;
                }
            }
            val->sq_buff->lock += n;
            
            if ((size_t )val->sq_buff->lock >= val->sq_buff->size) {
                free_first_req(pool, val);
            }
            else {
                memcpy(val->sq_buff->data + val->sq_buff->lock - n, buff->data, n);
            }
        }
    }
    return n;
}


ssize_t udp_hook(struct eval *val, 
        char *buffer, ssize_t n, const union sockaddr_u *dst)
{
    struct eval *pair = val->pair->pair;
    int r = pair->round_count;
    
    struct desync_params *dp = pair->dp;
    if (!dp) {
        for (dp = params.dp; ; dp = dp->next) {
            if (!dp) {
                return -1;
            }
            if (!dp->detect 
                    && check_l34(dp, SOCK_DGRAM, dst)
                    && check_proto_udp(dp->proto, buffer, n)) {
                break;
            }
        }
        bool is_passive_fallback = !(dp->proto & (IS_QUIC | IS_DISCORD))
                && !dp->udp_fake_count && !dp->udp_fake_count2
                && !dp->drop_quic && !dp->quic_upgrade
                && !dp->udp_pad_inc && !dp->udp_pad_min && !dp->rst;
        if (!is_passive_fallback) {
            pair->dp = dp;
        }
    }
    if (dp->rst) {
        LOG(LOG_S, "drop UDP: group=%d, fd=%d\n", dp->id, val->fd);
        return n;
    }
    if (dp->drop_quic) {
        if (is_quic_initial(buffer, (size_t)n)) {
            LOG(LOG_S, "reject QUIC initial (VN): group=%d, fd=%d, n=%zd\n", dp->id, val->fd, n);
            return UDP_REJECT_QUIC;
        }
        LOG(LOG_S, "drop QUIC packet: group=%d, fd=%d, n=%zd\n", dp->id, val->fd, n);
        return n;
    }
    if (!check_round(dp->rounds, r)) {
        return send(val->fd, buffer, n, 0);
    }
    LOG(LOG_S, "desync UDP: group=%d, round=%d, fd=%d\n", dp->id, r, val->fd);
    return desync_udp(val->fd, buffer, n, &dst->sa, dp);
}


#ifdef __linux__
static int protect(int conn_fd, const char *path)
{
    struct sockaddr_un sa;
    sa.sun_family = AF_UNIX;
    strcpy(sa.sun_path, path);
    
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        uniperror("socket");  
        return -1;
    }
    struct timeval tv = { .tv_sec = 1 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    
    int err = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (err) {
        uniperror("connect");
        close(fd);
        return -1;
    }
    char buf[CMSG_SPACE(sizeof(fd))] = { 0 };
    struct iovec io = { .iov_base = "1", .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &io };
    
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(conn_fd));

    *((int *)CMSG_DATA(cmsg)) = conn_fd;
    msg.msg_controllen = CMSG_SPACE(sizeof(conn_fd));

    if (sendmsg(fd, &msg, 0) < 0) {
        uniperror("sendmsg");
        close(fd);
        return -1;
    }
    if (recv(fd, buf, 1, 0) < 1) {
        uniperror("recv");
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}
#endif
