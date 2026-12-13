#ifndef PARAMS_H
#define PARAMS_H

#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <assert.h>
#include <time.h>

#define CIADPI_VERSION "17.3-max"

#ifdef _WIN32
    #include <ws2tcpip.h>
#else
    #include <arpa/inet.h>
    #include <netinet/in.h>
    #include <unistd.h>
    #include <sys/socket.h>
#endif

#include "mpool.h"

#if defined(__linux__) || defined(_WIN32)
#define FAKE_SUPPORT 1
#define TIMEOUT_SUPPORT 1
#endif

#define OFFSET_END 1
#define OFFSET_MID 2
#define OFFSET_RAND 4
#define OFFSET_SNI 8
#define OFFSET_HOST 16
#define OFFSET_START 32
#define OFFSET_SLD 64
#define OFFSET_MIDSLD 128

#define DETECT_HTTP_LOCAT 1
#define DETECT_TLS_ERR 2
#define DETECT_TORST 8
#define DETECT_CONNECT 16

#define AUTO_ONRECONN 1
#define AUTO_NORECONN 2
#define AUTO_SORT 4

#define MODE_SOCKS5 1
#define MODE_SOCKS4 2
#define MODE_HTTP 4
#define MODE_TRANSPARENT 8
#define MODE_SHADOWSOCKS 16
#define MODE_RAWTLS 32
#define MODE_TCP 64
#define MODE_SOCKS (MODE_SOCKS4 | MODE_SOCKS5)

#define OUT_SUPPORT (MODE_SOCKS5 | MODE_TCP)

#define FM_RAND 1
#define FM_ORIG 2
#define FM_DUPSID 4
#define FM_HOSTFAKE 8

enum demode {
    DESYNC_NONE,
    DESYNC_SPLIT,
    DESYNC_DISORDER,
    DESYNC_OOB,
    DESYNC_DISOOB,
    DESYNC_FAKE
};

#ifdef STR_MODE
static const char *demode_str[] = {
    "DESYNC_NONE",
    "DESYNC_SPLIT",
    "DESYNC_DISORDER",
    "DESYNC_OOB",
    "DESYNC_DISOOB",
    "DESYNC_FAKE"
};
#endif

union sockaddr_u {
    struct sockaddr sa;
    struct sockaddr_in in;
    struct sockaddr_in6 in6;
};

struct part {
    int m;
    int flag;
    long pos;
    int r, s;
};

struct packet {
     ssize_t size;
     char  *data;
     ssize_t off;
};

struct desync_params {
    int ttl;
    int disorder_ttl;
    int udp_ttl;
    int auto_ttl_delta;
    int auto_ttl_min;
    int auto_ttl_max;
    int rcvbuf;
    int rcvbuf_restore;
    bool md5sig;
    struct packet fake_data;
    struct packet fake_data2;
    int udp_fake_count;
    int udp_fake_count2;
    bool drop_quic;
    bool quic_upgrade;
    bool quic_rand;
    int udp_pad_inc;
    int udp_pad_min;
    int udp_pad_max;
    struct part fake_offset;
    int fake_sni_count;
    const char **fake_sni_list;
    int fake_mod;
    int fake_tls_size;
    int tls_pad;
    bool drop_sack;
    char oob_char[2];
    
    int parts_n;
    struct part *parts;
    
    int mod_http;
    int tlsrec_n;
    struct part *tlsrec;
    uint8_t tlsminor;
    bool tlsminor_set;
    
    int proto;
    short detect;
    short auto_level;
    struct mphdr *hosts;
    struct mphdr *ipset;
    uint16_t pf[2];
    int rounds[2];
    
    bool rst;
    
    uint16_t out_type;
    union sockaddr_u out_addr;
    bool bind;
    union sockaddr_u baddr;
    
    int _optind;
    int id;
    uint64_t bit;
    int fail_count;
    int pri;
    int calls;
    const char *str;
    long cache_ttl;
    const char *cache_file;
    
    struct desync_params *prev;
    struct desync_params *next;
};

struct ciadpi_stats {
    uint64_t total_tcp;
    uint64_t total_udp;
    uint64_t host_cache_hits;
    uint64_t auto_ttl_hits;
};

struct host_cache_entry {
    char host[256];
    int host_len;
    int dp_id;
    struct desync_params *dp;
    uint64_t dp_mask;
    int detect;
    time_t time;
    uint8_t used;
};

struct params {
    int dp_n;
    struct desync_params *dp;
    uint64_t dp_full_mask;
    int await_int;
    bool wait_send;
    int def_ttl;
    bool custom_ttl;
    
    bool tfo;
    unsigned int timeout, tls_timeout;
    int tls_to_count_lim;
    int tls_to_bytes_lim;
    int tcp_to_bytes_lim;
    char cache_pre;
    int mode;
    bool ipv6;
    bool resolve;
    bool udp;
    bool delay_conn;
    bool auto_reconnect;
    int max_open;
    int debug;
    size_t bfsize;
    union sockaddr_u baddr;
    union sockaddr_u laddr;
    struct mphdr *mempool;

    bool host_cache;
    const char *host_cache_file;
    bool udp_redir_enable;
    union sockaddr_u udp_redir_from;
    union sockaddr_u udp_redir_to;
    struct ciadpi_stats stats;
    volatile int ready;
    
    char **need_free;
    int need_free_n;
    
    const char *protect_path;
    bool daemonize;
    const char *pid_file;
    int pid_fd;
};

extern struct params params;

extern struct packet fake_tls;
extern struct packet fake_http;
extern struct packet fake_udp;

int host_cache_put(const char *host, int host_len,
        struct desync_params *dp, int dp_id,
        uint64_t dp_mask, int detect, time_t now);

const struct host_cache_entry *host_cache_lookup(
        const char *host, int host_len, time_t now);

void host_cache_delete(const char *host, int host_len,
        const struct desync_params *match_dp);

int host_cache_save(const char *path);

int host_cache_load(const char *path, struct desync_params *dp_list);

size_t host_cache_count(void);

void host_cache_clear(void);

void params_lock(void);

void params_unlock(void);

#define ASSERT(exp) \
    char t[(exp) ? 1 : -1];
#endif
