#ifndef PACKETS_H
#define PACKETS_H

#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>
#include <sys/types.h>

#define IS_TCP 1
#define IS_UDP 2
#define IS_HTTP 4
#define IS_HTTPS 8
#define IS_IPV4 16
#define IS_QUIC 64
#define IS_DISCORD 128

#define MH_HMIX 1
#define MH_SPACE 2
#define MH_DMIX 4

#define ANTOHS(data, i) \
    ((uint16_t)(((uint16_t)(uint8_t)(data)[i] << 8) | (uint8_t)(data)[(i) + 1]))

#define SHTONA(data, i, x) do { \
    (data)[i] = (char)((uint8_t)((uint16_t)(x) >> 8)); \
    (data)[(i) + 1] = (char)((uint8_t)((uint16_t)(x) & 0xff)); \
} while (0)

extern char tls_data[517];
extern char http_data[43];
extern char udp_data[64];

int change_tls_sni(const char *host, char *buffer, ssize_t bsize, ssize_t nn);

bool is_tls_chello(const char *buffer, size_t bsize);

int parse_tls(const char *buffer, size_t bsize, char **hs);

bool is_http(const char *buffer, size_t bsize);

int parse_http(const char *buffer, size_t bsize, char **hs, uint16_t *port);

int mod_http(char *buffer, size_t bsize, int m);

bool is_http_redirect(const char *req, size_t qn, const char *resp, size_t sn);

bool neq_tls_sid(const char *req, size_t qn, const char *resp, size_t sn);

bool is_tls_shello(const char *buffer, size_t bsize);

bool is_tls_client_alert(const char *buffer, size_t bsize);

int part_tls(char *buffer, size_t bsize, ssize_t n, long pos);

void randomize_tls(char *buffer, ssize_t n);

void find_sld(const char *host, int host_len, int *sld_off, int *sld_len);

void copy_tls_sid(char *dst, ssize_t dst_len, const char *src, ssize_t src_len);

bool is_quic_initial(const char *buffer, size_t bsize);

bool is_discord_stun(const char *buffer, size_t bsize);

ssize_t build_quic_v2_upgrade(const char *in, ssize_t in_len, char *out, size_t out_cap);

ssize_t build_quic_version_neg(const char *in, ssize_t in_len, char *out, size_t out_cap);

void build_hostfake_payload(const char *fake_sni, char *out, size_t out_len);

int pad_tls_chello(char *buffer, size_t bfsize, ssize_t *n, int target_size);

void randomize_quic_initial(char *buffer, ssize_t n);


#endif
