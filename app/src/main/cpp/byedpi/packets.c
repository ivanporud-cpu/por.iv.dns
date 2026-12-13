#include "packets.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>

#ifdef _WIN32
    #include <winsock2.h>
#else
    #include <arpa/inet.h>
#endif


char tls_data[517] = {
    "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x03\x5f"
    "\x6f\x2c\xed\x13\x22\xf8\xdc\xb2\xf2\x60\x48\x2d\x72"
    "\x66\x6f\x57\xdd\x13\x9d\x1b\x37\xdc\xfa\x36\x2e\xba"
    "\xf9\x92\x99\x3a\x20\xf9\xdf\x0c\x2e\x8a\x55\x89\x82"
    "\x31\x63\x1a\xef\xa8\xbe\x08\x58\xa7\xa3\x5a\x18\xd3"
    "\x96\x5f\x04\x5c\xb4\x62\xaf\x89\xd7\x0f\x8b\x00\x3e"
    "\x13\x02\x13\x03\x13\x01\xc0\x2c\xc0\x30\x00\x9f\xcc"
    "\xa9\xcc\xa8\xcc\xaa\xc0\x2b\xc0\x2f\x00\x9e\xc0\x24"
    "\xc0\x28\x00\x6b\xc0\x23\xc0\x27\x00\x67\xc0\x0a\xc0"
    "\x14\x00\x39\xc0\x09\xc0\x13\x00\x33\x00\x9d\x00\x9c"
    "\x00\x3d\x00\x3c\x00\x35\x00\x2f\x00\xff\x01\x00\x01"
    "\x75\x00\x00\x00\x16\x00\x14\x00\x00\x11\x77\x77\x77"
    "\x2e\x77\x69\x6b\x69\x70\x65\x64\x69\x61\x2e\x6f\x72"
    "\x67\x00\x0b\x00\x04\x03\x00\x01\x02\x00\x0a\x00\x16"
    "\x00\x14\x00\x1d\x00\x17\x00\x1e\x00\x19\x00\x18\x01"
    "\x00\x01\x01\x01\x02\x01\x03\x01\x04\x00\x10\x00\x0e"
    "\x00\x0c\x02\x68\x32\x08\x68\x74\x74\x70\x2f\x31\x2e"
    "\x31\x00\x16\x00\x00\x00\x17\x00\x00\x00\x31\x00\x00"
    "\x00\x0d\x00\x2a\x00\x28\x04\x03\x05\x03\x06\x03\x08"
    "\x07\x08\x08\x08\x09\x08\x0a\x08\x0b\x08\x04\x08\x05"
    "\x08\x06\x04\x01\x05\x01\x06\x01\x03\x03\x03\x01\x03"
    "\x02\x04\x02\x05\x02\x06\x02\x00\x2b\x00\x09\x08\x03"
    "\x04\x03\x03\x03\x02\x03\x01\x00\x2d\x00\x02\x01\x01"
    "\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20\x11\x8c\xb8"
    "\x8c\xe8\x8a\x08\x90\x1e\xee\x19\xd9\xdd\xe8\xd4\x06"
    "\xb1\xd1\xe2\xab\xe0\x16\x63\xd6\xdc\xda\x84\xa4\xb8"
    "\x4b\xfb\x0e\x00\x15\x00\xac\x00\x00\x00\x00\x00\x00"
};

char http_data[43] __attribute__((nonstring)) = {
    "GET / HTTP/1.1\r\n"
    "Host: www.wikipedia.org\r\n\r\n"
};

char udp_data[64] = { 0 };


static char *strncasestr(const char *a, size_t as, const char *b, size_t bs)
{
    for (const char *p = a; ; p++) {
        p = memchr(p, *b, as - (p - a));
        if (!p) {
            return 0;
        }
        if ((p + bs) > (a + as)) {
            return 0;
        }
        if (!strncasecmp(p, b, bs)) {
            return (char *)p;
        }
    }
    return 0;
}


static void gen_rand_array(char *out, size_t len);


static size_t find_tls_ext_offset(uint16_t type,
        const char *data, size_t size, size_t skip)
{
    if (size <= (skip + 2)) {
        return 0;
    }
    uint16_t ext_len = ANTOHS(data, skip);
    skip += 2;

    if (ext_len < (size - skip)) {
        size = ext_len + skip;
    }
    while ((skip + 4) <= size) {
        uint16_t epyt = ANTOHS(data, skip);
        uint16_t len = ANTOHS(data, skip + 2);
        if (skip + 4 + (size_t)len > size) {
            return 0;
        }
        if (type == epyt) {
            return skip;
        }
        skip += (len + 4);
    }
    return 0;
}


static size_t find_ext_block(const char *data, size_t size)
{
    if (size < 44) {
        return 0;
    }
    uint8_t sid_len = (uint8_t)data[43];
    if (size < (44lu + sid_len + 2)) {
        return 0;
    }
    uint16_t cip_len = ANTOHS(data, 44 + sid_len);

    size_t comp_off = 44lu + sid_len + 2 + cip_len;
    if (comp_off >= size) {
        return 0;
    }
    uint8_t comp_len = (uint8_t)data[comp_off];
    size_t skip = comp_off + 1 + comp_len;
    return skip + 2 > size ? 0 : skip;
}


static void update_ext_len(char *buffer, size_t skip, int delta)
{
    uint16_t ext_len = ANTOHS(buffer, skip);
    SHTONA(buffer, skip, (uint16_t)((int)ext_len + delta));
}


static int merge_tls_records(char *buffer, ssize_t *cur_len)
{
    ssize_t n = *cur_len;
    if (n < 9) {
        return 0;
    }
    uint32_t full_sz = 0;
    uint16_t r_sz = ANTOHS(buffer, 3);
    if (5 + (ssize_t)r_sz > n) {
        return 0;
    }
    int i = 0;

    while (1) {
        full_sz += r_sz;
        if (5 + (ssize_t)full_sz > n - 5
                || buffer[5 + full_sz] != buffer[0]) {
            break;
        }
        r_sz = ANTOHS(buffer, 5 + full_sz + 3);

        if (full_sz + (uint32_t)r_sz > 0xffffu
                || 10 + (ssize_t)full_sz + (ssize_t)r_sz > n) {
            break;
        }
        memmove(buffer + 5 + full_sz,
            buffer + 10 + full_sz, (size_t)(n - (10 + (ssize_t)full_sz)));
        n -= 5;
        i++;
    }
    if (i > 0) {
        SHTONA(buffer, 3, full_sz);
        if (full_sz >= 4) {
            buffer[6] = 0;
            SHTONA(buffer, 7, full_sz - 4);
        }
        *cur_len = n;
    }
    return i * 5;
}


static void copy_name(char *out, const char *name, size_t out_len)
{
    for (size_t i = 0; i < out_len; i++) {
        switch (name[i]) {
        case '*':;
            int r = rand() % (10 + 'z' - 'a' + 1);
            out[i] = (r < 10 ? '0' : ('a' - 10)) + r;
            break;
        case '?':
            out[i] = 'a' + (rand() % ('z' - 'a' + 1));
            break;
        case '#':
            out[i] = '0' + (rand() % 10);
            break;
        default:
            out[i] = name[i];
        }
    }
}


static int remove_ks_group(char *buffer,
        ssize_t *cur_len, size_t skip, uint16_t group)
{
    ssize_t n = *cur_len;
    ssize_t ks_offs = (ssize_t)find_tls_ext_offset(0x0033, buffer, (size_t)n, skip);
    if (!ks_offs || ks_offs + 6 > n) {
        return 0;
    }
    uint16_t ks_sz = ANTOHS(buffer, ks_offs + 2);
    ssize_t ks_end = ks_offs + 4 + (ssize_t)ks_sz;
    if (ks_sz < 2 || ks_end > n) {
        return 0;
    }
    uint16_t list_sz = ANTOHS(buffer, ks_offs + 4);
    if ((ssize_t)list_sz + 2 > (ssize_t)ks_sz) {
        return 0;
    }
    ssize_t list_end = ks_offs + 6 + (ssize_t)list_sz;
    ssize_t g_offs = ks_offs + 6;
    while (g_offs + 4 <= list_end) {
        uint16_t g_sz = ANTOHS(buffer, g_offs + 2);
        ssize_t g_end = g_offs + 4 + (ssize_t)g_sz;
        if (g_end > list_end) {
            return 0;
        }
        uint16_t g_tp = ANTOHS(buffer, g_offs);
        if (g_tp == group) {
            int rem = 4 + (int)g_sz;
            if ((int)ANTOHS(buffer, skip) < rem) {
                return 0;
            }
            if (n > g_end) {
                memmove(buffer + g_offs, buffer + g_end, (size_t)(n - g_end));
            }
            SHTONA(buffer, ks_offs + 2, (int)ks_sz - rem);
            SHTONA(buffer, ks_offs + 4, (int)list_sz - rem);
            update_ext_len(buffer, skip, -rem);
            *cur_len = n - rem;
            return rem;
        }
        g_offs = g_end;
    }
    return 0;
}


static int remove_tls_ext(char *buffer,
        ssize_t *cur_len, size_t skip, uint16_t type)
{
    ssize_t n = *cur_len;
    ssize_t ext_offs = (ssize_t)find_tls_ext_offset(type, buffer, (size_t)n, skip);
    if (!ext_offs) {
        return 0;
    }
    uint16_t ext_sz = ANTOHS(buffer, ext_offs + 2);
    ssize_t ext_end = ext_offs + 4 + (ssize_t)ext_sz;
    if (ext_end > n) {
        return 0;
    }
    int rem = 4 + (int)ext_sz;
    if ((int)ANTOHS(buffer, skip) < rem) {
        return 0;
    }
    if (n > ext_end) {
        memmove(buffer + ext_offs, buffer + ext_end, (size_t)(n - ext_end));
    }
    update_ext_len(buffer, skip, -rem);
    *cur_len = n - rem;
    return rem;
}


static int resize_ech_ext(char *buffer,
        ssize_t *cur_len, ssize_t cap, size_t skip, int inc)
{
    if (!inc) {
        return 0;
    }
    ssize_t n = *cur_len;
    ssize_t ech_offs = (ssize_t)find_tls_ext_offset(0xfe0d, buffer, (size_t)n, skip);
    if (!ech_offs) {
        return 0;
    }
    uint16_t ech_sz = ANTOHS(buffer, ech_offs + 2);
    ssize_t ech_end = ech_offs + 4 + (ssize_t)ech_sz;

    if (ech_sz < 12 || ech_end > n) {
        return 0;
    }
    /* Only resize ECH ClientHelloOuter (type == 0x00) */
    if ((uint8_t)buffer[ech_offs + 4] != 0x00) {
        return 0;
    }
    uint16_t enc_sz = ANTOHS(buffer, ech_offs + 4 + 6);
    if ((uint32_t)enc_sz + 10u > (uint32_t)ech_sz) {
        return 0;
    }
    ssize_t pay_offs = ech_offs + 4 + 8 + (ssize_t)enc_sz;
    if (pay_offs + 2 > ech_end) {
        return 0;
    }
    uint16_t pay_sz = ANTOHS(buffer, pay_offs);
    if ((uint32_t)10u + (uint32_t)enc_sz + (uint32_t)pay_sz != (uint32_t)ech_sz) {
        return 0;
    }
    uint16_t ext_len = ANTOHS(buffer, skip);

    if (inc < 0) {
        int min_inc = -(int)pay_sz;
        if (-(int)ext_len > min_inc) {
            min_inc = -(int)ext_len;
        }
        if (inc < min_inc) {
            inc = min_inc;
        }
        if (!inc) {
            return 0;
        }
    } else {
        int max_inc = 0xffff - (int)ech_sz;
        if (0xffff - (int)pay_sz < max_inc) {
            max_inc = 0xffff - (int)pay_sz;
        }
        if (0xffff - (int)ext_len < max_inc) {
            max_inc = 0xffff - (int)ext_len;
        }
        if (cap - n < max_inc) {
            max_inc = (int)(cap - n);
        }
        if (max_inc <= 0) {
            return 0;
        }
        if (inc > max_inc) {
            /* Do not leave an unpaddable 1..3 byte remainder */
            if (inc - max_inc < 4) {
                int need = 4 - (inc - max_inc);
                if (max_inc <= need) {
                    return 0;
                }
                max_inc -= need;
            }
            inc = max_inc;
        }
    }

    ssize_t tail = n - ech_end;
    if (tail > 0) {
        memmove(buffer + ech_end + inc, buffer + ech_end, (size_t)tail);
    }
    if (inc > 0) {
        gen_rand_array(buffer + ech_end, (size_t)inc);
    }
    SHTONA(buffer, ech_offs + 2, (int)ech_sz + inc);
    SHTONA(buffer, pay_offs, (int)pay_sz + inc);
    update_ext_len(buffer, skip, inc);
    *cur_len = n + inc;
    return inc;
}


static bool resize_sni(char *buffer, ssize_t *cur_len, ssize_t cap,
        size_t skip, ssize_t sni_offs, uint16_t sni_sz, uint16_t new_sz)
{
    ssize_t n = *cur_len;
    if (sni_sz < 5 || (uint32_t)new_sz + 5u > 0xffffu) {
        return false;
    }
    ssize_t sni_end = sni_offs + 4 + (ssize_t)sni_sz;
    if (sni_end > n) {
        return false;
    }
    int diff = (int)new_sz - ((int)sni_sz - 5);
    if (n + diff > cap || n + diff < 0) {
        return false;
    }
    int new_ext_len = (int)ANTOHS(buffer, skip) + diff;
    if (new_ext_len < 0 || new_ext_len > 0xffff) {
        return false;
    }

    SHTONA(buffer, sni_offs + 2, new_sz + 5);
    SHTONA(buffer, sni_offs + 4, new_sz + 3);
    SHTONA(buffer, sni_offs + 7, new_sz);

    ssize_t tail = n - sni_end;
    if (diff != 0 && tail > 0) {
        memmove(buffer + sni_end + diff, buffer + sni_end, (size_t)tail);
    }
    update_ext_len(buffer, skip, diff);
    *cur_len = n + diff;
    return true;
}


int change_tls_sni(const char *host, char *buffer, ssize_t n, ssize_t nn)
{
    if (!host || !buffer || n < 46 || nn < 46 || nn > 0xffff) {
        return -1;
    }
    if (!is_tls_chello(buffer, (size_t)n)) {
        return -1;
    }
    size_t host_len = strlen(host);
    if (host_len == 0 || host_len > 0xfff0u) {
        return -1;
    }
    ssize_t cap = nn > n ? nn : n;
    ssize_t cur_len = n;

    merge_tls_records(buffer, &cur_len);

    uint16_t orig_r_sz = ANTOHS(buffer, 3);
    if (5 + (ssize_t)orig_r_sz > cur_len) {
        return -1;
    }
    int avail = (int)(nn - cur_len);
    int target_r_sz = (int)orig_r_sz + avail;
    if (target_r_sz < 4 || target_r_sz > 0xffff) {
        return -1;
    }

    size_t skip = find_ext_block(buffer, (size_t)cur_len);
    if (!skip || skip + 2 > (size_t)(5 + orig_r_sz)) {
        return -1;
    }
    uint16_t orig_ext_len = ANTOHS(buffer, skip);
    if (skip + 2 + (size_t)orig_ext_len > (size_t)(5 + orig_r_sz)) {
        return -1;
    }
    if (skip + 2 > (size_t)(5 + target_r_sz)) {
        return -1;
    }

    ssize_t sni_offs = (ssize_t)find_tls_ext_offset(0x00, buffer, (size_t)cur_len, skip);
    if (!sni_offs) {
        return -1;
    }
    uint16_t new_sz = (uint16_t)host_len;
    uint16_t sni_sz = ANTOHS(buffer, sni_offs + 2);
    if (sni_sz < 5 || sni_offs + 4 + (ssize_t)sni_sz > cur_len) {
        return -1;
    }
    int diff = (int)new_sz - ((int)sni_sz - 5);
    avail -= diff;

    if (diff < 0) {
        if (!resize_sni(buffer, &cur_len, cap, skip, sni_offs, sni_sz, new_sz)) {
            return -1;
        }
        sni_sz = (uint16_t)(new_sz + 5);
        diff = 0;
    }
    if (avail) {
        avail -= resize_ech_ext(buffer, &cur_len, cap, skip, avail);
    }
    if (avail < -50) {
        avail += remove_ks_group(buffer, &cur_len, skip, 0x11ec);
    }
    static const uint16_t exts[] = {
        0x0015, // padding
        0x0031, // post_handshake_auth
        0x0010, // ALPN
        0x001c, // record_size_limit
        0x0023, // session_ticket
        0x0005, // status_request
        0x0022, // delegated_credentials
        0x0012, // signed_certificate_timestamp
        0x001b, // compress_certificate
        0
    };
    for (const uint16_t *e = exts; avail && avail < 4; e++) {
        if (!*e) {
            return -1;
        }
        avail += remove_tls_ext(buffer, &cur_len, skip, *e);
    }
    if (avail < 0 || (avail > 0 && avail < 4)) {
        return -1;
    }
    if (!(sni_offs = (ssize_t)find_tls_ext_offset(0x00, buffer, (size_t)cur_len, skip))) {
        return -1;
    }
    if (diff) {
        if (!resize_sni(buffer, &cur_len, cap, skip, sni_offs, sni_sz, new_sz)) {
            return -1;
        }
        diff = 0;
    }
    if (sni_offs + 9 + (ssize_t)new_sz > cur_len) {
        return -1;
    }
    copy_name(buffer + sni_offs + 9, host, new_sz);

    if (avail > 0) {
        avail -= resize_ech_ext(buffer, &cur_len, cap, skip, avail);
    }
    if (avail >= 4) {
        uint16_t cur_ext_len = ANTOHS(buffer, skip);
        size_t ext_end = skip + 2 + (size_t)cur_ext_len;
        if (ext_end > (size_t)cur_len || cur_len + avail > cap
                || (int)cur_ext_len + avail > 0xffff) {
            return -1;
        }
        ssize_t pad_offs = (ssize_t)find_tls_ext_offset(0x0015, buffer, (size_t)cur_len, skip);
        if (pad_offs) {
            uint16_t old_plen = ANTOHS(buffer, pad_offs + 2);
            ssize_t pad_end = pad_offs + 4 + (ssize_t)old_plen;
            if (pad_end <= cur_len && (uint32_t)old_plen + (uint32_t)avail <= 0xffffu) {
                ssize_t tail = cur_len - pad_end;
                if (tail > 0) {
                    memmove(buffer + pad_end + avail, buffer + pad_end, (size_t)tail);
                }
                memset(buffer + pad_end, 0, (size_t)avail);
                SHTONA(buffer, pad_offs + 2, (int)old_plen + avail);
                update_ext_len(buffer, skip, avail);
                cur_len += avail;
                avail = 0;
            }
        }
        if (avail >= 4) {
            ssize_t tail = cur_len - (ssize_t)ext_end;
            if (tail > 0) {
                memmove(buffer + ext_end + avail, buffer + ext_end, (size_t)tail);
            }
            SHTONA(buffer, ext_end, 0x0015);
            SHTONA(buffer, ext_end + 2, avail - 4);
            if (avail > 4) {
                memset(buffer + ext_end + 4, 0, (size_t)(avail - 4));
            }
            update_ext_len(buffer, skip, avail);
            cur_len += avail;
            avail = 0;
        }
    }
    if (avail != 0 || cur_len != nn) {
        return -1;
    }
    SHTONA(buffer, 3, target_r_sz);
    buffer[6] = 0;
    SHTONA(buffer, 7, target_r_sz - 4);
    return 0;
}


bool is_tls_chello(const char *buffer, size_t bsize)
{
    return (bsize > 5 &&
        ANTOHS(buffer, 0) == 0x1603 &&
        buffer[5] == 0x01);
}


int parse_tls(const char *buffer, size_t bsize, char **hs)
{
    if (!is_tls_chello(buffer, bsize)) {
        return 0;
    }
    size_t skip = find_ext_block(buffer, bsize);
    if (!skip) {
        return 0;
    }
    size_t sni_offs = find_tls_ext_offset(0x00, buffer, bsize, skip);
    
    if (!sni_offs || (sni_offs + 12) >= bsize) {
        return 0;
    }
    uint16_t len = ANTOHS(buffer, sni_offs + 7);
    
    if ((sni_offs + 9 + len) > bsize) {
        return 0;
    }
    *hs = (char *)&buffer[sni_offs + 9];
    return len;
}


bool is_http(const char *buffer, size_t bsize)
{
    if (bsize < 16 || *buffer > 'T' || *buffer < 'C') {
        return 0;
    }
    const char *methods[] = {
        "HEAD", "GET", "POST", "PUT", "DELETE",
        "OPTIONS", "CONNECT", "TRACE", "PATCH", 0
    };
    for (const char **m = methods; *m; m++) {
        if (strncmp(buffer, *m, strlen(*m)) == 0) {
            return 1;
        }
    }
    return 0;
}

    
int parse_http(const char *buffer, size_t bsize, char **hs, uint16_t *port)
{
    const char *host = buffer, *l_end;
    const char *buff_end = buffer + bsize;
    
    if (!is_http(buffer, bsize)) {
        return 0;
    }
    if (!(host = strncasestr(buffer, bsize, "\nHost:", 6))) {
        return 0;
    }
    host += 6;
    for (; host < buff_end && *host == ' '; host++);
    
    if (!(l_end = memchr(host, '\n', buff_end - host))) {
        return 0;
    }
    for (; isspace((unsigned char) *(l_end - 1)); l_end--);
    
    const char *h_end = l_end - 1;
    while (isdigit((unsigned char) *--h_end));
    
    if (*h_end != ':') {
        if (port) *port = 80;
        h_end = l_end;
    }
    else if (port) {
        char *end;
        long i = strtol(h_end + 1, &end, 10);
        if (i <= 0 || end != l_end || i > 0xffff)
            return 0;
        *port = i;
    }
    if (*host == '[') {
        if (*--h_end != ']')
            return 0;
        host++; 
    }
    *hs = (char *)host;
    return h_end - host;
}


static int get_http_code(const char *b, size_t n)
{
    if (n < 13 || strncmp(b, "HTTP/1.", 7)) {
        return 0;
    }
    if (!memchr(b + 12, '\n', n - 12)) {
        return 0;
    }
    char *e;
    long num = strtol(b + 9, &e, 10);
    if (num < 100 || num > 511 || !isspace((unsigned char) *e)) {
        return 0;
    }
    return (int )num;
}


bool is_http_redirect(
        const char *req, size_t qn, const char *resp, size_t sn)
{
    char *host = 0, *location;
    int len = parse_http(req, qn, &host, 0);
    
    if (len <= 0 || sn < 29) {
        return 0;
    }
    int code = get_http_code(resp, sn);
    if (code > 308 || code < 300) {
        return 0;
    }
    if (!(location = strncasestr(resp, sn, "\nLocation:", 10))
            || ((location += 11) + 8) >= (resp + sn)) {
        return 0;
    }
    char *l_end = memchr(location, '\n', sn - (location - resp));
    if (!l_end) {
        return 0;
    }
    for (; isspace((unsigned char) *(l_end - 1)); l_end--);
    
    if ((l_end - location) > 7) {
        if (!strncmp(location, "http://", 7)) {
            location += 7;
        }
        else if (!strncmp(location, "https://", 8)) {
            location += 8;
        }
    }
    char *le = memchr(location, '/', l_end - location);
    if (!le) le = l_end;
    char *he = host + len, *h = he;
    
    while (h != host && *(--h - 1) != '.');
    while (h != host && *(--h - 1) != '.');
    
    return ((le - location) < (he - h)) 
        || memcmp(le - (he - h), h, he - h) != 0;
}


bool neq_tls_sid(const char *req, size_t qn, const char *resp, size_t sn)
{
    if (qn < 75 || sn < 75) {
        return 0;
    }
    if (!is_tls_chello(req, qn)
            || ANTOHS(resp, 0) != 0x1603) {
        return 0;
    }
    uint8_t sid_len = req[43];
    size_t skip = 44 + sid_len + 3;
    
    if (!find_tls_ext_offset(0x2b, resp, sn, skip)) {
        return 0;
    }
    if (req[43] != resp[43]) {
        return 1;
    }
    return memcmp(req + 44, resp + 44, sid_len);
}


bool is_tls_shello(const char *buffer, size_t bsize)
{
    return (bsize > 5 &&
        ANTOHS(buffer, 0) == 0x1603 &&
        buffer[5] == 0x02);
}

/*
bool is_dns_req(char *buffer, size_t n)
{
    if (n < 12) {
        return 0;
    }
    return !memcmp(buffer + 2, "\1\0\0\1\0\0\0\0\0\0", 10);
}


bool is_quic_initial(char *buffer, size_t bsize)
{
    return (bsize > 64 && (buffer[0] & 0xc0) == 0xc0);
}
*/

int mod_http(char *buffer, size_t bsize, int m)
{
    char *host = 0, *par;
    int hlen = parse_http(buffer, bsize, &host, 0);
    if (!hlen)
        return -1;
    for (par = host - 1; *par != ':'; par--) {}
    par -= 4;
    if (m & MH_HMIX) {
        par[0] = tolower((unsigned char) par[0]);
        par[1] = toupper((unsigned char) par[1]);
        par[3] = toupper((unsigned char) par[3]);
    }
    if (m & MH_DMIX) {
        for (int i = 0; i < hlen; i += 2) {
            host[i] = toupper((unsigned char)host[i]);
        }
    }
    if (m & MH_SPACE) {
        for (; !isspace((unsigned char) *(host + hlen)); hlen++) {}
        int sc = host - (par + 5);
        memmove(par + 5, host, hlen);
        memset(par + 5 + hlen, '\t', sc);
    }
    return 0;
}


int part_tls(char *buffer, size_t bsize, ssize_t n, long pos)
{
    if ((n < 3) || (bsize - n < 5) || 
            (pos < 0) || (pos + 5 > n)) {
        return 0;
    }
    uint16_t r_sz = ANTOHS(buffer, 3);
    if (r_sz < pos) {
        return n;
    }
    memmove(buffer + 5 + pos + 5, buffer + 5 + pos, n - (5 + pos));
    memcpy(buffer + 5 + pos, buffer, 3);
    
    SHTONA(buffer, 3, pos);
    SHTONA(buffer, 5 + pos + 3, r_sz - pos);
    return 5;
}


static void gen_rand_array(char *out, size_t len)
{
    for (; len; len--, out++) {
        uint8_t c = rand() % 256;
        *((uint8_t *)out) = c;
    }
}


void randomize_tls(char *buffer, ssize_t n)
{
    if (!buffer || n < 44) {
        return;
    }
    uint8_t sid_len = (uint8_t)buffer[43];
    if (n < (44l + sid_len + 2)) {
        return;
    }
    gen_rand_array(buffer + 11, 32);
    gen_rand_array(buffer + 44, sid_len);

    size_t skip = find_ext_block(buffer, (size_t)n);
    if (!skip) {
        return;
    }
    ssize_t ks_offs = (ssize_t)find_tls_ext_offset(0x0033, buffer, (size_t)n, skip);
    if (!ks_offs || ks_offs + 6 > n) {
        return;
    }
    uint16_t ks_sz = ANTOHS(buffer, ks_offs + 2);
    ssize_t ks_end = ks_offs + 4 + (ssize_t)ks_sz;
    if (ks_sz < 2 || ks_end > n) {
        return;
    }
    uint16_t list_sz = ANTOHS(buffer, ks_offs + 4);
    if ((ssize_t)list_sz + 2 > (ssize_t)ks_sz) {
        return;
    }
    ssize_t list_end = ks_offs + 6 + (ssize_t)list_sz;
    ssize_t g_offs = ks_offs + 6;
    while (g_offs + 4 <= list_end) {
        uint16_t g_sz = ANTOHS(buffer, g_offs + 2);
        if (g_offs + 4 + (ssize_t)g_sz > list_end) {
            return;
        }
        gen_rand_array(buffer + g_offs + 4, g_sz);
        g_offs += 4 + (ssize_t)g_sz;
    }
}


static bool is_ipv4_literal(const char *s, int len)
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


static bool is_common_2ld(const char *s, int len)
{
    static const char *const list[] = {
        "co", "com", "org", "net", "gov", "edu",
        "ac", "pp", "spb", "msk", "mil", "ne", "or", "go", 0
    };
    for (int i = 0; list[i]; i++) {
        if ((int)strlen(list[i]) == len && strncasecmp(s, list[i], (size_t)len) == 0) {
            return true;
        }
    }
    return false;
}


void find_sld(const char *host, int host_len, int *sld_off, int *sld_len)
{
    *sld_off = 0;
    *sld_len = host_len;
    if (!host || host_len <= 0 || is_ipv4_literal(host, host_len)) {
        return;
    }
    int end = host_len;
    while (end > 0 && host[end - 1] == '.') {
        end--;
    }
    int last_dot = -1;
    for (int i = end - 1; i >= 0; i--) {
        if (host[i] == '.') {
            last_dot = i;
            break;
        }
    }
    if (last_dot <= 0) {
        return;
    }
    int prev_dot = -1;
    for (int i = last_dot - 1; i >= 0; i--) {
        if (host[i] == '.') {
            prev_dot = i;
            break;
        }
    }
    int tld_len = end - (last_dot + 1);
    int seg_start = prev_dot >= 0 ? prev_dot + 1 : 0;
    int seg_len = last_dot - seg_start;

    if (tld_len == 2 && prev_dot > 0 && is_common_2ld(host + seg_start, seg_len)) {
        last_dot = prev_dot;
        prev_dot = -1;
        for (int i = last_dot - 1; i >= 0; i--) {
            if (host[i] == '.') {
                prev_dot = i;
                break;
            }
        }
        seg_start = prev_dot >= 0 ? prev_dot + 1 : 0;
        seg_len = last_dot - seg_start;
    }
    if (seg_len > 0) {
        *sld_off = seg_start;
        *sld_len = seg_len;
    }
}


void copy_tls_sid(char *dst, ssize_t dst_len, const char *src, ssize_t src_len)
{
    if (!dst || !src || dst_len < 44 || src_len < 44) {
        return;
    }
    if (!is_tls_chello(dst, (size_t)dst_len) || !is_tls_chello(src, (size_t)src_len)) {
        return;
    }
    uint8_t dsid = (uint8_t)dst[43];
    uint8_t ssid = (uint8_t)src[43];
    if (dsid == 0 || dsid != ssid) {
        return;
    }
    if ((ssize_t)(44 + dsid) > dst_len || (ssize_t)(44 + ssid) > src_len) {
        return;
    }
    memcpy(dst + 44, src + 44, dsid);
}


bool is_quic_initial(const char *buffer, size_t bsize)
{
    if (!buffer || bsize < 64) {
        return false;
    }
    const uint8_t *u = (const uint8_t *)buffer;
    if ((u[0] & 0x80) == 0) {
        return false;
    }
    uint32_t ver = ((uint32_t)u[1] << 24) |
                   ((uint32_t)u[2] << 16) |
                   ((uint32_t)u[3] << 8)  |
                   (uint32_t)u[4];
    if (ver == 0x00000001u || ver == 0xff00001du || ver == 0x51303530u) {
        return (u[0] & 0x30) == 0x00;
    }
    if (ver == 0x6b3343cfu) {
        return (u[0] & 0x30) == 0x10;
    }
    return false;
}


bool is_discord_stun(const char *buffer, size_t bsize)
{
    if (!buffer) {
        return false;
    }
    const uint8_t *u = (const uint8_t *)buffer;
    if (bsize >= 20 && u[4] == 0x21 && u[5] == 0x12 && u[6] == 0xa4 && u[7] == 0x42) {
        return true;
    }
    if (bsize == 74 && u[0] == 0x00 && (u[1] == 0x01 || u[1] == 0x02) && u[2] == 0x00 && u[3] == 0x46) {
        return true;
    }
    return false;
}


ssize_t build_quic_v2_upgrade(const char *in, ssize_t in_len, char *out, size_t out_cap)
{
    if (!in || !out || in_len < 7 || out_cap < 1200) {
        return 0;
    }
    const uint8_t *u = (const uint8_t *)in;
    if ((u[0] & 0x80) == 0 || (u[0] & 0x30) != 0x00) {
        return 0;
    }
    if (u[1] != 0x00 || u[2] != 0x00 || u[3] != 0x00 || u[4] != 0x01) {
        return 0;
    }
    uint8_t dcid_len = u[5];
    if (dcid_len < 8 || dcid_len > 20) {
        return 0;
    }
    if (in_len < 7 + (ssize_t)dcid_len) {
        return 0;
    }
    uint8_t scid_len = u[6 + dcid_len];
    if (scid_len > 20) {
        return 0;
    }
    size_t cid_bytes = 2u + (size_t)dcid_len + (size_t)scid_len;
    if ((size_t)in_len < 5u + cid_bytes) {
        return 0;
    }
    memset(out, 0, 1200);
    out[0] = (char)0xd0;
    out[1] = (char)0x6b;
    out[2] = (char)0x33;
    out[3] = (char)0x43;
    out[4] = (char)0xcf;
    memcpy(out + 5, in + 5, cid_bytes);
    return 1200;
}


ssize_t build_quic_version_neg(const char *in, ssize_t in_len, char *out, size_t out_cap)
{
    if (!in || !out || in_len < 64 || !is_quic_initial(in, (size_t)in_len)) {
        return 0;
    }
    const uint8_t *u = (const uint8_t *)in;
    uint8_t dcid_len = u[5];
    if (dcid_len > 20 || in_len < 7 + (ssize_t)dcid_len) {
        return 0;
    }
    uint8_t scid_len = u[6 + dcid_len];
    if (scid_len > 20 || in_len < 7 + (ssize_t)dcid_len + (ssize_t)scid_len) {
        return 0;
    }
    size_t out_len = 1u + 4u + 1u + (size_t)scid_len + 1u + (size_t)dcid_len + 4u;
    if (out_len > out_cap) {
        return 0;
    }
    size_t p = 0;
    /* RFC 9000 Section 17.2.1: Version Negotiation Packet (Version = 0x00000000) */
    out[p++] = (char)0xc0;
    out[p++] = 0x00;
    out[p++] = 0x00;
    out[p++] = 0x00;
    out[p++] = 0x00;
    /* Swap CIDs: VN DCID = client SCID, VN SCID = client DCID */
    out[p++] = (char)scid_len;
    if (scid_len > 0) {
        memcpy(out + p, in + 7 + dcid_len, scid_len);
        p += scid_len;
    }
    out[p++] = (char)dcid_len;
    if (dcid_len > 0) {
        memcpy(out + p, in + 6, dcid_len);
        p += dcid_len;
    }
    /* Single GREASE reserved version (RFC 9000 Section 15) -> immediate TCP fallback */
    out[p++] = 0x0a;
    out[p++] = 0x0a;
    out[p++] = 0x0a;
    out[p++] = 0x0a;
    return (ssize_t)p;
}


void build_hostfake_payload(const char *fake_sni, char *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return;
    }
    const char *host = (fake_sni && *fake_sni) ? fake_sni : "www.google.com";
    size_t hlen = strlen(host);

    if (out_len <= hlen) {
        copy_name(out, host, out_len);
        return;
    }
    size_t pad = out_len - hlen;
    copy_name(out + pad, host, hlen);
    if (pad == 1) {
        out[0] = 'a';
        return;
    }
    out[pad - 1] = '.';
    size_t label_run = 0;
    for (size_t i = 0; i < pad - 1; i++) {
        if (label_run >= 12 && i + 2 < pad - 1) {
            out[i] = '.';
            label_run = 0;
        } else {
            out[i] = (char)('a' + (rand() % 26));
            label_run++;
        }
    }
}


int pad_tls_chello(char *buffer, size_t bfsize, ssize_t *n, int target_size)
{
    if (!buffer || !n || *n < 46) {
        return 0;
    }
    if (target_size <= *n || (size_t)target_size > bfsize || target_size > 16000) {
        return 0;
    }
    if (!is_tls_chello(buffer, (size_t)*n)) {
        return 0;
    }
    uint16_t rec_len = ANTOHS(buffer, 3);
    if ((ssize_t)rec_len + 5 != *n) {
        return 0;
    }
    uint32_t hs_len = ((uint32_t)(uint8_t)buffer[6] << 16) |
                      ((uint32_t)(uint8_t)buffer[7] << 8)  |
                      ((uint32_t)(uint8_t)buffer[8]);
    if ((ssize_t)hs_len + 9 != *n) {
        return 0;
    }
    size_t skip = find_ext_block(buffer, (size_t)*n);
    if (!skip || skip + 2 > (size_t)*n) {
        return 0;
    }
    uint16_t ext_len = ANTOHS(buffer, skip);
    if (skip + 2u + (size_t)ext_len != (size_t)*n) {
        return 0;
    }
    int pad_total = target_size - (int)(*n);
    if (pad_total < 4) {
        return 0;
    }
    if ((uint32_t)rec_len + (uint32_t)pad_total > 0xffffu
            || (uint32_t)ext_len + (uint32_t)pad_total > 0xffffu) {
        return 0;
    }

    size_t pos = skip + 2u;
    size_t end = (size_t)*n;
    size_t existing_pad = 0;
    while (pos < end) {
        if (pos + 4u > end) {
            return 0;
        }
        uint16_t etype = ANTOHS(buffer, pos);
        uint16_t elen = ANTOHS(buffer, pos + 2u);
        if (pos + 4u + (size_t)elen > end) {
            return 0;
        }
        if (etype == 0x0015u && !existing_pad) {
            existing_pad = pos;
        }
        pos += 4u + (size_t)elen;
    }
    if (pos != end) {
        return 0;
    }

    if (existing_pad) {
        uint16_t old_plen = ANTOHS(buffer, existing_pad + 2u);
        if ((uint32_t)old_plen + (uint32_t)pad_total > 0xffffu) {
            return 0;
        }
        size_t pad_end = existing_pad + 4u + (size_t)old_plen;
        if (pad_end < end) {
            memmove(buffer + pad_end + pad_total, buffer + pad_end, end - pad_end);
        }
        memset(buffer + pad_end, 0, (size_t)pad_total);
        SHTONA(buffer, existing_pad + 2u, old_plen + pad_total);
    } else {
        SHTONA(buffer, *n, 0x0015u);
        SHTONA(buffer, *n + 2, pad_total - 4);
        if (pad_total > 4) {
            memset(buffer + *n + 4, 0, (size_t)(pad_total - 4));
        }
    }

    SHTONA(buffer, 3, rec_len + pad_total);
    uint32_t new_hs = hs_len + (uint32_t)pad_total;
    buffer[6] = (char)((new_hs >> 16) & 0xffu);
    buffer[7] = (char)((new_hs >> 8) & 0xffu);
    buffer[8] = (char)(new_hs & 0xffu);
    SHTONA(buffer, skip, ext_len + pad_total);

    *n += pad_total;
    return pad_total;
}


void randomize_quic_initial(char *buffer, ssize_t n)
{
    if (!buffer || n < 20 || !is_quic_initial(buffer, (size_t)n)) {
        return;
    }
    uint8_t dcid_len = (uint8_t)buffer[5];
    if (dcid_len > 20 || (ssize_t)(6 + dcid_len) >= n) {
        return;
    }
    if (dcid_len > 0) {
        gen_rand_array(buffer + 6, dcid_len);
    }
    uint8_t scid_len = (uint8_t)buffer[6 + dcid_len];
    if (scid_len > 20 || (ssize_t)(7 + dcid_len + scid_len) > n) {
        return;
    }
    if (scid_len > 0) {
        gen_rand_array(buffer + 7 + dcid_len, scid_len);
    }
    ssize_t tail_off = 7 + (ssize_t)dcid_len + (ssize_t)scid_len;
    ssize_t tail = n - tail_off;
    if (tail > 0) {
        ssize_t rlen = tail < 32 ? tail : 32;
        gen_rand_array(buffer + n - rlen, (size_t)rlen);
    }
}


bool is_tls_client_alert(const char *buffer, size_t bsize)
{
    if (!buffer || bsize < 7) {
        return false;
    }
    const uint8_t *u = (const uint8_t *)buffer;
    /* TLS 1.0–1.3 plaintext Fatal Alert: 15 03 0[1-4] 00 02 02 <desc> */
    if (u[0] == 0x15 && u[1] == 0x03 && u[2] >= 0x01 && u[2] <= 0x04
            && u[3] == 0x00 && u[4] == 0x02 && u[5] == 0x02) {
        return true;
    }
    /* Optional TLS 1.3 middlebox-compat ChangeCipherSpec: 14 03 03 00 01 01 */
    size_t off = 0;
    if (bsize >= 6 && u[0] == 0x14 && u[1] == 0x03 && u[2] == 0x03
            && u[3] == 0x00 && u[4] == 0x01 && u[5] == 0x01) {
        off = 6;
    }
    /* TLS 1.3 encrypted Alert on round 2 right after ServerHello:
       RFC 8446: 2-byte Alert + 1-byte inner ContentType (0x15) + 16-byte AEAD tag = 19 bytes.
       A genuine TLS 1.3 Finished record is >= 53 bytes, never 19 bytes. */
    if (bsize == off + 5u + 19u
            && u[off] == 0x17 && u[off + 1] == 0x03 && u[off + 2] == 0x03
            && u[off + 3] == 0x00 && u[off + 4] == 0x13) {
        return true;
    }
    return false;
}
