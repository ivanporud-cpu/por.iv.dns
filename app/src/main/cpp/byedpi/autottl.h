#ifndef AUTOTTL_H
#define AUTOTTL_H

#include <stdbool.h>
#include <stddef.h>

#ifdef _WIN32
    #include <ws2tcpip.h>
#else
    #include <sys/socket.h>
#endif

int calc_autottl(int in_ttl, int delta, int min_ttl, int max_ttl);

int autottl_get(const struct sockaddr *dst, int delta,
        int min_ttl, int max_ttl, bool enqueue_on_miss);

void autottl_cache_put(const struct sockaddr *dst, int in_ttl);

size_t autottl_cache_count(void);

void autottl_stop(void);

#endif
