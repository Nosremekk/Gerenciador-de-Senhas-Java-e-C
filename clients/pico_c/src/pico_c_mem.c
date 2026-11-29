#define _POSIX_C_SOURCE 200809L
#include "pico_c_mem.h"
#include <sodium.h>
#include <string.h>
#include <time.h>

void pico_c_memzero(void *ptr, size_t len) {
    if (ptr && len > 0u) {
        sodium_memzero(ptr, len);
    }
}

void pico_c_mlock(void *ptr, size_t len) {
    if (ptr && len > 0u) {
        (void)sodium_mlock(ptr, len);
    }
}

void pico_c_munlock(void *ptr, size_t len) {
    if (ptr && len > 0u) {
        (void)sodium_munlock(ptr, len);
    }
}

bool pico_c_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    if (!a || !b) return false;
    return sodium_memcmp(a, b, len) == 0;
}

bool pico_c_is_all_zero(const uint8_t *buf, size_t len) {
    if (!buf) return true;
    uint8_t acc = 0u;
    for (size_t i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0u;
}

void pico_c_hex_encode(const uint8_t *in, size_t len, char *out_hex) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out_hex[i * 2u] = hx[(in[i] >> 4) & 0x0Fu];
        out_hex[i * 2u + 1u] = hx[in[i] & 0x0Fu];
    }
    out_hex[len * 2u] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int pico_c_hex_decode(const char *hex, uint8_t *out, size_t expected_bytes) {
    if (!hex || (!out && expected_bytes > 0u)) return -1;
    if (strlen(hex) != expected_bytes * 2u) return -1;
    for (size_t i = 0; i < expected_bytes; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

uint64_t pico_c_now_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}
