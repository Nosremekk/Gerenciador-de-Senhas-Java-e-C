#ifndef PICO_C_MEM_H
#define PICO_C_MEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void pico_c_memzero(void *ptr, size_t len);
void pico_c_mlock(void *ptr, size_t len);
void pico_c_munlock(void *ptr, size_t len);
bool pico_c_ct_eq(const uint8_t *a, const uint8_t *b, size_t len);
bool pico_c_is_all_zero(const uint8_t *buf, size_t len);
void pico_c_hex_encode(const uint8_t *in, size_t len, char *out_hex);
int pico_c_hex_decode(const char *hex, uint8_t *out, size_t expected_bytes);
uint64_t pico_c_now_us(void);

#endif
