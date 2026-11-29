#ifndef PICO_C_TRANSPORT_H
#define PICO_C_TRANSPORT_H

#include "pico_c_client.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int fd;
    bool is_open;
    uint32_t default_timeout_ms;
    char rx_buf[PICO_C_MAX_LINE * 2u];
    size_t rx_len;
} pico_c_transport_t;

void pico_c_transport_init(pico_c_transport_t *t);
pico_c_err_t pico_c_transport_open(pico_c_transport_t *t, const char *path, uint32_t timeout_ms);
void pico_c_transport_close(pico_c_transport_t *t);
pico_c_err_t pico_c_transport_write_all(pico_c_transport_t *t, const uint8_t *data, size_t len, uint32_t timeout_ms);
pico_c_err_t pico_c_transport_read_line(pico_c_transport_t *t, char *out_line, size_t cap, uint32_t timeout_ms);

#endif
