#ifndef PICO_PROTOCOL_H
#define PICO_PROTOCOL_H

#include "pico_persist.h"
#include "pico_allowlist.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PICO_PROTO_MAGIC       "PICOV02M"
#define PICO_PROTO_VER         "01"
#define PICO_PROTO_PROLOGUE    "PICOV02M_MUTUAL_V1"
#define PICO_PROTO_MAX_LINE    512u
#define PICO_PROTO_MAX_PAYLOAD 220u
#define PICO_PROTO_REQ_TIMEOUT_MS  3000u
#define PICO_PROTO_PHYS_TIMEOUT_MS 10000u

typedef enum {
    FW_ST_INIT = 0,
    FW_ST_UNPROVISIONED,
    FW_ST_READY,
    FW_ST_HANDSHAKE,
    FW_ST_SESSION_AUTH,
    FW_ST_WAIT_PHYS_CONFIRM,
    FW_ST_OP_AUTHORIZED,
    FW_ST_SESSION_CLOSING,
    FW_ST_ERROR,
    FW_ST_CRITICAL_FAIL
} pico_fw_state_t;

typedef enum {
    PROTO_PHYS_OK = 0,
    PROTO_PHYS_HELD = 1,
    PROTO_PHYS_TIMEOUT = 2,
    PROTO_PHYS_DISCONNECTED = 3
} pico_phys_status_t;

typedef struct {
    void *user;
    bool (*is_rng_ready)(void *user);
    int (*get_dev_priv)(void *user, uint8_t out_priv[32]);
    const pico_host_entry_t *(*lookup_host)(void *user, const uint8_t host_pub[32]);
    pico_al_err_t (*add_host_pending)(void *user, uint8_t role, const uint8_t pub[32], uint32_t *out_id);
    pico_al_err_t (*confirm_host_pop)(void *user, uint32_t host_id);
    pico_al_err_t (*revoke_host)(void *user, uint32_t host_id);
    int (*format_host_list)(void *user, uint32_t caller_id, uint8_t caller_role, char *out, size_t cap);
    int (*get_khw)(void *user, const uint8_t vault_uuid[16], const uint8_t vault_salt[32], uint8_t out_khw[32]);
    pico_phys_status_t (*wait_phys_confirm)(void *user, uint32_t timeout_ms);
    int (*read_line)(void *user, char *buf, size_t cap, uint32_t timeout_ms);
    void (*send_line)(void *user, const char *line);
    void (*on_state_change)(void *user, pico_fw_state_t new_state);
} pico_proto_ops_t;

typedef struct {
    pico_fw_state_t state;
    pico_fw_state_t base_state;
    const pico_proto_ops_t *ops;
} pico_proto_ctx_t;

bool pico_proto_can_transition(pico_fw_state_t from, pico_fw_state_t to);
bool pico_proto_transition(pico_proto_ctx_t *ctx, pico_fw_state_t to);

int pico_frame_parse(const char *line, char type_out[16],
                     uint8_t *payload_out, size_t cap, size_t *len_out);
int pico_frame_format(char *out, size_t out_cap,
                      const char *type, const uint8_t *payload, size_t len);
void pico_proto_send_frame(pico_proto_ctx_t *ctx, const char *type,
                           const uint8_t *payload, size_t len);

void pico_proto_init(pico_proto_ctx_t *ctx, pico_fw_state_t initial_base,
                     const pico_proto_ops_t *ops);
void pico_proto_handle_msg1(pico_proto_ctx_t *ctx, const char *line);

#endif
