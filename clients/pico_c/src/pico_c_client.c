#define _POSIX_C_SOURCE 200809L
#include "pico_c_client.h"
#include "pico_c_framing.h"
#include "pico_c_identity.h"
#include "pico_c_mem.h"
#include "pico_c_noise.h"
#include "pico_c_transport.h"
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct pico_c_client {
    pico_c_state_t state;
    pico_c_transport_t transport;
    pico_c_phys_cb_t phys_cb;
    void *phys_user;
    pico_c_metrics_t metrics;
};

static void emit_phys(pico_c_client_t *c, pico_c_phys_event_t evt) {
    if (c && c->phys_cb) c->phys_cb(c->phys_user, evt);
}

const char *pico_c_err_str(pico_c_err_t err) {
    switch (err) {
        case PICO_C_OK: return "OK";
        case PICO_C_ERR_BAD_PARAM: return "BAD_PARAM";
        case PICO_C_ERR_NOMEM: return "NOMEM";
        case PICO_C_ERR_IO: return "IO_ERROR";
        case PICO_C_ERR_TIMEOUT: return "TRANSPORT_TIMEOUT";
        case PICO_C_ERR_DISCONNECTED: return "DISCONNECTED";
        case PICO_C_ERR_FRAMING: return "FRAMING_ERROR";
        case PICO_C_ERR_DOWNGRADE: return "DOWNGRADE_REJECTED";
        case PICO_C_ERR_STATE: return "INVALID_STATE";
        case PICO_C_ERR_CRYPTO: return "CRYPTO_ERROR";
        case PICO_C_ERR_PIN_MISMATCH: return "PIN_MISMATCH";
        case PICO_C_ERR_UNPINNED: return "DEVICE_UNPINNED";
        case PICO_C_ERR_UNAUTH_HOST: return "UNAUTH_HOST";
        case PICO_C_ERR_FORBIDDEN: return "FORBIDDEN";
        case PICO_C_ERR_POP_REQUIRED: return "POP_REQUIRED";
        case PICO_C_ERR_PHYS_TIMEOUT: return "PHYS_TIMEOUT";
        case PICO_C_ERR_PHYS_HELD: return "PHYS_HELD";
        case PICO_C_ERR_NOT_PROVISIONED: return "NOT_PROVISIONED";
        case PICO_C_ERR_ALREADY_PROVISIONED: return "ALREADY_PROVISIONED";
        case PICO_C_ERR_DEVICE_ERR: return "DEVICE_ERROR";
        case PICO_C_ERR_STORAGE: return "STORAGE_ERROR";
        case PICO_C_ERR_SYMLINK: return "SYMLINK_REJECTED";
        case PICO_C_ERR_BUSY: return "DEVICE_BUSY";
        case PICO_C_ERR_KHW_DISABLED: return "KHW_DISABLED_PHASE_B";
        case PICO_C_ERR_TEST_FW_REJECTED: return "TEST_FIRMWARE_REJECTED";
        case PICO_C_ERR_CRITICAL_FAIL: return "CRITICAL_FAIL";
    }
    return "UNKNOWN";
}

const char *pico_c_state_str(pico_c_state_t st) {
    switch (st) {
        case PICO_C_ST_DISCONNECTED: return "DISCONNECTED";
        case PICO_C_ST_TRANSPORT_OPEN: return "TRANSPORT_OPEN";
        case PICO_C_ST_DEVICE_IDENTIFIED: return "DEVICE_IDENTIFIED";
        case PICO_C_ST_PROVISIONING: return "PROVISIONING";
        case PICO_C_ST_HANDSHAKE: return "HANDSHAKE";
        case PICO_C_ST_SESSION_AUTH: return "SESSION_AUTH";
        case PICO_C_ST_OP_REQUESTED: return "OP_REQUESTED";
        case PICO_C_ST_WAIT_PHYS_CONFIRM: return "WAIT_PHYS_CONFIRM";
        case PICO_C_ST_RESP_AUTHENTICATED: return "RESP_AUTHENTICATED";
        case PICO_C_ST_CLOSING: return "CLOSING";
        case PICO_C_ST_ERROR: return "ERROR";
    }
    return "UNKNOWN";
}

static pico_c_err_t map_device_err(const char *msg) {
    if (strcmp(msg, "UNAUTH_HOST") == 0) return PICO_C_ERR_UNAUTH_HOST;
    if (strcmp(msg, "FORBIDDEN") == 0) return PICO_C_ERR_FORBIDDEN;
    if (strcmp(msg, "POP_REQUIRED") == 0) return PICO_C_ERR_POP_REQUIRED;
    if (strcmp(msg, "PHYS_TIMEOUT") == 0) return PICO_C_ERR_PHYS_TIMEOUT;
    if (strcmp(msg, "PHYS_HELD") == 0) return PICO_C_ERR_PHYS_HELD;
    if (strcmp(msg, "NOT_PROVISIONED") == 0) return PICO_C_ERR_NOT_PROVISIONED;
    if (strcmp(msg, "ALREADY_PROVISIONED") == 0) return PICO_C_ERR_ALREADY_PROVISIONED;
    if (strcmp(msg, "KHW_DISABLED_PHASE_B") == 0) return PICO_C_ERR_KHW_DISABLED;
    if (strcmp(msg, "BAD_KHW_PARAM") == 0) return PICO_C_ERR_BAD_PARAM;
    if (strcmp(msg, "CRITICAL_FAIL") == 0) return PICO_C_ERR_CRITICAL_FAIL;
    return PICO_C_ERR_DEVICE_ERR;
}

pico_c_err_t pico_c_client_create(pico_c_client_t **out_client) {
    if (!out_client) return PICO_C_ERR_BAD_PARAM;
    if (sodium_init() < 0) return PICO_C_ERR_CRYPTO;
    if (pico_c_noise_global_init() != PICO_C_OK) return PICO_C_ERR_CRYPTO;

    pico_c_client_t *c = calloc(1u, sizeof(*c));
    if (!c) return PICO_C_ERR_NOMEM;
    c->state = PICO_C_ST_DISCONNECTED;
    pico_c_transport_init(&c->transport);
    *out_client = c;
    return PICO_C_OK;
}

void pico_c_client_destroy(pico_c_client_t *client) {
    if (!client) return;
    pico_c_client_close(client);
    pico_c_memzero(client, sizeof(*client));
    free(client);
}

void pico_c_client_set_phys_cb(pico_c_client_t *client, pico_c_phys_cb_t cb, void *user) {
    if (!client) return;
    client->phys_cb = cb;
    client->phys_user = user;
}

pico_c_state_t pico_c_client_state(const pico_c_client_t *client) {
    return client ? client->state : PICO_C_ST_DISCONNECTED;
}

pico_c_metrics_t pico_c_client_last_metrics(const pico_c_client_t *client) {
    pico_c_metrics_t empty;
    memset(&empty, 0, sizeof(empty));
    return client ? client->metrics : empty;
}

pico_c_err_t pico_c_client_open(pico_c_client_t *client, const char *device_path, uint32_t io_timeout_ms) {
    if (!client || !device_path) return PICO_C_ERR_BAD_PARAM;
    uint64_t t0 = pico_c_now_us();
    pico_c_err_t err = pico_c_transport_open(&client->transport, device_path, io_timeout_ms);
    client->metrics.open_us = pico_c_now_us() - t0;
    client->state = (err == PICO_C_OK) ? PICO_C_ST_TRANSPORT_OPEN : PICO_C_ST_ERROR;
    return err;
}

void pico_c_client_close(pico_c_client_t *client) {
    if (!client) return;
    pico_c_transport_close(&client->transport);
    client->state = PICO_C_ST_DISCONNECTED;
}

static pico_c_err_t send_cmd_read_frame(pico_c_client_t *c, const char *cmd,
                                        uint32_t timeout_ms,
                                        char type_out[16],
                                        uint8_t *pay_out, size_t pay_cap, size_t *pay_len) {
    size_t clen = strlen(cmd);
    char line[PICO_C_MAX_LINE + 4u];
    if (clen + 2u > sizeof(line)) return PICO_C_ERR_BAD_PARAM;
    memcpy(line, cmd, clen);
    line[clen] = '\n';
    line[clen + 1u] = '\0';

    pico_c_err_t err = pico_c_transport_write_all(&c->transport, (const uint8_t *)line, clen + 1u,
                                                  c->transport.default_timeout_ms);
    pico_c_memzero(line, sizeof(line));
    if (err != PICO_C_OK) return err;

    char rx[PICO_C_MAX_LINE + 4u];
    err = pico_c_transport_read_line(&c->transport, rx, sizeof(rx), timeout_ms);
    if (err != PICO_C_OK) {
        pico_c_memzero(rx, sizeof(rx));
        return err;
    }
    err = pico_c_frame_parse(rx, type_out, pay_out, pay_cap, pay_len);
    pico_c_memzero(rx, sizeof(rx));
    return err;
}

pico_c_err_t pico_c_get_info(pico_c_client_t *client, pico_c_device_info_t *out_info) {
    if (!client || !out_info || !client->transport.is_open) return PICO_C_ERR_STATE;
    memset(out_info, 0, sizeof(*out_info));

    char ftype[16];
    uint8_t pay[PICO_C_MAX_PAYLOAD + 1u];
    size_t plen = 0u;
    pico_c_err_t err = send_cmd_read_frame(client, "INFO", client->transport.default_timeout_ms,
                                           ftype, pay, PICO_C_MAX_PAYLOAD, &plen);
    if (err != PICO_C_OK) {
        client->state = PICO_C_ST_ERROR;
        return err;
    }
    pay[plen] = '\0';
    if (strcmp(ftype, "ERR") == 0) {
        client->state = PICO_C_ST_ERROR;
        return map_device_err((const char *)pay);
    }
    if (strcmp(ftype, "INFO") != 0) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_FRAMING;
    }

    char *s = (char *)pay;
    char *bar = strchr(s, '|');
    if (!bar || (size_t)(bar - s) >= sizeof(out_info->profile)) return PICO_C_ERR_FRAMING;
    memcpy(out_info->profile, s, (size_t)(bar - s));

    unsigned long long rng_g = 0, cfg_g = 0;
    unsigned hosts = 0;
    unsigned long rat = 0;
    char st_buf[24] = {0};
    if (sscanf(bar + 1, "STATE=%23[^|]|RNG_GEN=%llu|CFG_GEN=%llu|HOSTS=%u|RATCHET_US=%lu|LED=%d|BOOTSEL=%d",
               st_buf, &rng_g, &cfg_g, &hosts, &rat, &out_info->led, &out_info->bootsel) != 7) {
        return PICO_C_ERR_FRAMING;
    }
    snprintf(out_info->fw_state, sizeof(out_info->fw_state), "%s", st_buf);
    out_info->rng_gen = (uint64_t)rng_g;
    out_info->cfg_gen = (uint64_t)cfg_g;
    out_info->hosts = (uint32_t)hosts;
    out_info->ratchet_us = (uint32_t)rat;
    client->state = PICO_C_ST_DEVICE_IDENTIFIED;
    return PICO_C_OK;
}

pico_c_err_t pico_c_get_pubkey(pico_c_client_t *client, uint8_t out_dev_pub[PICO_C_KEY_BYTES]) {
    if (!client || !out_dev_pub || !client->transport.is_open) return PICO_C_ERR_STATE;
    char ftype[16];
    uint8_t pay[PICO_C_MAX_PAYLOAD + 1u];
    size_t plen = 0u;
    pico_c_err_t err = send_cmd_read_frame(client, "PUBKEY", client->transport.default_timeout_ms,
                                           ftype, pay, PICO_C_MAX_PAYLOAD, &plen);
    if (err != PICO_C_OK) {
        client->state = PICO_C_ST_ERROR;
        return err;
    }
    pay[plen] = '\0';
    if (strcmp(ftype, "ERR") == 0) {
        client->state = PICO_C_ST_ERROR;
        return map_device_err((const char *)pay);
    }
    if (strcmp(ftype, "PUBKEY") != 0 || plen != PICO_C_KEY_BYTES || pico_c_is_all_zero(pay, 32u)) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_FRAMING;
    }
    memcpy(out_dev_pub, pay, PICO_C_KEY_BYTES);
    client->state = PICO_C_ST_DEVICE_IDENTIFIED;
    return PICO_C_OK;
}

static pico_c_err_t run_authenticated_op_with_pub(pico_c_client_t *c,
                                                  const char *identity_dir,
                                                  const char *host_name,
                                                  const uint8_t expected_dev_pub[PICO_C_KEY_BYTES],
                                                  const char *op_str,
                                                  bool needs_phys,
                                                  uint8_t *resp_plain_out,
                                                  size_t resp_cap,
                                                  size_t *resp_len_out) {
    if (!c || !identity_dir || !host_name || !expected_dev_pub ||
        pico_c_is_all_zero(expected_dev_pub, PICO_C_KEY_BYTES) ||
        !op_str || !resp_plain_out || !resp_len_out) {
        return PICO_C_ERR_BAD_PARAM;
    }
    if (!c->transport.is_open || c->state == PICO_C_ST_ERROR || c->state == PICO_C_ST_DISCONNECTED) {
        return PICO_C_ERR_STATE;
    }

    uint64_t t_op0 = pico_c_now_us();

    uint8_t pinned_pub[32], live_pub[32];
    memcpy(pinned_pub, expected_dev_pub, 32u);

    pico_c_err_t err = pico_c_get_pubkey(c, live_pub);
    if (err != PICO_C_OK) {
        pico_c_memzero(pinned_pub, sizeof(pinned_pub));
        return err;
    }
    if (!pico_c_ct_eq(pinned_pub, live_pub, 32u)) {
        pico_c_memzero(pinned_pub, sizeof(pinned_pub));
        pico_c_memzero(live_pub, sizeof(live_pub));
        c->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_PIN_MISMATCH;
    }
    pico_c_memzero(live_pub, sizeof(live_pub));

    uint8_t host_priv[32], host_pub[32];
    pico_c_mlock(host_priv, sizeof(host_priv));
    err = pico_c_id_load_keypair(identity_dir, host_name, host_priv, host_pub);
    pico_c_memzero(host_pub, sizeof(host_pub));
    if (err != PICO_C_OK) {
        pico_c_memzero(host_priv, sizeof(host_priv));
        pico_c_munlock(host_priv, sizeof(host_priv));
        pico_c_memzero(pinned_pub, sizeof(pinned_pub));
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    c->state = PICO_C_ST_HANDSHAKE;
    pico_c_noise_session_t ns;
    pico_c_noise_session_init(&ns);

    uint8_t msg1[PICO_C_MAX_PAYLOAD];
    size_t msg1_len = 0u;
    uint64_t t_hs0 = pico_c_now_us();
    err = pico_c_noise_start_ik(&ns, host_priv, pinned_pub, msg1, sizeof(msg1), &msg1_len);
    pico_c_memzero(host_priv, sizeof(host_priv));
    pico_c_munlock(host_priv, sizeof(host_priv));
    pico_c_memzero(pinned_pub, sizeof(pinned_pub));
    if (err != PICO_C_OK) {
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    char frame_line[PICO_C_MAX_LINE + 4u];
    err = pico_c_frame_format(frame_line, sizeof(frame_line), "MSG1", msg1, msg1_len);
    pico_c_memzero(msg1, sizeof(msg1));
    if (err != PICO_C_OK) {
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    err = pico_c_transport_write_all(&c->transport, (const uint8_t *)frame_line, strlen(frame_line),
                                     c->transport.default_timeout_ms);
    pico_c_memzero(frame_line, sizeof(frame_line));
    if (err != PICO_C_OK) {
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    char rx[PICO_C_MAX_LINE + 4u];
    err = pico_c_transport_read_line(&c->transport, rx, sizeof(rx), c->transport.default_timeout_ms);
    if (err != PICO_C_OK) {
        pico_c_memzero(rx, sizeof(rx));
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    char ftype[16];
    uint8_t pay[PICO_C_MAX_PAYLOAD + 1u];
    size_t plen = 0u;
    err = pico_c_frame_parse(rx, ftype, pay, PICO_C_MAX_PAYLOAD, &plen);
    pico_c_memzero(rx, sizeof(rx));
    if (err != PICO_C_OK) {
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return err;
    }
    pay[plen] = '\0';
    if (strcmp(ftype, "ERR") == 0) {
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return map_device_err((const char *)pay);
    }
    if (strcmp(ftype, "MSG2") != 0) {
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_FRAMING;
    }

    err = pico_c_noise_finish_ik(&ns, pay, plen);
    pico_c_memzero(pay, sizeof(pay));
    c->metrics.handshake_us = pico_c_now_us() - t_hs0;
    if (err != PICO_C_OK) {
        c->state = PICO_C_ST_ERROR;
        return err;
    }
    c->state = PICO_C_ST_SESSION_AUTH;

    uint8_t ct_req[PICO_C_MAX_PAYLOAD];
    size_t ct_req_len = 0u;
    uint64_t t_enc0 = pico_c_now_us();
    err = pico_c_noise_encrypt(&ns, (const uint8_t *)op_str, strlen(op_str),
                               ct_req, sizeof(ct_req), &ct_req_len);
    c->metrics.encrypt_us = pico_c_now_us() - t_enc0;
    if (err != PICO_C_OK) {
        pico_c_memzero(ct_req, sizeof(ct_req));
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    err = pico_c_frame_format(frame_line, sizeof(frame_line), "TR_REQ", ct_req, ct_req_len);
    pico_c_memzero(ct_req, sizeof(ct_req));
    if (err != PICO_C_OK) {
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    c->state = needs_phys ? PICO_C_ST_WAIT_PHYS_CONFIRM : PICO_C_ST_OP_REQUESTED;
    if (needs_phys) emit_phys(c, PICO_C_PHYS_EVT_WAIT_SINGLE);

    err = pico_c_transport_write_all(&c->transport, (const uint8_t *)frame_line, strlen(frame_line),
                                     c->transport.default_timeout_ms);
    pico_c_memzero(frame_line, sizeof(frame_line));
    if (err != PICO_C_OK) {
        if (needs_phys && err == PICO_C_ERR_DISCONNECTED) emit_phys(c, PICO_C_PHYS_EVT_DISCONNECTED);
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    uint32_t wait_ms = needs_phys ? PICO_C_PHYS_TIMEOUT_MS : c->transport.default_timeout_ms;
    err = pico_c_transport_read_line(&c->transport, rx, sizeof(rx), wait_ms);
    if (err != PICO_C_OK) {
        pico_c_memzero(rx, sizeof(rx));
        if (needs_phys) {
            emit_phys(c, (err == PICO_C_ERR_DISCONNECTED) ? PICO_C_PHYS_EVT_DISCONNECTED : PICO_C_PHYS_EVT_TIMEOUT);
        }
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return err;
    }

    err = pico_c_frame_parse(rx, ftype, pay, PICO_C_MAX_PAYLOAD, &plen);
    pico_c_memzero(rx, sizeof(rx));
    if (err != PICO_C_OK) {
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return err;
    }
    pay[plen] = '\0';
    if (strcmp(ftype, "ERR") == 0) {
        pico_c_err_t derr = map_device_err((const char *)pay);
        if (needs_phys) {
            if (derr == PICO_C_ERR_PHYS_TIMEOUT) emit_phys(c, PICO_C_PHYS_EVT_TIMEOUT);
            else if (derr == PICO_C_ERR_PHYS_HELD) emit_phys(c, PICO_C_PHYS_EVT_HELD);
        }
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return derr;
    }
    if (strcmp(ftype, "TR_RESP") != 0) {
        pico_c_noise_session_wipe(&ns);
        c->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_FRAMING;
    }

    uint64_t t_dec0 = pico_c_now_us();
    err = pico_c_noise_decrypt(&ns, pay, plen, resp_plain_out, resp_cap, resp_len_out);
    c->metrics.decrypt_us = pico_c_now_us() - t_dec0;
    pico_c_memzero(pay, sizeof(pay));
    pico_c_noise_session_wipe(&ns);

    if (err != PICO_C_OK) {
        c->state = PICO_C_ST_ERROR;
        return err;
    }
    if (needs_phys) emit_phys(c, PICO_C_PHYS_EVT_DONE);
    c->state = PICO_C_ST_RESP_AUTHENTICATED;
    c->metrics.op_total_us = pico_c_now_us() - t_op0;
    c->state = PICO_C_ST_DEVICE_IDENTIFIED;
    return PICO_C_OK;
}

static pico_c_err_t run_authenticated_op(pico_c_client_t *c,
                                         const char *identity_dir,
                                         const char *host_name,
                                         const char *pin_alias,
                                         const char *op_str,
                                         bool needs_phys,
                                         uint8_t *resp_plain_out,
                                         size_t resp_cap,
                                         size_t *resp_len_out) {
    if (!c || !identity_dir || !pin_alias) return PICO_C_ERR_BAD_PARAM;
    uint8_t pinned_pub[32];
    pico_c_err_t err = pico_c_pin_load(identity_dir, pin_alias, pinned_pub);
    if (err != PICO_C_OK) {
        c->state = PICO_C_ST_ERROR;
        return err;
    }
    err = run_authenticated_op_with_pub(c, identity_dir, host_name, pinned_pub, op_str,
                                        needs_phys, resp_plain_out, resp_cap, resp_len_out);
    pico_c_memzero(pinned_pub, sizeof(pinned_pub));
    return err;
}

pico_c_err_t pico_c_provision(pico_c_client_t *client,
                              const char *identity_dir,
                              const char *host_name,
                              const char *pin_alias,
                              uint8_t out_dev_pub[PICO_C_KEY_BYTES]) {
    if (!client || !identity_dir || !host_name || !pin_alias || !out_dev_pub || !client->transport.is_open) {
        return PICO_C_ERR_BAD_PARAM;
    }

    pico_c_device_info_t info;
    pico_c_err_t err = pico_c_get_info(client, &info);
    if (err != PICO_C_OK) return err;
    if (strcmp(info.fw_state, "UNPROVISIONED") != 0) {
        return (strcmp(info.fw_state, "READY") == 0) ? PICO_C_ERR_ALREADY_PROVISIONED : PICO_C_ERR_STATE;
    }

    uint8_t existing_pin[32];
    pico_c_err_t pin_chk = pico_c_pin_load(identity_dir, pin_alias, existing_pin);
    pico_c_memzero(existing_pin, sizeof(existing_pin));
    if (pin_chk == PICO_C_OK) {
        return PICO_C_ERR_PIN_MISMATCH;
    }

    uint8_t host_pub[32];
    err = pico_c_identity_generate_and_save(identity_dir, host_name, host_pub);
    if (err != PICO_C_OK) return err;

    uint8_t seed[32];
    pico_c_mlock(seed, sizeof(seed));
    randombytes_buf(seed, sizeof(seed));

    char cmd[160];
    memcpy(cmd, "PROVISION:", 10u);
    pico_c_hex_encode(seed, 32u, cmd + 10u);
    pico_c_hex_encode(host_pub, 32u, cmd + 10u + 64u);
    pico_c_memzero(seed, sizeof(seed));
    pico_c_munlock(seed, sizeof(seed));

    client->state = PICO_C_ST_PROVISIONING;
    emit_phys(client, PICO_C_PHYS_EVT_WAIT_SINGLE);

    char ftype[16];
    uint8_t pay[PICO_C_MAX_PAYLOAD + 1u];
    size_t plen = 0u;
    err = send_cmd_read_frame(client, cmd, PICO_C_PHYS_TIMEOUT_MS, ftype, pay, PICO_C_MAX_PAYLOAD, &plen);
    pico_c_memzero(cmd, sizeof(cmd));
    if (err != PICO_C_OK) {
        emit_phys(client, (err == PICO_C_ERR_DISCONNECTED) ? PICO_C_PHYS_EVT_DISCONNECTED : PICO_C_PHYS_EVT_TIMEOUT);
        client->state = PICO_C_ST_ERROR;
        return err;
    }
    pay[plen] = '\0';
    if (strcmp(ftype, "ERR") == 0) {
        pico_c_err_t derr = map_device_err((const char *)pay);
        if (derr == PICO_C_ERR_PHYS_TIMEOUT) emit_phys(client, PICO_C_PHYS_EVT_TIMEOUT);
        else if (derr == PICO_C_ERR_PHYS_HELD) emit_phys(client, PICO_C_PHYS_EVT_HELD);
        client->state = PICO_C_ST_ERROR;
        return derr;
    }
    if (strcmp(ftype, "PROVISION") != 0 || plen != 2u || memcmp(pay, "OK", 2u) != 0) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_FRAMING;
    }
    emit_phys(client, PICO_C_PHYS_EVT_DONE);

    uint8_t dev_pub[32];
    err = pico_c_get_pubkey(client, dev_pub);
    if (err != PICO_C_OK) {
        return err;
    }

    /* Só persiste o pinning após verificar sessão autenticada Noise IK com o dispositivo */
    err = pico_c_pin_save(identity_dir, pin_alias, dev_pub, true);
    if (err != PICO_C_OK) {
        client->state = PICO_C_ST_ERROR;
        return err;
    }

    client->state = PICO_C_ST_DEVICE_IDENTIFIED;
    err = pico_c_authenticate_ping(client, identity_dir, host_name, pin_alias);
    if (err != PICO_C_OK) return err;

    memcpy(out_dev_pub, dev_pub, 32u);
    return PICO_C_OK;
}

pico_c_err_t pico_c_authenticate_ping(pico_c_client_t *client,
                                      const char *identity_dir,
                                      const char *host_name,
                                      const char *pin_alias) {
    pico_c_host_info_t list[PICO_C_MAX_HOSTS];
    size_t cnt = 0u;
    return pico_c_host_list(client, identity_dir, host_name, pin_alias, list, &cnt);
}

pico_c_err_t pico_c_host_add(pico_c_client_t *client,
                             const char *identity_dir,
                             const char *admin_name,
                             const char *pin_alias,
                             pico_c_role_t role,
                             const uint8_t new_host_pub[PICO_C_KEY_BYTES],
                             uint32_t *out_host_id) {
    if ((role != PICO_C_ROLE_ADMIN && role != PICO_C_ROLE_USER) || !new_host_pub ||
        pico_c_is_all_zero(new_host_pub, 32u) || !out_host_id) {
        return PICO_C_ERR_BAD_PARAM;
    }
    char op[96];
    int n = snprintf(op, sizeof(op), "HOST_ADD:%d:", (int)role);
    if (n <= 0) return PICO_C_ERR_BAD_PARAM;
    pico_c_hex_encode(new_host_pub, 32u, op + n);

    uint8_t resp[PICO_C_MAX_PAYLOAD + 1u];
    size_t rlen = 0u;
    pico_c_err_t err = run_authenticated_op(client, identity_dir, admin_name, pin_alias, op, true,
                                            resp, PICO_C_MAX_PAYLOAD, &rlen);
    pico_c_memzero(op, sizeof(op));
    if (err != PICO_C_OK) return err;
    resp[rlen] = '\0';

    unsigned long id = 0;
    if (sscanf((const char *)resp, "ADDED:%lu:PENDING_POP", &id) != 1 || id == 0) {
        return PICO_C_ERR_FRAMING;
    }
    *out_host_id = (uint32_t)id;
    return PICO_C_OK;
}

pico_c_err_t pico_c_confirm_pop(pico_c_client_t *client,
                                const char *identity_dir,
                                const char *pending_host_name,
                                const char *pin_alias) {
    uint8_t resp[PICO_C_MAX_PAYLOAD + 1u];
    size_t rlen = 0u;
    pico_c_err_t err = run_authenticated_op(client, identity_dir, pending_host_name, pin_alias,
                                            "CONFIRM_POP", false, resp, PICO_C_MAX_PAYLOAD, &rlen);
    if (err != PICO_C_OK) return err;
    resp[rlen] = '\0';
    return (strcmp((const char *)resp, "POP_OK") == 0) ? PICO_C_OK : PICO_C_ERR_FRAMING;
}

pico_c_err_t pico_c_host_list(pico_c_client_t *client,
                              const char *identity_dir,
                              const char *host_name,
                              const char *pin_alias,
                              pico_c_host_info_t out_hosts[PICO_C_MAX_HOSTS],
                              size_t *out_count) {
    if (!out_hosts || !out_count) return PICO_C_ERR_BAD_PARAM;
    uint8_t resp[PICO_C_MAX_PAYLOAD + 1u];
    size_t rlen = 0u;
    pico_c_err_t err = run_authenticated_op(client, identity_dir, host_name, pin_alias,
                                            "HOST_LIST", false, resp, PICO_C_MAX_PAYLOAD, &rlen);
    if (err != PICO_C_OK) return err;
    resp[rlen] = '\0';

    size_t cnt = 0u;
    char *save = NULL;
    char *tok = strtok_r((char *)resp, ";", &save);
    while (tok && cnt < PICO_C_MAX_HOSTS) {
        unsigned long id = 0;
        unsigned role = 0, st = 0;
        char pref[9] = {0};
        if (sscanf(tok, "%lu:%u:%u:%8s", &id, &role, &st, pref) != 4) {
            return PICO_C_ERR_FRAMING;
        }
        out_hosts[cnt].host_id = (uint32_t)id;
        out_hosts[cnt].role = (uint8_t)role;
        out_hosts[cnt].status = (uint8_t)st;
        memcpy(out_hosts[cnt].pub_prefix_hex, pref, 9u);
        cnt++;
        tok = strtok_r(NULL, ";", &save);
    }
    *out_count = cnt;
    return PICO_C_OK;
}

pico_c_err_t pico_c_host_revoke(pico_c_client_t *client,
                                const char *identity_dir,
                                const char *admin_name,
                                const char *pin_alias,
                                uint32_t target_host_id) {
    if (target_host_id == 0u) return PICO_C_ERR_BAD_PARAM;
    char op[32];
    snprintf(op, sizeof(op), "HOST_REVOKE:%lu", (unsigned long)target_host_id);
    uint8_t resp[PICO_C_MAX_PAYLOAD + 1u];
    size_t rlen = 0u;
    pico_c_err_t err = run_authenticated_op(client, identity_dir, admin_name, pin_alias,
                                            op, true, resp, PICO_C_MAX_PAYLOAD, &rlen);
    if (err != PICO_C_OK) return err;
    resp[rlen] = '\0';
    unsigned long id = 0;
    if (sscanf((const char *)resp, "REVOKED:%lu", &id) != 1 || (uint32_t)id != target_host_id) {
        return PICO_C_ERR_FRAMING;
    }
    return PICO_C_OK;
}

pico_c_err_t pico_c_get_khw(pico_c_client_t *client,
                            const char *identity_dir,
                            const char *host_name,
                            const uint8_t expected_dev_pub[PICO_C_KEY_BYTES],
                            const uint8_t vault_uuid[PICO_C_UUID_BYTES],
                            const uint8_t vault_salt[PICO_C_SALT_BYTES],
                            uint8_t out_khw[PICO_C_KEY_BYTES]) {
    if (!out_khw) return PICO_C_ERR_BAD_PARAM;
    pico_c_memzero(out_khw, PICO_C_KEY_BYTES);

    if (!client || !identity_dir || !host_name || !expected_dev_pub ||
        !vault_uuid || !vault_salt ||
        pico_c_is_all_zero(expected_dev_pub, PICO_C_KEY_BYTES) ||
        pico_c_is_all_zero(vault_uuid, PICO_C_UUID_BYTES) ||
        pico_c_is_all_zero(vault_salt, PICO_C_SALT_BYTES)) {
        return PICO_C_ERR_BAD_PARAM;
    }

    pico_c_device_info_t info;
    pico_c_err_t err = pico_c_get_info(client, &info);
    if (err != PICO_C_OK) return err;

    if (strcmp(info.profile, "CANDIDATE_TEST_SYNTH") == 0) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_TEST_FW_REJECTED;
    }
    if (strcmp(info.profile, "CANDIDATE_V2") != 0) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_DOWNGRADE;
    }
    if (strcmp(info.fw_state, "CRITICAL_FAIL") == 0) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_CRITICAL_FAIL;
    }
    if (strcmp(info.fw_state, "UNPROVISIONED") == 0) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_NOT_PROVISIONED;
    }
    if (strcmp(info.fw_state, "READY") != 0) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_STATE;
    }

    char op[128];
    memcpy(op, "GET_KHW:", 8u);
    pico_c_hex_encode(vault_uuid, PICO_C_UUID_BYTES, op + 8u);
    op[8u + 32u] = ':';
    pico_c_hex_encode(vault_salt, PICO_C_SALT_BYTES, op + 8u + 32u + 1u);

    uint8_t resp[PICO_C_MAX_PAYLOAD];
    size_t rlen = 0u;
    err = run_authenticated_op_with_pub(client, identity_dir, host_name, expected_dev_pub,
                                        op, true, resp, sizeof(resp), &rlen);
    pico_c_memzero(op, sizeof(op));
    if (err != PICO_C_OK) {
        pico_c_memzero(resp, sizeof(resp));
        pico_c_memzero(out_khw, PICO_C_KEY_BYTES);
        return err;
    }
    if (rlen != PICO_C_KEY_BYTES) {
        pico_c_memzero(resp, sizeof(resp));
        pico_c_memzero(out_khw, PICO_C_KEY_BYTES);
        return PICO_C_ERR_FRAMING;
    }
    memcpy(out_khw, resp, PICO_C_KEY_BYTES);
    pico_c_memzero(resp, sizeof(resp));
    return PICO_C_OK;
}

pico_c_err_t pico_c_get_khw_test(pico_c_client_t *client,
                                 const char *identity_dir,
                                 const char *host_name,
                                 const char *pin_alias,
                                 const uint8_t vault_uuid[PICO_C_UUID_BYTES],
                                 const uint8_t vault_salt[PICO_C_SALT_BYTES],
                                 uint8_t out_khw[PICO_C_KEY_BYTES]) {
    if (!vault_uuid || !vault_salt || !out_khw ||
        pico_c_is_all_zero(vault_uuid, PICO_C_UUID_BYTES) ||
        pico_c_is_all_zero(vault_salt, PICO_C_SALT_BYTES)) {
        return PICO_C_ERR_BAD_PARAM;
    }
    char op[128];
    memcpy(op, "GET_KHW:", 8u);
    pico_c_hex_encode(vault_uuid, PICO_C_UUID_BYTES, op + 8u);
    op[8u + 32u] = ':';
    pico_c_hex_encode(vault_salt, PICO_C_SALT_BYTES, op + 8u + 32u + 1u);

    uint8_t resp[PICO_C_MAX_PAYLOAD];
    size_t rlen = 0u;
    pico_c_err_t err = run_authenticated_op(client, identity_dir, host_name, pin_alias,
                                            op, true, resp, sizeof(resp), &rlen);
    pico_c_memzero(op, sizeof(op));
    if (err != PICO_C_OK) {
        pico_c_memzero(resp, sizeof(resp));
        return err;
    }
    if (rlen != PICO_C_KEY_BYTES) {
        pico_c_memzero(resp, sizeof(resp));
        return PICO_C_ERR_FRAMING;
    }
    memcpy(out_khw, resp, PICO_C_KEY_BYTES);
    pico_c_memzero(resp, sizeof(resp));
    return PICO_C_OK;
}

pico_c_err_t pico_c_factory_reset_test(pico_c_client_t *client) {
    if (!client || !client->transport.is_open) return PICO_C_ERR_STATE;
    emit_phys(client, PICO_C_PHYS_EVT_WAIT_RESET_2X);

    char ftype[16];
    uint8_t pay[PICO_C_MAX_PAYLOAD + 1u];
    size_t plen = 0u;
    pico_c_err_t err = send_cmd_read_frame(client, "FACTORY_RESET", PICO_C_RESET_TIMEOUT_MS,
                                           ftype, pay, PICO_C_MAX_PAYLOAD, &plen);
    if (err != PICO_C_OK) {
        emit_phys(client, (err == PICO_C_ERR_DISCONNECTED) ? PICO_C_PHYS_EVT_DISCONNECTED : PICO_C_PHYS_EVT_TIMEOUT);
        client->state = PICO_C_ST_ERROR;
        return err;
    }
    pay[plen] = '\0';
    if (strcmp(ftype, "ERR") == 0) {
        pico_c_err_t derr = map_device_err((const char *)pay);
        if (derr == PICO_C_ERR_PHYS_TIMEOUT) emit_phys(client, PICO_C_PHYS_EVT_TIMEOUT);
        else if (derr == PICO_C_ERR_PHYS_HELD) emit_phys(client, PICO_C_PHYS_EVT_HELD);
        client->state = PICO_C_ST_ERROR;
        return derr;
    }
    if (strcmp(ftype, "FACTORY_RESET") != 0 || plen != 2u || memcmp(pay, "OK", 2u) != 0) {
        client->state = PICO_C_ST_ERROR;
        return PICO_C_ERR_FRAMING;
    }
    emit_phys(client, PICO_C_PHYS_EVT_DONE);
    client->state = PICO_C_ST_DEVICE_IDENTIFIED;
    return PICO_C_OK;
}
