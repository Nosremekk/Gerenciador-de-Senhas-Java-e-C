#define _POSIX_C_SOURCE 200809L
#include "hardware_v2.h"
#include "pico_c_client.h"
#include <sodium.h>
#include <string.h>
#include <time.h>

static uint64_t monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

static bool is_zero_buf(const uint8_t *b, size_t len) {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < len; i++) acc |= b[i];
    return acc == 0u;
}

typedef struct {
    hardware_v2_phys_cb_t cb;
    void *user;
    const char *op;
    uint32_t timeout_ms;
} phys_bridge_ctx_t;

static void phys_bridge_cb(void *u, pico_c_phys_event_t evt) {
    phys_bridge_ctx_t *b = (phys_bridge_ctx_t *)u;
    if (!b || !b->cb) return;
    hardware_v2_phys_event_t hevt = HW_V2_PHYS_WAIT_START;
    switch (evt) {
        case PICO_C_PHYS_EVT_WAIT_SINGLE:
        case PICO_C_PHYS_EVT_WAIT_RESET_2X:
            hevt = HW_V2_PHYS_WAIT_START;
            break;
        case PICO_C_PHYS_EVT_DONE:
            hevt = HW_V2_PHYS_DONE;
            break;
        case PICO_C_PHYS_EVT_TIMEOUT:
            hevt = HW_V2_PHYS_TIMEOUT;
            break;
        case PICO_C_PHYS_EVT_HELD:
            hevt = HW_V2_PHYS_HELD;
            break;
        case PICO_C_PHYS_EVT_DISCONNECTED:
            hevt = HW_V2_PHYS_DISCONNECTED;
            break;
    }
    b->cb(b->user, hevt, b->op, b->timeout_ms);
}

static int map_pico_c_err(pico_c_err_t err) {
    switch (err) {
        case PICO_C_OK: return HARDWARE_V2_OK;
        case PICO_C_ERR_BAD_PARAM:
        case PICO_C_ERR_STATE:
            return HARDWARE_V2_ERR_NULL_PARAM;
        case PICO_C_ERR_IO: return HARDWARE_V2_ERR_OPEN_FAILED;
        case PICO_C_ERR_BUSY: return HARDWARE_V2_ERR_BUSY;
        case PICO_C_ERR_TIMEOUT: return HARDWARE_V2_ERR_TIMEOUT;
        case PICO_C_ERR_DISCONNECTED: return HARDWARE_V2_ERR_DISCONNECTED;
        case PICO_C_ERR_FRAMING: return HARDWARE_V2_ERR_PROTOCOL;
        case PICO_C_ERR_DOWNGRADE: return HARDWARE_V2_ERR_DOWNGRADE_REJECTED;
        case PICO_C_ERR_TEST_FW_REJECTED: return HARDWARE_V2_ERR_TEST_FW_REJECTED;
        case PICO_C_ERR_PIN_MISMATCH:
        case PICO_C_ERR_UNPINNED:
            return HARDWARE_V2_ERR_PIN_MISMATCH;
        case PICO_C_ERR_UNAUTH_HOST:
        case PICO_C_ERR_FORBIDDEN:
            return HARDWARE_V2_ERR_UNAUTH_HOST;
        case PICO_C_ERR_POP_REQUIRED: return HARDWARE_V2_ERR_POP_REQUIRED;
        case PICO_C_ERR_PHYS_TIMEOUT: return HARDWARE_V2_ERR_PHYS_TIMEOUT;
        case PICO_C_ERR_PHYS_HELD: return HARDWARE_V2_ERR_PHYS_HELD;
        case PICO_C_ERR_NOT_PROVISIONED: return HARDWARE_V2_ERR_NOT_PROVISIONED;
        case PICO_C_ERR_CRITICAL_FAIL: return HARDWARE_V2_ERR_CRITICAL_FAIL;
        case PICO_C_ERR_CRYPTO:
        case PICO_C_ERR_NOMEM:
            return HARDWARE_V2_ERR_CRYPTO;
        case PICO_C_ERR_STORAGE:
        case PICO_C_ERR_SYMLINK:
            return HARDWARE_V2_ERR_STORAGE;
        case PICO_C_ERR_ALREADY_PROVISIONED:
        case PICO_C_ERR_DEVICE_ERR:
        case PICO_C_ERR_KHW_DISABLED:
            return HARDWARE_V2_ERR_DEVICE_ERROR;
    }
    return HARDWARE_V2_ERR_PROTOCOL;
}

const char *hardware_v2_err_str(int err) {
    switch (err) {
        case HARDWARE_V2_OK: return "OK";
        case HARDWARE_V2_ERR_NULL_PARAM: return "NULL_OR_BAD_PARAM";
        case HARDWARE_V2_ERR_OPEN_FAILED: return "OPEN_FAILED";
        case HARDWARE_V2_ERR_TIMEOUT: return "TIMEOUT";
        case HARDWARE_V2_ERR_DISCONNECTED: return "DISCONNECTED";
        case HARDWARE_V2_ERR_PROTOCOL: return "PROTOCOL_ERROR";
        case HARDWARE_V2_ERR_AUTH_FAILED: return "AUTH_FAILED";
        case HARDWARE_V2_ERR_DEVICE_ERROR: return "DEVICE_ERROR";
        case HARDWARE_V2_ERR_DOWNGRADE_REJECTED: return "DOWNGRADE_REJECTED";
        case HARDWARE_V2_ERR_BUSY: return "PORT_BUSY";
        case HARDWARE_V2_ERR_PERMISSION: return "PERMISSION_DENIED";
        case HARDWARE_V2_ERR_TEST_FW_REJECTED: return "TEST_FIRMWARE_REJECTED";
        case HARDWARE_V2_ERR_PIN_MISMATCH: return "PIN_MISMATCH";
        case HARDWARE_V2_ERR_UNAUTH_HOST: return "UNAUTH_HOST";
        case HARDWARE_V2_ERR_POP_REQUIRED: return "POP_REQUIRED";
        case HARDWARE_V2_ERR_PHYS_TIMEOUT: return "PHYS_TIMEOUT";
        case HARDWARE_V2_ERR_PHYS_HELD: return "PHYS_HELD";
        case HARDWARE_V2_ERR_NOT_PROVISIONED: return "NOT_PROVISIONED";
        case HARDWARE_V2_ERR_CRITICAL_FAIL: return "CRITICAL_FAIL";
        case HARDWARE_V2_ERR_CRYPTO: return "CRYPTO_ERROR";
        case HARDWARE_V2_ERR_STORAGE: return "STORAGE_ERROR";
    }
    return "UNKNOWN";
}

int hardware_v2_probe_protocol(const char *port,
                               uint32_t timeout_ms,
                               hardware_v2_detected_proto_t *out_proto) {
    if (!port || !out_proto) return HARDWARE_V2_ERR_NULL_PARAM;
    *out_proto = HW_V2_PROTO_UNKNOWN;

    pico_c_client_t *c = NULL;
    pico_c_err_t err = pico_c_client_create(&c);
    if (err != PICO_C_OK) return map_pico_c_err(err);

    uint32_t tmo = (timeout_ms > 0u) ? timeout_ms : PICO_C_DEFAULT_IO_MS;
    err = pico_c_client_open(c, port, tmo);
    if (err != PICO_C_OK) {
        pico_c_client_destroy(c);
        return map_pico_c_err(err);
    }

    pico_c_device_info_t info;
    err = pico_c_get_info(c, &info);
    pico_c_client_destroy(c);

    if (err == PICO_C_OK) {
        if (strcmp(info.profile, "CANDIDATE_V2") == 0) {
            *out_proto = HW_V2_PROTO_PICOV02M;
            return HARDWARE_V2_OK;
        }
        if (strcmp(info.profile, "CANDIDATE_TEST_SYNTH") == 0) {
            *out_proto = HW_V2_PROTO_PICOV02M_TEST;
            return HARDWARE_V2_OK;
        }
        return HARDWARE_V2_ERR_PROTOCOL;
    }

    /* Descoberta preliminar legada caso INFO não seja PICOV02M */
    int legacy_ver = 0;
    int lrc = hardware_v2_probe_version(port, (int)tmo, &legacy_ver);
    if (lrc == HARDWARE_V2_OK) {
        if (legacy_ver == 2) *out_proto = HW_V2_PROTO_PICOV02_LEGACY;
        else if (legacy_ver == 1) *out_proto = HW_V2_PROTO_V1_LEGACY;
        return HARDWARE_V2_OK;
    }
    return map_pico_c_err(err);
}

int hardware_v2_candidate_get_khw(const hardware_v2_cand_req_t *req,
                                  uint8_t out_khw[HARDWARE_V2_KEY_BYTES],
                                  hardware_v2_cand_metrics_t *out_metrics) {
    if (out_khw) sodium_memzero(out_khw, HARDWARE_V2_KEY_BYTES);
    if (out_metrics) memset(out_metrics, 0, sizeof(*out_metrics));

    if (!req || !out_khw || !req->port || !req->identity_dir || !req->host_name ||
        is_zero_buf(req->expected_dev_pub, HARDWARE_V2_KEY_BYTES) ||
        is_zero_buf(req->vault_uuid, HARDWARE_V2_UUID_BYTES) ||
        is_zero_buf(req->vault_salt, HARDWARE_V2_SALT_BYTES)) {
        return HARDWARE_V2_ERR_NULL_PARAM;
    }

    if (req->expected_policy == HW_V2_POLICY_LEGACY_PICOV02) {
        return HARDWARE_V2_ERR_PROTOCOL;
    }
#if !defined(HW_V2_ENABLE_TEST_PROFILE) || (HW_V2_ENABLE_TEST_PROFILE != 1)
    if (req->expected_policy == HW_V2_POLICY_PICOV02M_TEST_ALLOW) {
        return HARDWARE_V2_ERR_TEST_FW_REJECTED;
    }
#endif
    if (req->expected_policy != HW_V2_POLICY_PICOV02M_STRICT
#if defined(HW_V2_ENABLE_TEST_PROFILE) && (HW_V2_ENABLE_TEST_PROFILE == 1)
        && req->expected_policy != HW_V2_POLICY_PICOV02M_TEST_ALLOW
#endif
    ) {
        return HARDWARE_V2_ERR_NULL_PARAM;
    }

    uint64_t t_ad0 = monotonic_us();
    pico_c_client_t *c = NULL;
    pico_c_err_t err = pico_c_client_create(&c);
    if (err != PICO_C_OK) return map_pico_c_err(err);

    phys_bridge_ctx_t bridge = {
        .cb = req->phys_cb,
        .user = req->phys_user,
        .op = "GET_KHW",
        .timeout_ms = 10000u
    };
    if (req->phys_cb) {
        pico_c_client_set_phys_cb(c, phys_bridge_cb, &bridge);
    }

    uint32_t tmo = (req->timeout_ms > 0u) ? req->timeout_ms : PICO_C_DEFAULT_IO_MS;
    err = pico_c_client_open(c, req->port, tmo);
    if (err != PICO_C_OK) {
        pico_c_client_destroy(c);
        return map_pico_c_err(err);
    }

    if (req->expected_policy == HW_V2_POLICY_PICOV02M_STRICT) {
        err = pico_c_get_khw(c, req->identity_dir, req->host_name,
                             req->expected_dev_pub,
                             req->vault_uuid, req->vault_salt, out_khw);
    } else {
        /* Somente quando HW_V2_ENABLE_TEST_PROFILE == 1 */
        pico_c_device_info_t info;
        err = pico_c_get_info(c, &info);
        if (err == PICO_C_OK) {
            if (strcmp(info.profile, "CANDIDATE_V2") != 0 &&
                strcmp(info.profile, "CANDIDATE_TEST_SYNTH") != 0) {
                err = PICO_C_ERR_DOWNGRADE;
            } else {
                err = pico_c_pin_save(req->identity_dir, "test_pico", req->expected_dev_pub, true);
                if (err == PICO_C_OK) {
                    err = pico_c_get_khw_test(c, req->identity_dir, req->host_name,
                                              "test_pico", req->vault_uuid, req->vault_salt, out_khw);
                }
            }
        }
    }

    if (out_metrics) {
        pico_c_metrics_t m = pico_c_client_last_metrics(c);
        out_metrics->open_us = m.open_us;
        out_metrics->handshake_us = m.handshake_us;
        out_metrics->encrypt_us = m.encrypt_us;
        out_metrics->decrypt_us = m.decrypt_us;
        out_metrics->op_total_us = m.op_total_us;
        out_metrics->adapter_total_us = monotonic_us() - t_ad0;
    }

    pico_c_client_destroy(c);
    if (err != PICO_C_OK) {
        sodium_memzero(out_khw, HARDWARE_V2_KEY_BYTES);
    }
    return map_pico_c_err(err);
}
