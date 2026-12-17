#include "hardware_v2.h"
#include "pico_c_client.h"
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void backend_phys_cb(void *u, hardware_v2_phys_event_t evt, const char *op, uint32_t tmo) {
    (void)u;
    if (evt == HW_V2_PHYS_WAIT_START) {
        printf("[BACKEND_PHYS] Aguardando BOOTSEL (%s, %u ms)...\n", op, tmo);
        fflush(stdout);
    } else if (evt == HW_V2_PHYS_DONE) {
        printf("[BACKEND_PHYS] BOOTSEL concluído.\n");
    } else if (evt == HW_V2_PHYS_TIMEOUT) {
        printf("[BACKEND_PHYS] Timeout.\n");
    } else if (evt == HW_V2_PHYS_HELD) {
        printf("[BACKEND_PHYS] Botão preso.\n");
    } else if (evt == HW_V2_PHYS_DISCONNECTED) {
        printf("[BACKEND_PHYS] Desconectado.\n");
    }
}

static void cli_phys_cb(void *u, pico_c_phys_event_t evt) {
    (void)u;
    if (evt == PICO_C_PHYS_EVT_WAIT_SINGLE) {
        printf("[AÇÃO] Pressione e solte BOOTSEL em até 10s...\n");
        fflush(stdout);
    } else if (evt == PICO_C_PHYS_EVT_WAIT_RESET_2X) {
        printf("[AÇÃO] FACTORY_RESET: 2 ciclos BOOTSEL (pressionar+soltar, 3 piscadas, pressionar+soltar)...\n");
        fflush(stdout);
    }
}

static void hex_enc(const uint8_t *in, size_t len, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hx[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hx[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Uso: %s <port> <id_dir> <probe|provision|get-khw|get-khw-b|get-khw-badpin|get-khw-unk|reset> [host]\n", argv[0]);
        return 2;
    }
    if (sodium_init() < 0) return 1;

    const char *port = argv[1];
    const char *dir = argv[2];
    const char *cmd = argv[3];
    const char *host = (argc >= 5) ? argv[4] : "admin1";

    if (strcmp(cmd, "probe") == 0) {
        hardware_v2_detected_proto_t dp = HW_V2_PROTO_UNKNOWN;
        int rc = hardware_v2_probe_protocol(port, 3000u, &dp);
        printf("[PROBE] rc=%d (%s) proto=%d\n", rc, hardware_v2_err_str(rc), (int)dp);
        return (rc == HARDWARE_V2_OK) ? 0 : 1;
    }

    if (strcmp(cmd, "provision") == 0 || strcmp(cmd, "reset") == 0) {
        pico_c_client_t *c = NULL;
        if (pico_c_client_create(&c) != PICO_C_OK) return 1;
        pico_c_client_set_phys_cb(c, cli_phys_cb, NULL);
        if (pico_c_client_open(c, port, 4000u) != PICO_C_OK) {
            pico_c_client_destroy(c);
            return 1;
        }
        int rc = 0;
        if (strcmp(cmd, "reset") == 0) {
            pico_c_err_t perr = pico_c_factory_reset_test(c);
            printf("[RESET] %s\n", pico_c_err_str(perr));
            rc = (perr == PICO_C_OK) ? 0 : 1;
        } else {
            uint8_t dpub[32];
            pico_c_err_t perr = pico_c_provision(c, dir, host, "pico", dpub);
            if (perr == PICO_C_OK) {
                char hx[65];
                hex_enc(dpub, 32u, hx);
                printf("[PROVISION_OK] dev_pub=%s\n", hx);
            } else {
                printf("[PROVISION_ERR] %s\n", pico_c_err_str(perr));
                rc = 1;
            }
        }
        pico_c_client_destroy(c);
        return rc;
    }

    hardware_v2_cand_req_t req;
    memset(&req, 0, sizeof(req));
    req.expected_policy = HW_V2_POLICY_PICOV02M_STRICT;
    req.port = port;
    req.identity_dir = dir;
    req.host_name = (strcmp(cmd, "get-khw-unk") == 0) ? "unk1" : host;
    if (pico_c_pin_load(dir, "pico", req.expected_dev_pub) != PICO_C_OK) {
        fprintf(stderr, "[ERR] pico.pin ausente em %s\n", dir);
        return 1;
    }
    if (strcmp(cmd, "get-khw-badpin") == 0) {
        req.expected_dev_pub[0] ^= 0xFFu;
    }
    for (size_t i = 0; i < 16u; i++) req.vault_uuid[i] = (uint8_t)(i + 1u);
    if (strcmp(cmd, "get-khw-b") == 0) req.vault_uuid[0] ^= 0x55u;
    for (size_t i = 0; i < 32u; i++) req.vault_salt[i] = (uint8_t)(0x20u + i);
    req.timeout_ms = 4000u;
    req.phys_cb = backend_phys_cb;

    uint8_t khw[32];
    hardware_v2_cand_metrics_t m;
    int rc = hardware_v2_candidate_get_khw(&req, khw, &m);
    if (rc == HARDWARE_V2_OK) {
        uint8_t digest[32];
        crypto_hash_sha256(digest, khw, 32u);
        sodium_memzero(khw, sizeof(khw));
        char dh[17];
        hex_enc(digest, 8u, dh);
        sodium_memzero(digest, sizeof(digest));
        printf("[BACKEND_KHW_OK] sha256_prefix=%s open_us=%llu hs_us=%llu enc_us=%llu dec_us=%llu op_us=%llu adapter_us=%llu\n",
               dh,
               (unsigned long long)m.open_us,
               (unsigned long long)m.handshake_us,
               (unsigned long long)m.encrypt_us,
               (unsigned long long)m.decrypt_us,
               (unsigned long long)m.op_total_us,
               (unsigned long long)m.adapter_total_us);
        return 0;
    } else {
        uint8_t z[32] = {0};
        if (memcmp(khw, z, 32u) != 0) {
            fprintf(stderr, "[BUG] out_khw não foi zerado!\n");
            return 2;
        }
        printf("[BACKEND_KHW_ERR] rc=%d (%s)\n", rc, hardware_v2_err_str(rc));
        return 1;
    }
}
