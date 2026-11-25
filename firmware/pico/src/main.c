#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "pico/stdlib.h"
#include "pico/stdio_usb.h"
#include "hardware/flash.h"
#include "hardware/sync.h"
#include <noise/protocol.h>

#include "pico_led.h"
#include "bootsel_btn.h"
#include "crypto_selftest.h"
#include "pico_drbg.h"
#include "pico_persist.h"
#include "pico_allowlist.h"
#include "pico_rosc.h"
#include "pico_protocol.h"

extern char __flash_binary_end;
pico_drbg_t g_candidate_drbg;
static pico_rng_record_t g_rng_rec;
static pico_cfg_record_t g_cfg_rec;
static uint32_t g_boot_ratchet_us = 0u;
static pico_proto_ctx_t g_proto_ctx;

#if defined(PROFILE_CANDIDATE_TEST_SYNTH) && (PROFILE_CANDIDATE_TEST_SYNTH == 1)
static const uint8_t SYNTH_KHW[32] = {
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33
};
#endif

static int rp2040_flash_read(void *ctx, uint32_t offset, uint8_t *buf, size_t len) {
    (void)ctx;
    if (offset + len > PICO_FLASH_TOTAL_BYTES) return -1;
    memcpy(buf, (const void *)(XIP_BASE + offset), len);
    return 0;
}

static int __no_inline_not_in_flash_func(rp2040_flash_erase_ram)(uint32_t offset) {
    uint32_t flags = save_and_disable_interrupts();
    flash_range_erase(offset, FLASH_SECTOR_SIZE);
    restore_interrupts(flags);
    return 0;
}

static int __no_inline_not_in_flash_func(rp2040_flash_prog_ram)(uint32_t offset, const uint8_t *buf, size_t len) {
    uint32_t flags = save_and_disable_interrupts();
    flash_range_program(offset, buf, len);
    restore_interrupts(flags);
    return 0;
}

static int rp2040_flash_erase(void *ctx, uint32_t offset) {
    (void)ctx;
    if ((offset % FLASH_SECTOR_SIZE) != 0u || offset < PICO_PERSIST_BASE_OFF ||
        offset + FLASH_SECTOR_SIZE > PICO_FLASH_TOTAL_BYTES) {
        return -1;
    }
    if ((uintptr_t)&__flash_binary_end >= (uintptr_t)(XIP_BASE + PICO_PERSIST_BASE_OFF)) {
        return -2;
    }
    return rp2040_flash_erase_ram(offset);
}

static int rp2040_flash_program(void *ctx, uint32_t offset, const uint8_t *buf, size_t len) {
    (void)ctx;
    if ((offset % FLASH_PAGE_SIZE) != 0u || (len % FLASH_PAGE_SIZE) != 0u ||
        offset < PICO_PERSIST_BASE_OFF || offset + len > PICO_FLASH_TOTAL_BYTES) {
        return -1;
    }
    if ((uintptr_t)&__flash_binary_end >= (uintptr_t)(XIP_BASE + PICO_PERSIST_BASE_OFF)) {
        return -2;
    }
    return rp2040_flash_prog_ram(offset, buf, len);
}

static const pico_flash_ops_t g_rp2040_flash_ops = {
    rp2040_flash_read,
    rp2040_flash_erase,
    rp2040_flash_program,
    NULL
};

static bool drbg_boot_ratchet_and_instantiate(void) {
    uint64_t t0 = time_us_64();
    uint8_t drbg_seed[32];
    pico_persist_err_t perr = pico_rng_ratchet_and_commit(&g_rp2040_flash_ops, &g_rng_rec, drbg_seed);
    if (perr != PERSIST_OK) {
        pico_secure_wipe(drbg_seed, sizeof(drbg_seed));
        return false;
    }
    uint8_t addin[32];
    bool has_rosc = pico_rosc_collect_conditioned(addin);
    static const char pers[] = "PICOV02_CANDIDATE_DRBG_V2";
    pico_drbg_err_t derr = pico_drbg_instantiate(
        &g_candidate_drbg, drbg_seed, sizeof(drbg_seed),
        (const uint8_t *)&g_rng_rec.generation, sizeof(g_rng_rec.generation),
        has_rosc ? addin : (const uint8_t *)pers, has_rosc ? 32u : (sizeof(pers) - 1u)
    );
    pico_secure_wipe(drbg_seed, sizeof(drbg_seed));
    pico_secure_wipe(addin, sizeof(addin));
    g_boot_ratchet_us = (uint32_t)(time_us_64() - t0);
    return derr == PICO_DRBG_OK;
}

static pico_led_state_t fw_to_led(pico_fw_state_t st) {
    switch (st) {
        case FW_ST_INIT: return LED_ST_INIT;
        case FW_ST_UNPROVISIONED: return LED_ST_UNPROVISIONED;
        case FW_ST_READY:
        case FW_ST_HANDSHAKE:
        case FW_ST_SESSION_AUTH:
        case FW_ST_SESSION_CLOSING:
            return LED_ST_READY;
        case FW_ST_WAIT_PHYS_CONFIRM: return LED_ST_WAIT_CONFIRM;
        case FW_ST_OP_AUTHORIZED: return LED_ST_OP_OK;
        case FW_ST_ERROR: return LED_ST_ERROR;
        case FW_ST_CRITICAL_FAIL: return LED_ST_CRITICAL_FAIL;
    }
    return LED_ST_ERROR;
}

static int read_usb_line_raw(char *line, size_t cap, uint32_t timeout_ms, pico_led_state_t idle_led) {
    size_t pos = 0;
    absolute_time_t deadline = delayed_by_us(get_absolute_time(), (uint64_t)timeout_ms * 1000ULL);
    while (absolute_time_diff_us(get_absolute_time(), deadline) > 0) {
        int ch = getchar_timeout_us(20000);
        if (ch == PICO_ERROR_TIMEOUT) {
            if (pos == 0) pico_led_tick(idle_led);
            continue;
        }
        if (ch == '\n' || ch == '\r') {
            if (pos == 0) continue;
            line[pos] = '\0';
            return (int)pos;
        }
        if (ch == '\0' || pos >= cap - 1u) return -2;
        line[pos++] = (char)ch;
    }
    return -1;
}

static bool ops_is_rng_ready(void *u) { (void)u; return pico_drbg_is_ready(&g_candidate_drbg); }
static int ops_get_dev_priv(void *u, uint8_t o[32]) { (void)u; memcpy(o, g_cfg_rec.dev_priv, 32u); return 0; }
static const pico_host_entry_t *ops_lookup_host(void *u, const uint8_t pub[32]) {
    (void)u;
    return pico_al_find_by_pub(&g_cfg_rec, pub);
}
static pico_al_err_t ops_add_host(void *u, uint8_t role, const uint8_t pub[32], uint32_t *out_id) {
    (void)u;
    return pico_al_add_pending(&g_rp2040_flash_ops, &g_cfg_rec, role, pub, out_id);
}
static pico_al_err_t ops_confirm_pop(void *u, uint32_t host_id) {
    (void)u;
    return pico_al_confirm_pop(&g_rp2040_flash_ops, &g_cfg_rec, host_id);
}
static pico_al_err_t ops_revoke_host(void *u, uint32_t host_id) {
    (void)u;
    return pico_al_revoke(&g_rp2040_flash_ops, &g_cfg_rec, host_id);
}
static int ops_format_host_list(void *u, uint32_t caller_id, uint8_t caller_role, char *out, size_t cap) {
    (void)u;
    size_t pos = 0;
    for (size_t i = 0; i < g_cfg_rec.host_count && i < PICO_MAX_HOSTS; i++) {
        const pico_host_entry_t *e = &g_cfg_rec.hosts[i];
        if (e->status == HOST_ST_EMPTY) continue;
        if (caller_role != HOST_ROLE_ADMIN && e->host_id != caller_id) continue;
        int w = snprintf(out + pos, cap - pos, "%s%lu:%u:%u:%02x%02x%02x%02x",
                         (pos > 0 ? ";" : ""),
                         (unsigned long)e->host_id, (unsigned)e->role, (unsigned)e->status,
                         e->pub[0], e->pub[1], e->pub[2], e->pub[3]);
        if (w < 0 || pos + (size_t)w >= cap) break;
        pos += (size_t)w;
    }
    return (int)pos;
}
static int ops_get_khw(void *u, uint8_t o[32]) {
    (void)u;
#if defined(PROFILE_CANDIDATE_TEST_SYNTH) && (PROFILE_CANDIDATE_TEST_SYNTH == 1)
    memcpy(o, SYNTH_KHW, 32u);
    return 0;
#else
    (void)o;
    return -1;
#endif
}
static pico_phys_status_t ops_wait_phys(void *u, uint32_t timeout_ms) {
    (void)u;
    bootsel_result_t r = bootsel_wait_physical_confirmation(timeout_ms);
    if (r == BOOTSEL_OK) return PROTO_PHYS_OK;
    if (r == BOOTSEL_ERR_HELD_ON_START) return PROTO_PHYS_HELD;
    if (r == BOOTSEL_ERR_USB_DISCONNECTED) return PROTO_PHYS_DISCONNECTED;
    return PROTO_PHYS_TIMEOUT;
}
static int ops_read_line(void *u, char *b, size_t c, uint32_t t) {
    (void)u;
    return read_usb_line_raw(b, c, t, fw_to_led(g_proto_ctx.base_state));
}
static void ops_send_line(void *u, const char *l) {
    (void)u;
    fputs(l, stdout);
    fflush(stdout);
}
static void ops_on_state(void *u, pico_fw_state_t st) {
    (void)u;
    if (st == FW_ST_OP_AUTHORIZED || st == FW_ST_ERROR || st == FW_ST_CRITICAL_FAIL) {
        pico_led_signal(fw_to_led(st));
    }
}

static const pico_proto_ops_t g_proto_ops = {
    NULL,
    ops_is_rng_ready,
    ops_get_dev_priv,
    ops_lookup_host,
    ops_add_host,
    ops_confirm_pop,
    ops_revoke_host,
    ops_format_host_list,
    ops_get_khw,
    ops_wait_phys,
    ops_read_line,
    ops_send_line,
    ops_on_state
};

static int hex_decode_exact(const char *hex, uint8_t *out, size_t expected_bytes) {
    if (!hex || strlen(hex) != expected_bytes * 2u) return -1;
    for (size_t i = 0; i < expected_bytes; i++) {
        unsigned int b = 0;
        if (sscanf(hex + (i * 2u), "%02x", &b) != 1) return -1;
        out[i] = (uint8_t)b;
    }
    return 0;
}

int main(void) {
    stdio_init_all();
    pico_led_init();
    pico_led_signal(LED_ST_INIT);

    if (noise_init() != NOISE_ERROR_NONE) {
        pico_led_signal(LED_ST_CRITICAL_FAIL);
        panic("Falha ao inicializar Noise-C");
    }

    pico_drbg_wipe(&g_candidate_drbg);
    pico_secure_wipe(&g_rng_rec, sizeof(g_rng_rec));
    pico_secure_wipe(&g_cfg_rec, sizeof(g_cfg_rec));

    pico_fw_state_t initial_base = FW_ST_READY;
    if ((uintptr_t)&__flash_binary_end >= (uintptr_t)(XIP_BASE + PICO_PERSIST_BASE_OFF)) {
        initial_base = FW_ST_CRITICAL_FAIL;
    } else {
        int rs = -1, cs = -1;
        pico_persist_err_t rerr = pico_rng_load(&g_rp2040_flash_ops, &g_rng_rec, &rs);
        pico_persist_err_t cerr = pico_cfg_load(&g_rp2040_flash_ops, &g_cfg_rec, &cs);
        if (rerr == PERSIST_ERR_UNPROVISIONED && cerr == PERSIST_ERR_UNPROVISIONED) {
            initial_base = FW_ST_UNPROVISIONED;
        } else if (rerr != PERSIST_OK || cerr != PERSIST_OK || !drbg_boot_ratchet_and_instantiate()) {
            initial_base = FW_ST_CRITICAL_FAIL;
        }
    }

    pico_proto_init(&g_proto_ctx, initial_base, &g_proto_ops);
    pico_led_signal(fw_to_led(initial_base));

    char line[PICO_PROTO_MAX_LINE + 2u];
    for (;;) {
        int rlen = read_usb_line_raw(line, sizeof(line), 500u, fw_to_led(g_proto_ctx.base_state));
        if (rlen <= 0) {
            if (rlen == -2) {
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"BAD_FRAME", 9u);
                pico_led_signal(LED_ST_ERROR);
            }
            continue;
        }

        if (strcmp(line, "INFO") == 0) {
            char info[160];
            const char *st_str = (g_proto_ctx.base_state == FW_ST_READY) ? "READY" :
                                 (g_proto_ctx.base_state == FW_ST_UNPROVISIONED) ? "UNPROVISIONED" : "CRITICAL_FAIL";
#if defined(PROFILE_CANDIDATE_TEST_SYNTH) && (PROFILE_CANDIDATE_TEST_SYNTH == 1)
            const char *prof = "CANDIDATE_TEST_SYNTH";
#else
            const char *prof = "CANDIDATE_V2";
#endif
            int n = snprintf(info, sizeof(info),
                             "%s|STATE=%s|RNG_GEN=%llu|CFG_GEN=%llu|HOSTS=%u|RATCHET_US=%lu|LED=%d|BOOTSEL=1",
                             prof, st_str,
                             (unsigned long long)g_rng_rec.generation,
                             (unsigned long long)g_cfg_rec.generation,
                             (unsigned)g_cfg_rec.host_count,
                             (unsigned long)g_boot_ratchet_us,
                             pico_led_is_available() ? 1 : 0);
            pico_proto_send_frame(&g_proto_ctx, "INFO", (const uint8_t *)info, (size_t)n);
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

        if (strcmp(line, "SELFTEST") == 0) {
            crypto_selftest_report_t rep;
            crypto_run_selftests(&rep, pico_drbg_is_ready(&g_candidate_drbg));
            char msg[160];
            int n = snprintf(msg, sizeof(msg),
                             "%s;sha256=%d;hmac=%d;hkdf=%d;x25519=%d;poly1305=%d;chachapoly=%d;drbg=%d;ik_vec=%d;ik_loop=%d",
                             rep.all_ok ? "PASS" : "FAIL",
                             rep.sha256_ok, rep.hmac_sha256_ok, rep.hkdf_sha256_ok,
                             rep.x25519_ok, rep.poly1305_ok, rep.chachapoly_ok,
                             rep.hmac_drbg_ok, rep.noise_ik_cacophony_ok, rep.noise_ik_loopback_ok);
            pico_proto_send_frame(&g_proto_ctx, "SELFTEST", (const uint8_t *)msg, (size_t)n);
            pico_led_signal(rep.all_ok ? LED_ST_OP_OK : LED_ST_ERROR);
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

        if (strcmp(line, "BENCH") == 0) {
            crypto_bench_report_t b;
            crypto_run_benchmarks(&b, pico_drbg_is_ready(&g_candidate_drbg));
            char msg[160];
            int n = snprintf(msg, sizeof(msg),
                             "x25519_us=%lu;ik_hs_us=%lu;enc32_us=%lu;dec32_us=%lu;drbg_inst_us=%lu;drbg_32_us=%lu;drbg_256_us=%lu",
                             (unsigned long)b.x25519_us, (unsigned long)b.noise_ik_hs_us,
                             (unsigned long)b.chachapoly_enc32_us, (unsigned long)b.chachapoly_dec32_us,
                             (unsigned long)b.drbg_inst_us, (unsigned long)b.drbg_gen32_us, (unsigned long)b.drbg_gen256_us);
            pico_proto_send_frame(&g_proto_ctx, "BENCH", (const uint8_t *)msg, (size_t)n);
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

        if (strcmp(line, "PUBKEY") == 0) {
            if (g_proto_ctx.base_state != FW_ST_READY) {
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"NOT_PROVISIONED", 15u);
                pico_led_signal(LED_ST_ERROR);
                pico_secure_wipe(line, sizeof(line));
                continue;
            }
            NoiseDHState *dh = NULL;
            uint8_t pub[32];
            if (noise_dhstate_new_by_name(&dh, "25519") == NOISE_ERROR_NONE &&
                noise_dhstate_set_keypair_private(dh, g_cfg_rec.dev_priv, 32u) == NOISE_ERROR_NONE &&
                noise_dhstate_get_public_key(dh, pub, 32u) == NOISE_ERROR_NONE) {
                pico_proto_send_frame(&g_proto_ctx, "PUBKEY", pub, 32u);
            } else {
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"PUBKEY_FAIL", 11u);
            }
            if (dh) noise_dhstate_free(dh);
            pico_secure_wipe(pub, sizeof(pub));
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

        if (strncmp(line, "PROVISION:", 10) == 0) {
            if (g_proto_ctx.base_state != FW_ST_UNPROVISIONED) {
                const char *ec = (g_proto_ctx.base_state == FW_ST_READY) ? "ALREADY_PROVISIONED" : "CRITICAL_FAIL_RESET_REQ";
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)ec, strlen(ec));
                pico_led_signal(LED_ST_ERROR);
                pico_secure_wipe(line, sizeof(line));
                continue;
            }
            uint8_t pdata[64]; /* 32B init_state + 32B admin_pub */
            if (hex_decode_exact(line + 10, pdata, 64u) != 0) {
                pico_secure_wipe(pdata, sizeof(pdata));
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"BAD_PROVISION", 13u);
                pico_led_signal(LED_ST_ERROR);
                pico_secure_wipe(line, sizeof(line));
                continue;
            }
            pico_secure_wipe(line, sizeof(line));
            bootsel_result_t bres = bootsel_wait_physical_confirmation(PICO_PROTO_PHYS_TIMEOUT_MS);
            if (bres != BOOTSEL_OK) {
                pico_secure_wipe(pdata, sizeof(pdata));
                pico_proto_send_frame(&g_proto_ctx, "ERR",
                                      (const uint8_t *)(bres == BOOTSEL_ERR_HELD_ON_START ? "PHYS_HELD" : "PHYS_TIMEOUT"),
                                      (bres == BOOTSEL_ERR_HELD_ON_START ? 9u : 12u));
                pico_led_signal(LED_ST_ERROR);
                continue;
            }

            /* 1. Provisiona RNG A/B e executa primeiro ratchet antes de gerar S_dev e khw_root */
            int rs = -1;
            if (pico_rng_provision(&g_rp2040_flash_ops, pdata) != PERSIST_OK ||
                pico_rng_load(&g_rp2040_flash_ops, &g_rng_rec, &rs) != PERSIST_OK ||
                !drbg_boot_ratchet_and_instantiate()) {
                pico_secure_wipe(pdata, sizeof(pdata));
                pico_proto_init(&g_proto_ctx, FW_ST_CRITICAL_FAIL, &g_proto_ops);
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"RNG_PROV_FAIL", 13u);
                pico_led_signal(LED_ST_CRITICAL_FAIL);
                continue;
            }

            /* 2. Gera S_dev e khw_root independentemente via HMAC-DRBG */
            uint8_t dev_priv[32], khw_root[32], rosc_add[32];
            bool has_rosc = pico_rosc_collect_conditioned(rosc_add);
            if (pico_drbg_generate(&g_candidate_drbg, dev_priv, 32u, has_rosc ? rosc_add : NULL, has_rosc ? 32u : 0u) != PICO_DRBG_OK ||
                pico_drbg_generate(&g_candidate_drbg, khw_root, 32u, NULL, 0u) != PICO_DRBG_OK) {
                pico_secure_wipe(pdata, sizeof(pdata));
                pico_secure_wipe(dev_priv, sizeof(dev_priv));
                pico_secure_wipe(khw_root, sizeof(khw_root));
                pico_secure_wipe(rosc_add, sizeof(rosc_add));
                pico_proto_init(&g_proto_ctx, FW_ST_CRITICAL_FAIL, &g_proto_ops);
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"KEYGEN_FAIL", 11u);
                continue;
            }
            pico_secure_wipe(rosc_add, sizeof(rosc_add));

            int cs = -1;
            if (pico_cfg_provision(&g_rp2040_flash_ops, dev_priv, khw_root, pdata + 32) != PERSIST_OK ||
                pico_cfg_load(&g_rp2040_flash_ops, &g_cfg_rec, &cs) != PERSIST_OK) {
                pico_secure_wipe(pdata, sizeof(pdata));
                pico_secure_wipe(dev_priv, sizeof(dev_priv));
                pico_secure_wipe(khw_root, sizeof(khw_root));
                pico_proto_init(&g_proto_ctx, FW_ST_CRITICAL_FAIL, &g_proto_ops);
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"CFG_PROV_FAIL", 13u);
                continue;
            }

            pico_secure_wipe(pdata, sizeof(pdata));
            pico_secure_wipe(dev_priv, sizeof(dev_priv));
            pico_secure_wipe(khw_root, sizeof(khw_root));

            pico_proto_init(&g_proto_ctx, FW_ST_READY, &g_proto_ops);
            pico_proto_send_frame(&g_proto_ctx, "PROVISION", (const uint8_t *)"OK", 2u);
            pico_led_signal(LED_ST_OP_OK);
            continue;
        }

        if (strcmp(line, "FACTORY_RESET") == 0) {
            pico_secure_wipe(line, sizeof(line));
            bootsel_result_t bres = bootsel_wait_reinforced_reset(15000u);
            if (bres != BOOTSEL_OK) {
                pico_proto_send_frame(&g_proto_ctx, "ERR",
                                      (const uint8_t *)(bres == BOOTSEL_ERR_HELD_ON_START ? "PHYS_HELD" : "PHYS_TIMEOUT"),
                                      (bres == BOOTSEL_ERR_HELD_ON_START ? 9u : 12u));
                pico_led_signal(LED_ST_ERROR);
                continue;
            }
            pico_drbg_wipe(&g_candidate_drbg);
            pico_secure_wipe(&g_rng_rec, sizeof(g_rng_rec));
            pico_secure_wipe(&g_cfg_rec, sizeof(g_cfg_rec));
            if (pico_persist_erase_all(&g_rp2040_flash_ops) != PERSIST_OK) {
                pico_proto_init(&g_proto_ctx, FW_ST_CRITICAL_FAIL, &g_proto_ops);
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"RESET_ERASE_FAIL", 16u);
                pico_led_signal(LED_ST_CRITICAL_FAIL);
                continue;
            }
            pico_proto_init(&g_proto_ctx, FW_ST_UNPROVISIONED, &g_proto_ops);
            pico_proto_send_frame(&g_proto_ctx, "FACTORY_RESET", (const uint8_t *)"OK", 2u);
            pico_led_signal(LED_ST_OP_OK);
            continue;
        }

        pico_proto_handle_msg1(&g_proto_ctx, line);
        pico_secure_wipe(line, sizeof(line));
    }
    return 0;
}
