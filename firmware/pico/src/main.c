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
#include "pico_rosc.h"
#include "pico_protocol.h"

extern char __flash_binary_end;
pico_drbg_t g_candidate_drbg;
static pico_persist_record_t g_persist_rec;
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
    if ((offset % FLASH_SECTOR_SIZE) != 0u || offset < PICO_PERSIST_SLOT_A_OFF ||
        offset + FLASH_SECTOR_SIZE > PICO_FLASH_TOTAL_BYTES) {
        return -1;
    }
    if ((uintptr_t)&__flash_binary_end >= (uintptr_t)(XIP_BASE + PICO_PERSIST_SLOT_A_OFF)) {
        return -2;
    }
    return rp2040_flash_erase_ram(offset);
}

static int rp2040_flash_program(void *ctx, uint32_t offset, const uint8_t *buf, size_t len) {
    (void)ctx;
    if ((offset % FLASH_PAGE_SIZE) != 0u || (len % FLASH_PAGE_SIZE) != 0u ||
        offset < PICO_PERSIST_SLOT_A_OFF || offset + len > PICO_FLASH_TOTAL_BYTES) {
        return -1;
    }
    if ((uintptr_t)&__flash_binary_end >= (uintptr_t)(XIP_BASE + PICO_PERSIST_SLOT_A_OFF)) {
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
    pico_persist_err_t perr = pico_persist_ratchet_and_commit(&g_rp2040_flash_ops, &g_persist_rec, drbg_seed);
    if (perr != PERSIST_OK) {
        pico_secure_wipe(drbg_seed, sizeof(drbg_seed));
        return false;
    }
    uint8_t addin[32];
    bool has_rosc = pico_rosc_collect_conditioned(addin);
    static const char pers[] = "PICOV02_CANDIDATE_DRBG_V1";
    pico_drbg_err_t derr = pico_drbg_instantiate(
        &g_candidate_drbg, drbg_seed, sizeof(drbg_seed),
        (const uint8_t *)&g_persist_rec.generation, sizeof(g_persist_rec.generation),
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

static bool ops_is_rng_ready(void *user) {
    (void)user;
    return pico_drbg_is_ready(&g_candidate_drbg);
}

static int ops_get_dev_priv(void *user, uint8_t out_priv[32]) {
    (void)user;
    memcpy(out_priv, g_persist_rec.dev_priv, 32u);
    return 0;
}

static bool ops_is_host_allowed(void *user, const uint8_t host_pub[32]) {
    (void)user;
    uint8_t diff = 0;
    for (size_t i = 0; i < 32u; i++) {
        diff |= (uint8_t)(host_pub[i] ^ g_persist_rec.host_pub[i]);
    }
    return diff == 0;
}

static int ops_get_khw(void *user, uint8_t out_khw[32]) {
    (void)user;
#if defined(PROFILE_CANDIDATE_TEST_SYNTH) && (PROFILE_CANDIDATE_TEST_SYNTH == 1)
    memcpy(out_khw, SYNTH_KHW, 32u);
    return 0;
#else
    /* Perfil CANDIDATE fail-closed até provisionamento definitivo (FASE 3.10.4.1.2-B) */
    (void)out_khw;
    return -1;
#endif
}

static pico_phys_status_t ops_wait_phys(void *user, uint32_t timeout_ms) {
    (void)user;
    bootsel_result_t r = bootsel_wait_physical_confirmation(timeout_ms);
    if (r == BOOTSEL_OK) return PROTO_PHYS_OK;
    if (r == BOOTSEL_ERR_HELD_ON_START) return PROTO_PHYS_HELD;
    if (r == BOOTSEL_ERR_USB_DISCONNECTED) return PROTO_PHYS_DISCONNECTED;
    return PROTO_PHYS_TIMEOUT;
}

static int ops_read_line(void *user, char *buf, size_t cap, uint32_t timeout_ms) {
    (void)user;
    return read_usb_line_raw(buf, cap, timeout_ms, fw_to_led(g_proto_ctx.base_state));
}

static void ops_send_line(void *user, const char *line) {
    (void)user;
    fputs(line, stdout);
    fflush(stdout);
}

static void ops_on_state(void *user, pico_fw_state_t st) {
    (void)user;
    if (st == FW_ST_OP_AUTHORIZED || st == FW_ST_ERROR || st == FW_ST_CRITICAL_FAIL) {
        pico_led_signal(fw_to_led(st));
    }
}

static const pico_proto_ops_t g_proto_ops = {
    NULL,
    ops_is_rng_ready,
    ops_get_dev_priv,
    ops_is_host_allowed,
    ops_get_khw,
    ops_wait_phys,
    ops_read_line,
    ops_send_line,
    ops_on_state
};

#if defined(PROFILE_CANDIDATE_TEST_SYNTH) && (PROFILE_CANDIDATE_TEST_SYNTH == 1)
static int hex_decode_exact(const char *hex, uint8_t *out, size_t expected_bytes) {
    if (!hex || strlen(hex) != expected_bytes * 2u) return -1;
    for (size_t i = 0; i < expected_bytes; i++) {
        unsigned int b = 0;
        if (sscanf(hex + (i * 2u), "%02x", &b) != 1) return -1;
        out[i] = (uint8_t)b;
    }
    return 0;
}
#endif

int main(void) {
    stdio_init_all();
    pico_led_init();
    pico_led_signal(LED_ST_INIT);

    if (noise_init() != NOISE_ERROR_NONE) {
        pico_led_signal(LED_ST_CRITICAL_FAIL);
        panic("Falha ao inicializar Noise-C");
    }

    pico_drbg_wipe(&g_candidate_drbg);
    pico_secure_wipe(&g_persist_rec, sizeof(g_persist_rec));

    pico_fw_state_t initial_base = FW_ST_READY;
    if ((uintptr_t)&__flash_binary_end >= (uintptr_t)(XIP_BASE + PICO_PERSIST_SLOT_A_OFF)) {
        initial_base = FW_ST_CRITICAL_FAIL;
    } else {
        int active_slot = -1;
        pico_persist_err_t lerr = pico_persist_load(&g_rp2040_flash_ops, &g_persist_rec, &active_slot);
        if (lerr == PERSIST_ERR_UNPROVISIONED) {
            initial_base = FW_ST_UNPROVISIONED;
        } else if (lerr != PERSIST_OK || !drbg_boot_ratchet_and_instantiate()) {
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
            const char *prof = "CANDIDATE_FAIL_CLOSED";
#endif
            int n = snprintf(info, sizeof(info),
                             "%s|STATE=%s|GEN=%llu|RATCHET_US=%lu|LED=%d|BOOTSEL=1",
                             prof, st_str,
                             (unsigned long long)g_persist_rec.generation,
                             (unsigned long)g_boot_ratchet_us,
                             pico_led_is_available() ? 1 : 0);
            pico_proto_send_frame(&g_proto_ctx, "INFO", (const uint8_t *)info, (size_t)n);
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

        if (strcmp(line, "SELFTEST") == 0) {
            crypto_selftest_report_t rep;
            bool can_rng = pico_drbg_is_ready(&g_candidate_drbg);
            crypto_run_selftests(&rep, can_rng);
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
                             (unsigned long)b.x25519_us,
                             (unsigned long)b.noise_ik_hs_us,
                             (unsigned long)b.chachapoly_enc32_us,
                             (unsigned long)b.chachapoly_dec32_us,
                             (unsigned long)b.drbg_inst_us,
                             (unsigned long)b.drbg_gen32_us,
                             (unsigned long)b.drbg_gen256_us);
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
                noise_dhstate_set_keypair_private(dh, g_persist_rec.dev_priv, 32u) == NOISE_ERROR_NONE &&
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

#if defined(PROFILE_CANDIDATE_TEST_SYNTH) && (PROFILE_CANDIDATE_TEST_SYNTH == 1)
        if (strncmp(line, "PROVISION:", 10) == 0) {
            if (g_proto_ctx.base_state != FW_ST_UNPROVISIONED) {
                const char *ec = (g_proto_ctx.base_state == FW_ST_READY) ? "ALREADY_PROVISIONED" : "CRITICAL_FAIL_RESET_REQ";
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)ec, strlen(ec));
                pico_led_signal(LED_ST_ERROR);
                pico_secure_wipe(line, sizeof(line));
                continue;
            }
            uint8_t pdata[96];
            if (hex_decode_exact(line + 10, pdata, 96u) != 0) {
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
            if (pico_persist_provision(&g_rp2040_flash_ops, pdata, pdata + 32, pdata + 64) != PERSIST_OK) {
                pico_secure_wipe(pdata, sizeof(pdata));
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"PERSIST_FAIL", 12u);
                pico_led_signal(LED_ST_CRITICAL_FAIL);
                continue;
            }
            pico_secure_wipe(pdata, sizeof(pdata));
            int slot_out = -1;
            if (pico_persist_load(&g_rp2040_flash_ops, &g_persist_rec, &slot_out) != PERSIST_OK ||
                !drbg_boot_ratchet_and_instantiate()) {
                pico_proto_init(&g_proto_ctx, FW_ST_CRITICAL_FAIL, &g_proto_ops);
                pico_proto_send_frame(&g_proto_ctx, "ERR", (const uint8_t *)"DRBG_INIT_FAIL", 14u);
                pico_led_signal(LED_ST_CRITICAL_FAIL);
                continue;
            }
            pico_proto_init(&g_proto_ctx, FW_ST_READY, &g_proto_ops);
            pico_proto_send_frame(&g_proto_ctx, "PROVISION", (const uint8_t *)"OK", 2u);
            pico_led_signal(LED_ST_OP_OK);
            continue;
        }

        if (strcmp(line, "RESET_EXP") == 0) {
            pico_secure_wipe(line, sizeof(line));
            bootsel_result_t bres = bootsel_wait_physical_confirmation(PICO_PROTO_PHYS_TIMEOUT_MS);
            if (bres != BOOTSEL_OK) {
                pico_proto_send_frame(&g_proto_ctx, "ERR",
                                      (const uint8_t *)(bres == BOOTSEL_ERR_HELD_ON_START ? "PHYS_HELD" : "PHYS_TIMEOUT"),
                                      (bres == BOOTSEL_ERR_HELD_ON_START ? 9u : 12u));
                pico_led_signal(LED_ST_ERROR);
                continue;
            }
            pico_drbg_wipe(&g_candidate_drbg);
            pico_secure_wipe(&g_persist_rec, sizeof(g_persist_rec));
            pico_persist_erase_all(&g_rp2040_flash_ops);
            pico_proto_init(&g_proto_ctx, FW_ST_UNPROVISIONED, &g_proto_ops);
            pico_proto_send_frame(&g_proto_ctx, "RESET_EXP", (const uint8_t *)"OK", 2u);
            pico_led_signal(LED_ST_OP_OK);
            continue;
        }
#endif

        pico_proto_handle_msg1(&g_proto_ctx, line);
        pico_secure_wipe(line, sizeof(line));
    }
    return 0;
}
