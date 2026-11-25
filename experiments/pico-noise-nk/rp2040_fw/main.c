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

#define CONFIRM_TIMEOUT_MS 10000U

#define FRAME_MAGIC        "PICOV02M"
#define FRAME_VER          "01"
#define PROLOGUE_STR       "PICOV02M_MUTUAL_V1"
#define MAX_LINE_LEN       512U
#define MAX_PAYLOAD        220U

typedef enum {
    ST_UNPROVISIONED = 0,
    ST_CRITICAL_FAIL,
    ST_IDLE,
    ST_HANDSHAKE,
    ST_HOST_AUTHENTICATED,
    ST_REQUEST_VALIDATED,
    ST_WAIT_PHYSICAL_CONFIRMATION,
    ST_AUTHORIZED_ONCE,
    ST_OPERATION_EXECUTED,
    ST_SESSION_CLOSED,
    ST_ERROR
} fw_state_t;

#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
extern char __flash_binary_end;
pico_drbg_t g_operational_drbg;
static pico_persist_record_t g_persist_rec;
static uint32_t g_boot_ratchet_us = 0u;
#endif

#if (defined(PROFILE_EXPERIMENTAL_TEST_ONLY) && (PROFILE_EXPERIMENTAL_TEST_ONLY == 1)) || \
    (defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1))

static const uint8_t SYNTH_KHW[32] = {
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33
};

#if defined(PROFILE_EXPERIMENTAL_TEST_ONLY) && (PROFILE_EXPERIMENTAL_TEST_ONLY == 1)
static const uint8_t SYNTH_DEV_PRIV[32] = {
    0x4a, 0x3a, 0xcb, 0xfd, 0xb1, 0x63, 0xde, 0xc6,
    0x51, 0xdf, 0xa3, 0x19, 0x4d, 0xec, 0xe6, 0x76,
    0xd4, 0x37, 0x02, 0x9c, 0x62, 0xa4, 0x08, 0xb4,
    0xc5, 0xea, 0x91, 0x14, 0x24, 0x6e, 0x48, 0x93
};

static const uint8_t SYNTH_ALLOWLIST[2][32] = {
    { 0x7b, 0x4e, 0x90, 0x9b, 0xbe, 0x7f, 0xfe, 0x44,
      0xc4, 0x65, 0xa2, 0x20, 0x03, 0x7d, 0x60, 0x8e,
      0xe3, 0x58, 0x97, 0xd3, 0x1e, 0xf9, 0x72, 0xf0,
      0x7f, 0x74, 0x89, 0x2c, 0xb0, 0xf7, 0x3f, 0x13 },
    { 0x0f, 0xaa, 0x68, 0x4e, 0xd2, 0x88, 0x67, 0xb9,
      0x7f, 0x4a, 0x6a, 0x2d, 0xee, 0x5d, 0xf8, 0xce,
      0x97, 0x4e, 0x76, 0xb7, 0x01, 0x8e, 0x3f, 0x22,
      0xa1, 0xc4, 0xcf, 0x26, 0x78, 0x57, 0x0f, 0x20 }
};
#endif

#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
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
    static const char pers[] = "PICOV02_RP2040_DRBG_V1";
    pico_drbg_err_t derr = pico_drbg_instantiate(
        &g_operational_drbg, drbg_seed, sizeof(drbg_seed),
        (const uint8_t *)&g_persist_rec.generation, sizeof(g_persist_rec.generation),
        has_rosc ? addin : (const uint8_t *)pers, has_rosc ? 32u : (sizeof(pers) - 1u)
    );
    pico_secure_wipe(drbg_seed, sizeof(drbg_seed));
    pico_secure_wipe(addin, sizeof(addin));
    g_boot_ratchet_us = (uint32_t)(time_us_64() - t0);
    return derr == PICO_DRBG_OK;
}
#endif

static int hex_decode(const char *hex, uint8_t *out, size_t cap, size_t *out_len) {
    size_t slen = strlen(hex);
    if ((slen % 2) != 0 || (slen / 2) > cap) return -1;
    for (size_t i = 0; i < slen / 2; i++) {
        unsigned int b = 0;
        if (sscanf(hex + (i * 2), "%02x", &b) != 1) return -1;
        out[i] = (uint8_t)b;
    }
    *out_len = slen / 2;
    return 0;
}

static int read_usb_line(char *line, size_t cap, uint32_t timeout_ms, pico_led_state_t idle_led) {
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
        if (ch == '\0' || pos >= cap - 1) return -2;
        line[pos++] = (char)ch;
    }
    return -1;
}

static void send_frame(const char *type, const uint8_t *payload, size_t len) {
    printf("%s:%s:%s:%04zx:", FRAME_MAGIC, FRAME_VER, type, len);
    for (size_t i = 0; i < len; i++) printf("%02x", payload[i]);
    printf("\n");
    fflush(stdout);
}

static int ct_eq32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (size_t j = 0; j < 32; j++) diff |= (uint8_t)(a[j] ^ b[j]);
    return diff == 0;
}

static int is_host_allowed(const uint8_t pub[32]) {
#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
    return ct_eq32(pub, g_persist_rec.host_pub);
#else
    return ct_eq32(pub, SYNTH_ALLOWLIST[0]) || ct_eq32(pub, SYNTH_ALLOWLIST[1]);
#endif
}

static const uint8_t *get_dev_priv(void) {
#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
    return g_persist_rec.dev_priv;
#else
    return SYNTH_DEV_PRIV;
#endif
}
#endif

int main(void) {
    stdio_init_all();

#if !defined(PROFILE_EXPERIMENTAL_TEST_ONLY) && !defined(PROFILE_EXPERIMENTAL_DRBG)
    /* Perfil SECURE_CANDIDATE falha de forma segura enquanto Gate F não for aprovado */
    panic("SECURE_CANDIDATE bloqueado: aguardando aprovacao final do Gate F");
#elif (defined(PROFILE_EXPERIMENTAL_TEST_ONLY) && (PROFILE_EXPERIMENTAL_TEST_ONLY != 1)) && \
      (defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG != 1))
    panic("Perfil invalido");
#else
    pico_led_init();
    pico_led_signal(LED_ST_INIT);

    if (noise_init() != NOISE_ERROR_NONE) {
        pico_led_signal(LED_ST_CRITICAL_FAIL);
        panic("Falha ao inicializar Noise-C");
    }

    fw_state_t base_state = ST_IDLE;
    pico_led_state_t idle_led = LED_ST_READY;

#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
    pico_drbg_wipe(&g_operational_drbg);
    pico_secure_wipe(&g_persist_rec, sizeof(g_persist_rec));
    if ((uintptr_t)&__flash_binary_end >= (uintptr_t)(XIP_BASE + PICO_PERSIST_SLOT_A_OFF)) {
        base_state = ST_CRITICAL_FAIL;
        idle_led = LED_ST_CRITICAL_FAIL;
    } else {
        int active_slot = -1;
        pico_persist_err_t lerr = pico_persist_load(&g_rp2040_flash_ops, &g_persist_rec, &active_slot);
        if (lerr == PERSIST_ERR_UNPROVISIONED) {
            base_state = ST_UNPROVISIONED;
            idle_led = LED_ST_UNPROVISIONED;
        } else if (lerr != PERSIST_OK) {
            base_state = ST_CRITICAL_FAIL;
            idle_led = LED_ST_CRITICAL_FAIL;
        } else if (!drbg_boot_ratchet_and_instantiate()) {
            base_state = ST_CRITICAL_FAIL;
            idle_led = LED_ST_CRITICAL_FAIL;
        }
    }
#endif

    pico_led_signal(idle_led);
    fw_state_t state = base_state;
    char line[MAX_LINE_LEN + 2];

    for (;;) {
        int rlen = read_usb_line(line, sizeof(line), 500, idle_led);
        if (rlen <= 0) {
            if (rlen == -2) {
                state = ST_ERROR;
                send_frame("ERR", (const uint8_t *)"BAD_FRAME", 9);
                pico_led_signal(LED_ST_ERROR);
                state = base_state;
            }
            continue;
        }

        if (strcmp(line, "INFO") == 0) {
            char info[144];
#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
            const char *st_str = (base_state == ST_IDLE) ? "READY" :
                                 (base_state == ST_UNPROVISIONED) ? "UNPROVISIONED" : "CRITICAL_FAIL";
            int n = snprintf(info, sizeof(info),
                             "EXPERIMENTAL_DRBG|STATE=%s|GEN=%llu|RATCHET_US=%lu|LED=%d|BOOTSEL=1",
                             st_str,
                             (unsigned long long)g_persist_rec.generation,
                             (unsigned long)g_boot_ratchet_us,
                             pico_led_is_available() ? 1 : 0);
#else
            int n = snprintf(info, sizeof(info),
                             "EXPERIMENTAL_TEST_ONLY_INSECURE|LED=%d|BOOTSEL=1",
                             pico_led_is_available() ? 1 : 0);
#endif
            send_frame("INFO", (const uint8_t *)info, (size_t)n);
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

        if (strcmp(line, "SELFTEST") == 0) {
            crypto_selftest_report_t rep;
#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
            bool can_rng = pico_drbg_is_ready(&g_operational_drbg);
#else
            bool can_rng = true;
#endif
            crypto_run_selftests(&rep, can_rng);
            char msg[160];
            int n = snprintf(msg, sizeof(msg),
                             "%s;sha256=%d;hmac=%d;hkdf=%d;x25519=%d;poly1305=%d;chachapoly=%d;drbg=%d;ik_vec=%d;ik_loop=%d",
                             rep.all_ok ? "PASS" : "FAIL",
                             rep.sha256_ok, rep.hmac_sha256_ok, rep.hkdf_sha256_ok,
                             rep.x25519_ok, rep.poly1305_ok, rep.chachapoly_ok,
                             rep.hmac_drbg_ok, rep.noise_ik_cacophony_ok, rep.noise_ik_loopback_ok);
            send_frame("SELFTEST", (const uint8_t *)msg, (size_t)n);
            pico_led_signal(rep.all_ok ? LED_ST_OP_OK : LED_ST_ERROR);
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

        if (strcmp(line, "BENCH") == 0) {
            crypto_bench_report_t b;
#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
            bool can_rng = pico_drbg_is_ready(&g_operational_drbg);
#else
            bool can_rng = true;
#endif
            crypto_run_benchmarks(&b, can_rng);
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
            send_frame("BENCH", (const uint8_t *)msg, (size_t)n);
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

        if (strcmp(line, "PUBKEY") == 0) {
            if (base_state != ST_IDLE) {
                send_frame("ERR", (const uint8_t *)"NOT_PROVISIONED", 15);
                pico_led_signal(LED_ST_ERROR);
                pico_secure_wipe(line, sizeof(line));
                continue;
            }
            NoiseDHState *dh = NULL;
            uint8_t pub[32];
            if (noise_dhstate_new_by_name(&dh, "25519") == NOISE_ERROR_NONE &&
                noise_dhstate_set_keypair_private(dh, get_dev_priv(), 32) == NOISE_ERROR_NONE &&
                noise_dhstate_get_public_key(dh, pub, 32) == NOISE_ERROR_NONE) {
                send_frame("PUBKEY", pub, 32);
            } else {
                send_frame("ERR", (const uint8_t *)"PUBKEY_FAIL", 11);
            }
            if (dh) noise_dhstate_free(dh);
            pico_secure_wipe(pub, sizeof(pub));
            pico_secure_wipe(line, sizeof(line));
            continue;
        }

#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
        if (strncmp(line, "PROVISION:", 10) == 0) {
            if (base_state == ST_IDLE) {
                send_frame("ERR", (const uint8_t *)"ALREADY_PROVISIONED", 19);
                pico_led_signal(LED_ST_ERROR);
                pico_secure_wipe(line, sizeof(line));
                continue;
            }
            if (base_state != ST_UNPROVISIONED) {
                send_frame("ERR", (const uint8_t *)"CRITICAL_FAIL_RESET_REQ", 23);
                pico_led_signal(LED_ST_CRITICAL_FAIL);
                pico_secure_wipe(line, sizeof(line));
                continue;
            }
            uint8_t pdata[96];
            size_t plen = 0;
            if (hex_decode(line + 10, pdata, sizeof(pdata), &plen) != 0 || plen != 96u) {
                pico_secure_wipe(pdata, sizeof(pdata));
                send_frame("ERR", (const uint8_t *)"BAD_PROVISION", 13);
                pico_led_signal(LED_ST_ERROR);
                pico_secure_wipe(line, sizeof(line));
                continue;
            }
            pico_secure_wipe(line, sizeof(line));
            bootsel_result_t bres = bootsel_wait_physical_confirmation(CONFIRM_TIMEOUT_MS);
            if (bres != BOOTSEL_OK) {
                pico_secure_wipe(pdata, sizeof(pdata));
                if (bres == BOOTSEL_ERR_HELD_ON_START) {
                    send_frame("ERR", (const uint8_t *)"PHYS_HELD", 9);
                } else {
                    send_frame("ERR", (const uint8_t *)"PHYS_TIMEOUT", 12);
                }
                pico_led_signal(LED_ST_ERROR);
                continue;
            }
            pico_persist_err_t perr = pico_persist_provision(&g_rp2040_flash_ops, pdata, pdata + 32, pdata + 64);
            pico_secure_wipe(pdata, sizeof(pdata));
            if (perr != PERSIST_OK) {
                send_frame("ERR", (const uint8_t *)"PERSIST_FAIL", 12);
                pico_led_signal(LED_ST_CRITICAL_FAIL);
                continue;
            }
            int slot_out = -1;
            if (pico_persist_load(&g_rp2040_flash_ops, &g_persist_rec, &slot_out) != PERSIST_OK ||
                !drbg_boot_ratchet_and_instantiate()) {
                base_state = ST_CRITICAL_FAIL;
                idle_led = LED_ST_CRITICAL_FAIL;
                send_frame("ERR", (const uint8_t *)"DRBG_INIT_FAIL", 14);
                pico_led_signal(LED_ST_CRITICAL_FAIL);
                continue;
            }
            base_state = ST_IDLE;
            idle_led = LED_ST_READY;
            state = ST_IDLE;
            send_frame("PROVISION", (const uint8_t *)"OK", 2);
            pico_led_signal(LED_ST_OP_OK);
            continue;
        }

        if (strcmp(line, "RESET_EXP") == 0) {
            pico_secure_wipe(line, sizeof(line));
            bootsel_result_t bres = bootsel_wait_physical_confirmation(CONFIRM_TIMEOUT_MS);
            if (bres != BOOTSEL_OK) {
                if (bres == BOOTSEL_ERR_HELD_ON_START) {
                    send_frame("ERR", (const uint8_t *)"PHYS_HELD", 9);
                } else {
                    send_frame("ERR", (const uint8_t *)"PHYS_TIMEOUT", 12);
                }
                pico_led_signal(LED_ST_ERROR);
                continue;
            }
            pico_drbg_wipe(&g_operational_drbg);
            pico_secure_wipe(&g_persist_rec, sizeof(g_persist_rec));
            pico_persist_erase_all(&g_rp2040_flash_ops);
            base_state = ST_UNPROVISIONED;
            idle_led = LED_ST_UNPROVISIONED;
            state = ST_UNPROVISIONED;
            send_frame("RESET_EXP", (const uint8_t *)"OK", 2);
            pico_led_signal(LED_ST_OP_OK);
            continue;
        }

        if (base_state != ST_IDLE || !pico_drbg_is_ready(&g_operational_drbg)) {
            send_frame("ERR", (const uint8_t *)"NOT_PROVISIONED", 15);
            pico_led_signal(LED_ST_ERROR);
            pico_secure_wipe(line, sizeof(line));
            continue;
        }
#endif

        state = ST_HANDSHAKE;
        uint8_t msg1[MAX_PAYLOAD];
        size_t msg1_len = 0;
        if (strncmp(line, "PICOV02M:01:MSG1:", 17) != 0 ||
            strlen(line) < 22 ||
            hex_decode(line + 22, msg1, sizeof(msg1), &msg1_len) != 0) {
            state = ST_ERROR;
            send_frame("ERR", (const uint8_t *)"BAD_FRAME", 9);
            pico_led_signal(LED_ST_ERROR);
            pico_secure_wipe(line, sizeof(line));
            state = base_state;
            continue;
        }

        NoiseHandshakeState *hs = NULL;
        if (noise_handshakestate_new_by_name(&hs, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) != NOISE_ERROR_NONE) {
            state = base_state;
            continue;
        }
        noise_handshakestate_set_prologue(hs, PROLOGUE_STR, strlen(PROLOGUE_STR));
        NoiseDHState *s_dh = noise_handshakestate_get_local_keypair_dh(hs);
        noise_dhstate_set_keypair_private(s_dh, get_dev_priv(), 32);
        noise_handshakestate_start(hs);

        NoiseBuffer mbuf, pbuf;
        uint8_t hs_pay[MAX_PAYLOAD];
        noise_buffer_set_input(mbuf, msg1, msg1_len);
        noise_buffer_set_output(pbuf, hs_pay, sizeof(hs_pay));
        if (noise_handshakestate_read_message(hs, &mbuf, &pbuf) != NOISE_ERROR_NONE) {
            noise_handshakestate_free(hs);
            state = ST_ERROR;
            send_frame("ERR", (const uint8_t *)"HS_FAIL", 7);
            pico_led_signal(LED_ST_ERROR);
            pico_secure_wipe(line, sizeof(line));
            state = base_state;
            continue;
        }

        uint8_t host_pub[32];
        NoiseDHState *rs_dh = noise_handshakestate_get_remote_public_key_dh(hs);
        if (!rs_dh || noise_dhstate_get_public_key(rs_dh, host_pub, 32) != NOISE_ERROR_NONE ||
            !is_host_allowed(host_pub)) {
            noise_handshakestate_free(hs);
            state = ST_ERROR;
            send_frame("ERR", (const uint8_t *)"UNAUTH_HOST", 11);
            pico_led_signal(LED_ST_ERROR);
            pico_secure_wipe(line, sizeof(line));
            state = base_state;
            continue;
        }

        state = ST_HOST_AUTHENTICATED;
        uint8_t msg2[MAX_PAYLOAD];
        noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
        if (noise_handshakestate_write_message(hs, &mbuf, NULL) != NOISE_ERROR_NONE) {
            noise_handshakestate_free(hs);
            pico_led_signal(LED_ST_ERROR);
            state = base_state;
            continue;
        }
        send_frame("MSG2", mbuf.data, mbuf.size);

        NoiseCipherState *send_c = NULL, *recv_c = NULL;
        noise_handshakestate_split(hs, &send_c, &recv_c);
        noise_handshakestate_free(hs);

        /* Aguarda TR_REQ cifrado antes da confirmação física */
        int tr_len = read_usb_line(line, sizeof(line), 3000, idle_led);
        uint8_t tr_req[MAX_PAYLOAD];
        size_t tr_req_len = 0;
        if (tr_len <= 0 || strncmp(line, "PICOV02M:01:TR_REQ:", 19) != 0 ||
            strlen(line) < 24 || hex_decode(line + 24, tr_req, sizeof(tr_req), &tr_req_len) != 0) {
            state = ST_ERROR;
            send_frame("ERR", (const uint8_t *)"BAD_REQ", 7);
            pico_led_signal(LED_ST_ERROR);
            noise_cipherstate_free(send_c);
            noise_cipherstate_free(recv_c);
            pico_secure_wipe(line, sizeof(line));
            state = base_state;
            continue;
        }

        noise_buffer_set_inout(mbuf, tr_req, tr_req_len, sizeof(tr_req));
        if (noise_cipherstate_decrypt(recv_c, &mbuf) != NOISE_ERROR_NONE ||
            mbuf.size != 7 || memcmp(mbuf.data, "GET_KHW", 7) != 0) {
            state = ST_ERROR;
            send_frame("ERR", (const uint8_t *)"INVALID_OP", 10);
            pico_led_signal(LED_ST_ERROR);
            noise_cipherstate_free(send_c);
            noise_cipherstate_free(recv_c);
            pico_secure_wipe(line, sizeof(line));
            state = base_state;
            continue;
        }

        state = ST_REQUEST_VALIDATED;
        state = ST_WAIT_PHYSICAL_CONFIRMATION;
        bootsel_result_t bres = bootsel_wait_physical_confirmation(CONFIRM_TIMEOUT_MS);
        if (bres != BOOTSEL_OK) {
            state = ST_ERROR;
            if (bres == BOOTSEL_ERR_HELD_ON_START) {
                send_frame("ERR", (const uint8_t *)"PHYS_HELD", 9);
            } else if (bres == BOOTSEL_ERR_USB_DISCONNECTED) {
                /* Host desconectado durante janela física: aborta sem liberar */
            } else {
                send_frame("ERR", (const uint8_t *)"PHYS_TIMEOUT", 12);
            }
            pico_led_signal(LED_ST_ERROR);
        } else {
            state = ST_AUTHORIZED_ONCE;
            uint8_t out_ct[64];
            memcpy(out_ct, SYNTH_KHW, 32);
            noise_buffer_set_inout(mbuf, out_ct, 32, sizeof(out_ct));
            if (noise_cipherstate_encrypt(send_c, &mbuf) == NOISE_ERROR_NONE) {
                send_frame("TR_RESP", mbuf.data, mbuf.size);
                state = ST_OPERATION_EXECUTED;
                pico_led_signal(LED_ST_OP_OK);
            } else {
                pico_led_signal(LED_ST_ERROR);
            }
            pico_secure_wipe(out_ct, sizeof(out_ct));
        }

        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        pico_secure_wipe(line, sizeof(line));
        state = ST_SESSION_CLOSED;
        state = base_state;
    }
#endif
    return 0;
}
