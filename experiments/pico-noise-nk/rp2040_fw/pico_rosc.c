#include "pico_rosc.h"
#include "pico_drbg.h"
#include "pico/stdlib.h"
#include "hardware/structs/rosc.h"

bool pico_rosc_collect_conditioned(uint8_t out32[32]) {
    if (!out32) return false;

    uint8_t raw[64];
    uint32_t ones = 0u;
    uint32_t transitions = 0u;
    uint8_t prev_bit = 0u;

    for (size_t i = 0; i < sizeof(raw); i++) {
        uint8_t byte = 0u;
        for (int b = 0; b < 8; b++) {
            uint8_t rbit = (uint8_t)(rosc_hw->randombit & 1u);
            uint8_t jbit = (uint8_t)(time_us_32() & 1u);
            uint8_t bit = (uint8_t)(rbit ^ jbit);
            if (rbit) ones++;
            if ((i > 0 || b > 0) && (rbit != prev_bit)) transitions++;
            prev_bit = rbit;
            byte = (uint8_t)((byte << 1) | bit);
            busy_wait_us_32(3u);
        }
        raw[i] = byte;
    }

    /* Teste de saúde básico: rejeita stuck-at-0/1 ou ausência total de transições */
    if (ones < 64u || ones > 448u || transitions < 32u) {
        pico_secure_wipe(raw, sizeof(raw));
        return false;
    }

    static const char domain[] = "PICOV02_ROSC_JITTER_ADDIN";
    pico_hmac_sha256((const uint8_t *)domain, sizeof(domain) - 1u,
                     raw, sizeof(raw), NULL, 0u, NULL, 0u, out32);
    pico_secure_wipe(raw, sizeof(raw));
    return true;
}
