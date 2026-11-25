#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "pico/stdlib.h"
#include "pico_drbg.h"

#if defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
#include "pico_rosc.h"
extern pico_drbg_t g_operational_drbg;
#endif

/*
 * Substituição explícita de rand_os.c para builds RP2040.
 * - EXPERIMENTAL_TEST_ONLY: RNG determinístico isolado para vetores reproduzíveis.
 * - EXPERIMENTAL_DRBG: HMAC-DRBG(SHA-256) semeado por persistência A/B + ratchet + ROSC add_in (fail-closed).
 * - SECURE_CANDIDATE: falha segura via panic() enquanto Gate F permanece bloqueado.
 */
void noise_rand_bytes(void *bytes, size_t size) {
#if defined(EXP_ALLOW_SYNTH_TEST_RNG) && (EXP_ALLOW_SYNTH_TEST_RNG == 1)
    static uint32_t test_state = 0x5A17C0DEu;
    uint8_t *out = (uint8_t *)bytes;
    for (size_t i = 0; i < size; i++) {
        test_state ^= test_state << 13;
        test_state ^= test_state >> 17;
        test_state ^= test_state << 5;
        out[i] = (uint8_t)(test_state & 0xFFu);
    }
#elif defined(PROFILE_EXPERIMENTAL_DRBG) && (PROFILE_EXPERIMENTAL_DRBG == 1)
    if (!bytes || size == 0u) return;
    if (!pico_drbg_is_ready(&g_operational_drbg)) {
        pico_secure_wipe(bytes, size);
        panic("DRBG nao inicializado (fail-closed)");
    }
    uint8_t addin[32];
    bool has_rosc = pico_rosc_collect_conditioned(addin);
    pico_drbg_err_t err = pico_drbg_generate(&g_operational_drbg, (uint8_t *)bytes, size,
                                             has_rosc ? addin : NULL, has_rosc ? 32u : 0u);
    pico_secure_wipe(addin, sizeof(addin));
    if (err != PICO_DRBG_OK) {
        pico_secure_wipe(bytes, size);
        panic("DRBG generate falhou (fail-closed)");
    }
#else
    if (bytes != NULL && size > 0) {
        memset(bytes, 0, size);
    }
    panic("RP2040 CSPRNG not validated (Gate F blocked)");
#endif
}

#ifdef ED25519_CUSTOMRANDOM
void ed25519_randombytes_unsafe(void *p, size_t len) {
    noise_rand_bytes(p, len);
}
#endif
