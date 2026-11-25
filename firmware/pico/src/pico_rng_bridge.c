#include <stddef.h>
#include <stdint.h>
#include "pico/stdlib.h"
#include "pico_drbg.h"
#include "pico_rosc.h"

extern pico_drbg_t g_candidate_drbg;

/*
 * Ponte fail-closed de aleatoriedade para Noise-C no firmware candidato.
 * Nunca faz fallback para pico_rand ou gerador determinístico.
 */
void noise_rand_bytes(void *bytes, size_t size) {
    if (!bytes || size == 0u) return;
    if (!pico_drbg_is_ready(&g_candidate_drbg)) {
        pico_secure_wipe(bytes, size);
        panic("DRBG candidato nao inicializado (fail-closed)");
    }

    uint8_t addin[32];
    bool has_rosc = pico_rosc_collect_conditioned(addin);
    pico_drbg_err_t err = pico_drbg_generate(&g_candidate_drbg, (uint8_t *)bytes, size,
                                             has_rosc ? addin : NULL, has_rosc ? 32u : 0u);
    pico_secure_wipe(addin, sizeof(addin));
    if (err != PICO_DRBG_OK) {
        pico_secure_wipe(bytes, size);
        panic("DRBG candidato falhou em noise_rand_bytes (fail-closed)");
    }
}

#ifdef ED25519_CUSTOMRANDOM
void ed25519_randombytes_unsafe(void *p, size_t len) {
    noise_rand_bytes(p, len);
}
#endif
