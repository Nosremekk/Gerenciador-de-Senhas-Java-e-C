#ifndef PICO_DRBG_H
#define PICO_DRBG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PICO_DRBG_SEED_LEN        32u
#define PICO_DRBG_MAX_REQ_BYTES   1024u
#define PICO_DRBG_RESEED_INTERVAL 10000ULL
#define PICO_DRBG_MAGIC_READY     0x44524247u /* "DRBG" */

typedef enum {
    PICO_DRBG_OK = 0,
    PICO_DRBG_ERR_BAD_PARAM = -1,
    PICO_DRBG_ERR_NOT_INIT = -2,
    PICO_DRBG_ERR_RESEED_REQ = -3,
    PICO_DRBG_ERR_REQ_TOO_LARGE = -4,
    PICO_DRBG_ERR_FAULT = -5
} pico_drbg_err_t;

typedef struct {
    uint8_t K[32];
    uint8_t V[32];
    uint64_t reseed_counter;
    uint32_t magic;
    bool error_state;
} pico_drbg_t;

void pico_secure_wipe(void *ptr, size_t len);

void pico_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *d1, size_t d1_len,
                      const uint8_t *d2, size_t d2_len,
                      const uint8_t *d3, size_t d3_len,
                      uint8_t out[32]);

#define PICO_KHW_DERIVE_CTX "PICOV02M/v1/khw-vault-factor"

/* Deriva K_hw específico por cofre via HKDF-SHA256 (RFC 5869):
   IKM = khw_root (32B), Salt = vault_salt (32B),
   Info = "PICOV02M/v1/khw-vault-factor" (28B) || 0x10 (1B) || vault_uuid (16B). */
pico_drbg_err_t pico_khw_derive_vault_factor(const uint8_t khw_root[32],
                                             const uint8_t vault_uuid[16],
                                             const uint8_t vault_salt[32],
                                             uint8_t out_khw[32]);

pico_drbg_err_t pico_drbg_instantiate(pico_drbg_t *ctx,
                                      const uint8_t *entropy, size_t entropy_len,
                                      const uint8_t *nonce, size_t nonce_len,
                                      const uint8_t *pers, size_t pers_len);

pico_drbg_err_t pico_drbg_reseed(pico_drbg_t *ctx,
                                 const uint8_t *entropy, size_t entropy_len,
                                 const uint8_t *add_in, size_t add_len);

pico_drbg_err_t pico_drbg_generate(pico_drbg_t *ctx,
                                   uint8_t *out, size_t out_len,
                                   const uint8_t *add_in, size_t add_len);

bool pico_drbg_is_ready(const pico_drbg_t *ctx);
void pico_drbg_wipe(pico_drbg_t *ctx);

#endif
