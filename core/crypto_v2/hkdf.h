#ifndef HKDF_H
#define HKDF_H

#include <stddef.h>
#include <stdint.h>

#define HKDF_SHA256_HASH_LEN 32U
#define HKDF_SHA256_MAX_OKM_LEN (255U * HKDF_SHA256_HASH_LEN)

/* Identificadores de Contexto Padronizados (Separação de Domínios) */
#define HKDF_CTX_VAULT_DEK_WRAP   "password-manager/v2/key-wrapping"
#define HKDF_CTX_HARDWARE_FACTOR  "password-manager/v2/hardware-factor"
#define HKDF_CTX_RECOVERY_KEY     "password-manager/v2/recovery"
#define HKDF_CTX_LIVENESS_AUTH    "password-manager/v2/liveness-auth"

/**
 * @brief Etapa HKDF-Extract conforme RFC 5869.
 * Extrai uma Chave Pseudo-Aleatória (PRK) de comprimento fixo a partir de material IKM.
 * Se salt == NULL ou salt_len == 0, utiliza uma sequência de 32 bytes de zeros (HashLen zeros).
 */
int hkdf_sha256_extract(uint8_t prk[HKDF_SHA256_HASH_LEN],
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len);

/**
 * @brief Etapa HKDF-Expand conforme RFC 5869.
 * Expande a PRK para gerar okm_len bytes de material criptográfico de saída (OKM).
 * okm_len deve ser <= 255 * 32 (8160 bytes).
 */
int hkdf_sha256_expand(uint8_t *okm, size_t okm_len,
                       const uint8_t *info, size_t info_len,
                       const uint8_t prk[HKDF_SHA256_HASH_LEN]);

/**
 * @brief Pipeline completo HKDF-SHA256 (Extract + Expand) conforme RFC 5869.
 */
int hkdf_sha256(uint8_t *okm, size_t okm_len,
                const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len);

#endif /* HKDF_H */
