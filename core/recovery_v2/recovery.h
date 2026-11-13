#ifndef RECOVERY_V2_H
#define RECOVERY_V2_H

#include <stddef.h>
#include <stdint.h>
#include "../crypto_v2/vault_v2.h"
#include "../crypto_v2/recovery_key.h"
#include "../crypto_v2/key_wrapping.h"

/* Códigos de erro padronizados do módulo de recuperação V2 */
#define RECOVERY_V2_OK                           0
#define RECOVERY_V2_ERR_NULL_PARAM              -1
#define RECOVERY_V2_ERR_INVALID_WORD_COUNT      -2
#define RECOVERY_V2_ERR_WORD_NOT_FOUND          -3
#define RECOVERY_V2_ERR_CHECKSUM_INVALID        -4
#define RECOVERY_V2_ERR_SLOT_NOT_FOUND          -5
#define RECOVERY_V2_ERR_UNWRAP_FAILED           -6
#define RECOVERY_V2_ERR_PAYLOAD_CORRUPT         -7
#define RECOVERY_V2_ERR_SESSION_INVALID         -8
#define RECOVERY_V2_ERR_BAD_STATE               -9
#define RECOVERY_V2_ERR_HARDWARE_FAILED        -10
#define RECOVERY_V2_ERR_KDF_FAILED             -11
#define RECOVERY_V2_ERR_IO_FAILED              -12
#define RECOVERY_V2_ERR_FAULT_INJECTED         -13
#define RECOVERY_V2_ERR_VERIFICATION_FAILED    -14
#define RECOVERY_V2_ERR_MEM_ALLOC              -15
#define RECOVERY_V2_ERR_CONCURRENCY            -16
#define RECOVERY_V2_ERR_PASSWORD_MISMATCH      -17
#define RECOVERY_V2_ERR_KDF_PARAM_MISMATCH     -18

/**
 * @brief Valida formalmente um mnemônico de recuperação BIP-39 de 24 palavras.
 *
 * Exige exatamente 24 palavras, todas pertencentes ao dicionário oficial inglês,
 * com checksum de 8 bits válido.
 *
 * @param mnemonic String contendo as 24 palavras separadas por espaços.
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_validate_mnemonic(const char *mnemonic);

/**
 * @brief Desencapsula a DEK (Data Encryption Key) a partir do Slot 1 (Recovery Key) do cofre.
 *
 * Converte o mnemônico de 24 palavras em 256 bits de entropia, deriva a KEK1 via HKDF-SHA256
 * (com o slot_salt e domínio "password-manager/v2/recovery"), calcula o AAD vinculado ao Slot 1,
 * e decifra a DEK utilizando XChaCha20-Poly1305.
 *
 * Todo material intermediário sensível (entropia, KEK1) é sumariamente zerado da memória.
 *
 * @param vault Contêiner V2 desserializado em memória.
 * @param mnemonic String de 24 palavras BIP-39.
 * @param dek_out Buffer de 32 bytes para receber a DEK desencapsulada.
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo específico.
 */
int recovery_v2_unlock_dek(const VaultV2Container *vault,
                           const char *mnemonic,
                           uint8_t dek_out[KEY_WRAPPING_DEK_BYTES]);

/**
 * @brief Valida criptograficamente se a DEK fornecida é capaz de autenticar e decifrar o payload do cofre.
 * Não retém os dados descriptografados na memória.
 *
 * @param vault Contêiner V2 em memória.
 * @param dek DEK de 32 bytes a verificar.
 * @return RECOVERY_V2_OK se o payload for validado com sucesso pelo Poly1305 MAC, ou código de erro negativo.
 */
int recovery_v2_verify_payload(const VaultV2Container *vault,
                              const uint8_t dek[KEY_WRAPPING_DEK_BYTES]);

/**
 * @brief Realiza cópia profunda (deep copy) de um contêiner V2, incluindo buffer de payload independente.
 *
 * @param src Contêiner de origem.
 * @param dst Contêiner de destino (deve ser liberado posteriormente com vault_v2_free).
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_vault_clone(const VaultV2Container *src, VaultV2Container *dst);

#endif /* RECOVERY_V2_H */
