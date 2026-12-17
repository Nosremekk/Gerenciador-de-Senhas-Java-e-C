#ifndef VAULT_V2_H
#define VAULT_V2_H

#include <stddef.h>
#include <stdint.h>
#include "key_wrapping.h"

#define VAULT_V2_MAGIC "VAULTV02"
#define VAULT_V2_MAGIC_LEN 8U
#define VAULT_V2_VERSION 2U

#define VAULT_V2_UUID_BYTES 16U
#define VAULT_V2_MASTER_SALT_BYTES 32U
#define VAULT_V2_MAX_SLOTS 8U

/* Tipos de Slot */
#define VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD   0x0001U
#define VAULT_V2_SLOT_TYPE_RECOVERY_KEY       0x0002U
#define VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT 0x0003U

#define VAULT_V2_HW_IDENTITY_SLOT_ID          2U

/* Status do Slot */
#define VAULT_V2_SLOT_STATUS_EMPTY  0x00U
#define VAULT_V2_SLOT_STATUS_ACTIVE 0x01U

/* Tamanhos de AAD */
#define VAULT_V2_PAYLOAD_AAD_BYTES 36U /* magic(8) + version(4) + uuid(16) + creation_epoch(8) */
#define VAULT_V2_SLOT_AAD_BYTES    24U /* uuid(16) + version(4) + slot_id(2) + slot_type(2) */

typedef struct {
    uint16_t slot_id;
    uint16_t slot_type;
    uint8_t  slot_status;
    uint8_t  slot_salt[KEY_WRAPPING_SALT_BYTES];
    uint8_t  nonce[KEY_WRAPPING_NONCE_BYTES];
    uint8_t  wrapped_dek[KEY_WRAPPING_WRAPPED_BYTES];
} VaultV2Slot;

typedef struct {
    uint8_t  magic[VAULT_V2_MAGIC_LEN];
    uint32_t version;
    uint8_t  uuid[VAULT_V2_UUID_BYTES];
    uint64_t creation_epoch;
    uint64_t modification_epoch;

    /* Parâmetros globais de KDF (Argon2id) */
    uint16_t kdf_algorithm;  /* 0x0001 = Argon2id */
    uint32_t kdf_opslimit;
    uint64_t kdf_memlimit;
    uint8_t  master_salt[VAULT_V2_MASTER_SALT_BYTES];

    /* Slots */
    uint16_t slots_count;
    VaultV2Slot slots[VAULT_V2_MAX_SLOTS];

    /* Payload Cifrado */
    uint8_t  payload_nonce[KEY_WRAPPING_NONCE_BYTES];
    uint64_t payload_len; /* Comprimento do ciphertext + tag Poly1305 (16B) */
    uint8_t *payload_data;
} VaultV2Container;

/**
 * @brief Inicializa um novo contêiner V2 vazio em memória.
 * Gera novo UUID e define criação com timestamp atual.
 */
int vault_v2_init(VaultV2Container *vault);

/**
 * @brief Libera a memória associada ao contêiner V2 (ex.: payload_data) e zera buffers sensíveis.
 */
void vault_v2_free(VaultV2Container *vault);

/**
 * @brief Calcula os bytes de AAD vinculados ao payload (apenas metadados imutáveis).
 */
int vault_v2_compute_payload_aad(const VaultV2Container *vault,
                                uint8_t aad_out[VAULT_V2_PAYLOAD_AAD_BYTES],
                                size_t *aad_len_out);

/**
 * @brief Calcula os bytes de AAD vinculados a um slot específico.
 */
int vault_v2_compute_slot_aad(const VaultV2Container *vault,
                             uint16_t slot_id,
                             uint16_t slot_type,
                             uint8_t aad_out[VAULT_V2_SLOT_AAD_BYTES],
                             size_t *aad_len_out);

/**
 * @brief Configura ou substitui um slot no contêiner.
 */
int vault_v2_set_slot(VaultV2Container *vault,
                      uint16_t slot_id,
                      uint16_t slot_type,
                      const uint8_t slot_salt[KEY_WRAPPING_SALT_BYTES],
                      const uint8_t nonce[KEY_WRAPPING_NONCE_BYTES],
                      const uint8_t wrapped_dek[KEY_WRAPPING_WRAPPED_BYTES]);

/**
 * @brief Obtém os dados de um slot específico.
 */
int vault_v2_get_slot(const VaultV2Container *vault,
                      uint16_t slot_id,
                      VaultV2Slot *slot_out);

/**
 * @brief Cifra o payload de dados utilizando a DEK fornecida e vincula ao AAD imutável.
 */
int vault_v2_encrypt_payload(VaultV2Container *vault,
                             const uint8_t *plaintext,
                             size_t plaintext_len,
                             const uint8_t dek[KEY_WRAPPING_DEK_BYTES]);

/**
 * @brief Decifra o payload utilizando a DEK fornecida e valida a autenticidade com o AAD imutável.
 * O chamador é responsável por liberar o buffer *plaintext_out com free() e limpá-lo com sodium_memzero().
 */
int vault_v2_decrypt_payload(const VaultV2Container *vault,
                             const uint8_t dek[KEY_WRAPPING_DEK_BYTES],
                             uint8_t **plaintext_out,
                             size_t *plaintext_len_out);

/**
 * @brief Serializa o contêiner V2 em um buffer de bytes canônico pronto para gravação em disco.
 * O buffer alocado deve ser liberado pelo chamador com free().
 */
int vault_v2_serialize(const VaultV2Container *vault,
                       uint8_t **buf_out,
                       size_t *buf_len_out);

/**
 * @brief Desserializa um buffer de bytes em um contêiner V2, com validação estrita de integridade e limites.
 */
int vault_v2_deserialize(const uint8_t *buf,
                         size_t buf_len,
                         VaultV2Container *vault_out);

/**
 * @brief Vincula a identidade pública P_dev do Pico (política PICOV02M_STRICT) no Slot 2,
 * cifrada e autenticada com a DEK para impedir substituição silenciosa em disco.
 */
int vault_v2_set_hw_identity(VaultV2Container *vault,
                             const uint8_t dek[KEY_WRAPPING_DEK_BYTES],
                             const uint8_t p_dev[32]);

/**
 * @brief Lê a identidade P_dev e a política estrita antes do desbloqueio.
 * Se o Slot 2 não existir, define *out_has_strict_hw = 0 (cofre V2 legado).
 */
int vault_v2_get_hw_identity(const VaultV2Container *vault,
                             uint8_t out_p_dev[32],
                             int *out_has_strict_hw);

/**
 * @brief Autentica P_dev e política estrita pós-desbloqueio usando a DEK desencapsulada.
 * Retorna 0 para cofres legados sem Slot 2 ou quando a verificação Poly1305 é válida.
 */
int vault_v2_verify_hw_identity(const VaultV2Container *vault,
                                const uint8_t dek[KEY_WRAPPING_DEK_BYTES]);

#endif /* VAULT_V2_H */
