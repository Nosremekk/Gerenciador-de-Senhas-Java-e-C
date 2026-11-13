#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "recovery.h"

int recovery_v2_validate_mnemonic(const char *mnemonic) {
    if (mnemonic == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    uint8_t temp[BIP39_ENTROPY_BYTES];
    int res = bip39_mnemonic_to_entropy(mnemonic, temp);
    sodium_memzero(temp, sizeof(temp));

    switch (res) {
        case BIP39_OK:
            return RECOVERY_V2_OK;
        case BIP39_ERR_NULL_PARAM:
            return RECOVERY_V2_ERR_NULL_PARAM;
        case BIP39_ERR_INVALID_WORD_COUNT:
            return RECOVERY_V2_ERR_INVALID_WORD_COUNT;
        case BIP39_ERR_WORD_NOT_FOUND:
            return RECOVERY_V2_ERR_WORD_NOT_FOUND;
        case BIP39_ERR_CHECKSUM_INVALID:
            return RECOVERY_V2_ERR_CHECKSUM_INVALID;
        default:
            return RECOVERY_V2_ERR_CHECKSUM_INVALID;
    }
}

int recovery_v2_unlock_dek(const VaultV2Container *vault,
                           const char *mnemonic,
                           uint8_t dek_out[KEY_WRAPPING_DEK_BYTES]) {
    if (vault == NULL || mnemonic == NULL || dek_out == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    /* Validação estrutural do contêiner V2 */
    if (vault->version != VAULT_V2_VERSION ||
        memcmp(vault->magic, VAULT_V2_MAGIC, VAULT_V2_MAGIC_LEN) != 0) {
        return RECOVERY_V2_ERR_PAYLOAD_CORRUPT;
    }

    /* Localização do Slot 1 (Recovery Key) */
    int slot_idx = -1;
    for (uint16_t i = 0; i < vault->slots_count; i++) {
        if (vault->slots[i].slot_type == VAULT_V2_SLOT_TYPE_RECOVERY_KEY &&
            vault->slots[i].slot_status == VAULT_V2_SLOT_STATUS_ACTIVE) {
            slot_idx = (int)i;
            break;
        }
    }

    if (slot_idx < 0) {
        return RECOVERY_V2_ERR_SLOT_NOT_FOUND;
    }

    const VaultV2Slot *slot = &vault->slots[slot_idx];

    /* Validação do mnemônico e extração da entropia de 256 bits */
    uint8_t entropy[BIP39_ENTROPY_BYTES];
    int m_res = bip39_mnemonic_to_entropy(mnemonic, entropy);
    if (m_res != BIP39_OK) {
        sodium_memzero(entropy, sizeof(entropy));
        if (m_res == BIP39_ERR_INVALID_WORD_COUNT) return RECOVERY_V2_ERR_INVALID_WORD_COUNT;
        if (m_res == BIP39_ERR_WORD_NOT_FOUND) return RECOVERY_V2_ERR_WORD_NOT_FOUND;
        if (m_res == BIP39_ERR_CHECKSUM_INVALID) return RECOVERY_V2_ERR_CHECKSUM_INVALID;
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    /* Derivação de KEK1 via HKDF-SHA256 vinculado ao salt do Slot 1 */
    uint8_t kek1[KEY_WRAPPING_KEK_BYTES];
    if (key_wrapping_derive_kek_slot1(entropy, slot->slot_salt, kek1) != 0) {
        sodium_memzero(entropy, sizeof(entropy));
        sodium_memzero(kek1, sizeof(kek1));
        return RECOVERY_V2_ERR_KDF_FAILED;
    }
    sodium_memzero(entropy, sizeof(entropy));

    /* Cálculo do AAD canônico do Slot 1 */
    uint8_t aad[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad_len = 0;
    if (vault_v2_compute_slot_aad(vault, slot->slot_id, slot->slot_type, aad, &aad_len) != 0) {
        sodium_memzero(kek1, sizeof(kek1));
        return RECOVERY_V2_ERR_UNWRAP_FAILED;
    }

    /* Desencapsulamento seguro da DEK com XChaCha20-Poly1305 */
    int unwrap_res = key_wrapping_unwrap(slot->wrapped_dek, kek1, slot->nonce, aad, aad_len, dek_out);
    sodium_memzero(kek1, sizeof(kek1));

    if (unwrap_res != 0) {
        sodium_memzero(dek_out, KEY_WRAPPING_DEK_BYTES);
        return RECOVERY_V2_ERR_UNWRAP_FAILED;
    }

    return RECOVERY_V2_OK;
}

int recovery_v2_verify_payload(const VaultV2Container *vault,
                              const uint8_t dek[KEY_WRAPPING_DEK_BYTES]) {
    if (vault == NULL || dek == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    uint8_t *plaintext = NULL;
    size_t plaintext_len = 0;
    int res = vault_v2_decrypt_payload(vault, dek, &plaintext, &plaintext_len);

    if (res != 0) {
        return RECOVERY_V2_ERR_PAYLOAD_CORRUPT;
    }

    if (plaintext != NULL) {
        if (plaintext_len > 0) {
            sodium_memzero(plaintext, plaintext_len);
        }
        free(plaintext);
    }

    return RECOVERY_V2_OK;
}

int recovery_v2_vault_clone(const VaultV2Container *src, VaultV2Container *dst) {
    if (src == NULL || dst == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    memset(dst, 0, sizeof(VaultV2Container));
    memcpy(dst, src, sizeof(VaultV2Container));
    dst->payload_data = NULL;
    dst->payload_len = 0;

    if (src->payload_len > 0 && src->payload_data != NULL) {
        dst->payload_data = (uint8_t *)malloc((size_t)src->payload_len);
        if (dst->payload_data == NULL) {
            memset(dst, 0, sizeof(VaultV2Container));
            return RECOVERY_V2_ERR_MEM_ALLOC;
        }
        memcpy(dst->payload_data, src->payload_data, (size_t)src->payload_len);
        dst->payload_len = src->payload_len;
    }

    return RECOVERY_V2_OK;
}
