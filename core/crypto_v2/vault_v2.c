#include "vault_v2.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <endian.h>
#include <sodium.h>

#define SLOT_SERIALIZED_BYTES (2U + 2U + 1U + KEY_WRAPPING_SALT_BYTES + KEY_WRAPPING_NONCE_BYTES + KEY_WRAPPING_WRAPPED_BYTES) /* 109 */
#define HEADER_FIXED_BYTES    (8U + 4U + VAULT_V2_UUID_BYTES + 8U + 8U + 2U + 4U + 8U + VAULT_V2_MASTER_SALT_BYTES) /* 90 */

static void write_uint16_le(uint8_t *dest, uint16_t val) {
    uint16_t le = htole16(val);
    memcpy(dest, &le, sizeof(le));
}

static uint16_t read_uint16_le(const uint8_t *src) {
    uint16_t le;
    memcpy(&le, src, sizeof(le));
    return le16toh(le);
}

static void write_uint32_le(uint8_t *dest, uint32_t val) {
    uint32_t le = htole32(val);
    memcpy(dest, &le, sizeof(le));
}

static uint32_t read_uint32_le(const uint8_t *src) {
    uint32_t le;
    memcpy(&le, src, sizeof(le));
    return le32toh(le);
}

static void write_uint64_le(uint8_t *dest, uint64_t val) {
    uint64_t le = htole64(val);
    memcpy(dest, &le, sizeof(le));
}

static uint64_t read_uint64_le(const uint8_t *src) {
    uint64_t le;
    memcpy(&le, src, sizeof(le));
    return le64toh(le);
}

int vault_v2_init(VaultV2Container *vault) {
    if (vault == NULL) {
        return -1;
    }
    memset(vault, 0, sizeof(*vault));
    memcpy(vault->magic, VAULT_V2_MAGIC, VAULT_V2_MAGIC_LEN);
    vault->version = VAULT_V2_VERSION;

    /* Gerar UUID aleatório via CSPRNG */
    randombytes_buf(vault->uuid, sizeof(vault->uuid));

    uint64_t now = (uint64_t)time(NULL);
    vault->creation_epoch = now;
    vault->modification_epoch = now;

    vault->kdf_algorithm = 0x0001; /* Argon2id */
    vault->kdf_opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
    vault->kdf_memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;
    randombytes_buf(vault->master_salt, sizeof(vault->master_salt));

    vault->slots_count = 0;
    vault->payload_len = 0;
    vault->payload_data = NULL;

    return 0;
}

void vault_v2_free(VaultV2Container *vault) {
    if (vault == NULL) {
        return;
    }
    if (vault->payload_data != NULL) {
        if (vault->payload_len > 0) {
            sodium_memzero(vault->payload_data, vault->payload_len);
        }
        free(vault->payload_data);
        vault->payload_data = NULL;
    }
    vault->payload_len = 0;
    sodium_memzero(vault, sizeof(*vault));
}

int vault_v2_compute_payload_aad(const VaultV2Container *vault,
                                uint8_t aad_out[VAULT_V2_PAYLOAD_AAD_BYTES],
                                size_t *aad_len_out) {
    if (vault == NULL || aad_out == NULL || aad_len_out == NULL) {
        return -1;
    }

    /* AAD vincula estritamente metadados imutáveis: magic(8) + version(4) + uuid(16) + creation_epoch(8) */
    size_t offset = 0;
    memcpy(aad_out + offset, vault->magic, VAULT_V2_MAGIC_LEN);
    offset += VAULT_V2_MAGIC_LEN;

    write_uint32_le(aad_out + offset, vault->version);
    offset += 4;

    memcpy(aad_out + offset, vault->uuid, VAULT_V2_UUID_BYTES);
    offset += VAULT_V2_UUID_BYTES;

    write_uint64_le(aad_out + offset, vault->creation_epoch);
    offset += 8;

    *aad_len_out = offset;
    return 0;
}

int vault_v2_compute_slot_aad(const VaultV2Container *vault,
                             uint16_t slot_id,
                             uint16_t slot_type,
                             uint8_t aad_out[VAULT_V2_SLOT_AAD_BYTES],
                             size_t *aad_len_out) {
    if (vault == NULL || aad_out == NULL || aad_len_out == NULL) {
        return -1;
    }

    size_t offset = 0;
    /* 1. Identificador exclusivo do cofre (UUID: 16 bytes) */
    memcpy(aad_out + offset, vault->uuid, VAULT_V2_UUID_BYTES);
    offset += VAULT_V2_UUID_BYTES;

    /* 2. Versão do formato do cofre (uint32_le: 4 bytes) */
    write_uint32_le(aad_out + offset, vault->version);
    offset += 4;

    /* 3. Identificador de posição do slot (uint16_le: 2 bytes) */
    write_uint16_le(aad_out + offset, slot_id);
    offset += 2;

    /* 4. Finalidade criptográfica do slot (uint16_le: 2 bytes) */
    write_uint16_le(aad_out + offset, slot_type);
    offset += 2;

    *aad_len_out = offset;
    return 0;
}

int vault_v2_set_slot(VaultV2Container *vault,
                      uint16_t slot_id,
                      uint16_t slot_type,
                      const uint8_t slot_salt[KEY_WRAPPING_SALT_BYTES],
                      const uint8_t nonce[KEY_WRAPPING_NONCE_BYTES],
                      const uint8_t wrapped_dek[KEY_WRAPPING_WRAPPED_BYTES]) {
    if (vault == NULL || slot_salt == NULL || nonce == NULL || wrapped_dek == NULL) {
        return -1;
    }
    if (slot_id >= VAULT_V2_MAX_SLOTS) {
        return -1;
    }

    VaultV2Slot *s = &vault->slots[slot_id];
    s->slot_id = slot_id;
    s->slot_type = slot_type;
    s->slot_status = VAULT_V2_SLOT_STATUS_ACTIVE;
    memcpy(s->slot_salt, slot_salt, KEY_WRAPPING_SALT_BYTES);
    memcpy(s->nonce, nonce, KEY_WRAPPING_NONCE_BYTES);
    memcpy(s->wrapped_dek, wrapped_dek, KEY_WRAPPING_WRAPPED_BYTES);

    if (slot_id >= vault->slots_count) {
        vault->slots_count = slot_id + 1;
    }

    vault->modification_epoch = (uint64_t)time(NULL);
    return 0;
}

int vault_v2_get_slot(const VaultV2Container *vault,
                      uint16_t slot_id,
                      VaultV2Slot *slot_out) {
    if (vault == NULL || slot_out == NULL || slot_id >= vault->slots_count) {
        return -1;
    }

    const VaultV2Slot *s = &vault->slots[slot_id];
    if (s->slot_status != VAULT_V2_SLOT_STATUS_ACTIVE) {
        return -1;
    }

    memcpy(slot_out, s, sizeof(VaultV2Slot));
    return 0;
}

int vault_v2_encrypt_payload(VaultV2Container *vault,
                             const uint8_t *plaintext,
                             size_t plaintext_len,
                             const uint8_t dek[KEY_WRAPPING_DEK_BYTES]) {
    if (vault == NULL || (plaintext == NULL && plaintext_len > 0) || dek == NULL) {
        return -1;
    }

    uint8_t aad[VAULT_V2_PAYLOAD_AAD_BYTES];
    size_t aad_len = 0;
    if (vault_v2_compute_payload_aad(vault, aad, &aad_len) != 0) {
        return -1;
    }

    uint8_t nonce[KEY_WRAPPING_NONCE_BYTES];
    randombytes_buf(nonce, sizeof(nonce));

    size_t ciphertext_len = plaintext_len + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    uint8_t *ciphertext = (uint8_t *)malloc(ciphertext_len);
    if (ciphertext == NULL) {
        return -1;
    }

    unsigned long long actual_len = 0;
    int ret = crypto_aead_xchacha20poly1305_ietf_encrypt(
        ciphertext, &actual_len,
        plaintext, (unsigned long long)plaintext_len,
        aad, (unsigned long long)aad_len,
        NULL, nonce, dek
    );

    if (ret != 0 || actual_len != (unsigned long long)ciphertext_len) {
        sodium_memzero(ciphertext, ciphertext_len);
        free(ciphertext);
        return -1;
    }

    if (vault->payload_data != NULL) {
        sodium_memzero(vault->payload_data, vault->payload_len);
        free(vault->payload_data);
    }

    memcpy(vault->payload_nonce, nonce, sizeof(nonce));
    vault->payload_data = ciphertext;
    vault->payload_len = ciphertext_len;
    vault->modification_epoch = (uint64_t)time(NULL);

    return 0;
}

int vault_v2_decrypt_payload(const VaultV2Container *vault,
                             const uint8_t dek[KEY_WRAPPING_DEK_BYTES],
                             uint8_t **plaintext_out,
                             size_t *plaintext_len_out) {
    if (vault == NULL || dek == NULL || plaintext_out == NULL || plaintext_len_out == NULL) {
        return -1;
    }
    if (vault->payload_len < crypto_aead_xchacha20poly1305_ietf_ABYTES || vault->payload_data == NULL) {
        return -1;
    }

    uint8_t aad[VAULT_V2_PAYLOAD_AAD_BYTES];
    size_t aad_len = 0;
    if (vault_v2_compute_payload_aad(vault, aad, &aad_len) != 0) {
        return -1;
    }

    size_t max_plaintext_len = vault->payload_len - crypto_aead_xchacha20poly1305_ietf_ABYTES;
    uint8_t *plaintext = (uint8_t *)malloc(max_plaintext_len > 0 ? max_plaintext_len : 1);
    if (plaintext == NULL) {
        return -1;
    }

    unsigned long long actual_mlen = 0;
    int ret = crypto_aead_xchacha20poly1305_ietf_decrypt(
        plaintext, &actual_mlen,
        NULL,
        vault->payload_data, (unsigned long long)vault->payload_len,
        aad, (unsigned long long)aad_len,
        vault->payload_nonce, dek
    );

    if (ret != 0 || actual_mlen != (unsigned long long)max_plaintext_len) {
        sodium_memzero(plaintext, max_plaintext_len > 0 ? max_plaintext_len : 1);
        free(plaintext);
        return -1;
    }

    *plaintext_out = plaintext;
    *plaintext_len_out = (size_t)actual_mlen;
    return 0;
}

int vault_v2_serialize(const VaultV2Container *vault,
                       uint8_t **buf_out,
                       size_t *buf_len_out) {
    if (vault == NULL || buf_out == NULL || buf_len_out == NULL) {
        return -1;
    }

    size_t total_len = HEADER_FIXED_BYTES
                     + 2U /* slots_count (uint16_le) */
                     + ((size_t)vault->slots_count * SLOT_SERIALIZED_BYTES)
                     + KEY_WRAPPING_NONCE_BYTES /* payload_nonce */
                     + 8U /* payload_len (uint64_le) */
                     + vault->payload_len;

    uint8_t *buf = (uint8_t *)malloc(total_len);
    if (buf == NULL) {
        return -1;
    }

    size_t offset = 0;
    memcpy(buf + offset, vault->magic, VAULT_V2_MAGIC_LEN);
    offset += VAULT_V2_MAGIC_LEN;

    write_uint32_le(buf + offset, vault->version);
    offset += 4;

    memcpy(buf + offset, vault->uuid, VAULT_V2_UUID_BYTES);
    offset += VAULT_V2_UUID_BYTES;

    write_uint64_le(buf + offset, vault->creation_epoch);
    offset += 8;

    write_uint64_le(buf + offset, vault->modification_epoch);
    offset += 8;

    write_uint16_le(buf + offset, vault->kdf_algorithm);
    offset += 2;

    write_uint32_le(buf + offset, vault->kdf_opslimit);
    offset += 4;

    write_uint64_le(buf + offset, vault->kdf_memlimit);
    offset += 8;

    memcpy(buf + offset, vault->master_salt, VAULT_V2_MASTER_SALT_BYTES);
    offset += VAULT_V2_MASTER_SALT_BYTES;

    /* Slots */
    write_uint16_le(buf + offset, vault->slots_count);
    offset += 2;

    for (uint16_t i = 0; i < vault->slots_count; i++) {
        const VaultV2Slot *s = &vault->slots[i];
        write_uint16_le(buf + offset, s->slot_id);
        offset += 2;

        write_uint16_le(buf + offset, s->slot_type);
        offset += 2;

        buf[offset] = s->slot_status;
        offset += 1;

        memcpy(buf + offset, s->slot_salt, KEY_WRAPPING_SALT_BYTES);
        offset += KEY_WRAPPING_SALT_BYTES;

        memcpy(buf + offset, s->nonce, KEY_WRAPPING_NONCE_BYTES);
        offset += KEY_WRAPPING_NONCE_BYTES;

        memcpy(buf + offset, s->wrapped_dek, KEY_WRAPPING_WRAPPED_BYTES);
        offset += KEY_WRAPPING_WRAPPED_BYTES;
    }

    /* Payload */
    memcpy(buf + offset, vault->payload_nonce, KEY_WRAPPING_NONCE_BYTES);
    offset += KEY_WRAPPING_NONCE_BYTES;

    write_uint64_le(buf + offset, vault->payload_len);
    offset += 8;

    if (vault->payload_len > 0 && vault->payload_data != NULL) {
        memcpy(buf + offset, vault->payload_data, vault->payload_len);
        offset += vault->payload_len;
    }

    if (offset != total_len) {
        free(buf);
        return -1;
    }

    *buf_out = buf;
    *buf_len_out = total_len;
    return 0;
}

int vault_v2_deserialize(const uint8_t *buf,
                         size_t buf_len,
                         VaultV2Container *vault_out) {
    if (buf == NULL || vault_out == NULL) {
        return -1;
    }

    size_t min_header_size = HEADER_FIXED_BYTES + 2U + KEY_WRAPPING_NONCE_BYTES + 8U;
    if (buf_len < min_header_size) {
        return -1;
    }

    size_t offset = 0;
    if (memcmp(buf + offset, VAULT_V2_MAGIC, VAULT_V2_MAGIC_LEN) != 0) {
        return -1; /* Magic incorreto */
    }
    offset += VAULT_V2_MAGIC_LEN;

    uint32_t version = read_uint32_le(buf + offset);
    offset += 4;
    if (version != VAULT_V2_VERSION) {
        return -2; /* Versão incompatível */
    }

    memset(vault_out, 0, sizeof(*vault_out));
    memcpy(vault_out->magic, VAULT_V2_MAGIC, VAULT_V2_MAGIC_LEN);
    vault_out->version = version;

    memcpy(vault_out->uuid, buf + offset, VAULT_V2_UUID_BYTES);
    offset += VAULT_V2_UUID_BYTES;

    vault_out->creation_epoch = read_uint64_le(buf + offset);
    offset += 8;

    vault_out->modification_epoch = read_uint64_le(buf + offset);
    offset += 8;

    uint16_t kdf_algo = read_uint16_le(buf + offset);
    offset += 2;
    if (kdf_algo != 0x0001) {
        return -1; /* Algoritmo desconhecido ou incompatível */
    }
    vault_out->kdf_algorithm = kdf_algo;

    uint32_t opslimit = read_uint32_le(buf + offset);
    offset += 4;
    if (opslimit < crypto_pwhash_OPSLIMIT_MIN || opslimit > crypto_pwhash_OPSLIMIT_SENSITIVE) {
        return -1; /* OpsLimit fora dos parâmetros defensivos */
    }
    vault_out->kdf_opslimit = opslimit;

    uint64_t memlimit = read_uint64_le(buf + offset);
    offset += 8;
    if (memlimit < crypto_pwhash_MEMLIMIT_MIN || memlimit > 536870912ULL /* 512 MiB */) {
        return -1; /* MemLimit fora dos parâmetros defensivos */
    }
    vault_out->kdf_memlimit = memlimit;

    memcpy(vault_out->master_salt, buf + offset, VAULT_V2_MASTER_SALT_BYTES);
    offset += VAULT_V2_MASTER_SALT_BYTES;

    /* Slots */
    uint16_t slots_count = read_uint16_le(buf + offset);
    offset += 2;

    if (slots_count > VAULT_V2_MAX_SLOTS) {
        return -1; /* Excesso de slots */
    }

    if (buf_len < offset + ((size_t)slots_count * SLOT_SERIALIZED_BYTES) + KEY_WRAPPING_NONCE_BYTES + 8U) {
        return -1; /* Truncado */
    }

    vault_out->slots_count = slots_count;
    for (uint16_t i = 0; i < slots_count; i++) {
        VaultV2Slot *s = &vault_out->slots[i];
        s->slot_id = read_uint16_le(buf + offset);
        offset += 2;

        s->slot_type = read_uint16_le(buf + offset);
        offset += 2;

        s->slot_status = buf[offset];
        offset += 1;

        memcpy(s->slot_salt, buf + offset, KEY_WRAPPING_SALT_BYTES);
        offset += KEY_WRAPPING_SALT_BYTES;

        memcpy(s->nonce, buf + offset, KEY_WRAPPING_NONCE_BYTES);
        offset += KEY_WRAPPING_NONCE_BYTES;

        memcpy(s->wrapped_dek, buf + offset, KEY_WRAPPING_WRAPPED_BYTES);
        offset += KEY_WRAPPING_WRAPPED_BYTES;
    }

    /* Payload */
    memcpy(vault_out->payload_nonce, buf + offset, KEY_WRAPPING_NONCE_BYTES);
    offset += KEY_WRAPPING_NONCE_BYTES;

    uint64_t payload_len = read_uint64_le(buf + offset);
    offset += 8;

    if (payload_len > 268435456ULL || payload_len > SIZE_MAX || payload_len > buf_len - offset) {
        return -1; /* Truncado, overflow ou tamanho incompatível */
    }

    vault_out->payload_len = payload_len;
    if (payload_len > 0) {
        vault_out->payload_data = (uint8_t *)malloc((size_t)payload_len);
        if (vault_out->payload_data == NULL) {
            return -1;
        }
        memcpy(vault_out->payload_data, buf + offset, (size_t)payload_len);
        offset += (size_t)payload_len;
    } else {
        vault_out->payload_data = NULL;
    }

    return 0;
}

int vault_v2_set_hw_identity(VaultV2Container *vault,
                             const uint8_t dek[KEY_WRAPPING_DEK_BYTES],
                             const uint8_t p_dev[32]) {
    if (vault == NULL || dek == NULL || p_dev == NULL) {
        return -1;
    }
    uint8_t acc = 0;
    for (size_t i = 0; i < 32U; i++) acc |= p_dev[i];
    if (acc == 0) {
        return -1;
    }

    uint8_t aad[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad_len = 0;
    if (vault_v2_compute_slot_aad(vault, VAULT_V2_HW_IDENTITY_SLOT_ID,
                                  VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT,
                                  aad, &aad_len) != 0) {
        return -1;
    }

    uint8_t nonce[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped_env[KEY_WRAPPING_WRAPPED_BYTES];
    if (key_wrapping_wrap(p_dev, dek, aad, aad_len, nonce, wrapped_env) != 0) {
        sodium_memzero(nonce, sizeof(nonce));
        sodium_memzero(wrapped_env, sizeof(wrapped_env));
        return -1;
    }

    int rc = vault_v2_set_slot(vault, VAULT_V2_HW_IDENTITY_SLOT_ID,
                               VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT,
                               p_dev, nonce, wrapped_env);
    sodium_memzero(nonce, sizeof(nonce));
    sodium_memzero(wrapped_env, sizeof(wrapped_env));
    return rc;
}

int vault_v2_get_hw_identity(const VaultV2Container *vault,
                             uint8_t out_p_dev[32],
                             int *out_has_strict_hw) {
    if (vault == NULL || out_p_dev == NULL || out_has_strict_hw == NULL) {
        return -1;
    }
    sodium_memzero(out_p_dev, 32U);
    *out_has_strict_hw = 0;

    VaultV2Slot slot2;
    if (vault_v2_get_slot(vault, VAULT_V2_HW_IDENTITY_SLOT_ID, &slot2) != 0) {
        return 0; /* Cofre V2 legado sem vínculo estrito */
    }
    if (slot2.slot_type != VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT) {
        return -1;
    }
    uint8_t acc = 0;
    for (size_t i = 0; i < 32U; i++) acc |= slot2.slot_salt[i];
    if (acc == 0) {
        return -1;
    }
    memcpy(out_p_dev, slot2.slot_salt, 32U);
    *out_has_strict_hw = 1;
    return 0;
}

int vault_v2_verify_hw_identity(const VaultV2Container *vault,
                                const uint8_t dek[KEY_WRAPPING_DEK_BYTES]) {
    if (vault == NULL || dek == NULL) {
        return -1;
    }
    VaultV2Slot slot2;
    if (vault_v2_get_slot(vault, VAULT_V2_HW_IDENTITY_SLOT_ID, &slot2) != 0) {
        return 0; /* Cofre V2 legado */
    }
    if (slot2.slot_type != VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT) {
        return -1;
    }

    uint8_t aad[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad_len = 0;
    if (vault_v2_compute_slot_aad(vault, VAULT_V2_HW_IDENTITY_SLOT_ID,
                                  VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT,
                                  aad, &aad_len) != 0) {
        return -1;
    }

    uint8_t dec_pdev[32];
    if (key_wrapping_unwrap(slot2.wrapped_dek, dek, slot2.nonce, aad, aad_len, dec_pdev) != 0) {
        sodium_memzero(dec_pdev, sizeof(dec_pdev));
        return -1;
    }
    int match = (sodium_memcmp(dec_pdev, slot2.slot_salt, 32U) == 0) ? 0 : -1;
    sodium_memzero(dec_pdev, sizeof(dec_pdev));
    return match;
}
