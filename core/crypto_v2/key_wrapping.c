#include "key_wrapping.h"
#include "hkdf.h"
#include <sodium.h>
#include <string.h>

int key_wrapping_generate_dek(uint8_t dek[KEY_WRAPPING_DEK_BYTES]) {
    if (dek == NULL) {
        return -1;
    }
    randombytes_buf(dek, KEY_WRAPPING_DEK_BYTES);
    return 0;
}

int key_wrapping_derive_kek_slot0(const uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES],
                                 const uint8_t *k_hw, size_t k_hw_len,
                                 const uint8_t slot_salt[KEY_WRAPPING_SALT_BYTES],
                                 uint8_t kek[KEY_WRAPPING_KEK_BYTES]) {
    if (k_pwd == NULL || slot_salt == NULL || kek == NULL) {
        return -1;
    }

    uint8_t ikm[KEY_WRAPPING_KEK_BYTES];
    memcpy(ikm, k_pwd, KEY_WRAPPING_KEK_BYTES);

    if (k_hw != NULL && k_hw_len > 0) {
        for (size_t i = 0; i < KEY_WRAPPING_KEK_BYTES; i++) {
            ikm[i] ^= (i < k_hw_len ? k_hw[i] : 0);
        }
    }

    const char *info = HKDF_CTX_VAULT_DEK_WRAP;
    int ret = hkdf_sha256(kek, KEY_WRAPPING_KEK_BYTES,
                          slot_salt, KEY_WRAPPING_SALT_BYTES,
                          ikm, sizeof(ikm),
                          (const uint8_t *)info, strlen(info));

    sodium_memzero(ikm, sizeof(ikm));
    if (ret != 0) {
        sodium_memzero(kek, KEY_WRAPPING_KEK_BYTES);
        return -1;
    }

    return 0;
}

int key_wrapping_derive_kek_slot1(const uint8_t recovery_entropy[32],
                                 const uint8_t slot_salt[KEY_WRAPPING_SALT_BYTES],
                                 uint8_t kek[KEY_WRAPPING_KEK_BYTES]) {
    if (recovery_entropy == NULL || slot_salt == NULL || kek == NULL) {
        return -1;
    }

    const char *info = HKDF_CTX_RECOVERY_KEY;
    int ret = hkdf_sha256(kek, KEY_WRAPPING_KEK_BYTES,
                          slot_salt, KEY_WRAPPING_SALT_BYTES,
                          recovery_entropy, 32,
                          (const uint8_t *)info, strlen(info));

    if (ret != 0) {
        sodium_memzero(kek, KEY_WRAPPING_KEK_BYTES);
        return -1;
    }

    return 0;
}

int key_wrapping_wrap(const uint8_t dek[KEY_WRAPPING_DEK_BYTES],
                      const uint8_t kek[KEY_WRAPPING_KEK_BYTES],
                      const uint8_t *aad, size_t aad_len,
                      uint8_t nonce[KEY_WRAPPING_NONCE_BYTES],
                      uint8_t wrapped[KEY_WRAPPING_WRAPPED_BYTES]) {
    if (dek == NULL || kek == NULL || nonce == NULL || wrapped == NULL) {
        return -1;
    }

    randombytes_buf(nonce, KEY_WRAPPING_NONCE_BYTES);

    unsigned long long clen = 0;
    int ret = crypto_aead_xchacha20poly1305_ietf_encrypt(
        wrapped, &clen,
        dek, KEY_WRAPPING_DEK_BYTES,
        aad, (unsigned long long)aad_len,
        NULL, nonce, kek
    );

    if (ret != 0 || clen != KEY_WRAPPING_WRAPPED_BYTES) {
        sodium_memzero(wrapped, KEY_WRAPPING_WRAPPED_BYTES);
        return -1;
    }

    return 0;
}

int key_wrapping_unwrap(const uint8_t wrapped[KEY_WRAPPING_WRAPPED_BYTES],
                        const uint8_t kek[KEY_WRAPPING_KEK_BYTES],
                        const uint8_t nonce[KEY_WRAPPING_NONCE_BYTES],
                        const uint8_t *aad, size_t aad_len,
                        uint8_t dek[KEY_WRAPPING_DEK_BYTES]) {
    if (wrapped == NULL || kek == NULL || nonce == NULL || dek == NULL) {
        return -1;
    }

    unsigned long long mlen = 0;
    int ret = crypto_aead_xchacha20poly1305_ietf_decrypt(
        dek, &mlen,
        NULL,
        wrapped, KEY_WRAPPING_WRAPPED_BYTES,
        aad, (unsigned long long)aad_len,
        nonce, kek
    );

    if (ret != 0 || mlen != KEY_WRAPPING_DEK_BYTES) {
        sodium_memzero(dek, KEY_WRAPPING_DEK_BYTES);
        return -1;
    }

    return 0;
}
