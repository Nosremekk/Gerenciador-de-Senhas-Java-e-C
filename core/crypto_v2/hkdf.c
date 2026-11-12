#include "hkdf.h"
#include <sodium.h>
#include <string.h>

int hkdf_sha256_extract(uint8_t prk[HKDF_SHA256_HASH_LEN],
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len)
{
    if (prk == NULL || ikm == NULL)
    {
        return -1;
    }

    if (salt == NULL || salt_len == 0)
    {
        uint8_t zero_salt[HKDF_SHA256_HASH_LEN] = {0};
        int res = crypto_kdf_hkdf_sha256_extract(prk, zero_salt, sizeof(zero_salt), ikm, ikm_len);
        sodium_memzero(zero_salt, sizeof(zero_salt));
        return (res == 0) ? 0 : -1;
    }

    int res = crypto_kdf_hkdf_sha256_extract(prk, salt, salt_len, ikm, ikm_len);
    return (res == 0) ? 0 : -1;
}

int hkdf_sha256_expand(uint8_t *okm, size_t okm_len,
                       const uint8_t *info, size_t info_len,
                       const uint8_t prk[HKDF_SHA256_HASH_LEN])
{
    if (okm == NULL || prk == NULL)
    {
        return -1;
    }

    if (okm_len == 0 || okm_len > HKDF_SHA256_MAX_OKM_LEN)
    {
        return -1;
    }

    const char *ctx_str = (info != NULL && info_len > 0) ? (const char *)info : "";
    size_t ctx_bytes = (info != NULL) ? info_len : 0;

    int res = crypto_kdf_hkdf_sha256_expand(okm, okm_len, ctx_str, ctx_bytes, prk);
    return (res == 0) ? 0 : -1;
}

int hkdf_sha256(uint8_t *okm, size_t okm_len,
                const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len)
{
    if (okm == NULL || ikm == NULL)
    {
        return -1;
    }

    uint8_t prk[HKDF_SHA256_HASH_LEN];
    if (hkdf_sha256_extract(prk, salt, salt_len, ikm, ikm_len) != 0)
    {
        return -1;
    }

    int res = hkdf_sha256_expand(okm, okm_len, info, info_len, prk);
    sodium_memzero(prk, sizeof(prk));
    return res;
}
