#include "pico_drbg.h"
#include "crypto/sha2/sha256.h"
#include <string.h>

void pico_secure_wipe(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

void pico_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *d1, size_t d1_len,
                      const uint8_t *d2, size_t d2_len,
                      const uint8_t *d3, size_t d3_len,
                      uint8_t out[32]) {
    sha256_context_t sha;
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64u) {
        sha256_reset(&sha);
        sha256_update(&sha, key, key_len);
        sha256_finish(&sha, k_block);
    } else if (key_len > 0u) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cu);
    }

    sha256_reset(&sha);
    sha256_update(&sha, ipad, 64u);
    if (d1 && d1_len > 0u) sha256_update(&sha, d1, d1_len);
    if (d2 && d2_len > 0u) sha256_update(&sha, d2, d2_len);
    if (d3 && d3_len > 0u) sha256_update(&sha, d3, d3_len);
    sha256_finish(&sha, inner);

    sha256_reset(&sha);
    sha256_update(&sha, opad, 64u);
    sha256_update(&sha, inner, 32u);
    sha256_finish(&sha, out);

    pico_secure_wipe(&sha, sizeof(sha));
    pico_secure_wipe(k_block, sizeof(k_block));
    pico_secure_wipe(ipad, sizeof(ipad));
    pico_secure_wipe(opad, sizeof(opad));
    pico_secure_wipe(inner, sizeof(inner));
}

/* NIST SP 800-90A Rev. 1 Section 10.1.2.2 */
static void hmac_drbg_update(pico_drbg_t *ctx,
                             const uint8_t *p1, size_t p1_len,
                             const uint8_t *p2, size_t p2_len,
                             const uint8_t *p3, size_t p3_len) {
    sha256_context_t sha;
    uint8_t k_block[64];
    uint8_t pad[64];
    uint8_t inner[32];
    const uint8_t zero = 0x00u;
    const uint8_t one = 0x01u;
    bool has_data = (p1_len + p2_len + p3_len) > 0u;

    memset(k_block, 0, sizeof(k_block));
    memcpy(k_block, ctx->K, 32u);
    for (size_t i = 0; i < 64u; i++) pad[i] = (uint8_t)(k_block[i] ^ 0x36u);
    sha256_reset(&sha);
    sha256_update(&sha, pad, 64u);
    sha256_update(&sha, ctx->V, 32u);
    sha256_update(&sha, &zero, 1u);
    if (p1 && p1_len > 0u) sha256_update(&sha, p1, p1_len);
    if (p2 && p2_len > 0u) sha256_update(&sha, p2, p2_len);
    if (p3 && p3_len > 0u) sha256_update(&sha, p3, p3_len);
    sha256_finish(&sha, inner);

    for (size_t i = 0; i < 64u; i++) pad[i] = (uint8_t)(k_block[i] ^ 0x5cu);
    sha256_reset(&sha);
    sha256_update(&sha, pad, 64u);
    sha256_update(&sha, inner, 32u);
    sha256_finish(&sha, ctx->K);

    pico_hmac_sha256(ctx->K, 32u, ctx->V, 32u, NULL, 0u, NULL, 0u, ctx->V);

    if (has_data) {
        memset(k_block, 0, sizeof(k_block));
        memcpy(k_block, ctx->K, 32u);
        for (size_t i = 0; i < 64u; i++) pad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        sha256_reset(&sha);
        sha256_update(&sha, pad, 64u);
        sha256_update(&sha, ctx->V, 32u);
        sha256_update(&sha, &one, 1u);
        if (p1 && p1_len > 0u) sha256_update(&sha, p1, p1_len);
        if (p2 && p2_len > 0u) sha256_update(&sha, p2, p2_len);
        if (p3 && p3_len > 0u) sha256_update(&sha, p3, p3_len);
        sha256_finish(&sha, inner);

        for (size_t i = 0; i < 64u; i++) pad[i] = (uint8_t)(k_block[i] ^ 0x5cu);
        sha256_reset(&sha);
        sha256_update(&sha, pad, 64u);
        sha256_update(&sha, inner, 32u);
        sha256_finish(&sha, ctx->K);

        pico_hmac_sha256(ctx->K, 32u, ctx->V, 32u, NULL, 0u, NULL, 0u, ctx->V);
    }

    pico_secure_wipe(&sha, sizeof(sha));
    pico_secure_wipe(k_block, sizeof(k_block));
    pico_secure_wipe(pad, sizeof(pad));
    pico_secure_wipe(inner, sizeof(inner));
}

pico_drbg_err_t pico_drbg_instantiate(pico_drbg_t *ctx,
                                      const uint8_t *entropy, size_t entropy_len,
                                      const uint8_t *nonce, size_t nonce_len,
                                      const uint8_t *pers, size_t pers_len) {
    if (!ctx || !entropy || entropy_len < PICO_DRBG_SEED_LEN) {
        return PICO_DRBG_ERR_BAD_PARAM;
    }
    if ((nonce_len > 0u && !nonce) || (pers_len > 0u && !pers)) {
        return PICO_DRBG_ERR_BAD_PARAM;
    }

    pico_drbg_wipe(ctx);
    memset(ctx->K, 0x00, 32u);
    memset(ctx->V, 0x01, 32u);

    hmac_drbg_update(ctx, entropy, entropy_len, nonce, nonce_len, pers, pers_len);
    ctx->reseed_counter = 1ULL;
    ctx->error_state = false;
    ctx->magic = PICO_DRBG_MAGIC_READY;
    return PICO_DRBG_OK;
}

pico_drbg_err_t pico_drbg_reseed(pico_drbg_t *ctx,
                                 const uint8_t *entropy, size_t entropy_len,
                                 const uint8_t *add_in, size_t add_len) {
    if (!pico_drbg_is_ready(ctx)) {
        return PICO_DRBG_ERR_NOT_INIT;
    }
    if (!entropy || entropy_len < PICO_DRBG_SEED_LEN || (add_len > 0u && !add_in)) {
        return PICO_DRBG_ERR_BAD_PARAM;
    }

    hmac_drbg_update(ctx, entropy, entropy_len, add_in, add_len, NULL, 0u);
    ctx->reseed_counter = 1ULL;
    return PICO_DRBG_OK;
}

pico_drbg_err_t pico_drbg_generate(pico_drbg_t *ctx,
                                   uint8_t *out, size_t out_len,
                                   const uint8_t *add_in, size_t add_len) {
    if (!pico_drbg_is_ready(ctx)) {
        if (out && out_len > 0u) pico_secure_wipe(out, out_len);
        return PICO_DRBG_ERR_NOT_INIT;
    }
    if (!out || out_len == 0u || (add_len > 0u && !add_in)) {
        return PICO_DRBG_ERR_BAD_PARAM;
    }
    if (out_len > PICO_DRBG_MAX_REQ_BYTES) {
        pico_secure_wipe(out, out_len);
        return PICO_DRBG_ERR_REQ_TOO_LARGE;
    }
    if (ctx->reseed_counter > PICO_DRBG_RESEED_INTERVAL) {
        pico_secure_wipe(out, out_len);
        return PICO_DRBG_ERR_RESEED_REQ;
    }

    if (add_in && add_len > 0u) {
        hmac_drbg_update(ctx, add_in, add_len, NULL, 0u, NULL, 0u);
    }

    size_t offset = 0u;
    while (offset < out_len) {
        pico_hmac_sha256(ctx->K, 32u, ctx->V, 32u, NULL, 0u, NULL, 0u, ctx->V);
        size_t take = out_len - offset;
        if (take > 32u) take = 32u;
        memcpy(out + offset, ctx->V, take);
        offset += take;
    }

    hmac_drbg_update(ctx, add_in, add_len, NULL, 0u, NULL, 0u);
    ctx->reseed_counter++;
    return PICO_DRBG_OK;
}

bool pico_drbg_is_ready(const pico_drbg_t *ctx) {
    return ctx && !ctx->error_state && (ctx->magic == PICO_DRBG_MAGIC_READY);
}

void pico_drbg_wipe(pico_drbg_t *ctx) {
    if (!ctx) return;
    pico_secure_wipe(ctx, sizeof(*ctx));
}

static bool is_all_zero_buf(const uint8_t *b, size_t len) {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < len; i++) acc |= b[i];
    return acc == 0u;
}

pico_drbg_err_t pico_khw_derive_vault_factor(const uint8_t khw_root[32],
                                             const uint8_t vault_uuid[16],
                                             const uint8_t vault_salt[32],
                                             uint8_t out_khw[32]) {
    if (!khw_root || !vault_uuid || !vault_salt || !out_khw) {
        return PICO_DRBG_ERR_BAD_PARAM;
    }
    if (is_all_zero_buf(khw_root, 32u) || is_all_zero_buf(vault_uuid, 16u) ||
        is_all_zero_buf(vault_salt, 32u)) {
        pico_secure_wipe(out_khw, 32u);
        return PICO_DRBG_ERR_BAD_PARAM;
    }

    uint8_t prk[32];
    pico_hmac_sha256(vault_salt, 32u, khw_root, 32u, NULL, 0u, NULL, 0u, prk);

    static const char ctx_label[] = PICO_KHW_DERIVE_CTX;
    uint8_t info[28u + 1u + 16u];
    memcpy(info, ctx_label, 28u);
    info[28u] = 16u;
    memcpy(info + 29u, vault_uuid, 16u);

    const uint8_t one = 0x01u;
    pico_hmac_sha256(prk, 32u, info, sizeof(info), &one, 1u, NULL, 0u, out_khw);

    pico_secure_wipe(prk, sizeof(prk));
    pico_secure_wipe(info, sizeof(info));
    return PICO_DRBG_OK;
}
