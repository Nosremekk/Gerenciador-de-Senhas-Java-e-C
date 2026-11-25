#include "crypto_selftest.h"
#include "pico_drbg.h"
#include "pico/stdlib.h"
#include <noise/protocol.h>
#include "crypto/donna/poly1305-donna.h"
#include <string.h>

static bool ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static bool test_sha256(void) {
    /* FIPS 180-4 / NIST CAVP "abc" */
    static const uint8_t msg[3] = { 'a', 'b', 'c' };
    static const uint8_t exp[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    NoiseHashState *hs = NULL;
    uint8_t out[32];
    if (noise_hashstate_new_by_name(&hs, "SHA256") != NOISE_ERROR_NONE) return false;
    int rc = noise_hashstate_hash_one(hs, msg, sizeof(msg), out, sizeof(out));
    noise_hashstate_free(hs);
    return (rc == NOISE_ERROR_NONE) && ct_eq(out, exp, 32);
}

static bool hmac_sha256_noise(const uint8_t *key, size_t key_len,
                              const uint8_t *data, size_t data_len,
                              uint8_t out[32]) {
    NoiseHashState *hs = NULL;
    if (noise_hashstate_new_by_name(&hs, "SHA256") != NOISE_ERROR_NONE) return false;

    uint8_t k_block[64];
    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        if (noise_hashstate_hash_one(hs, key, key_len, k_block, 32) != NOISE_ERROR_NONE) {
            noise_hashstate_free(hs);
            return false;
        }
    } else {
        memcpy(k_block, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cu);
    }

    uint8_t inner[32];
    bool ok = true;
    if (noise_hashstate_reset(hs) != NOISE_ERROR_NONE ||
        noise_hashstate_update(hs, ipad, 64) != NOISE_ERROR_NONE ||
        noise_hashstate_update(hs, data, data_len) != NOISE_ERROR_NONE ||
        noise_hashstate_finalize(hs, inner, 32) != NOISE_ERROR_NONE ||
        noise_hashstate_reset(hs) != NOISE_ERROR_NONE ||
        noise_hashstate_update(hs, opad, 64) != NOISE_ERROR_NONE ||
        noise_hashstate_update(hs, inner, 32) != NOISE_ERROR_NONE ||
        noise_hashstate_finalize(hs, out, 32) != NOISE_ERROR_NONE) {
        ok = false;
    }

    noise_hashstate_free(hs);
    return ok;
}

static bool test_hmac_sha256(void) {
    /* RFC 4231 Test Case 2 */
    static const uint8_t key[4] = { 'J', 'e', 'f', 'e' };
    static const uint8_t data[28] = "what do ya want for nothing?";
    static const uint8_t exp[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    uint8_t out[32];
    return hmac_sha256_noise(key, sizeof(key), data, sizeof(data), out) && ct_eq(out, exp, 32);
}

static bool test_hkdf_sha256(void) {
    /* RFC 5869 Appendix A.1 PRK + Noise-C noise_hashstate_hkdf cross-check */
    uint8_t ikm[22];
    memset(ikm, 0x0b, sizeof(ikm));
    static const uint8_t salt[13] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    };
    static const uint8_t exp_prk[32] = {
        0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf,
        0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63,
        0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31,
        0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5
    };
    uint8_t prk[32];
    if (!hmac_sha256_noise(salt, sizeof(salt), ikm, sizeof(ikm), prk) || !ct_eq(prk, exp_prk, 32)) {
        return false;
    }

    /* Cross-check noise_hashstate_hkdf(salt, ikm) against HMAC(PRK, 0x01) */
    NoiseHashState *hs = NULL;
    if (noise_hashstate_new_by_name(&hs, "SHA256") != NOISE_ERROR_NONE) return false;
    uint8_t n_out1[32], n_out2[32], ref_out1[32];
    int rc = noise_hashstate_hkdf(hs, salt, sizeof(salt), ikm, sizeof(ikm), n_out1, 32, n_out2, 32);
    noise_hashstate_free(hs);
    static const uint8_t one[1] = { 0x01 };
    if (rc != NOISE_ERROR_NONE || !hmac_sha256_noise(prk, 32, one, 1, ref_out1)) {
        return false;
    }
    return ct_eq(n_out1, ref_out1, 32);
}

static bool test_x25519(void) {
    /* RFC 7748 Section 6.1 */
    static const uint8_t alice_priv[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    static const uint8_t alice_pub_exp[32] = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
        0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
        0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
    };
    static const uint8_t bob_pub[32] = {
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
        0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
        0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
        0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f
    };
    static const uint8_t shared_exp[32] = {
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
        0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
        0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
        0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42
    };

    NoiseDHState *alice = NULL, *bob = NULL;
    if (noise_dhstate_new_by_name(&alice, "25519") != NOISE_ERROR_NONE ||
        noise_dhstate_new_by_name(&bob, "25519") != NOISE_ERROR_NONE) {
        if (alice) noise_dhstate_free(alice);
        if (bob) noise_dhstate_free(bob);
        return false;
    }

    uint8_t pub[32], shared[32];
    bool ok = (noise_dhstate_set_keypair_private(alice, alice_priv, 32) == NOISE_ERROR_NONE) &&
              (noise_dhstate_get_public_key(alice, pub, 32) == NOISE_ERROR_NONE) &&
              ct_eq(pub, alice_pub_exp, 32) &&
              (noise_dhstate_set_public_key(bob, bob_pub, 32) == NOISE_ERROR_NONE) &&
              (noise_dhstate_calculate(alice, bob, shared, 32) == NOISE_ERROR_NONE) &&
              ct_eq(shared, shared_exp, 32);

    noise_dhstate_free(alice);
    noise_dhstate_free(bob);
    return ok;
}

static bool test_poly1305(void) {
    /* RFC 8439 Section 2.5.2 */
    static const uint8_t key[32] = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
        0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
        0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
    };
    static const uint8_t msg[34] = "Cryptographic Forum Research Group";
    static const uint8_t exp_tag[16] = {
        0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
        0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9
    };
    uint8_t tag[16];
    poly1305_auth(tag, msg, sizeof(msg), key);
    return ct_eq(tag, exp_tag, 16);
}

static bool test_chachapoly_aead(void) {
    /* Noise ChaChaPoly round-trip + tamper rejection */
    static const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    static const uint8_t ad[4] = { 0x50, 0x51, 0x52, 0x53 };
    static const uint8_t pt[11] = "HelloNoise!";
    NoiseCipherState *enc = NULL, *dec = NULL;
    if (noise_cipherstate_new_by_name(&enc, "ChaChaPoly") != NOISE_ERROR_NONE ||
        noise_cipherstate_new_by_name(&dec, "ChaChaPoly") != NOISE_ERROR_NONE) {
        if (enc) noise_cipherstate_free(enc);
        if (dec) noise_cipherstate_free(dec);
        return false;
    }

    uint8_t buf[64];
    memcpy(buf, pt, sizeof(pt));
    NoiseBuffer mbuf;
    noise_buffer_set_inout(mbuf, buf, sizeof(pt), sizeof(buf));

    bool ok = (noise_cipherstate_init_key(enc, key, 32) == NOISE_ERROR_NONE) &&
              (noise_cipherstate_init_key(dec, key, 32) == NOISE_ERROR_NONE) &&
              (noise_cipherstate_encrypt_with_ad(enc, ad, sizeof(ad), &mbuf) == NOISE_ERROR_NONE) &&
              (mbuf.size == sizeof(pt) + 16) &&
              (noise_cipherstate_decrypt_with_ad(dec, ad, sizeof(ad), &mbuf) == NOISE_ERROR_NONE) &&
              (mbuf.size == sizeof(pt)) &&
              ct_eq(mbuf.data, pt, sizeof(pt));

    /* Verify tamper rejection */
    if (ok) {
        memcpy(buf, pt, sizeof(pt));
        noise_buffer_set_inout(mbuf, buf, sizeof(pt), sizeof(buf));
        if (noise_cipherstate_encrypt_with_ad(enc, ad, sizeof(ad), &mbuf) == NOISE_ERROR_NONE) {
            buf[0] ^= 0x01;
            ok = (noise_cipherstate_decrypt_with_ad(dec, ad, sizeof(ad), &mbuf) != NOISE_ERROR_NONE);
        } else {
            ok = false;
        }
    }

    noise_cipherstate_free(enc);
    noise_cipherstate_free(dec);
    return ok;
}

static bool test_noise_ik_cacophony(void) {
    /* Official cacophony.txt lines 11492-11527 (Noise_IK_25519_ChaChaPoly_SHA256) */
    static const uint8_t resp_s_priv[32] = {
        0x4a, 0x3a, 0xcb, 0xfd, 0xb1, 0x63, 0xde, 0xc6,
        0x51, 0xdf, 0xa3, 0x19, 0x4d, 0xec, 0xe6, 0x76,
        0xd4, 0x37, 0x02, 0x9c, 0x62, 0xa4, 0x08, 0xb4,
        0xc5, 0xea, 0x91, 0x14, 0x24, 0x6e, 0x48, 0x93
    };
    static const uint8_t init_s_pub_exp[32] = {
        0x6b, 0xc3, 0x82, 0x2a, 0x2a, 0xa7, 0xf4, 0xe6,
        0x98, 0x1d, 0x65, 0x38, 0x69, 0x2b, 0x3c, 0xdf,
        0x3e, 0x6d, 0xf9, 0xee, 0xa6, 0xed, 0x26, 0x9e,
        0xb4, 0x1d, 0x93, 0xc2, 0x27, 0x57, 0xb7, 0x5a
    };
    static const uint8_t prologue[10] = { 0x4a, 0x6f, 0x68, 0x6e, 0x20, 0x47, 0x61, 0x6c, 0x74 }; /* 9 bytes */
    static const uint8_t c1[112] = {
        0xca, 0x35, 0xde, 0xf5, 0xae, 0x56, 0xce, 0xc3, 0x3d, 0xc2, 0x03, 0x67, 0x31, 0xab, 0x14, 0x89,
        0x6b, 0xc4, 0xc7, 0x5d, 0xbb, 0x07, 0xa6, 0x1f, 0x87, 0x9f, 0x8e, 0x3a, 0xfa, 0x4c, 0x79, 0x44,
        0x71, 0x8d, 0xa7, 0x98, 0xef, 0xbc, 0xd9, 0x15, 0x28, 0x52, 0x02, 0x04, 0xf9, 0x04, 0xb9, 0xbd,
        0x6c, 0x74, 0x13, 0xdc, 0xcd, 0xc2, 0x14, 0xd9, 0x51, 0xe1, 0x52, 0x53, 0xe3, 0x99, 0x87, 0xf1,
        0x81, 0x46, 0xe8, 0xcd, 0x08, 0x73, 0x65, 0x42, 0x07, 0x14, 0x83, 0x33, 0x47, 0x9d, 0x4d, 0x16,
        0xc2, 0x89, 0xf0, 0x29, 0x4b, 0x29, 0x96, 0x0a, 0x72, 0xf4, 0x8e, 0x0b, 0x7b, 0xba, 0x2e, 0x89,
        0x08, 0x31, 0x69, 0x82, 0x5e, 0x59, 0x64, 0x21, 0x48, 0xd4, 0x92, 0x02, 0x06, 0x64, 0xcc, 0xf7
    };
    static const uint8_t p1_exp[16] = "Ludwig von Mises";

    NoiseHandshakeState *hs = NULL;
    if (noise_handshakestate_new_by_name(&hs, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) != NOISE_ERROR_NONE) {
        return false;
    }
    noise_handshakestate_set_prologue(hs, prologue, 9);
    NoiseDHState *s_dh = noise_handshakestate_get_local_keypair_dh(hs);
    noise_dhstate_set_keypair_private(s_dh, resp_s_priv, 32);
    noise_handshakestate_start(hs);

    uint8_t msg1_copy[112];
    memcpy(msg1_copy, c1, sizeof(c1));
    uint8_t out_p1[32];
    NoiseBuffer mbuf, pbuf;
    noise_buffer_set_input(mbuf, msg1_copy, sizeof(msg1_copy));
    noise_buffer_set_output(pbuf, out_p1, sizeof(out_p1));

    bool ok = (noise_handshakestate_read_message(hs, &mbuf, &pbuf) == NOISE_ERROR_NONE) &&
              (pbuf.size == sizeof(p1_exp)) &&
              ct_eq(out_p1, p1_exp, sizeof(p1_exp));

    if (ok) {
        uint8_t rs_pub[32];
        NoiseDHState *rs_dh = noise_handshakestate_get_remote_public_key_dh(hs);
        ok = (rs_dh != NULL) &&
             (noise_dhstate_get_public_key(rs_dh, rs_pub, 32) == NOISE_ERROR_NONE) &&
             ct_eq(rs_pub, init_s_pub_exp, 32);
    }

    noise_handshakestate_free(hs);
    return ok;
}

static bool test_noise_ik_loopback(void) {
    static const uint8_t init_s_priv[32] = { 0x11 };
    static const uint8_t resp_s_priv[32] = { 0x22 };
    uint8_t resp_s_pub[32];

    NoiseDHState *tmp = NULL;
    if (noise_dhstate_new_by_name(&tmp, "25519") != NOISE_ERROR_NONE) return false;
    noise_dhstate_set_keypair_private(tmp, resp_s_priv, 32);
    noise_dhstate_get_public_key(tmp, resp_s_pub, 32);
    noise_dhstate_free(tmp);

    NoiseHandshakeState *hs_i = NULL, *hs_r = NULL;
    if (noise_handshakestate_new_by_name(&hs_i, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_INITIATOR) != NOISE_ERROR_NONE ||
        noise_handshakestate_new_by_name(&hs_r, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) != NOISE_ERROR_NONE) {
        if (hs_i) noise_handshakestate_free(hs_i);
        if (hs_r) noise_handshakestate_free(hs_r);
        return false;
    }

    noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(hs_i), init_s_priv, 32);
    noise_dhstate_set_public_key(noise_handshakestate_get_remote_public_key_dh(hs_i), resp_s_pub, 32);
    noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(hs_r), resp_s_priv, 32);
    noise_handshakestate_start(hs_i);
    noise_handshakestate_start(hs_r);

    uint8_t m1[128], m2[128], pay[32];
    NoiseBuffer mbuf, pbuf;
    noise_buffer_set_output(mbuf, m1, sizeof(m1));
    bool ok = (noise_handshakestate_write_message(hs_i, &mbuf, NULL) == NOISE_ERROR_NONE);
    if (ok) {
        noise_buffer_set_output(pbuf, pay, sizeof(pay));
        ok = (noise_handshakestate_read_message(hs_r, &mbuf, &pbuf) == NOISE_ERROR_NONE);
    }
    if (ok) {
        noise_buffer_set_output(mbuf, m2, sizeof(m2));
        ok = (noise_handshakestate_write_message(hs_r, &mbuf, NULL) == NOISE_ERROR_NONE);
    }
    if (ok) {
        noise_buffer_set_output(pbuf, pay, sizeof(pay));
        ok = (noise_handshakestate_read_message(hs_i, &mbuf, &pbuf) == NOISE_ERROR_NONE);
    }

    NoiseCipherState *is = NULL, *ir = NULL, *rs = NULL, *rr = NULL;
    if (ok) {
        ok = (noise_handshakestate_split(hs_i, &is, &ir) == NOISE_ERROR_NONE) &&
             (noise_handshakestate_split(hs_r, &rs, &rr) == NOISE_ERROR_NONE);
    }
    if (ok) {
        uint8_t tbuf[64];
        memcpy(tbuf, "GET_KHW", 7);
        noise_buffer_set_inout(mbuf, tbuf, 7, sizeof(tbuf));
        ok = (noise_cipherstate_encrypt(is, &mbuf) == NOISE_ERROR_NONE) &&
             (noise_cipherstate_decrypt(rr, &mbuf) == NOISE_ERROR_NONE) &&
             (mbuf.size == 7) && (memcmp(mbuf.data, "GET_KHW", 7) == 0);
    }

    if (is) noise_cipherstate_free(is);
    if (ir) noise_cipherstate_free(ir);
    if (rs) noise_cipherstate_free(rs);
    if (rr) noise_cipherstate_free(rr);
    noise_handshakestate_free(hs_i);
    noise_handshakestate_free(hs_r);
    return ok;
}

static bool test_hmac_drbg_kat(void) {
    static const uint8_t entropy[32] = {
        0xca, 0x85, 0x19, 0x11, 0x34, 0x93, 0x84, 0xbf,
        0xfe, 0x89, 0xde, 0x1c, 0xbd, 0xc4, 0x6e, 0x68,
        0x31, 0xe4, 0x4d, 0x34, 0xa4, 0xfb, 0x93, 0x5e,
        0xe2, 0x87, 0xf0, 0x00, 0x01, 0xe3, 0x15, 0x9b
    };
    static const uint8_t nonce[16] = {
        0x98, 0x34, 0x4b, 0x23, 0x92, 0x0b, 0x03, 0x93,
        0xb6, 0x01, 0xc7, 0x9a, 0x41, 0x6b, 0x78, 0x20
    };
    static const uint8_t exp1[32] = {
        0x0d, 0xa6, 0xf9, 0xf6, 0x4b, 0xc6, 0x1d, 0x6e,
        0x89, 0xe0, 0xc6, 0xec, 0x13, 0x79, 0xb0, 0x72,
        0xb0, 0xcb, 0x76, 0xa3, 0xdd, 0xce, 0x6a, 0xc8,
        0x2b, 0x0f, 0xea, 0x68, 0xf8, 0x60, 0xd8, 0x1d
    };
    static const uint8_t exp2[32] = {
        0x01, 0x69, 0xb2, 0x00, 0x27, 0x35, 0x9f, 0x46,
        0x52, 0xaa, 0xe6, 0xe4, 0x01, 0xaf, 0xea, 0xd8,
        0x2c, 0xc7, 0x97, 0x96, 0x8b, 0x42, 0x10, 0x8b,
        0x19, 0x26, 0x6d, 0x11, 0x4d, 0x88, 0x5e, 0xe9
    };
    pico_drbg_t ctx;
    uint8_t o1[32], o2[32];
    bool ok = (pico_drbg_instantiate(&ctx, entropy, 32, nonce, 16, NULL, 0) == PICO_DRBG_OK) &&
              (pico_drbg_generate(&ctx, o1, 32, NULL, 0) == PICO_DRBG_OK) &&
              (pico_drbg_generate(&ctx, o2, 32, NULL, 0) == PICO_DRBG_OK) &&
              ct_eq(o1, exp1, 32) && ct_eq(o2, exp2, 32);
    pico_drbg_wipe(&ctx);
    return ok;
}

bool crypto_run_selftests(crypto_selftest_report_t *rep, bool can_run_rng) {
    memset(rep, 0, sizeof(*rep));
    rep->sha256_ok = test_sha256();
    rep->hmac_sha256_ok = test_hmac_sha256();
    rep->hkdf_sha256_ok = test_hkdf_sha256();
    rep->x25519_ok = test_x25519();
    rep->poly1305_ok = test_poly1305();
    rep->chachapoly_ok = test_chachapoly_aead();
    rep->hmac_drbg_ok = test_hmac_drbg_kat();
    rep->noise_ik_cacophony_ok = test_noise_ik_cacophony();
    rep->noise_ik_loopback_ok = can_run_rng ? test_noise_ik_loopback() : false;
    rep->all_ok = rep->sha256_ok && rep->hmac_sha256_ok && rep->hkdf_sha256_ok &&
                  rep->x25519_ok && rep->poly1305_ok && rep->chachapoly_ok &&
                  rep->hmac_drbg_ok && rep->noise_ik_cacophony_ok &&
                  (!can_run_rng || rep->noise_ik_loopback_ok);
    return rep->all_ok;
}

bool crypto_run_benchmarks(crypto_bench_report_t *bench, bool can_run_rng) {
    memset(bench, 0, sizeof(*bench));

    /* 1. X25519 */
    static const uint8_t p1[32] = { 0x77, 0x07, 0x6d, 0x0a };
    static const uint8_t p2[32] = { 0x5d, 0xab, 0x08, 0x7e };
    NoiseDHState *d1 = NULL, *d2 = NULL;
    if (noise_dhstate_new_by_name(&d1, "25519") == NOISE_ERROR_NONE &&
        noise_dhstate_new_by_name(&d2, "25519") == NOISE_ERROR_NONE) {
        uint8_t shared[32];
        noise_dhstate_set_keypair_private(d1, p1, 32);
        noise_dhstate_set_keypair_private(d2, p2, 32);
        uint64_t t0 = time_us_64();
        noise_dhstate_calculate(d1, d2, shared, 32);
        bench->x25519_us = (uint32_t)(time_us_64() - t0);
    }
    if (d1) noise_dhstate_free(d1);
    if (d2) noise_dhstate_free(d2);

    /* 2. ChaCha20-Poly1305 32B */
    static const uint8_t key[32] = { 0x42 };
    NoiseCipherState *enc = NULL, *dec = NULL;
    if (noise_cipherstate_new_by_name(&enc, "ChaChaPoly") == NOISE_ERROR_NONE &&
        noise_cipherstate_new_by_name(&dec, "ChaChaPoly") == NOISE_ERROR_NONE) {
        noise_cipherstate_init_key(enc, key, 32);
        noise_cipherstate_init_key(dec, key, 32);
        uint8_t buf[64];
        memset(buf, 0x33, 32);
        NoiseBuffer mbuf;
        noise_buffer_set_inout(mbuf, buf, 32, sizeof(buf));
        uint64_t t0 = time_us_64();
        noise_cipherstate_encrypt(enc, &mbuf);
        uint64_t t1 = time_us_64();
        noise_cipherstate_decrypt(dec, &mbuf);
        uint64_t t2 = time_us_64();
        bench->chachapoly_enc32_us = (uint32_t)(t1 - t0);
        bench->chachapoly_dec32_us = (uint32_t)(t2 - t1);
    }
    if (enc) noise_cipherstate_free(enc);
    if (dec) noise_cipherstate_free(dec);

    /* 3. HMAC-DRBG (instanciação + 32B + 256B) */
    pico_drbg_t dctx;
    uint8_t b256[256];
    uint64_t d0 = time_us_64();
    pico_drbg_instantiate(&dctx, key, 32, NULL, 0, NULL, 0);
    uint64_t d1_t = time_us_64();
    pico_drbg_generate(&dctx, b256, 32, NULL, 0);
    uint64_t d2_t = time_us_64();
    pico_drbg_generate(&dctx, b256, 256, NULL, 0);
    uint64_t d3_t = time_us_64();
    bench->drbg_inst_us = (uint32_t)(d1_t - d0);
    bench->drbg_gen32_us = (uint32_t)(d2_t - d1_t);
    bench->drbg_gen256_us = (uint32_t)(d3_t - d2_t);
    pico_drbg_wipe(&dctx);

    /* 4. Noise IK handshake (initiator + responder) */
    if (can_run_rng) {
        uint64_t h0 = time_us_64();
        test_noise_ik_loopback();
        bench->noise_ik_hs_us = (uint32_t)(time_us_64() - h0);
    }

    return true;
}
