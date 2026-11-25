#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sodium.h>

static double elapsed_ms(struct timespec a, struct timespec b) {
    return (double)(b.tv_sec - a.tv_sec) * 1000.0 + (double)(b.tv_nsec - a.tv_nsec) / 1e6;
}

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "ERRO: sodium_init() falhou\n");
        return 1;
    }

    uint8_t sk1[crypto_scalarmult_curve25519_BYTES];
    uint8_t pk1[crypto_scalarmult_curve25519_BYTES];
    uint8_t sk2[crypto_scalarmult_curve25519_BYTES];
    uint8_t pk2[crypto_scalarmult_curve25519_BYTES];
    uint8_t sh1[crypto_scalarmult_curve25519_BYTES];
    uint8_t sh2[crypto_scalarmult_curve25519_BYTES];

    randombytes_buf(sk1, sizeof(sk1));
    randombytes_buf(sk2, sizeof(sk2));
    crypto_scalarmult_curve25519_base(pk1, sk1);
    crypto_scalarmult_curve25519_base(pk2, sk2);

    const int iters = 1000;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        if (crypto_scalarmult_curve25519(sh1, sk1, pk2) != 0) return 2;
        if (crypto_scalarmult_curve25519(sh2, sk2, pk1) != 0) return 2;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);

    if (sodium_memcmp(sh1, sh2, sizeof(sh1)) != 0) {
        fprintf(stderr, "ERRO: X25519 divergente\n");
        return 3;
    }

    uint8_t key[crypto_aead_chacha20poly1305_ietf_KEYBYTES];
    uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES];
    uint8_t pt[32];
    uint8_t ct[32 + crypto_aead_chacha20poly1305_ietf_ABYTES];
    uint8_t out[32];
    randombytes_buf(key, sizeof(key));
    randombytes_buf(nonce, sizeof(nonce));
    randombytes_buf(pt, sizeof(pt));

    struct timespec t2, t3;
    clock_gettime(CLOCK_MONOTONIC, &t2);
    for (int i = 0; i < iters; i++) {
        unsigned long long clen = 0, mlen = 0;
        if (crypto_aead_chacha20poly1305_ietf_encrypt(ct, &clen, pt, sizeof(pt), NULL, 0, NULL, nonce, key) != 0) return 4;
        if (crypto_aead_chacha20poly1305_ietf_decrypt(out, &mlen, NULL, ct, clen, NULL, 0, nonce, key) != 0) return 5;
    }
    clock_gettime(CLOCK_MONOTONIC, &t3);

    uint8_t prk[crypto_kdf_hkdf_sha256_KEYBYTES];
    uint8_t okm[32];
    crypto_kdf_hkdf_sha256_extract(prk, NULL, 0, sh1, sizeof(sh1));
    crypto_kdf_hkdf_sha256_expand(okm, sizeof(okm), "noise-nk-check", 14, prk);

    printf("libsodium_version=%s\n", sodium_version_string());
    printf("x25519_2ops_avg_ms=%.4f\n", elapsed_ms(t0, t1) / iters);
    printf("chacha20poly1305_encdec_avg_ms=%.4f\n", elapsed_ms(t2, t3) / iters);
    printf("hkdf_sha256_ok=1\n");

    sodium_memzero(sk1, sizeof(sk1));
    sodium_memzero(sk2, sizeof(sk2));
    sodium_memzero(sh1, sizeof(sh1));
    sodium_memzero(sh2, sizeof(sh2));
    sodium_memzero(key, sizeof(key));
    sodium_memzero(pt, sizeof(pt));
    sodium_memzero(out, sizeof(out));
    sodium_memzero(prk, sizeof(prk));
    sodium_memzero(okm, sizeof(okm));
    return 0;
}
