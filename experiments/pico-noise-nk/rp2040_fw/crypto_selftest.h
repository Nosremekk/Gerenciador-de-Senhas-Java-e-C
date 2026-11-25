#ifndef CRYPTO_SELFTEST_H
#define CRYPTO_SELFTEST_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool sha256_ok;
    bool hmac_sha256_ok;
    bool hkdf_sha256_ok;
    bool x25519_ok;
    bool poly1305_ok;
    bool chachapoly_ok;
    bool hmac_drbg_ok;
    bool noise_ik_cacophony_ok;
    bool noise_ik_loopback_ok;
    bool all_ok;
} crypto_selftest_report_t;

typedef struct {
    uint32_t x25519_us;
    uint32_t noise_ik_hs_us;
    uint32_t chachapoly_enc32_us;
    uint32_t chachapoly_dec32_us;
    uint32_t drbg_inst_us;
    uint32_t drbg_gen32_us;
    uint32_t drbg_gen256_us;
} crypto_bench_report_t;

bool crypto_run_selftests(crypto_selftest_report_t *rep, bool can_run_rng);
bool crypto_run_benchmarks(crypto_bench_report_t *bench, bool can_run_rng);

#endif
