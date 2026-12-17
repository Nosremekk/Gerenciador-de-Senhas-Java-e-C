#define _XOPEN_SOURCE 600
#define _POSIX_C_SOURCE 200809L
#include "hardware_v2.h"
#include "pico_c_client.h"
#include <noise/protocol.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int wait_start;
    int done;
    int timeout;
    int held;
    int disconnected;
} phys_spy_t;

static void test_phys_cb(void *u, hardware_v2_phys_event_t evt, const char *op, uint32_t tmo) {
    phys_spy_t *s = (phys_spy_t *)u;
    assert(strcmp(op, "GET_KHW") == 0);
    assert(tmo == 10000u);
    if (evt == HW_V2_PHYS_WAIT_START) s->wait_start++;
    else if (evt == HW_V2_PHYS_DONE) s->done++;
    else if (evt == HW_V2_PHYS_TIMEOUT) s->timeout++;
    else if (evt == HW_V2_PHYS_HELD) s->held++;
    else if (evt == HW_V2_PHYS_DISCONNECTED) s->disconnected++;
}

static void hex_enc(const uint8_t *in, size_t len, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hx[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hx[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static int hex_dec(const char *hex, uint8_t *out, size_t n) {
    if (strlen(hex) != n * 2u) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2u, "%02x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void send_frame_frag(int fd, const char *type, const uint8_t *pay, size_t len) {
    char line[600];
    int n = snprintf(line, sizeof(line), "PICOV02M:01:%s:%04zx:", type, len);
    hex_enc(pay, len, line + n);
    size_t tot = (size_t)n + len * 2u;
    line[tot++] = '\n';
    line[tot] = '\0';
    for (size_t i = 0; i < tot; ) {
        size_t ch = (tot - i > 9u) ? 9u : (tot - i);
        ssize_t w = write(fd, line + i, ch);
        if (w > 0) i += (size_t)w;
        struct timespec ts = {0, 500000L};
        nanosleep(&ts, NULL);
    }
}

static void derive_hkdf_ref(const uint8_t root[32], const uint8_t uuid[16], const uint8_t salt[32], uint8_t out[32]) {
    uint8_t prk[32], info[45];
    crypto_auth_hmacsha256(prk, root, 32u, salt);
    memcpy(info, "PICOV02M/v1/khw-vault-factor", 28u);
    info[28] = 16u;
    memcpy(info + 29u, uuid, 16u);
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, prk, 32u);
    crypto_auth_hmacsha256_update(&st, info, sizeof(info));
    uint8_t one = 0x01u;
    crypto_auth_hmacsha256_update(&st, &one, 1u);
    crypto_auth_hmacsha256_final(&st, out);
}

static void run_pty_responder(int mfd, const char *profile, const uint8_t dev_priv[32],
                              const uint8_t dev_pub[32], const uint8_t host_pub[32],
                              const uint8_t khw_root[32], int mode) {
    /* mode: 0=normal CANDIDATE_V2, 1=PHYS_HELD on GET_KHW, 2=disconnect after MSG2 */
    char buf[1024];
    size_t len = 0u;
    for (;;) {
        ssize_t r = read(mfd, buf + len, sizeof(buf) - 1u - len);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EIO) {
                struct timespec ts = {0, 2000000L};
                nanosleep(&ts, NULL);
                continue;
            }
            break;
        }
        if (r == 0) break;
        len += (size_t)r;
        buf[len] = '\0';

        char *nl;
        while ((nl = strchr(buf, '\n')) != NULL) {
            *nl = '\0';
            char line[1024];
            snprintf(line, sizeof(line), "%s", buf);
            size_t drop = (size_t)(nl - buf) + 1u;
            memmove(buf, buf + drop, len - drop + 1u);
            len -= drop;

            if (strncmp(line, "PICOV02:", 8) == 0 && strcmp(profile, "LEGACY_PICOV02") == 0) {
                const char *l = "PICOV02:0001:LIVENESS:00:0000\n";
                ssize_t w_ = write(mfd, l, strlen(l));
                (void)w_;
                continue;
            }
            if (strcmp(line, "INFO") == 0) {
                if (strcmp(profile, "LEGACY_PICOV02") == 0) {
                    const char *l = "PICOV02:0000:ERROR:BAD_CMD:0000\n";
                    ssize_t w_ = write(mfd, l, strlen(l));
                    (void)w_;
                    continue;
                }
                char info[160];
                snprintf(info, sizeof(info), "%s|STATE=READY|RNG_GEN=2|CFG_GEN=1|HOSTS=1|RATCHET_US=15000|LED=1|BOOTSEL=1", profile);
                send_frame_frag(mfd, "INFO", (const uint8_t *)info, strlen(info));
            } else if (strcmp(line, "PUBKEY") == 0) {
                send_frame_frag(mfd, "PUBKEY", dev_pub, 32u);
            } else if (strncmp(line, "PICOV02M:01:MSG1:", 17) == 0) {
                uint8_t msg1[220];
                size_t m1l = strlen(line + 22u) / 2u;
                assert(hex_dec(line + 22u, msg1, m1l) == 0);

                NoiseHandshakeState *hs = NULL;
                assert(noise_handshakestate_new_by_name(&hs, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) == NOISE_ERROR_NONE);
                noise_handshakestate_set_prologue(hs, "PICOV02M_MUTUAL_V1", 18u);
                noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(hs), dev_priv, 32u);
                noise_handshakestate_start(hs);
                NoiseBuffer mbuf, pbuf;
                uint8_t pay[64], rpub[32];
                noise_buffer_set_input(mbuf, msg1, m1l);
                noise_buffer_set_output(pbuf, pay, sizeof(pay));
                assert(noise_handshakestate_read_message(hs, &mbuf, &pbuf) == NOISE_ERROR_NONE);
                noise_dhstate_get_public_key(noise_handshakestate_get_remote_public_key_dh(hs), rpub, 32u);
                if (memcmp(rpub, host_pub, 32u) != 0) {
                    noise_handshakestate_free(hs);
                    send_frame_frag(mfd, "ERR", (const uint8_t *)"UNAUTH_HOST", 11u);
                    continue;
                }
                uint8_t msg2[220];
                noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
                assert(noise_handshakestate_write_message(hs, &mbuf, NULL) == NOISE_ERROR_NONE);
                send_frame_frag(mfd, "MSG2", msg2, mbuf.size);
                if (mode == 2) {
                    noise_handshakestate_free(hs);
                    return;
                }
                NoiseCipherState *sc = NULL, *rc = NULL;
                assert(noise_handshakestate_split(hs, &sc, &rc) == NOISE_ERROR_NONE);
                noise_handshakestate_free(hs);

                char *nl2 = NULL;
                while ((nl2 = strchr(buf, '\n')) == NULL) {
                    ssize_t r2 = read(mfd, buf + len, sizeof(buf) - 1u - len);
                    if (r2 <= 0) break;
                    len += (size_t)r2;
                    buf[len] = '\0';
                }
                if (!nl2) { noise_cipherstate_free(sc); noise_cipherstate_free(rc); break; }
                *nl2 = '\0';
                char line2[1024];
                snprintf(line2, sizeof(line2), "%s", buf);
                size_t drop2 = (size_t)(nl2 - buf) + 1u;
                memmove(buf, buf + drop2, len - drop2 + 1u);
                len -= drop2;

                uint8_t tr[220];
                size_t trl = strlen(line2 + 24u) / 2u;
                assert(hex_dec(line2 + 24u, tr, trl) == 0);
                noise_buffer_set_inout(mbuf, tr, trl, sizeof(tr));
                assert(noise_cipherstate_decrypt(rc, &mbuf) == NOISE_ERROR_NONE);
                tr[mbuf.size] = '\0';

                if (mode == 1) {
                    send_frame_frag(mfd, "ERR", (const uint8_t *)"PHYS_HELD", 9u);
                } else {
                    assert(strncmp((char *)tr, "GET_KHW:", 8) == 0 && strlen((char *)tr) == 105u);
                    char uhex[33];
                    memcpy(uhex, tr + 8u, 32u);
                    uhex[32] = '\0';
                    uint8_t u[16], s[32], khw[64];
                    assert(hex_dec(uhex, u, 16u) == 0);
                    assert(hex_dec((const char *)tr + 41u, s, 32u) == 0);
                    derive_hkdf_ref(khw_root, u, s, khw);
                    noise_buffer_set_inout(mbuf, khw, 32u, sizeof(khw));
                    assert(noise_cipherstate_encrypt(sc, &mbuf) == NOISE_ERROR_NONE);
                    send_frame_frag(mfd, "TR_RESP", khw, mbuf.size);
                }
                noise_cipherstate_free(sc);
                noise_cipherstate_free(rc);
            }
        }
    }
}

static void test_with_pty_profile(const char *profile, int mode, int expected_rc,
                                  bool wrong_pin, bool wrong_host) {
    int mfd = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd >= 0 && grantpt(mfd) == 0 && unlockpt(mfd) == 0);
    const char *sname = ptsname(mfd);
    assert(sname != NULL);

    char tmpl[] = "/tmp/pico_hw_adp_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    uint8_t dev_priv[32], dev_pub[32], khw_root[32], adm_pub[32], unk_pub[32];
    randombytes_buf(dev_priv, 32u);
    dev_priv[0] &= 248u; dev_priv[31] = (dev_priv[31] & 127u) | 64u;
    assert(crypto_scalarmult_curve25519_base(dev_pub, dev_priv) == 0);
    randombytes_buf(khw_root, 32u);
    assert(pico_c_identity_generate_and_save(dir, "admin1", adm_pub) == PICO_C_OK);
    assert(pico_c_identity_generate_and_save(dir, "unk1", unk_pub) == PICO_C_OK);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        run_pty_responder(mfd, profile, dev_priv, dev_pub, adm_pub, khw_root, mode);
        close(mfd);
        _exit(0);
    }
    close(mfd); /* Pai não usa mfd; fechar permite POLLHUP real quando filho encerra */

    if (mode == 0 && !wrong_pin && !wrong_host) {
        hardware_v2_detected_proto_t dp = HW_V2_PROTO_UNKNOWN;
        int prc = hardware_v2_probe_protocol(sname, 2000u, &dp);
        if (prc != HARDWARE_V2_OK) {
            fprintf(stderr, "probe_protocol(%s) failed rc=%d (%s)\n", profile, prc, hardware_v2_err_str(prc));
        }
        assert(prc == HARDWARE_V2_OK);
        if (strcmp(profile, "CANDIDATE_V2") == 0) assert(dp == HW_V2_PROTO_PICOV02M);
        else if (strcmp(profile, "CANDIDATE_TEST_SYNTH") == 0) assert(dp == HW_V2_PROTO_PICOV02M_TEST);
    }

    hardware_v2_cand_req_t req;
    memset(&req, 0, sizeof(req));
    req.expected_policy = HW_V2_POLICY_PICOV02M_STRICT;
    req.port = sname;
    req.identity_dir = dir;
    req.host_name = wrong_host ? "unk1" : "admin1";
    memcpy(req.expected_dev_pub, dev_pub, 32u);
    if (wrong_pin) req.expected_dev_pub[0] ^= 0xFFu;
    memset(req.vault_uuid, 0x11, 16u);
    memset(req.vault_salt, 0x22, 32u);
    req.timeout_ms = 2000u;

    phys_spy_t spy = {0};
    req.phys_cb = test_phys_cb;
    req.phys_user = &spy;

    uint8_t out_khw[32];
    memset(out_khw, 0xAA, 32u);
    hardware_v2_cand_metrics_t metrics;
    int rc = hardware_v2_candidate_get_khw(&req, out_khw, &metrics);
    if (rc != expected_rc) {
        fprintf(stderr, "profile=%s mode=%d rc=%d (%s) expected=%d (%s)\n",
                profile, mode, rc, hardware_v2_err_str(rc),
                expected_rc, hardware_v2_err_str(expected_rc));
    }
    assert(rc == expected_rc);

    if (expected_rc == HARDWARE_V2_OK) {
        uint8_t exp[32];
        derive_hkdf_ref(khw_root, req.vault_uuid, req.vault_salt, exp);
        assert(memcmp(out_khw, exp, 32u) == 0);
        assert(spy.wait_start == 1 && spy.done == 1);
        assert(metrics.handshake_us > 0 && metrics.adapter_total_us > 0);
    } else {
        uint8_t z[32] = {0};
        assert(memcmp(out_khw, z, 32u) == 0); /* Buffer zerado em qualquer falha */
    }

    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);

    char p[256];
    snprintf(p, sizeof(p), "%s/admin1.id", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/unk1.id", dir); unlink(p);
    rmdir(dir);
}

int main(void) {
    assert(sodium_init() >= 0);
    assert(noise_init() == NOISE_ERROR_NONE);

    /* Rejeições de política e parâmetros inválidos */
    hardware_v2_cand_req_t bad;
    memset(&bad, 0, sizeof(bad));
    uint8_t khw[32];
    assert(hardware_v2_candidate_get_khw(&bad, khw, NULL) == HARDWARE_V2_ERR_NULL_PARAM);

    bad.port = "/dev/null";
    bad.identity_dir = "/tmp";
    bad.host_name = "admin1";
    memset(bad.expected_dev_pub, 0x01, 32u);
    memset(bad.vault_uuid, 0x02, 16u);
    memset(bad.vault_salt, 0x03, 32u);
    bad.expected_policy = HW_V2_POLICY_LEGACY_PICOV02;
    assert(hardware_v2_candidate_get_khw(&bad, khw, NULL) == HARDWARE_V2_ERR_PROTOCOL);

    bad.expected_policy = HW_V2_POLICY_PICOV02M_TEST_ALLOW;
    assert(hardware_v2_candidate_get_khw(&bad, khw, NULL) == HARDWARE_V2_ERR_TEST_FW_REJECTED);

    /* Testes PTY completos */
    test_with_pty_profile("CANDIDATE_V2", 0, HARDWARE_V2_OK, false, false);
    test_with_pty_profile("CANDIDATE_TEST_SYNTH", 0, HARDWARE_V2_ERR_TEST_FW_REJECTED, false, false);
    test_with_pty_profile("LEGACY_PICOV02", 0, HARDWARE_V2_ERR_DOWNGRADE_REJECTED, false, false);
    test_with_pty_profile("CANDIDATE_V2", 0, HARDWARE_V2_ERR_PIN_MISMATCH, true, false);
    test_with_pty_profile("CANDIDATE_V2", 0, HARDWARE_V2_ERR_UNAUTH_HOST, false, true);
    test_with_pty_profile("CANDIDATE_V2", 1, HARDWARE_V2_ERR_PHYS_HELD, false, false);
    test_with_pty_profile("CANDIDATE_V2", 2, HARDWARE_V2_ERR_DISCONNECTED, false, false);

    printf("[OK] test_hardware_v2_candidate: todos os testes passaram!\n");
    return 0;
}
