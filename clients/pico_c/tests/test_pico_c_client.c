#define _XOPEN_SOURCE 600
#define _POSIX_C_SOURCE 200809L
#include "pico_c_client.h"
#include "pico_c_framing.h"
#include "pico_c_identity.h"
#include "pico_c_mem.h"
#include "pico_c_noise.h"
#include "pico_c_transport.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void test_framing(void) {
    char line[PICO_C_MAX_LINE + 4u];
    uint8_t pay[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    assert(pico_c_frame_format(line, sizeof(line), "MSG1", pay, 4u) == PICO_C_OK);

    char ftype[16];
    uint8_t out[PICO_C_MAX_PAYLOAD];
    size_t olen = 0u;
    assert(pico_c_frame_parse(line, ftype, out, sizeof(out), &olen) == PICO_C_OK);
    assert(strcmp(ftype, "MSG1") == 0 && olen == 4u && memcmp(out, pay, 4u) == 0);

    /* Downgrade explícito */
    assert(pico_c_frame_parse("PICOV02:1:INFO:0000:", ftype, out, sizeof(out), &olen) == PICO_C_ERR_DOWNGRADE);
    assert(pico_c_frame_parse("PICOV02N:1:NK_MSG2:0000:", ftype, out, sizeof(out), &olen) == PICO_C_ERR_DOWNGRADE);
    assert(pico_c_frame_parse("PICOV02M:02:INFO:0000:", ftype, out, sizeof(out), &olen) == PICO_C_ERR_DOWNGRADE);

    /* Truncamento, bytes extras, hex inválido, tipo inválido */
    assert(pico_c_frame_parse("PICOV02M:01:MSG1:0004:deadbe", ftype, out, sizeof(out), &olen) == PICO_C_ERR_FRAMING);
    assert(pico_c_frame_parse("PICOV02M:01:MSG1:0004:deadbeef00", ftype, out, sizeof(out), &olen) == PICO_C_ERR_FRAMING);
    assert(pico_c_frame_parse("PICOV02M:01:MSG1:0004:deadbezz", ftype, out, sizeof(out), &olen) == PICO_C_ERR_FRAMING);
    assert(pico_c_frame_parse("PICOV02M:01:msg1:0000:", ftype, out, sizeof(out), &olen) == PICO_C_ERR_FRAMING);
    assert(pico_c_frame_parse("PICOV02M:01:MSG1:00ff:", ftype, out, sizeof(out), &olen) == PICO_C_ERR_FRAMING);
}

static void test_identity_and_pinning_storage(void) {
    char tmpl[] = "/tmp/pico_c_id_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    uint8_t pub1[32], pub2[32], priv[32];
    assert(pico_c_identity_generate_and_save(dir, "admin1", pub1) == PICO_C_OK);
    assert(pico_c_identity_read_public(dir, "admin1", pub2) == PICO_C_OK);
    assert(memcmp(pub1, pub2, 32u) == 0);
    assert(pico_c_id_load_keypair(dir, "admin1", priv, pub2) == PICO_C_OK);
    pico_c_memzero(priv, sizeof(priv));

    /* Verifica permissão 0600 */
    char path[256];
    snprintf(path, sizeof(path), "%s/admin1.id", dir);
    struct stat st;
    assert(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* Permissão frouxa rejeitada */
    assert(chmod(path, 0644) == 0);
    assert(pico_c_identity_read_public(dir, "admin1", pub2) == PICO_C_ERR_STORAGE);
    assert(chmod(path, 0600) == 0);

    /* Nome inválido rejeitado */
    assert(pico_c_identity_read_public(dir, "../evil", pub2) == PICO_C_ERR_BAD_PARAM);

    /* Symlink rejeitado */
    char sym[256];
    snprintf(sym, sizeof(sym), "%s/evil.id", dir);
    assert(symlink(path, sym) == 0);
    assert(pico_c_identity_read_public(dir, "evil", pub2) == PICO_C_ERR_SYMLINK);
    unlink(sym);

    /* Arquivo truncado rejeitado */
    char truncp[256];
    snprintf(truncp, sizeof(truncp), "%s/trunc.id", dir);
    int fd = open(truncp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0 && write(fd, "PKHI01", 6) == 6);
    close(fd);
    assert(pico_c_identity_read_public(dir, "trunc", pub2) == PICO_C_ERR_STORAGE);
    unlink(truncp);

    /* Pinning */
    uint8_t dev1[32], dev2[32], loaded[32];
    randombytes_buf(dev1, 32u);
    randombytes_buf(dev2, 32u);
    assert(pico_c_pin_load(dir, "pico", loaded) == PICO_C_ERR_UNPINNED);
    assert(pico_c_pin_save(dir, "pico", dev1, false) == PICO_C_ERR_UNPINNED);
    assert(pico_c_pin_save(dir, "pico", dev1, true) == PICO_C_OK);
    assert(pico_c_pin_load(dir, "pico", loaded) == PICO_C_OK && memcmp(loaded, dev1, 32u) == 0);
    assert(pico_c_pin_save(dir, "pico", dev1, true) == PICO_C_OK);
    assert(pico_c_pin_save(dir, "pico", dev2, true) == PICO_C_ERR_PIN_MISMATCH);
    assert(pico_c_pin_load(dir, "pico", loaded) == PICO_C_OK && memcmp(loaded, dev1, 32u) == 0);

    char pinp[256], pinsym[256];
    snprintf(pinp, sizeof(pinp), "%s/pico.pin", dir);
    snprintf(pinsym, sizeof(pinsym), "%s/p2.pin", dir);
    assert(symlink(pinp, pinsym) == 0);
    assert(pico_c_pin_load(dir, "p2", loaded) == PICO_C_ERR_SYMLINK);
    unlink(pinsym);
    unlink(pinp);
    unlink(path);
    rmdir(dir);
}

static void test_noise_crypto_and_tampering(void) {
    uint8_t h_priv[32], h_pub[32], d_priv[32], d_pub[32], wrong_priv[32];
    randombytes_buf(h_priv, 32u);
    h_priv[0] &= 248u; h_priv[31] = (h_priv[31] & 127u) | 64u;
    randombytes_buf(d_priv, 32u);
    d_priv[0] &= 248u; d_priv[31] = (d_priv[31] & 127u) | 64u;
    randombytes_buf(wrong_priv, 32u);
    wrong_priv[0] &= 248u; wrong_priv[31] = (wrong_priv[31] & 127u) | 64u;
    assert(crypto_scalarmult_curve25519_base(h_pub, h_priv) == 0);
    assert(crypto_scalarmult_curve25519_base(d_pub, d_priv) == 0);

    pico_c_noise_session_t cli;
    pico_c_noise_session_init(&cli);
    uint8_t msg1[PICO_C_MAX_PAYLOAD];
    size_t msg1_len = 0u;
    assert(pico_c_noise_start_ik(&cli, h_priv, d_pub, msg1, sizeof(msg1), &msg1_len) == PICO_C_OK);

    /* Responder falso (wrong_priv) não consegue ler msg1 */
    NoiseHandshakeState *fake_r = NULL;
    assert(noise_handshakestate_new_by_name(&fake_r, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) == NOISE_ERROR_NONE);
    noise_handshakestate_set_prologue(fake_r, PICO_C_PROTO_PROLOGUE, strlen(PICO_C_PROTO_PROLOGUE));
    noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(fake_r), wrong_priv, 32u);
    noise_handshakestate_start(fake_r);
    NoiseBuffer mbuf, pbuf;
    uint8_t tmp[64], msg1_fake[PICO_C_MAX_PAYLOAD];
    memcpy(msg1_fake, msg1, msg1_len);
    noise_buffer_set_input(mbuf, msg1_fake, msg1_len);
    noise_buffer_set_output(pbuf, tmp, sizeof(tmp));
    assert(noise_handshakestate_read_message(fake_r, &mbuf, &pbuf) != NOISE_ERROR_NONE);
    noise_handshakestate_free(fake_r);

    /* Responder legítimo */
    NoiseHandshakeState *real_r = NULL;
    assert(noise_handshakestate_new_by_name(&real_r, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) == NOISE_ERROR_NONE);
    noise_handshakestate_set_prologue(real_r, PICO_C_PROTO_PROLOGUE, strlen(PICO_C_PROTO_PROLOGUE));
    noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(real_r), d_priv, 32u);
    noise_handshakestate_start(real_r);
    noise_buffer_set_input(mbuf, msg1, msg1_len);
    noise_buffer_set_output(pbuf, tmp, sizeof(tmp));
    assert(noise_handshakestate_read_message(real_r, &mbuf, &pbuf) == NOISE_ERROR_NONE);

    uint8_t msg2[PICO_C_MAX_PAYLOAD];
    noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
    assert(noise_handshakestate_write_message(real_r, &mbuf, NULL) == NOISE_ERROR_NONE);
    size_t msg2_len = mbuf.size;
    NoiseCipherState *r_send = NULL, *r_recv = NULL;
    assert(noise_handshakestate_split(real_r, &r_send, &r_recv) == NOISE_ERROR_NONE);
    noise_handshakestate_free(real_r);

    /* Adulteração em MSG2 falha e invalida sessão */
    uint8_t bad_msg2[PICO_C_MAX_PAYLOAD];
    memcpy(bad_msg2, msg2, msg2_len);
    bad_msg2[msg2_len - 1u] ^= 0x01u;
    assert(pico_c_noise_finish_ik(&cli, bad_msg2, msg2_len) == PICO_C_ERR_CRYPTO);
    assert(pico_c_noise_start_ik(&cli, h_priv, d_pub, msg1, sizeof(msg1), &msg1_len) == PICO_C_ERR_BAD_PARAM);

    /* Sessão limpa completa handshake + transporte + rejeição de replay */
    pico_c_noise_session_init(&cli);
    assert(pico_c_noise_start_ik(&cli, h_priv, d_pub, msg1, sizeof(msg1), &msg1_len) == PICO_C_OK);
    assert(noise_handshakestate_new_by_name(&real_r, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) == NOISE_ERROR_NONE);
    noise_handshakestate_set_prologue(real_r, PICO_C_PROTO_PROLOGUE, strlen(PICO_C_PROTO_PROLOGUE));
    noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(real_r), d_priv, 32u);
    noise_handshakestate_start(real_r);
    noise_buffer_set_input(mbuf, msg1, msg1_len);
    noise_buffer_set_output(pbuf, tmp, sizeof(tmp));
    assert(noise_handshakestate_read_message(real_r, &mbuf, &pbuf) == NOISE_ERROR_NONE);
    noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
    assert(noise_handshakestate_write_message(real_r, &mbuf, NULL) == NOISE_ERROR_NONE);
    msg2_len = mbuf.size;
    noise_cipherstate_free(r_send); noise_cipherstate_free(r_recv);
    assert(noise_handshakestate_split(real_r, &r_send, &r_recv) == NOISE_ERROR_NONE);
    noise_handshakestate_free(real_r);

    assert(pico_c_noise_finish_ik(&cli, msg2, msg2_len) == PICO_C_OK);
    uint8_t ct[64], pt[64];
    size_t ct_len = 0u, pt_len = 0u;
    assert(pico_c_noise_encrypt(&cli, (const uint8_t *)"HOST_LIST", 9u, ct, sizeof(ct), &ct_len) == PICO_C_OK);
    memcpy(pt, ct, ct_len);
    noise_buffer_set_inout(mbuf, pt, ct_len, sizeof(pt));
    assert(noise_cipherstate_decrypt(r_recv, &mbuf) == NOISE_ERROR_NONE);

    /* Replay da mesma ciphertext falha no responder */
    memcpy(pt, ct, ct_len);
    noise_buffer_set_inout(mbuf, pt, ct_len, sizeof(pt));
    assert(noise_cipherstate_decrypt(r_recv, &mbuf) != NOISE_ERROR_NONE);

    /* Resposta válida e adulterada */
    uint8_t rct[64];
    memcpy(rct, "OK", 2u);
    noise_buffer_set_inout(mbuf, rct, 2u, sizeof(rct));
    assert(noise_cipherstate_encrypt(r_send, &mbuf) == NOISE_ERROR_NONE);
    assert(pico_c_noise_decrypt(&cli, rct, mbuf.size, pt, sizeof(pt), &pt_len) == PICO_C_OK);
    assert(pt_len == 2u && memcmp(pt, "OK", 2u) == 0);

    rct[0] ^= 0x80u;
    assert(pico_c_noise_decrypt(&cli, rct, mbuf.size, pt, sizeof(pt), &pt_len) == PICO_C_ERR_CRYPTO);

    pico_c_noise_session_wipe(&cli);
    noise_cipherstate_free(r_send);
    noise_cipherstate_free(r_recv);
}

static void pty_send_fragmented(int fd, const char *s) {
    /* Envia em fragmentos pequenos para testar leitura parcial no transporte POSIX */
    size_t n = strlen(s), i = 0u;
    while (i < n) {
        size_t chunk = (n - i > 7u) ? 7u : (n - i);
        ssize_t w = write(fd, s + i, chunk);
        if (w > 0) i += (size_t)w;
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
    }
}

static void pty_responder_loop(int mfd, const uint8_t dev_priv[32], const uint8_t dev_pub[32],
                               const uint8_t khw[32]) {
    uint8_t adm_pub[32] = {0};
    bool provisioned = false;
    char buf[1024];
    size_t len = 0u;
    int khw_calls = 0;

    for (;;) {
        ssize_t r = read(mfd, buf + len, sizeof(buf) - 1u - len);
        if (r <= 0) break;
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

            char out[600];
            if (strcmp(line, "INFO") == 0) {
                char info[160];
                snprintf(info, sizeof(info), "CANDIDATE_TEST_SYNTH|STATE=%s|RNG_GEN=2|CFG_GEN=1|HOSTS=%d|RATCHET_US=12000|LED=1|BOOTSEL=1",
                         provisioned ? "READY" : "UNPROVISIONED", provisioned ? 1 : 0);
                assert(pico_c_frame_format(out, sizeof(out), "INFO", (const uint8_t *)info, strlen(info)) == PICO_C_OK);
                pty_send_fragmented(mfd, out);
            } else if (strcmp(line, "PUBKEY") == 0) {
                assert(pico_c_frame_format(out, sizeof(out), "PUBKEY", dev_pub, 32u) == PICO_C_OK);
                pty_send_fragmented(mfd, out);
            } else if (strncmp(line, "PROVISION:", 10u) == 0 && strlen(line) == 10u + 128u) {
                assert(pico_c_hex_decode(line + 10u + 64u, adm_pub, 32u) == 0);
                provisioned = true;
                assert(pico_c_frame_format(out, sizeof(out), "PROVISION", (const uint8_t *)"OK", 2u) == PICO_C_OK);
                pty_send_fragmented(mfd, out);
            } else if (strncmp(line, "PICOV02M:01:MSG1:", 17u) == 0) {
                char ft[16];
                uint8_t msg1[PICO_C_MAX_PAYLOAD];
                size_t m1l = 0u;
                assert(pico_c_frame_parse(line, ft, msg1, sizeof(msg1), &m1l) == PICO_C_OK);

                NoiseHandshakeState *hs = NULL;
                assert(noise_handshakestate_new_by_name(&hs, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) == NOISE_ERROR_NONE);
                noise_handshakestate_set_prologue(hs, PICO_C_PROTO_PROLOGUE, strlen(PICO_C_PROTO_PROLOGUE));
                noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(hs), dev_priv, 32u);
                noise_handshakestate_start(hs);
                NoiseBuffer mbuf, pbuf;
                uint8_t pay[64], rpub[32];
                noise_buffer_set_input(mbuf, msg1, m1l);
                noise_buffer_set_output(pbuf, pay, sizeof(pay));
                assert(noise_handshakestate_read_message(hs, &mbuf, &pbuf) == NOISE_ERROR_NONE);
                noise_dhstate_get_public_key(noise_handshakestate_get_remote_public_key_dh(hs), rpub, 32u);

                if (!provisioned || memcmp(rpub, adm_pub, 32u) != 0) {
                    noise_handshakestate_free(hs);
                    assert(pico_c_frame_format(out, sizeof(out), "ERR", (const uint8_t *)"UNAUTH_HOST", 11u) == PICO_C_OK);
                    pty_send_fragmented(mfd, out);
                    continue;
                }

                uint8_t msg2[PICO_C_MAX_PAYLOAD];
                noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
                assert(noise_handshakestate_write_message(hs, &mbuf, NULL) == NOISE_ERROR_NONE);
                assert(pico_c_frame_format(out, sizeof(out), "MSG2", msg2, mbuf.size) == PICO_C_OK);
                pty_send_fragmented(mfd, out);

                NoiseCipherState *sc = NULL, *rc = NULL;
                assert(noise_handshakestate_split(hs, &sc, &rc) == NOISE_ERROR_NONE);
                noise_handshakestate_free(hs);

                /* Lê TR_REQ */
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

                uint8_t tr[PICO_C_MAX_PAYLOAD];
                size_t trl = 0u;
                assert(pico_c_frame_parse(line2, ft, tr, sizeof(tr), &trl) == PICO_C_OK);
                noise_buffer_set_inout(mbuf, tr, trl, sizeof(tr));
                assert(noise_cipherstate_decrypt(rc, &mbuf) == NOISE_ERROR_NONE);
                tr[mbuf.size] = '\0';

                if (strcmp((char *)tr, "HOST_LIST") == 0) {
                    const char *ls = "1:1:2:aabbccdd";
                    uint8_t resp[64];
                    memcpy(resp, ls, strlen(ls));
                    noise_buffer_set_inout(mbuf, resp, strlen(ls), sizeof(resp));
                    assert(noise_cipherstate_encrypt(sc, &mbuf) == NOISE_ERROR_NONE);
                    assert(pico_c_frame_format(out, sizeof(out), "TR_RESP", resp, mbuf.size) == PICO_C_OK);
                    pty_send_fragmented(mfd, out);
                } else if (strncmp((char *)tr, "GET_KHW:", 8u) == 0 && strlen((char *)tr) == 105u && tr[40] == ':') {
                    khw_calls++;
                    if (khw_calls <= 2) {
                        char uhex[33];
                        memcpy(uhex, tr + 8u, 32u);
                        uhex[32] = '\0';
                        uint8_t vuuid[16], vsalt[32], prk[32], info[45], okm[32];
                        assert(pico_c_hex_decode(uhex, vuuid, 16u) == 0);
                        assert(pico_c_hex_decode((const char *)tr + 41u, vsalt, 32u) == 0);
                        crypto_auth_hmacsha256(prk, khw, 32u, vsalt);
                        memcpy(info, "PICOV02M/v1/khw-vault-factor", 28u);
                        info[28] = 16u;
                        memcpy(info + 29u, vuuid, 16u);
                        crypto_auth_hmacsha256_state st;
                        crypto_auth_hmacsha256_init(&st, prk, 32u);
                        crypto_auth_hmacsha256_update(&st, info, sizeof(info));
                        uint8_t one = 0x01u;
                        crypto_auth_hmacsha256_update(&st, &one, 1u);
                        crypto_auth_hmacsha256_final(&st, okm);

                        uint8_t resp[64];
                        memcpy(resp, okm, 32u);
                        noise_buffer_set_inout(mbuf, resp, 32u, sizeof(resp));
                        assert(noise_cipherstate_encrypt(sc, &mbuf) == NOISE_ERROR_NONE);
                        assert(pico_c_frame_format(out, sizeof(out), "TR_RESP", resp, mbuf.size) == PICO_C_OK);
                        pty_send_fragmented(mfd, out);
                    } else {
                        /* Simula PHYS_HELD na terceira chamada */
                        assert(pico_c_frame_format(out, sizeof(out), "ERR", (const uint8_t *)"PHYS_HELD", 9u) == PICO_C_OK);
                        pty_send_fragmented(mfd, out);
                        if (khw_calls >= 4) {
                            noise_cipherstate_free(sc); noise_cipherstate_free(rc);
                            return;
                        }
                    }
                }
                noise_cipherstate_free(sc);
                noise_cipherstate_free(rc);
            }
        }
    }
}

static void test_pty_end_to_end(void) {
    int mfd = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd >= 0);
    assert(grantpt(mfd) == 0 && unlockpt(mfd) == 0);
    const char *sname = ptsname(mfd);
    assert(sname != NULL);

    uint8_t dev_priv[32], dev_pub[32], khw[32];
    randombytes_buf(dev_priv, 32u);
    dev_priv[0] &= 248u; dev_priv[31] = (dev_priv[31] & 127u) | 64u;
    assert(crypto_scalarmult_curve25519_base(dev_pub, dev_priv) == 0);
    randombytes_buf(khw, 32u);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        pty_responder_loop(mfd, dev_priv, dev_pub, khw);
        close(mfd);
        _exit(0);
    }

    char tmpl[] = "/tmp/pico_c_pty_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    pico_c_client_t *c = NULL;
    assert(pico_c_client_create(&c) == PICO_C_OK);
    assert(pico_c_client_open(c, sname, 3000u) == PICO_C_OK);

    pico_c_device_info_t info;
    assert(pico_c_get_info(c, &info) == PICO_C_OK);
    assert(strcmp(info.fw_state, "UNPROVISIONED") == 0);

    uint8_t got_pub[32];
    assert(pico_c_provision(c, dir, "admin1", "pico", got_pub) == PICO_C_OK);
    assert(memcmp(got_pub, dev_pub, 32u) == 0);

    pico_c_host_info_t list[PICO_C_MAX_HOSTS];
    size_t cnt = 0u;
    assert(pico_c_host_list(c, dir, "admin1", "pico", list, &cnt) == PICO_C_OK);
    assert(cnt == 1u && list[0].host_id == 1u);

    uint8_t vuuid1[16], vuuid2[16], vsalt1[32], got_khw1[32], got_khw2[32], zero_u[16] = {0};
    memset(vuuid1, 0x11, 16u);
    memset(vuuid2, 0x22, 16u);
    memset(vsalt1, 0x33, 32u);
    assert(pico_c_get_khw_test(c, dir, "admin1", "pico", zero_u, vsalt1, got_khw1) == PICO_C_ERR_BAD_PARAM);
    assert(pico_c_get_khw_test(c, dir, "admin1", "pico", vuuid1, vsalt1, got_khw1) == PICO_C_OK);
    assert(pico_c_get_khw_test(c, dir, "admin1", "pico", vuuid2, vsalt1, got_khw2) == PICO_C_OK);
    assert(memcmp(got_khw1, got_khw2, 32u) != 0);
    assert(memcmp(got_khw1, khw, 32u) != 0); /* Nunca retorna khw_root diretamente */

    /* PHYS_HELD mapeado corretamente e estado transiciona para ERROR (não reutilizável sem reabertura/identificação) */
    assert(pico_c_get_khw_test(c, dir, "admin1", "pico", vuuid1, vsalt1, got_khw1) == PICO_C_ERR_PHYS_HELD);
    assert(pico_c_host_list(c, dir, "unk", "pico", list, &cnt) == PICO_C_ERR_STATE);

    /* Host não cadastrado rejeitado após reabertura */
    pico_c_client_close(c);
    assert(pico_c_client_open(c, sname, 3000u) == PICO_C_OK);
    uint8_t unk_pub[32];
    assert(pico_c_identity_generate_and_save(dir, "unk", unk_pub) == PICO_C_OK);
    assert(pico_c_host_list(c, dir, "unk", "pico", list, &cnt) == PICO_C_ERR_UNAUTH_HOST);

    pico_c_client_destroy(c);
    close(mfd);
    int status = 0;
    waitpid(pid, &status, 0);

    char p[256];
    snprintf(p, sizeof(p), "%s/admin1.id", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/unk.id", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/pico.pin", dir); unlink(p);
    rmdir(dir);
}

int main(void) {
    assert(sodium_init() >= 0);
    assert(pico_c_noise_global_init() == PICO_C_OK);
    test_framing();
    test_identity_and_pinning_storage();
    test_noise_crypto_and_tampering();
    test_pty_end_to_end();
    printf("[OK] test_pico_c_client: unit, storage, crypto e PTY aprovados!\n");
    return 0;
}
