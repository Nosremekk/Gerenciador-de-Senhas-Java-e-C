#define _XOPEN_SOURCE 600
#define _POSIX_C_SOURCE 200809L
#include "vault_service_v2.h"
#include "crypto_v2/key_wrapping.h"
#include "crypto_v2/record_payload_v2.h"
#include "crypto_v2/recovery_key.h"
#include "crypto_v2/vault_v2.h"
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
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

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

static void send_frame(int fd, const char *type, const uint8_t *pay, size_t len) {
    char line[600];
    int n = snprintf(line, sizeof(line), "PICOV02M:01:%s:%04zx:", type, len);
    hex_enc(pay, len, line + n);
    size_t tot = (size_t)n + len * 2u;
    line[tot++] = '\n';
    line[tot] = '\0';
    ssize_t w = write(fd, line, tot);
    (void)w;
}

static void responder_loop(int mfd, const uint8_t dev_priv[32], const uint8_t dev_pub[32],
                           const uint8_t host_pub[32], const uint8_t khw_root[32], int legacy_mode) {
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

            if (strcmp(line, "INFO") == 0) {
                if (legacy_mode) {
                    const char *l = "PICOV02:0000:ERROR:BAD_CMD:0000\n";
                    ssize_t w_ = write(mfd, l, strlen(l));
                    (void)w_;
                    continue;
                }
                const char *info = "CANDIDATE_V2|STATE=READY|RNG_GEN=2|CFG_GEN=1|HOSTS=1|RATCHET_US=15000|LED=1|BOOTSEL=1";
                send_frame(mfd, "INFO", (const uint8_t *)info, strlen(info));
            } else if (strcmp(line, "PUBKEY") == 0) {
                send_frame(mfd, "PUBKEY", dev_pub, 32u);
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
                assert(memcmp(rpub, host_pub, 32u) == 0);

                uint8_t msg2[220];
                noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
                assert(noise_handshakestate_write_message(hs, &mbuf, NULL) == NOISE_ERROR_NONE);
                send_frame(mfd, "MSG2", msg2, mbuf.size);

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
                send_frame(mfd, "TR_RESP", khw, mbuf.size);
                noise_cipherstate_free(sc);
                noise_cipherstate_free(rc);
            }
        }
    }
}

static void test_slot2_unit(void) {
    VaultV2Container v;
    assert(vault_v2_init(&v) == 0);
    uint8_t dek[32], pdev[32], out_p[32];
    randombytes_buf(dek, 32u);
    randombytes_buf(pdev, 32u);

    int has_strict = -1;
    assert(vault_v2_get_hw_identity(&v, out_p, &has_strict) == 0 && has_strict == 0);
    assert(vault_v2_verify_hw_identity(&v, dek) == 0);

    assert(vault_v2_set_hw_identity(&v, dek, pdev) == 0);

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    assert(vault_v2_serialize(&v, &raw, &raw_len) == 0);
    VaultV2Container v2;
    assert(vault_v2_deserialize(raw, raw_len, &v2) == 0);
    free(raw);

    assert(vault_v2_get_hw_identity(&v2, out_p, &has_strict) == 0 && has_strict == 1);
    assert(memcmp(out_p, pdev, 32u) == 0);
    assert(vault_v2_verify_hw_identity(&v2, dek) == 0);

    /* Adulteração de P_dev em slot_salt detectada na pós-autenticação */
    v2.slots[VAULT_V2_HW_IDENTITY_SLOT_ID].slot_salt[0] ^= 0x01u;
    assert(vault_v2_verify_hw_identity(&v2, dek) != 0);
    v2.slots[VAULT_V2_HW_IDENTITY_SLOT_ID].slot_salt[0] ^= 0x01u;
    assert(vault_v2_verify_hw_identity(&v2, dek) == 0);

    /* Adulteração do envelope wrapped_dek detectada */
    v2.slots[VAULT_V2_HW_IDENTITY_SLOT_ID].wrapped_dek[0] ^= 0x80u;
    assert(vault_v2_verify_hw_identity(&v2, dek) != 0);

    vault_v2_free(&v);
    vault_v2_free(&v2);
}

static void test_vault_service_strict_binding(void) {
    char btmpl[] = "/tmp/pico_vb_dir_XXXXXX";
    char *base_dir = mkdtemp(btmpl);
    assert(base_dir != NULL);
    char id_dir[256];
    snprintf(id_dir, sizeof(id_dir), "%s/pico_hosts", base_dir);

    uint8_t dev_priv[32], dev_pub[32], khw_root[32], host_pub[32];
    randombytes_buf(dev_priv, 32u);
    dev_priv[0] &= 248u; dev_priv[31] = (dev_priv[31] & 127u) | 64u;
    assert(crypto_scalarmult_curve25519_base(dev_pub, dev_priv) == 0);
    randombytes_buf(khw_root, 32u);
    assert(pico_c_identity_generate_and_save(id_dir, "default", host_pub) == PICO_C_OK);

    /* Cria cofre V2 estrito com Slot 0, Slot 1 (BIP-39) e Slot 2 (P_dev) */
    VaultV2Container v;
    assert(vault_v2_init(&v) == 0);
    uint8_t dek[32], rec_ent[32], k_pwd[32], k_hw[32], kek0[32], kek1[32];
    assert(key_wrapping_generate_dek(dek) == 0);
    randombytes_buf(rec_ent, 32u);
    const char *pwd = "SenhaTesteForte!2026";
    assert(crypto_pwhash(k_pwd, sizeof(k_pwd), pwd, strlen(pwd), v.master_salt,
                         v.kdf_opslimit, (size_t)v.kdf_memlimit, crypto_pwhash_ALG_ARGON2ID13) == 0);
    derive_hkdf_ref(khw_root, v.uuid, v.master_salt, k_hw);

    uint8_t s0_salt[32], s0_nonce[24], s0_wrap[48], s0_aad[24];
    size_t s0_aad_len = 0;
    randombytes_buf(s0_salt, 32u);
    assert(key_wrapping_derive_kek_slot0(k_pwd, k_hw, 32u, s0_salt, kek0) == 0);
    assert(vault_v2_compute_slot_aad(&v, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, s0_aad, &s0_aad_len) == 0);
    assert(key_wrapping_wrap(dek, kek0, s0_aad, s0_aad_len, s0_nonce, s0_wrap) == 0);
    assert(vault_v2_set_slot(&v, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, s0_salt, s0_nonce, s0_wrap) == 0);

    uint8_t s1_salt[32], s1_nonce[24], s1_wrap[48], s1_aad[24];
    size_t s1_aad_len = 0;
    randombytes_buf(s1_salt, 32u);
    assert(key_wrapping_derive_kek_slot1(rec_ent, s1_salt, kek1) == 0);
    assert(vault_v2_compute_slot_aad(&v, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, s1_aad, &s1_aad_len) == 0);
    assert(key_wrapping_wrap(dek, kek1, s1_aad, s1_aad_len, s1_nonce, s1_wrap) == 0);
    assert(vault_v2_set_slot(&v, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, s1_salt, s1_nonce, s1_wrap) == 0);

    assert(vault_v2_set_hw_identity(&v, dek, dev_pub) == 0);
    BancoDeDados empty_banco;
    banco_inicializar(&empty_banco);
    uint8_t *ser_payload = NULL;
    size_t ser_payload_len = 0u;
    assert(record_payload_v2_serialize(&empty_banco, &ser_payload, &ser_payload_len) == RECORD_PAYLOAD_OK);
    assert(vault_v2_encrypt_payload(&v, ser_payload, ser_payload_len, dek) == 0);
    free(ser_payload);
    banco_liberar(&empty_banco);

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    assert(vault_v2_serialize(&v, &raw, &raw_len) == 0);
    char vpath[256];
    snprintf(vpath, sizeof(vpath), "%s/vault.dat", base_dir);
    int fd = open(vpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0 && write(fd, raw, raw_len) == (ssize_t)raw_len);
    close(fd);
    free(raw);
    vault_v2_free(&v);

    /* Teste 1: Desbloqueio bem-sucedido via PTY CANDIDATE_V2 */
    int mfd = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd >= 0 && grantpt(mfd) == 0 && unlockpt(mfd) == 0);
    const char *sname = ptsname(mfd);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        responder_loop(mfd, dev_priv, dev_pub, host_pub, khw_root, 0);
        close(mfd);
        _exit(0);
    }
    close(mfd);

    VaultServiceV2Session sess;
    assert(vault_service_v2_session_init(&sess) == VS_OK);
    assert(vault_service_v2_set_hw_client_config(&sess, id_dir, "default") == VS_OK);
    assert(vault_service_v2_auth_hw(&sess, base_dir, sname, pwd) == VS_OK);
    assert(sess.state == VS_STATE_UNLOCKED_HW);
    vault_service_v2_session_cleanup(&sess);

    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);

    /* Teste 2: Rejeição de downgrade contra responder legado PICOV02 */
    int mfd2 = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd2 >= 0 && grantpt(mfd2) == 0 && unlockpt(mfd2) == 0);
    const char *sname2 = ptsname(mfd2);
    pid_t pid2 = fork();
    assert(pid2 >= 0);
    if (pid2 == 0) {
        responder_loop(mfd2, dev_priv, dev_pub, host_pub, khw_root, 1);
        close(mfd2);
        _exit(0);
    }
    close(mfd2);

    assert(vault_service_v2_session_init(&sess) == VS_OK);
    assert(vault_service_v2_set_hw_client_config(&sess, id_dir, "default") == VS_OK);
    assert(vault_service_v2_auth_hw(&sess, base_dir, sname2, pwd) == VS_ERR_DOWNGRADE_REJECTED);
    vault_service_v2_session_cleanup(&sess);

    kill(pid2, SIGTERM);
    waitpid(pid2, NULL, 0);

    /* Teste 3: Slot 1 (Recovery Key) continua abrindo a DEK sem hardware */
    VaultV2Container loaded;
    int rfd = open(vpath, O_RDONLY);
    uint8_t rbuf[4096];
    ssize_t rl = read(rfd, rbuf, sizeof(rbuf));
    close(rfd);
    assert(rl > 0 && vault_v2_deserialize(rbuf, (size_t)rl, &loaded) == 0);
    VaultV2Slot lslot1;
    uint8_t rec_kek[32], rec_dek[32], l1_aad[24];
    size_t l1_aad_len = 0;
    assert(vault_v2_get_slot(&loaded, 1, &lslot1) == 0);
    assert(key_wrapping_derive_kek_slot1(rec_ent, lslot1.slot_salt, rec_kek) == 0);
    assert(vault_v2_compute_slot_aad(&loaded, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, l1_aad, &l1_aad_len) == 0);
    assert(key_wrapping_unwrap(lslot1.wrapped_dek, rec_kek, lslot1.nonce, l1_aad, l1_aad_len, rec_dek) == 0);
    assert(memcmp(rec_dek, dek, 32u) == 0);
    vault_v2_free(&loaded);

    unlink(vpath);
    char p2[512];
    snprintf(p2, sizeof(p2), "%s/default.id", id_dir); unlink(p2);
    snprintf(p2, sizeof(p2), "%s/.vault.lock", base_dir); unlink(p2);
    rmdir(id_dir);
    rmdir(base_dir);
}

static void test_upgrade_and_slot1_reprovision_strict(void) {
    char btmpl[] = "/tmp/pico_vc_dir_XXXXXX";
    char *base_dir = mkdtemp(btmpl);
    assert(base_dir != NULL);
    char id_dir[256];
    snprintf(id_dir, sizeof(id_dir), "%s/pico_hosts", base_dir);

    uint8_t dev1_priv[32], dev1_pub[32], khw1[32];
    uint8_t dev2_priv[32], dev2_pub[32], khw2[32];
    uint8_t host_pub[32];
    randombytes_buf(dev1_priv, 32u);
    dev1_priv[0] &= 248u; dev1_priv[31] = (dev1_priv[31] & 127u) | 64u;
    assert(crypto_scalarmult_curve25519_base(dev1_pub, dev1_priv) == 0);
    randombytes_buf(khw1, 32u);

    randombytes_buf(dev2_priv, 32u);
    dev2_priv[0] &= 248u; dev2_priv[31] = (dev2_priv[31] & 127u) | 64u;
    assert(crypto_scalarmult_curve25519_base(dev2_pub, dev2_priv) == 0);
    randombytes_buf(khw2, 32u);

    assert(pico_c_identity_generate_and_save(id_dir, "default", host_pub) == PICO_C_OK);

    /* Cria cofre V2 legado (sem Slot 2), com Slot 0 e Slot 1 BIP-39 válido */
    VaultV2Container v;
    assert(vault_v2_init(&v) == 0);
    uint8_t dek[32], rec_ent[32], k_pwd[32], legacy_khw[32], kek0[32], kek1[32];
    assert(key_wrapping_generate_dek(dek) == 0);
    assert(bip39_generate_entropy(rec_ent) == BIP39_OK);
    char mnemonic[BIP39_MAX_MNEMONIC_LEN];
    assert(bip39_entropy_to_mnemonic(rec_ent, mnemonic, sizeof(mnemonic)) == BIP39_OK);

    const char *pwd1 = "SenhaLegada!2026";
    const char *pwd2 = "SenhaEstrita!2026";
    assert(crypto_pwhash(k_pwd, sizeof(k_pwd), pwd1, strlen(pwd1), v.master_salt,
                         v.kdf_opslimit, (size_t)v.kdf_memlimit, crypto_pwhash_ALG_ARGON2ID13) == 0);
    randombytes_buf(legacy_khw, 32u);

    uint8_t s0_salt[32], s0_nonce[24], s0_wrap[48], s0_aad[24];
    size_t s0_aad_len = 0;
    randombytes_buf(s0_salt, 32u);
    assert(key_wrapping_derive_kek_slot0(k_pwd, legacy_khw, 32u, s0_salt, kek0) == 0);
    assert(vault_v2_compute_slot_aad(&v, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, s0_aad, &s0_aad_len) == 0);
    assert(key_wrapping_wrap(dek, kek0, s0_aad, s0_aad_len, s0_nonce, s0_wrap) == 0);
    assert(vault_v2_set_slot(&v, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, s0_salt, s0_nonce, s0_wrap) == 0);

    uint8_t s1_salt[32], s1_nonce[24], s1_wrap[48], s1_aad[24];
    size_t s1_aad_len = 0;
    randombytes_buf(s1_salt, 32u);
    assert(key_wrapping_derive_kek_slot1(rec_ent, s1_salt, kek1) == 0);
    assert(vault_v2_compute_slot_aad(&v, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, s1_aad, &s1_aad_len) == 0);
    assert(key_wrapping_wrap(dek, kek1, s1_aad, s1_aad_len, s1_nonce, s1_wrap) == 0);
    assert(vault_v2_set_slot(&v, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, s1_salt, s1_nonce, s1_wrap) == 0);

    BancoDeDados empty_banco;
    banco_inicializar(&empty_banco);
    uint8_t *ser_payload = NULL;
    size_t ser_payload_len = 0u;
    assert(record_payload_v2_serialize(&empty_banco, &ser_payload, &ser_payload_len) == RECORD_PAYLOAD_OK);
    assert(vault_v2_encrypt_payload(&v, ser_payload, ser_payload_len, dek) == 0);
    free(ser_payload);
    banco_liberar(&empty_banco);

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    assert(vault_v2_serialize(&v, &raw, &raw_len) == 0);
    char vpath[256];
    snprintf(vpath, sizeof(vpath), "%s/vault.dat", base_dir);
    int fd = open(vpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0 && write(fd, raw, raw_len) == (ssize_t)raw_len);
    close(fd);
    free(raw);
    vault_v2_free(&v);

    /* 1. Migração assistida V2 legado -> PICOV02M (Pico #1) via Slot 1 */
    VaultServiceV2Session sess;
    assert(vault_service_v2_session_init(&sess) == VS_OK);
    assert(vault_service_v2_set_hw_client_config(&sess, id_dir, "default") == VS_OK);
    assert(vault_service_v2_recovery_unlock(&sess, base_dir, mnemonic) == VS_OK);
    assert(sess.state == VS_STATE_UNLOCKED_RECOVERY);

    int mfd1 = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd1 >= 0 && grantpt(mfd1) == 0 && unlockpt(mfd1) == 0);
    const char *sname1 = ptsname(mfd1);
    pid_t pid1 = fork();
    assert(pid1 >= 0);
    if (pid1 == 0) {
        responder_loop(mfd1, dev1_priv, dev1_pub, host_pub, khw1, 0);
        close(mfd1);
        _exit(0);
    }
    close(mfd1);

    assert(vault_service_v2_upgrade_hw_strict(&sess, sname1, dev1_pub, pwd2, pwd2) == VS_OK);
    assert(sess.state == VS_STATE_LOCKED);

    /* Desbloqueia com Pico #1 */
    assert(vault_service_v2_auth_hw(&sess, base_dir, sname1, pwd2) == VS_OK);
    assert(sess.state == VS_STATE_UNLOCKED_HW);
    vault_service_v2_session_cleanup(&sess);
    kill(pid1, SIGTERM);
    waitpid(pid1, NULL, 0);

    /* 2. Downgrade via recovery_reprovision legado deve ser rejeitado */
    assert(vault_service_v2_session_init(&sess) == VS_OK);
    assert(vault_service_v2_set_hw_client_config(&sess, id_dir, "default") == VS_OK);
    assert(vault_service_v2_recovery_unlock(&sess, base_dir, mnemonic) == VS_OK);

    int mfd_leg = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd_leg >= 0 && grantpt(mfd_leg) == 0 && unlockpt(mfd_leg) == 0);
    const char *sname_leg = ptsname(mfd_leg);
    pid_t pid_leg = fork();
    assert(pid_leg >= 0);
    if (pid_leg == 0) {
        responder_loop(mfd_leg, dev1_priv, dev1_pub, host_pub, khw1, 1);
        close(mfd_leg);
        _exit(0);
    }
    close(mfd_leg);
    assert(vault_service_v2_reprovision_prepare(&sess, sname_leg, pwd2, pwd2) == VS_ERR_DOWNGRADE_REJECTED);
    kill(pid_leg, SIGTERM);
    waitpid(pid_leg, NULL, 0);

    /* 3. Reprovisionamento estrito via Slot 1 para Pico #2 */
    int mfd2 = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd2 >= 0 && grantpt(mfd2) == 0 && unlockpt(mfd2) == 0);
    const char *sname2 = ptsname(mfd2);
    pid_t pid2 = fork();
    assert(pid2 >= 0);
    if (pid2 == 0) {
        responder_loop(mfd2, dev2_priv, dev2_pub, host_pub, khw2, 0);
        close(mfd2);
        _exit(0);
    }
    close(mfd2);

    assert(vault_service_v2_reprovision_prepare_strict(&sess, sname2, dev2_pub, pwd2, pwd2) == VS_OK);
    assert(sess.state == VS_STATE_REPROVISION_PENDING);
    assert(vault_service_v2_reprovision_commit(&sess) == VS_OK);
    assert(sess.state == VS_STATE_LOCKED);

    /* Pico #2 desbloqueia com sucesso */
    assert(vault_service_v2_auth_hw(&sess, base_dir, sname2, pwd2) == VS_OK);
    assert(sess.state == VS_STATE_UNLOCKED_HW);
    vault_service_v2_session_cleanup(&sess);
    kill(pid2, SIGTERM);
    waitpid(pid2, NULL, 0);

    /* Pico #1 antigo agora é rejeitado por PIN_MISMATCH */
    int mfd1b = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd1b >= 0 && grantpt(mfd1b) == 0 && unlockpt(mfd1b) == 0);
    const char *sname1b = ptsname(mfd1b);
    pid_t pid1b = fork();
    assert(pid1b >= 0);
    if (pid1b == 0) {
        responder_loop(mfd1b, dev1_priv, dev1_pub, host_pub, khw1, 0);
        close(mfd1b);
        _exit(0);
    }
    close(mfd1b);
    assert(vault_service_v2_session_init(&sess) == VS_OK);
    assert(vault_service_v2_set_hw_client_config(&sess, id_dir, "default") == VS_OK);
    assert(vault_service_v2_auth_hw(&sess, base_dir, sname1b, pwd2) == VS_ERR_HW_PIN_MISMATCH);
    vault_service_v2_session_cleanup(&sess);
    kill(pid1b, SIGTERM);
    waitpid(pid1b, NULL, 0);

    unlink(vpath);
    char p2[512];
    snprintf(p2, sizeof(p2), "%s/vault.dat.old", base_dir); unlink(p2);
    snprintf(p2, sizeof(p2), "%s/default.id", id_dir); unlink(p2);
    snprintf(p2, sizeof(p2), "%s/.vault.lock", base_dir); unlink(p2);
    rmdir(id_dir);
    rmdir(base_dir);
}

static void test_create_strict_vault(void) {
    char btmpl[] = "/tmp/pico_vcreate_XXXXXX";
    char *base_dir = mkdtemp(btmpl);
    assert(base_dir != NULL);
    char id_dir[256];
    snprintf(id_dir, sizeof(id_dir), "%s/pico_hosts", base_dir);

    uint8_t dev_priv[32], dev_pub[32], khw_root[32], host_pub[32];
    randombytes_buf(dev_priv, 32u);
    dev_priv[0] &= 248u; dev_priv[31] = (dev_priv[31] & 127u) | 64u;
    assert(crypto_scalarmult_curve25519_base(dev_pub, dev_priv) == 0);
    randombytes_buf(khw_root, 32u);
    assert(pico_c_identity_generate_and_save(id_dir, "default", host_pub) == PICO_C_OK);

    int mfd = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd >= 0 && grantpt(mfd) == 0 && unlockpt(mfd) == 0);
    const char *sname = ptsname(mfd);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        responder_loop(mfd, dev_priv, dev_pub, host_pub, khw_root, 0);
        close(mfd);
        _exit(0);
    }
    close(mfd);

    VaultServiceV2Session sess;
    assert(vault_service_v2_session_init(&sess) == VS_OK);
    assert(vault_service_v2_set_hw_client_config(&sess, id_dir, "default") == VS_OK);
    char mnemonic[BIP39_MAX_MNEMONIC_LEN] = {0};
    const char *pwd = "NovaSenhaCriacao!2026";
    assert(vault_service_v2_create_strict(&sess, base_dir, sname, dev_pub, pwd, pwd,
                                          mnemonic, sizeof(mnemonic)) == VS_OK);
    assert(recovery_v2_validate_mnemonic(mnemonic) == RECOVERY_V2_OK);

    /* Não pode sobrescrever cofre já existente */
    assert(vault_service_v2_create_strict(&sess, base_dir, sname, dev_pub, pwd, pwd,
                                          mnemonic, sizeof(mnemonic)) == VS_ERR_ALREADY_MIGRATED);

    /* Desbloqueia normalmente via Slot 0 + PICOV02M */
    assert(vault_service_v2_auth_hw(&sess, base_dir, sname, pwd) == VS_OK);
    assert(sess.state == VS_STATE_UNLOCKED_HW);
    vault_service_v2_session_cleanup(&sess);

    /* Recuperação via Slot 1 também funciona */
    assert(vault_service_v2_session_init(&sess) == VS_OK);
    assert(vault_service_v2_recovery_unlock(&sess, base_dir, mnemonic) == VS_OK);
    assert(sess.state == VS_STATE_UNLOCKED_RECOVERY);
    vault_service_v2_session_cleanup(&sess);

    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);

    char p2[512];
    snprintf(p2, sizeof(p2), "%s/vault.dat", base_dir); unlink(p2);
    snprintf(p2, sizeof(p2), "%s/default.id", id_dir); unlink(p2);
    snprintf(p2, sizeof(p2), "%s/.vault.lock", base_dir); unlink(p2);
    rmdir(id_dir);
    rmdir(base_dir);
}

int main(void) {
    assert(sodium_init() >= 0);
    assert(noise_init() == NOISE_ERROR_NONE);
    test_slot2_unit();
    test_vault_service_strict_binding();
    test_upgrade_and_slot1_reprovision_strict();
    test_create_strict_vault();
    printf("[OK] test_vault_binding_v2: vinculação P_dev, anti-downgrade, upgrade, reprovision, create_strict e Slot 1 aprovados!\n");
    return 0;
}
