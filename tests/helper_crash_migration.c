#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sodium.h>

#include "migration.h"
#include "registro.h"
#include "vault_v2.h"
#include "key_wrapping.h"
#include "recovery_v2/recovery.h"
#include "record_payload_v2.h"

static int cmd_create_v1(const char *dir, const char *password, const uint8_t v1_secret[32]) {
    char pwd_path[1024], salt_path[1024], senhas_path[1024];
    snprintf(pwd_path, sizeof(pwd_path), "%s/senha_mestra.txt", dir);
    snprintf(salt_path, sizeof(salt_path), "%s/salt.bin", dir);
    snprintf(senhas_path, sizeof(senhas_path), "%s/senhas.dat", dir);

    uint8_t salt[16];
    randombytes_buf(salt, sizeof(salt));
    FILE *f_salt = fopen(salt_path, "wb");
    if (!f_salt) return -1;
    fwrite(salt, 1, sizeof(salt), f_salt);
    fclose(f_salt);

    char hash_str[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(hash_str, password, strlen(password),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        return -1;
    }
    FILE *f_pwd = fopen(pwd_path, "w");
    if (!f_pwd) return -1;
    fprintf(f_pwd, "%s\n", hash_str);
    fclose(f_pwd);

    uint8_t k_soft[crypto_secretbox_KEYBYTES];
    crypto_pwhash(k_soft, sizeof(k_soft), password, strlen(password), salt,
                  crypto_pwhash_OPSLIMIT_INTERACTIVE,
                  crypto_pwhash_MEMLIMIT_INTERACTIVE,
                  crypto_pwhash_ALG_DEFAULT);

    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, v1_secret, 32);
    crypto_hash_sha256_update(&st, salt, sizeof(salt));
    uint8_t k_hw[32];
    crypto_hash_sha256_final(&st, k_hw);

    uint8_t chave_v1[crypto_secretbox_KEYBYTES];
    for (size_t i = 0; i < crypto_secretbox_KEYBYTES; i++) {
        chave_v1[i] = k_soft[i] ^ k_hw[i];
    }

    uint32_t total = 3;
    size_t raw_len = sizeof(uint32_t) + (total * sizeof(Registro));
    uint8_t *raw_buf = calloc(1, raw_len);
    if (!raw_buf) return -1;
    memcpy(raw_buf, &total, sizeof(uint32_t));

    Registro *regs = (Registro *)(raw_buf + sizeof(uint32_t));
    regs[0].id = 0; regs[0].ativo = 1; strcpy(regs[0].servico, "GitHub"); strcpy(regs[0].user, "dev"); strcpy(regs[0].senha, "p@ss1");
    regs[1].id = 1; regs[1].ativo = 1; strcpy(regs[1].servico, "AWS"); strcpy(regs[1].user, "cloud"); strcpy(regs[1].senha, "p@ss2");
    regs[2].id = 2; regs[2].ativo = 1; strcpy(regs[2].servico, "Google"); strcpy(regs[2].user, "mail"); strcpy(regs[2].senha, "p@ss3");

    uint8_t nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce, sizeof(nonce));

    size_t cipher_len = raw_len + crypto_secretbox_MACBYTES;
    uint8_t *cipher_buf = malloc(cipher_len);
    if (!cipher_buf) {
        free(raw_buf);
        return -1;
    }
    crypto_secretbox_easy(cipher_buf, raw_buf, raw_len, nonce, chave_v1);
    free(raw_buf);

    FILE *f_senhas = fopen(senhas_path, "wb");
    if (!f_senhas) {
        free(cipher_buf);
        return -1;
    }
    fwrite(nonce, 1, sizeof(nonce), f_senhas);
    fwrite(cipher_buf, 1, cipher_len, f_senhas);
    fclose(f_senhas);
    free(cipher_buf);

    return 0;
}

int main(int argc, char *argv[]) {
    if (sodium_init() < 0) {
        return 1;
    }

    if (argc < 2) {
        fprintf(stderr, "Uso: %s <comando> [args...]\n", argv[0]);
        return 1;
    }

    const char *cmd = argv[1];

    if (strcmp(cmd, "create_v1") == 0) {
        if (argc < 4) return 1;
        const char *dir = argv[2];
        const char *pwd = argv[3];
        uint8_t v1_secret[32];
        memset(v1_secret, 0x42, 32);
        return cmd_create_v1(dir, pwd, v1_secret) == 0 ? 0 : 2;
    }

    if (strcmp(cmd, "migrate") == 0) {
        if (argc < 7) return 1;
        const char *dir = argv[2];
        const char *pwd = argv[3];
        const char *v1_pty = argv[4];
        const char *v2_pty = argv[5];
        int crash_point = atoi(argv[6]);

        /* 1. Primeira chamada para extrair a recovery key */
        char words[300];
        MigrationConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.base_dir = dir;
        cfg.master_password = pwd;
        cfg.v1_serial_port = v1_pty;
        cfg.v2_serial_port = v2_pty;
        cfg.recovery_words_out = words;
        cfg.recovery_words_out_size = sizeof(words);

        migration_execute(&cfg);

        /* 2. Segunda chamada com confirmação e ponto de crash */
        cfg.recovery_mnemonic = words;
        cfg.recovery_confirmation = words;
        cfg.crash_point = crash_point;

        int ret = migration_execute(&cfg);
        return ret;
    }

    if (strcmp(cmd, "recover") == 0) {
        if (argc < 3) return 1;
        const char *dir = argv[2];
        return migration_recover_if_needed(dir);
    }

    if (strcmp(cmd, "status") == 0) {
        if (argc < 3) return 1;
        const char *dir = argv[2];
        int version = 0;
        migration_check_status(dir, &version);
        printf("%d\n", version);
        return 0;
    }

    if (strcmp(cmd, "verify_v1") == 0) {
        if (argc < 3) return 1;
        const char *dir = argv[2];
        char pwd_path[1024], salt_path[1024], senhas_path[1024];
        snprintf(pwd_path, sizeof(pwd_path), "%s/senha_mestra.txt", dir);
        snprintf(salt_path, sizeof(salt_path), "%s/salt.bin", dir);
        snprintf(senhas_path, sizeof(senhas_path), "%s/senhas.dat", dir);

        if (access(pwd_path, F_OK) == 0 &&
            access(salt_path, F_OK) == 0 &&
            access(senhas_path, F_OK) == 0) {
            return 0; /* V1 intacto */
        }
        return 1;
    }

    if (strcmp(cmd, "verify_v2") == 0) {
        if (argc < 3) return 1;
        const char *dir = argv[2];
        char v2_path[1024];
        snprintf(v2_path, sizeof(v2_path), "%s/vault.dat", dir);

        FILE *f = fopen(v2_path, "rb");
        if (!f) return 1;
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        rewind(f);
        uint8_t *buf = malloc((size_t)sz);
        if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
            free(buf);
            fclose(f);
            return 1;
        }
        fclose(f);

        VaultV2Container v2;
        int d = vault_v2_deserialize(buf, (size_t)sz, &v2);
        free(buf);
        if (d != 0) return 2;
        vault_v2_free(&v2);
        return 0; /* V2 válido */
    }

    return 0;
}
