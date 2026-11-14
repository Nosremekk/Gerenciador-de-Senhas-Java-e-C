#include "migration.h"
#include "migration_journal.h"
#include "record_payload_v2.h"
#include "vault_v2.h"
#include "key_wrapping.h"
#include "recovery_key.h"
#include "hardware_v2.h"
#include "hardware.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/time.h>
#include <signal.h>
#include <libgen.h>
#include <sodium.h>

static void check_crash(int current_point, int target_point) {
    if (target_point > 0 && current_point == target_point) {
        raise(SIGKILL);
    }
}

static int fsync_parent_dir_path(const char *path) {
    char dir_copy[1024];
    strncpy(dir_copy, path, sizeof(dir_copy) - 1);
    dir_copy[sizeof(dir_copy) - 1] = '\0';

    char *dir_name = dirname(dir_copy);
    int dir_fd = open(dir_name, O_RDONLY | O_DIRECTORY);
    if (dir_fd != -1) {
        fsync(dir_fd);
        close(dir_fd);
        return 0;
    }
    return -1;
}

static int compute_file_sha256(const char *path, uint8_t sha256_out[crypto_hash_sha256_BYTES]) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return -1;
    }

    crypto_hash_sha256_state state;
    crypto_hash_sha256_init(&state);

    uint8_t buffer[4096];
    size_t n;
    while ((n = fread(buffer, 1, sizeof(buffer), f)) > 0) {
        crypto_hash_sha256_update(&state, buffer, n);
    }
    fclose(f);

    crypto_hash_sha256_final(&state, sha256_out);
    return 0;
}

static int copy_file_strict(const char *src_path, const char *dst_path) {
    int src_fd = open(src_path, O_RDONLY);
    if (src_fd == -1) {
        return -1;
    }

    int dst_fd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (dst_fd == -1) {
        close(src_fd);
        return -1;
    }
    fchmod(dst_fd, 0600);

    uint8_t buffer[4096];
    ssize_t n;
    int success = 1;

    while ((n = read(src_fd, buffer, sizeof(buffer))) > 0) {
        ssize_t written = 0;
        while (written < n) {
            ssize_t w = write(dst_fd, buffer + written, (size_t)(n - written));
            if (w <= 0) {
                success = 0;
                break;
            }
            written += w;
        }
        if (!success) break;
    }

    if (n < 0) {
        success = 0;
    }

    if (success && fsync(dst_fd) != 0) {
        success = 0;
    }

    close(src_fd);
    close(dst_fd);

    if (!success) {
        unlink(dst_path);
        return -1;
    }
    return 0;
}

int migration_check_status(const char *base_dir, int *out_version) {
    if (base_dir == NULL || out_version == NULL) {
        return MIGRATION_ERR_NULL_PARAM;
    }

    char vault_path[1024];
    snprintf(vault_path, sizeof(vault_path), "%s/vault.dat", base_dir);

    int fd = open(vault_path, O_RDONLY);
    if (fd != -1) {
        uint8_t magic[8];
        ssize_t n = read(fd, magic, sizeof(magic));
        close(fd);
        if (n == 8 && memcmp(magic, VAULT_V2_MAGIC, 8) == 0) {
            *out_version = 2;
            return MIGRATION_OK;
        }
    }

    char senhas_path[1024];
    char salt_path[1024];
    char pwd_path[1024];
    snprintf(senhas_path, sizeof(senhas_path), "%s/senhas.dat", base_dir);
    snprintf(salt_path, sizeof(salt_path), "%s/salt.bin", base_dir);
    snprintf(pwd_path, sizeof(pwd_path), "%s/senha_mestra.txt", base_dir);

    if (access(senhas_path, F_OK) == 0 &&
        access(salt_path, F_OK) == 0 &&
        access(pwd_path, F_OK) == 0) {
        *out_version = 1;
        return MIGRATION_OK;
    }

    *out_version = 0;
    return MIGRATION_OK;
}

static int verify_backup_dir_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return -1;
    }
    if (strchr(name, '/') != NULL || strstr(name, "..") != NULL) {
        return -1;
    }
    if (strncmp(name, "backup_pre_v2_", 14) != 0) {
        return -1;
    }
    return 0;
}

static int verify_v1_backup_files(const char *backup_dir_path, const MigrationJournal *journal) {
    char bkp_pwd[2048], bkp_salt[2048], bkp_senhas[2048];
    snprintf(bkp_pwd, sizeof(bkp_pwd), "%s/senha_mestra.txt", backup_dir_path);
    snprintf(bkp_salt, sizeof(bkp_salt), "%s/salt.bin", backup_dir_path);
    snprintf(bkp_senhas, sizeof(bkp_senhas), "%s/senhas.dat", backup_dir_path);

    struct stat st_pwd, st_salt, st_senhas;
    if (stat(bkp_pwd, &st_pwd) != 0 || st_pwd.st_size <= 0 ||
        stat(bkp_salt, &st_salt) != 0 || st_salt.st_size != 16 ||
        stat(bkp_senhas, &st_senhas) != 0 ||
        st_senhas.st_size < (off_t)(crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES)) {
        return -1;
    }

    uint8_t h_pwd[crypto_hash_sha256_BYTES];
    uint8_t h_salt[crypto_hash_sha256_BYTES];
    uint8_t h_senhas[crypto_hash_sha256_BYTES];

    if (compute_file_sha256(bkp_pwd, h_pwd) != 0 ||
        compute_file_sha256(bkp_salt, h_salt) != 0 ||
        compute_file_sha256(bkp_senhas, h_senhas) != 0 ||
        memcmp(h_pwd, journal->v1_senha_mestra_sha256, crypto_hash_sha256_BYTES) != 0 ||
        memcmp(h_salt, journal->v1_salt_sha256, crypto_hash_sha256_BYTES) != 0 ||
        memcmp(h_senhas, journal->v1_senhas_sha256, crypto_hash_sha256_BYTES) != 0) {
        return -1;
    }

    return 0;
}

static int verify_v2_file_integrity(const char *path, const uint8_t expected_sha256[crypto_hash_sha256_BYTES]) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size <= 0 || st.st_size > 268435456L) {
        return -1;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }

    size_t len = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }

    if (fread(buf, 1, len, fp) != len) {
        free(buf);
        fclose(fp);
        return -1;
    }
    fclose(fp);

    uint8_t actual_sha256[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(actual_sha256, buf, len);
    if (memcmp(actual_sha256, expected_sha256, crypto_hash_sha256_BYTES) != 0) {
        free(buf);
        return -1;
    }

    VaultV2Container tmp_vault;
    if (vault_v2_deserialize(buf, len, &tmp_vault) != 0 || tmp_vault.slots_count < 2) {
        free(buf);
        return -1;
    }

    vault_v2_free(&tmp_vault);
    free(buf);
    return 0;
}

int migration_recover_if_needed(const char *base_dir) {
    if (base_dir == NULL) {
        return MIGRATION_ERR_NULL_PARAM;
    }

    char journal_path[1024];
    snprintf(journal_path, sizeof(journal_path), "%s/migration.journal", base_dir);

    char vault_new_path[1024];
    char vault_dat_path[1024];
    snprintf(vault_new_path, sizeof(vault_new_path), "%s/vault.dat.new", base_dir);
    snprintf(vault_dat_path, sizeof(vault_dat_path), "%s/vault.dat", base_dir);

    /* Se não há arquivo de journal no disco */
    if (access(journal_path, F_OK) != 0) {
        /* Remove resíduos transitórios não commitados se existirem */
        if (access(vault_new_path, F_OK) == 0) {
            unlink(vault_new_path);
            fsync_parent_dir_path(vault_new_path);
        }
        return MIGRATION_OK;
    }

    MigrationJournal journal;
    int read_ret = migration_journal_read(journal_path, &journal);

    if (read_ret != MIGRATION_JOURNAL_ERR_OK || journal.state > MIGRATION_STATE_FINALIZED) {
        /* Se o journal existe mas está corrompido ou com estado inválido, bloqueia fail-safe */
        return MIGRATION_ERR_JOURNAL_CORRUPT;
    }

    if (journal.state < MIGRATION_STATE_COMMITTED) {
        /* ROLLBACK: Transação não confirmada (antes do ponto de não-retorno).
         * O cofre V1 é a fonte da verdade e permanece intacto. */
        unlink(vault_new_path);
        unlink(journal_path);
        fsync_parent_dir_path(vault_new_path);
        return MIGRATION_OK;
    }

    /* Validação defensiva do nome do diretório de backup (sem path traversal) */
    if (verify_backup_dir_name(journal.backup_dir_name) != 0) {
        return MIGRATION_ERR_JOURNAL_CORRUPT;
    }

    if (journal.state == MIGRATION_STATE_FINALIZED) {
        /* Já finalizado: confirmar que o V2 publicado permanece íntegro */
        if (verify_v2_file_integrity(vault_dat_path, journal.v2_vault_sha256) != 0) {
            return MIGRATION_ERR_V2_CORRUPT;
        }
        if (access(vault_new_path, F_OK) == 0) {
            unlink(vault_new_path);
        }
        return MIGRATION_OK;
    }

    /* ROLL-FORWARD (journal.state == MIGRATION_STATE_COMMITTED):
     * Validação independente 1: Integridade estrutural e SHA-256 do backup do V1 */
    char backup_dir_path[1024];
    snprintf(backup_dir_path, sizeof(backup_dir_path), "%s/%s", base_dir, journal.backup_dir_name);

    if (verify_v1_backup_files(backup_dir_path, &journal) != 0) {
        /* Backup ausente ou corrompido! Não autorizar alteração de arquivos */
        return MIGRATION_ERR_BACKUP_FAILED;
    }

    /* Validação independente 2: Publicação e integridade estrutural/SHA-256 do contêiner V2 */
    if (access(vault_dat_path, F_OK) != 0 && access(vault_new_path, F_OK) == 0) {
        /* Valida vault.dat.new ANTES de promover para vault.dat */
        if (verify_v2_file_integrity(vault_new_path, journal.v2_vault_sha256) != 0) {
            return MIGRATION_ERR_V2_CORRUPT;
        }
        if (rename(vault_new_path, vault_dat_path) != 0) {
            return MIGRATION_ERR_IO;
        }
        fsync_parent_dir_path(vault_dat_path);
    }

    if (verify_v2_file_integrity(vault_dat_path, journal.v2_vault_sha256) != 0) {
        return MIGRATION_ERR_V2_CORRUPT;
    }

    if (access(vault_new_path, F_OK) == 0) {
        unlink(vault_new_path);
    }

    /* Validação independente concluída com sucesso: consolidar estado FINALIZED */
    journal.state = MIGRATION_STATE_FINALIZED;
    migration_journal_write(journal_path, &journal);

    return MIGRATION_OK;
}

static int deserialize_v1_records(const uint8_t *plain, size_t plain_len, BancoDeDados *banco) {
    if (plain_len < sizeof(uint32_t)) {
        return -1;
    }

    uint32_t total;
    memcpy(&total, plain, sizeof(uint32_t));
    if (total > MAX_REGISTROS_BANCO) {
        return -1;
    }

    size_t expected = sizeof(uint32_t) + ((size_t)total * sizeof(Registro));
    if (plain_len != expected) {
        return -1;
    }

    banco_inicializar(banco);
    if (!banco_garantir_capacidade(banco, total)) {
        return -1;
    }

    const uint8_t *cursor = plain + sizeof(uint32_t);
    for (uint32_t i = 0; i < total; i++) {
        Registro r;
        memcpy(&r, cursor, sizeof(Registro));
        cursor += sizeof(Registro);

        r.servico[sizeof(r.servico) - 1] = '\0';
        r.user[sizeof(r.user) - 1] = '\0';
        r.senha[sizeof(r.senha) - 1] = '\0';

        if (r.id < 0 || r.id >= MAX_REGISTROS_BANCO) {
            continue;
        }

        size_t idx = (size_t)r.id;
        if (!banco_garantir_capacidade(banco, idx + 1)) {
            banco_liberar(banco);
            return -1;
        }

        banco->itens[idx] = r;
        banco->itens[idx].ativo = 1;
        if (idx + 1 > banco->tamanho) {
            banco->tamanho = idx + 1;
        }
    }

    return 0;
}

int migration_execute(const MigrationConfig *config) {
    if (config == NULL || config->base_dir == NULL || config->master_password == NULL) {
        return MIGRATION_ERR_NULL_PARAM;
    }

    /* 1. Adquirir lock exclusivo de migração */
    char lock_path[1024];
    snprintf(lock_path, sizeof(lock_path), "%s/migration.lock", config->base_dir);

    int lock_fd = open(lock_path, O_RDWR | O_CREAT, 0600);
    if (lock_fd == -1) {
        return MIGRATION_ERR_CONCURRENCY;
    }
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        close(lock_fd);
        return MIGRATION_ERR_CONCURRENCY;
    }

    /* 2. Recuperar de qualquer falha anterior se necessário */
    int rec_ret = migration_recover_if_needed(config->base_dir);
    if (rec_ret != MIGRATION_OK) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return rec_ret;
    }

    /* 3. Verificar se já existe um V2 ativo */
    char vault_dat_path[1024];
    snprintf(vault_dat_path, sizeof(vault_dat_path), "%s/vault.dat", config->base_dir);

    int v2_active_fd = open(vault_dat_path, O_RDONLY);
    if (v2_active_fd != -1) {
        uint8_t m[8];
        ssize_t n = read(v2_active_fd, m, 8);
        close(v2_active_fd);
        if (n == 8 && memcmp(m, VAULT_V2_MAGIC, 8) == 0) {
            flock(lock_fd, LOCK_UN);
            close(lock_fd);
            return MIGRATION_ERR_ALREADY_MIGRATED;
        }
    }

    /* 4. Verificar se os 3 arquivos V1 existem */
    char v1_pwd_path[1024];
    char v1_salt_path[1024];
    char v1_senhas_path[1024];
    snprintf(v1_pwd_path, sizeof(v1_pwd_path), "%s/senha_mestra.txt", config->base_dir);
    snprintf(v1_salt_path, sizeof(v1_salt_path), "%s/salt.bin", config->base_dir);
    snprintf(v1_senhas_path, sizeof(v1_senhas_path), "%s/senhas.dat", config->base_dir);

    if (access(v1_pwd_path, F_OK) != 0 ||
        access(v1_salt_path, F_OK) != 0 ||
        access(v1_senhas_path, F_OK) != 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_V1_NOT_FOUND;
    }

    /* 5. Autenticar V1 */
    FILE *fp_hash = fopen(v1_pwd_path, "r");
    if (fp_hash == NULL) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_AUTH_FAILED;
    }
    char hash_stored[crypto_pwhash_STRBYTES];
    if (fgets(hash_stored, sizeof(hash_stored), fp_hash) == NULL) {
        fclose(fp_hash);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_AUTH_FAILED;
    }
    hash_stored[strcspn(hash_stored, "\r\n")] = '\0';
    fclose(fp_hash);

    if (crypto_pwhash_str_verify(hash_stored, config->master_password, strlen(config->master_password)) != 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_AUTH_FAILED;
    }

    FILE *fp_salt = fopen(v1_salt_path, "rb");
    if (fp_salt == NULL) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_V1_CORRUPTED;
    }
    uint8_t v1_salt[crypto_pwhash_SALTBYTES];
    if (fread(v1_salt, 1, crypto_pwhash_SALTBYTES, fp_salt) != crypto_pwhash_SALTBYTES) {
        fclose(fp_salt);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_V1_CORRUPTED;
    }
    fclose(fp_salt);

    uint8_t k_software_v1[crypto_secretbox_KEYBYTES];
    if (crypto_pwhash(k_software_v1,
                      sizeof(k_software_v1),
                      config->master_password,
                      strlen(config->master_password),
                      v1_salt,
                      crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_DEFAULT) != 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_MEM;
    }

    /* Obter fator de hardware V1 */
    if (config->v1_serial_port != NULL) {
        setenv("PICO_SERIAL_PORT", config->v1_serial_port, 1);
    }
    uint8_t k_hardware_v1[HARDWARE_RESPOSTA_BYTES];
    if (!hardware_obter_chave(v1_salt, crypto_pwhash_SALTBYTES, k_hardware_v1)) {
        sodium_memzero(k_software_v1, sizeof(k_software_v1));
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_HW_V1_FAILED;
    }

    uint8_t chave_v1[crypto_secretbox_KEYBYTES];
    for (size_t i = 0; i < crypto_secretbox_KEYBYTES; i++) {
        chave_v1[i] = k_software_v1[i] ^ k_hardware_v1[i];
    }
    sodium_memzero(k_software_v1, sizeof(k_software_v1));
    sodium_memzero(k_hardware_v1, sizeof(k_hardware_v1));

    /* 6. Descriptografar senhas.dat em memória protegida */
    FILE *fp_senhas = fopen(v1_senhas_path, "rb");
    if (fp_senhas == NULL) {
        sodium_memzero(chave_v1, sizeof(chave_v1));
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_V1_CORRUPTED;
    }
    fseek(fp_senhas, 0, SEEK_END);
    long senhas_file_size = ftell(fp_senhas);
    rewind(fp_senhas);

    if (senhas_file_size <= (long)(crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES)) {
        fclose(fp_senhas);
        sodium_memzero(chave_v1, sizeof(chave_v1));
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_V1_CORRUPTED;
    }

    uint8_t *v1_raw = (uint8_t *)malloc((size_t)senhas_file_size);
    if (v1_raw == NULL) {
        fclose(fp_senhas);
        sodium_memzero(chave_v1, sizeof(chave_v1));
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_MEM;
    }
    if (fread(v1_raw, 1, (size_t)senhas_file_size, fp_senhas) != (size_t)senhas_file_size) {
        free(v1_raw);
        fclose(fp_senhas);
        sodium_memzero(chave_v1, sizeof(chave_v1));
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_V1_CORRUPTED;
    }
    fclose(fp_senhas);

    uint8_t v1_nonce[crypto_secretbox_NONCEBYTES];
    memcpy(v1_nonce, v1_raw, crypto_secretbox_NONCEBYTES);

    size_t v1_cipher_len = (size_t)senhas_file_size - crypto_secretbox_NONCEBYTES;
    size_t v1_plain_len = v1_cipher_len - crypto_secretbox_MACBYTES;
    uint8_t *v1_plain = (uint8_t *)malloc(v1_plain_len > 0 ? v1_plain_len : 1);
    if (v1_plain == NULL) {
        free(v1_raw);
        sodium_memzero(chave_v1, sizeof(chave_v1));
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_MEM;
    }
    sodium_mlock(v1_plain, v1_plain_len > 0 ? v1_plain_len : 1);

    if (crypto_secretbox_open_easy(v1_plain, v1_raw + crypto_secretbox_NONCEBYTES, v1_cipher_len, v1_nonce, chave_v1) != 0) {
        sodium_munlock(v1_plain, v1_plain_len > 0 ? v1_plain_len : 1);
        free(v1_plain);
        free(v1_raw);
        sodium_memzero(chave_v1, sizeof(chave_v1));
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_V1_CORRUPTED;
    }
    sodium_memzero(chave_v1, sizeof(chave_v1));
    free(v1_raw);

    BancoDeDados banco_v1;
    if (deserialize_v1_records(v1_plain, v1_plain_len, &banco_v1) != 0) {
        sodium_munlock(v1_plain, v1_plain_len > 0 ? v1_plain_len : 1);
        sodium_memzero(v1_plain, v1_plain_len > 0 ? v1_plain_len : 1);
        free(v1_plain);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_V1_CORRUPTED;
    }
    sodium_munlock(v1_plain, v1_plain_len > 0 ? v1_plain_len : 1);
    sodium_memzero(v1_plain, v1_plain_len > 0 ? v1_plain_len : 1);
    free(v1_plain);

    /* 7. Validar registros no schema V2 */
    if (record_payload_v2_validate(&banco_v1) != RECORD_PAYLOAD_OK) {
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_RECORD_VALIDATION;
    }

    /* 8. Gerar ou obter Recovery Key BIP-39 e exigir confirmação */
    uint8_t recovery_entropy[32];
    uint8_t confirmed_entropy[32];

    if (config->recovery_mnemonic == NULL) {
        /* Se não foi fornecido mnemônico prévio, gera um novo para o chamador apresentar ao usuário */
        char gen_mnemonic[BIP39_MAX_MNEMONIC_LEN];
        if (bip39_generate_entropy(recovery_entropy) != 0 ||
            bip39_entropy_to_mnemonic(recovery_entropy, gen_mnemonic, sizeof(gen_mnemonic)) != 0) {
            banco_liberar(&banco_v1);
            flock(lock_fd, LOCK_UN);
            close(lock_fd);
            return MIGRATION_ERR_MEM;
        }

        if (config->recovery_words_out != NULL && config->recovery_words_out_size >= sizeof(gen_mnemonic)) {
            strncpy(config->recovery_words_out, gen_mnemonic, config->recovery_words_out_size - 1);
            config->recovery_words_out[config->recovery_words_out_size - 1] = '\0';
        }
        sodium_memzero(recovery_entropy, sizeof(recovery_entropy));
        sodium_memzero(gen_mnemonic, sizeof(gen_mnemonic));

        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_RECOVERY_CONFIRMATION;
    }

    /* O mnemônico foi fornecido: validar contra a confirmação digitada pelo usuário */
    if (config->recovery_confirmation == NULL || strlen(config->recovery_confirmation) == 0) {
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_RECOVERY_CONFIRMATION;
    }

    if (recovery_key_mnemonic_to_entropy(config->recovery_mnemonic, recovery_entropy) != 0 ||
        recovery_key_mnemonic_to_entropy(config->recovery_confirmation, confirmed_entropy) != 0 ||
        sodium_memcmp(recovery_entropy, confirmed_entropy, 32) != 0) {
        sodium_memzero(recovery_entropy, sizeof(recovery_entropy));
        sodium_memzero(confirmed_entropy, sizeof(confirmed_entropy));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_RECOVERY_CONFIRMATION;
    }
    sodium_memzero(confirmed_entropy, sizeof(confirmed_entropy));

    /* 9. Gerar nova DEK V2 */
    uint8_t dek[KEY_WRAPPING_DEK_BYTES];
    key_wrapping_generate_dek(dek);

    /* 10. Validar e obter fator de Hardware V2 */
    if (config->v2_serial_port == NULL) {
        sodium_memzero(dek, sizeof(dek));
        sodium_memzero(recovery_entropy, sizeof(recovery_entropy));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_HW_V2_FAILED;
    }

    /* 11. Inicializar Container V2 */
    VaultV2Container vault_v2;
    vault_v2_init(&vault_v2);

    uint8_t k_hw_v2[HARDWARE_V2_KEY_BYTES];
    int hw2_ret = hardware_v2_perform_session(config->v2_serial_port,
                                             config->v2_k_auth,
                                             vault_v2.master_salt,
                                             vault_v2.uuid,
                                             3000,
                                             k_hw_v2);
    if (hw2_ret != HARDWARE_V2_OK) {
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        sodium_memzero(recovery_entropy, sizeof(recovery_entropy));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return (hw2_ret == HARDWARE_V2_ERR_DOWNGRADE_REJECTED) ?
               MIGRATION_ERR_DOWNGRADE_REJECTED : MIGRATION_ERR_HW_V2_FAILED;
    }

    /* 12. Configurar Slot 0 (Senha Mestra + HW V2) */
    uint8_t k_pwd_v2[KEY_WRAPPING_KEK_BYTES];
    if (crypto_pwhash(k_pwd_v2,
                      sizeof(k_pwd_v2),
                      config->master_password,
                      strlen(config->master_password),
                      vault_v2.master_salt,
                      vault_v2.kdf_opslimit,
                      (size_t)vault_v2.kdf_memlimit,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        sodium_memzero(k_hw_v2, sizeof(k_hw_v2));
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        sodium_memzero(recovery_entropy, sizeof(recovery_entropy));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_MEM;
    }

    uint8_t slot0_salt[KEY_WRAPPING_SALT_BYTES];
    randombytes_buf(slot0_salt, sizeof(slot0_salt));

    uint8_t kek0[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot0(k_pwd_v2, k_hw_v2, sizeof(k_hw_v2), slot0_salt, kek0);
    sodium_memzero(k_pwd_v2, sizeof(k_pwd_v2));
    sodium_memzero(k_hw_v2, sizeof(k_hw_v2));

    uint8_t aad0[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_len = 0;
    vault_v2_compute_slot_aad(&vault_v2, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0, &aad0_len);

    uint8_t nonce0[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped_dek0[KEY_WRAPPING_WRAPPED_BYTES];
    key_wrapping_wrap(dek, kek0, aad0, aad0_len, nonce0, wrapped_dek0);

    vault_v2_set_slot(&vault_v2, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, slot0_salt, nonce0, wrapped_dek0);

    /* 13. Configurar Slot 1 (Recovery Key BIP-39) */
    uint8_t slot1_salt[KEY_WRAPPING_SALT_BYTES];
    randombytes_buf(slot1_salt, sizeof(slot1_salt));

    uint8_t kek1[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot1(recovery_entropy, slot1_salt, kek1);
    sodium_memzero(recovery_entropy, sizeof(recovery_entropy));

    uint8_t aad1[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad1_len = 0;
    vault_v2_compute_slot_aad(&vault_v2, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, aad1, &aad1_len);

    uint8_t nonce1[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped_dek1[KEY_WRAPPING_WRAPPED_BYTES];
    key_wrapping_wrap(dek, kek1, aad1, aad1_len, nonce1, wrapped_dek1);

    vault_v2_set_slot(&vault_v2, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, slot1_salt, nonce1, wrapped_dek1);

    /* 14. Serializar registros no formato canônico V2 e Cifrar Payload */
    uint8_t *v2_payload_plain = NULL;
    size_t v2_payload_plain_len = 0;
    if (record_payload_v2_serialize(&banco_v1, &v2_payload_plain, &v2_payload_plain_len) != RECORD_PAYLOAD_OK) {
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_RECORD_VALIDATION;
    }

    if (vault_v2_encrypt_payload(&vault_v2, v2_payload_plain, v2_payload_plain_len, dek) != 0) {
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        sodium_memzero(v2_payload_plain, v2_payload_plain_len);
        free(v2_payload_plain);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_MEM;
    }
    sodium_memzero(v2_payload_plain, v2_payload_plain_len);
    free(v2_payload_plain);

    /* Ponto 1 de Falha */
    check_crash(1, config->crash_point);

    /* 15. Serializar contêiner V2 e gravar vault.dat.new */
    uint8_t *v2_container_buf = NULL;
    size_t v2_container_len = 0;
    if (vault_v2_serialize(&vault_v2, &v2_container_buf, &v2_container_len) != 0) {
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_MEM;
    }

    char vault_new_path[1024];
    snprintf(vault_new_path, sizeof(vault_new_path), "%s/vault.dat.new", config->base_dir);

    int tmp_fd = open(vault_new_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (tmp_fd == -1) {
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        free(v2_container_buf);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_IO;
    }
    fchmod(tmp_fd, 0600);

    /* Ponto 2 de Falha */
    check_crash(2, config->crash_point);

    /* Ponto 3 de Falha (Durante a escrita) */
    if (config->crash_point == 3) {
        ssize_t pw = write(tmp_fd, v2_container_buf, v2_container_len / 2);
        (void)pw;
        check_crash(3, config->crash_point);
    }

    ssize_t written = write(tmp_fd, v2_container_buf, v2_container_len);
    if (written != (ssize_t)v2_container_len || fsync(tmp_fd) != 0) {
        close(tmp_fd);
        unlink(vault_new_path);
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        free(v2_container_buf);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_IO;
    }
    close(tmp_fd);
    free(v2_container_buf);

    /* Ponto 4 de Falha */
    check_crash(4, config->crash_point);

    /* 16. Smoke Test: Reabrir e verificar criptograficamente vault.dat.new persistido */
    FILE *fp_check = fopen(vault_new_path, "rb");
    if (fp_check == NULL) {
        unlink(vault_new_path);
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }
    fseek(fp_check, 0, SEEK_END);
    long check_len = ftell(fp_check);
    rewind(fp_check);

    uint8_t *check_buf = (uint8_t *)malloc((size_t)check_len);
    if (check_buf == NULL || fread(check_buf, 1, (size_t)check_len, fp_check) != (size_t)check_len) {
        if (check_buf) free(check_buf);
        fclose(fp_check);
        unlink(vault_new_path);
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }
    fclose(fp_check);

    VaultV2Container check_vault;
    if (vault_v2_deserialize(check_buf, (size_t)check_len, &check_vault) != 0) {
        free(check_buf);
        unlink(vault_new_path);
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }
    free(check_buf);

    /* 16.1 Desencapsular DEK pelo Slot 0 */
    uint8_t aad0_check[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_check_len = 0;
    vault_v2_compute_slot_aad(&check_vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0_check, &aad0_check_len);

    uint8_t dek_slot0[KEY_WRAPPING_DEK_BYTES];
    if (key_wrapping_unwrap(check_vault.slots[0].wrapped_dek, kek0,
                            check_vault.slots[0].nonce, aad0_check, aad0_check_len,
                            dek_slot0) != 0) {
        sodium_memzero(dek_slot0, sizeof(dek_slot0));
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        vault_v2_free(&check_vault);
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }

    /* 16.2 Desencapsular a mesma DEK pelo Slot 1 */
    uint8_t aad1_check[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad1_check_len = 0;
    vault_v2_compute_slot_aad(&check_vault, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, aad1_check, &aad1_check_len);

    uint8_t dek_slot1[KEY_WRAPPING_DEK_BYTES];
    if (key_wrapping_unwrap(check_vault.slots[1].wrapped_dek, kek1,
                            check_vault.slots[1].nonce, aad1_check, aad1_check_len,
                            dek_slot1) != 0) {
        sodium_memzero(dek_slot0, sizeof(dek_slot0));
        sodium_memzero(dek_slot1, sizeof(dek_slot1));
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        vault_v2_free(&check_vault);
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }

    /* 16.3 Confirmar que ambas as DEKs coincidem em tempo constante com a DEK original */
    if (sodium_memcmp(dek_slot0, dek_slot1, KEY_WRAPPING_DEK_BYTES) != 0 ||
        sodium_memcmp(dek_slot0, dek, KEY_WRAPPING_DEK_BYTES) != 0) {
        sodium_memzero(dek_slot0, sizeof(dek_slot0));
        sodium_memzero(dek_slot1, sizeof(dek_slot1));
        sodium_memzero(kek0, sizeof(kek0));
        sodium_memzero(kek1, sizeof(kek1));
        vault_v2_free(&check_vault);
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }

    /* KEKs e cópia do Slot 1 sanitizadas imediatamente após validação */
    sodium_memzero(kek0, sizeof(kek0));
    sodium_memzero(kek1, sizeof(kek1));
    sodium_memzero(dek_slot1, sizeof(dek_slot1));

    /* 16.4 Autenticar e decifrar payload usando a DEK recuperada do arquivo persistido */
    uint8_t *decrypted_smoke = NULL;
    size_t decrypted_smoke_len = 0;
    if (vault_v2_decrypt_payload(&check_vault, dek_slot0, &decrypted_smoke, &decrypted_smoke_len) != 0) {
        sodium_memzero(dek_slot0, sizeof(dek_slot0));
        vault_v2_free(&check_vault);
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }
    sodium_memzero(dek_slot0, sizeof(dek_slot0));

    /* 16.5 Desserializar e comparar todos os registros com o V1 original */
    BancoDeDados banco_smoke;
    if (record_payload_v2_deserialize(decrypted_smoke, decrypted_smoke_len, &banco_smoke) != RECORD_PAYLOAD_OK) {
        sodium_memzero(decrypted_smoke, decrypted_smoke_len);
        free(decrypted_smoke);
        vault_v2_free(&check_vault);
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }
    sodium_memzero(decrypted_smoke, decrypted_smoke_len);
    free(decrypted_smoke);

    if (record_payload_v2_compare(&banco_v1, &banco_smoke) != RECORD_PAYLOAD_OK) {
        banco_liberar(&banco_smoke);
        vault_v2_free(&check_vault);
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_SMOKE_TEST_FAILED;
    }
    banco_liberar(&banco_smoke);
    vault_v2_free(&check_vault);

    /* Ponto 5 de Falha */
    check_crash(5, config->crash_point);

    /* 17. Criar e verificar backup criptografado do V1 */
    struct timeval tv;
    gettimeofday(&tv, NULL);
    char backup_dir_name[64];
    snprintf(backup_dir_name, sizeof(backup_dir_name), "backup_pre_v2_%ld_%ld", (long)tv.tv_sec, (long)tv.tv_usec);

    char backup_dir_path[1024];
    snprintf(backup_dir_path, sizeof(backup_dir_path), "%s/%s", config->base_dir, backup_dir_name);

    if (mkdir(backup_dir_path, 0700) != 0) {
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_BACKUP_FAILED;
    }
    chmod(backup_dir_path, 0700);

    char bkp_pwd[2048];
    char bkp_salt[2048];
    char bkp_senhas[2048];
    snprintf(bkp_pwd, sizeof(bkp_pwd), "%s/senha_mestra.txt", backup_dir_path);
    snprintf(bkp_salt, sizeof(bkp_salt), "%s/salt.bin", backup_dir_path);
    snprintf(bkp_senhas, sizeof(bkp_senhas), "%s/senhas.dat", backup_dir_path);

    if (copy_file_strict(v1_pwd_path, bkp_pwd) != 0 ||
        copy_file_strict(v1_salt_path, bkp_salt) != 0 ||
        copy_file_strict(v1_senhas_path, bkp_senhas) != 0) {
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_BACKUP_FAILED;
    }

    uint8_t h_orig_pwd[32], h_orig_salt[32], h_orig_senhas[32];
    uint8_t h_bkp_pwd[32], h_bkp_salt[32], h_bkp_senhas[32];

    compute_file_sha256(v1_pwd_path, h_orig_pwd);
    compute_file_sha256(v1_salt_path, h_orig_salt);
    compute_file_sha256(v1_senhas_path, h_orig_senhas);

    compute_file_sha256(bkp_pwd, h_bkp_pwd);
    compute_file_sha256(bkp_salt, h_bkp_salt);
    compute_file_sha256(bkp_senhas, h_bkp_senhas);

    if (memcmp(h_orig_pwd, h_bkp_pwd, 32) != 0 ||
        memcmp(h_orig_salt, h_bkp_salt, 32) != 0 ||
        memcmp(h_orig_senhas, h_bkp_senhas, 32) != 0) {
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_BACKUP_FAILED;
    }

    fsync_parent_dir_path(bkp_pwd);

    /* Ponto 6 de Falha */
    check_crash(6, config->crash_point);

    /* 18. Registrar Journal de Transação (PONTO DE NÃO-RETORNO) */
    char journal_path[1024];
    snprintf(journal_path, sizeof(journal_path), "%s/migration.journal", config->base_dir);

    MigrationJournal j;
    memset(&j, 0, sizeof(j));
    j.state = MIGRATION_STATE_COMMITTED;
    j.migration_id = (uint64_t)tv.tv_sec;
    j.timestamp_epoch = (uint64_t)tv.tv_sec;
    memcpy(j.v1_senha_mestra_sha256, h_orig_pwd, 32);
    memcpy(j.v1_salt_sha256, h_orig_salt, 32);
    memcpy(j.v1_senhas_sha256, h_orig_senhas, 32);
    compute_file_sha256(vault_new_path, j.v2_vault_sha256);
    snprintf(j.backup_dir_name, sizeof(j.backup_dir_name), "%s", backup_dir_name);

    if (migration_journal_write(journal_path, &j) != MIGRATION_JOURNAL_ERR_OK) {
        unlink(vault_new_path);
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_IO;
    }

    /* Ponto 7 de Falha (Pós-Commit, pré-rename) */
    check_crash(7, config->crash_point);

    /* 19. Publicar V2 atomicamente via rename() */
    if (rename(vault_new_path, vault_dat_path) != 0) {
        vault_v2_free(&vault_v2);
        sodium_memzero(dek, sizeof(dek));
        banco_liberar(&banco_v1);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return MIGRATION_ERR_IO;
    }
    fsync_parent_dir_path(vault_dat_path);

    /* Ponto 8 de Falha (Pós-Rename, pré-finalizado) */
    check_crash(8, config->crash_point);

    /* 20. Finalizar migração e limpar buffers sensíveis */
    j.state = MIGRATION_STATE_FINALIZED;
    migration_journal_write(journal_path, &j);

    vault_v2_free(&vault_v2);
    sodium_memzero(dek, sizeof(dek));
    banco_liberar(&banco_v1);

    flock(lock_fd, LOCK_UN);
    close(lock_fd);

    return MIGRATION_OK;
}
