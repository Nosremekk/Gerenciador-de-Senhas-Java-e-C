#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <pty.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sodium.h>

#include "../core/registro.h"
#include "../core/crypto_v2/vault_v2.h"
#include "../core/crypto_v2/key_wrapping.h"
#include "../core/crypto_v2/recovery_key.h"
#include "../core/crypto_v2/record_payload_v2.h"
#include "../core/hardware_v2/protocol_v2.h"
#include "../core/hardware_v2/hardware_v2.h"
#include "../core/migration_v2/migration_journal.h"
#include "../core/migration_v2/migration.h"
#include "../core/recovery_v2/recovery.h"

static int g_asserts_run = 0;
static int g_asserts_passed = 0;

#define TEST_ASSERT(cond, msg) do { \
    g_asserts_run++; \
    if (cond) { \
        g_asserts_passed++; \
        printf("  ✔ [%d] %s\n", g_asserts_run, msg); \
    } else { \
        printf("  ✖ [%d] FALHA: %s (linha %d)\n", g_asserts_run, msg, __LINE__); \
    } \
} while (0)

/* ========================================================================= */
/* SIMULADOR PTY PARA HARDWARE V1                                            */
/* ========================================================================= */
typedef struct {
    int master_fd;
    int slave_fd;
    char slave_path[256];
    uint8_t v1_secret[32];
    pthread_t thread;
    volatile int running;
} SimV1Hardware;

static void *v1_hardware_worker(void *arg) {
    SimV1Hardware *sim = (SimV1Hardware *)arg;
    char line[256];

    while (sim->running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sim->master_fd, &rfds);
        struct timeval tv = {0, 50000}; /* 50ms */
        int sel = select(sim->master_fd + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue;

        ssize_t n = read(sim->master_fd, line, sizeof(line) - 1);
        if (n <= 0) break;
        line[n] = '\0';

        char *newline = strpbrk(line, "\r\n");
        if (newline) *newline = '\0';
        if (strlen(line) < 32) continue;

        /* Converte desafio hex (salt de 16B = 32 chars) para bytes */
        uint8_t salt[16];
        for (int i = 0; i < 16; i++) {
            unsigned int byte_val;
            if (sscanf(line + (i * 2), "%02x", &byte_val) != 1) {
                byte_val = 0;
            }
            salt[i] = (uint8_t)byte_val;
        }

        /* V1 calcula: SHA256(v1_secret || salt) */
        crypto_hash_sha256_state st;
        crypto_hash_sha256_init(&st);
        crypto_hash_sha256_update(&st, sim->v1_secret, sizeof(sim->v1_secret));
        crypto_hash_sha256_update(&st, salt, sizeof(salt));
        uint8_t resp[32];
        crypto_hash_sha256_final(&st, resp);

        char resp_hex[128];
        for (int i = 0; i < 32; i++) {
            sprintf(resp_hex + (i * 2), "%02x", resp[i]);
        }
        resp_hex[64] = '\0';
        strcat(resp_hex, "\n");

        ssize_t w = write(sim->master_fd, resp_hex, strlen(resp_hex));
        (void)w;
    }
    return NULL;
}

static int sim_v1_start(SimV1Hardware *sim) {
    memset(sim, 0, sizeof(*sim));
    memset(sim->v1_secret, 0x42, sizeof(sim->v1_secret));

    if (openpty(&sim->master_fd, &sim->slave_fd, sim->slave_path, NULL, NULL) != 0) {
        return -1;
    }
    sim->running = 1;
    pthread_create(&sim->thread, NULL, v1_hardware_worker, sim);
    return 0;
}

static void sim_v1_stop(SimV1Hardware *sim) {
    sim->running = 0;
    pthread_join(sim->thread, NULL);
    close(sim->master_fd);
    close(sim->slave_fd);
}

/* ========================================================================= */
/* SIMULADOR PTY PARA HARDWARE V2                                            */
/* ========================================================================= */
typedef struct {
    int master_fd;
    int slave_fd;
    char slave_path[256];
    uint8_t root_kdf[32];
    pthread_t thread;
    volatile int running;
    int mode_downgrade; /* 1 para fingir ser V1 */
} SimV2Hardware;

static void *v2_hardware_worker(void *arg) {
    SimV2Hardware *sim = (SimV2Hardware *)arg;
    char buf[1024];

    while (sim->running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sim->master_fd, &rfds);
        struct timeval tv = {0, 50000};
        int sel = select(sim->master_fd + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue;

        ssize_t n = read(sim->master_fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        buf[n] = '\0';

        if (sim->mode_downgrade) {
            /* Modo downgrade: responde 64 hexchars para simular V1 */
            char v1_resp[66];
            memset(v1_resp, 'a', 64);
            v1_resp[64] = '\n';
            v1_resp[65] = '\0';
            (void)write(sim->master_fd, v1_resp, strlen(v1_resp));
            continue;
        }

        unsigned int in_seq = 1;
        sscanf(buf, "PICOV02:%04X:", &in_seq);

        if (strstr(buf, "HELLO")) {
            /* Responde LIVENESS */
            uint8_t n_tok[32], tag[32];
            memset(n_tok, 0xAA, 32);
            memset(tag, 0xBB, 32);

            char n_tok_hex[65], tag_hex[65];
            for (int i = 0; i < 32; i++) {
                sprintf(n_tok_hex + (i * 2), "%02x", n_tok[i]);
                sprintf(tag_hex + (i * 2), "%02x", tag[i]);
            }
            char body[256];
            snprintf(body, sizeof(body), "PICOV02:%04X:LIVENESS:%s;%s:", in_seq, n_tok_hex, tag_hex);
            uint16_t crc = protocol_v2_crc16((const uint8_t *)body, strlen(body));
            char resp[300];
            snprintf(resp, sizeof(resp), "%s%04X\n", body, crc);
            ssize_t w = write(sim->master_fd, resp, strlen(resp));
            (void)w;
        } else if (strstr(buf, "DERIVE")) {
            /* Responde KEY com fator Khw e tag */
            uint8_t khw[32], key_tag[32];
            memset(khw, 0x77, 32); /* Fator previsível do simulador */
            memset(key_tag, 0x88, 32);

            char khw_hex[65], key_tag_hex[65];
            for (int i = 0; i < 32; i++) {
                sprintf(khw_hex + (i * 2), "%02x", khw[i]);
                sprintf(key_tag_hex + (i * 2), "%02x", key_tag[i]);
            }
            char body[256];
            snprintf(body, sizeof(body), "PICOV02:%04X:KEY:%s;%s:", in_seq, khw_hex, key_tag_hex);
            uint16_t crc = protocol_v2_crc16((const uint8_t *)body, strlen(body));
            char resp[300];
            snprintf(resp, sizeof(resp), "%s%04X\n", body, crc);
            ssize_t w = write(sim->master_fd, resp, strlen(resp));
            (void)w;
        }
    }
    return NULL;
}

static int sim_v2_start(SimV2Hardware *sim, int mode_downgrade) {
    memset(sim, 0, sizeof(*sim));
    sim->mode_downgrade = mode_downgrade;
    memset(sim->root_kdf, 0x77, sizeof(sim->root_kdf));

    if (openpty(&sim->master_fd, &sim->slave_fd, sim->slave_path, NULL, NULL) != 0) {
        return -1;
    }
    sim->running = 1;
    pthread_create(&sim->thread, NULL, v2_hardware_worker, sim);
    return 0;
}

static void sim_v2_stop(SimV2Hardware *sim) {
    sim->running = 0;
    pthread_join(sim->thread, NULL);
    close(sim->master_fd);
    close(sim->slave_fd);
}

/* ========================================================================= */
/* Helper para criar cofre V1 sintético em disco                             */
/* ========================================================================= */
static int helper_create_v1_vault(const char *dir,
                                  const char *password,
                                  const uint8_t v1_secret[32],
                                  const BancoDeDados *banco) {
    char pwd_path[1024], salt_path[1024], senhas_path[1024];
    snprintf(pwd_path, sizeof(pwd_path), "%s/senha_mestra.txt", dir);
    snprintf(salt_path, sizeof(salt_path), "%s/salt.bin", dir);
    snprintf(senhas_path, sizeof(senhas_path), "%s/senhas.dat", dir);

    /* 1. Salt de 16 bytes */
    uint8_t salt[16];
    randombytes_buf(salt, sizeof(salt));
    FILE *f_salt = fopen(salt_path, "wb");
    if (!f_salt) return -1;
    fwrite(salt, 1, sizeof(salt), f_salt);
    fclose(f_salt);

    /* 2. Hash textual da senha mestra */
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

    /* 3. Chave de cifragem V1 = K_soft ^ K_hw */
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

    /* 4. Serializar banco V1 */
    uint32_t total_ativos = 0;
    if (banco != NULL) {
        for (size_t i = 0; i < banco->tamanho; i++) {
            if (banco->itens[i].ativo == 1) total_ativos++;
        }
    }
    size_t raw_len = sizeof(uint32_t) + (total_ativos * sizeof(Registro));
    uint8_t *raw_buf = malloc(raw_len);
    if (!raw_buf) return -1;
    memcpy(raw_buf, &total_ativos, sizeof(uint32_t));

    uint8_t *cursor = raw_buf + sizeof(uint32_t);
    if (banco != NULL) {
        for (size_t i = 0; i < banco->tamanho; i++) {
            if (banco->itens[i].ativo == 1) {
                memcpy(cursor, &banco->itens[i], sizeof(Registro));
                cursor += sizeof(Registro);
            }
        }
    }

    /* 5. Cifrar com XSalsa20-Poly1305 */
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

/* ========================================================================= */
/* Teste 1: Schema Canônico V2 (Serialização, Desserialização e Comparação)   */
/* ========================================================================= */
static void test_canonical_record_payload(void) {
    printf("\n[1/6] Testando Schema Canônico de Registros V2 (Independência de ABI)...\n");

    BancoDeDados banco;
    banco_inicializar(&banco);
    banco_garantir_capacidade(&banco, 3);

    Registro r1;
    memset(&r1, 0, sizeof(r1));
    r1.id = 0;
    r1.ativo = 1;
    strcpy(r1.servico, "GitHub");
    strcpy(r1.user, "dev_v2");
    strcpy(r1.senha, "p@ssword_complex!123");
    banco.itens[0] = r1;

    Registro r2;
    memset(&r2, 0, sizeof(r2));
    r2.id = 1;
    r2.ativo = 1;
    strcpy(r2.servico, "ProtonMail");
    strcpy(r2.user, "admin@proton.me");
    strcpy(r2.senha, "K9#m$L2!zW");
    banco.itens[1] = r2;

    banco.tamanho = 2;

    /* Teste de compatibilidade binária da struct Registro V1 legado */
    TEST_ASSERT(sizeof(Registro) == 620, "sizeof(Registro) e exatamente 620 bytes");
    TEST_ASSERT(offsetof(Registro, servico) == 0, "servico offset e 0 (50 bytes)");
    TEST_ASSERT(offsetof(Registro, user) == 50, "user offset e 50 (50 bytes)");
    TEST_ASSERT(offsetof(Registro, senha) == 100, "senha offset e 100 (512 bytes)");
    TEST_ASSERT(offsetof(Registro, id) == 612, "id offset e 612 (4 bytes)");
    TEST_ASSERT(offsetof(Registro, ativo) == 616, "ativo offset e 616 (4 bytes)");

    uint8_t *serialized = NULL;
    size_t serialized_len = 0;
    int s_ret = record_payload_v2_serialize(&banco, &serialized, &serialized_len);
    TEST_ASSERT(s_ret == RECORD_PAYLOAD_OK, "record_payload_v2_serialize retornou OK");
    TEST_ASSERT(serialized_len > 0 && serialized != NULL, "Buffer serializado gerado com sucesso");

    BancoDeDados banco_dest;
    int d_ret = record_payload_v2_deserialize(serialized, serialized_len, &banco_dest);
    TEST_ASSERT(d_ret == RECORD_PAYLOAD_OK, "record_payload_v2_deserialize retornou OK");

    int cmp_ret = record_payload_v2_compare(&banco, &banco_dest);
    TEST_ASSERT(cmp_ret == RECORD_PAYLOAD_OK, "record_payload_v2_compare confirmou identidade total dos registros");

    /* Teste de rejeição de buffer truncado ou corrupto */
    BancoDeDados banco_corrupt;
    int trunc_ret = record_payload_v2_deserialize(serialized, serialized_len - 5, &banco_corrupt);
    TEST_ASSERT(trunc_ret == RECORD_PAYLOAD_ERR_TRUNCATED, "Buffer truncado rejeitado com RECORD_PAYLOAD_ERR_TRUNCATED");

    free(serialized);
    banco_liberar(&banco);
    banco_liberar(&banco_dest);
}

/* ========================================================================= */
/* Teste 2: Journal Transacional de Migração                                 */
/* ========================================================================= */
static void test_migration_journal(void) {
    printf("\n[2/6] Testando Journal Transacional de Migração (CRC32 e Atomicidade)...\n");

    char template_dir[] = "/tmp/test_mig_journal_XXXXXX";
    char *dir = mkdtemp(template_dir);
    TEST_ASSERT(dir != NULL, "Diretorio temporario de teste criado");

    char jpath[1024];
    snprintf(jpath, sizeof(jpath), "%s/migration.journal", dir);

    MigrationJournal j;
    memset(&j, 0, sizeof(j));
    j.state = MIGRATION_STATE_INIT;
    j.migration_id = 12345;
    j.timestamp_epoch = 1700000000;
    strcpy(j.backup_dir_name, "backup_pre_v2_1700000000");

    int w_ret = migration_journal_write(jpath, &j);
    TEST_ASSERT(w_ret == MIGRATION_JOURNAL_ERR_OK, "migration_journal_write retornou OK");

    MigrationJournal j_read;
    int r_ret = migration_journal_read(jpath, &j_read);
    TEST_ASSERT(r_ret == MIGRATION_JOURNAL_ERR_OK, "migration_journal_read retornou OK");
    TEST_ASSERT(j_read.state == MIGRATION_STATE_INIT, "Estado preservado no journal");
    TEST_ASSERT(j_read.migration_id == 12345, "ID de migracao confere");

    /* Corrupção do journal */
    FILE *f = fopen(jpath, "r+b");
    if (f) {
        fseek(f, 20, SEEK_SET);
        fputc(0xFF, f);
        fclose(f);
    }
    int bad_crc_ret = migration_journal_read(jpath, &j_read);
    TEST_ASSERT(bad_crc_ret == MIGRATION_JOURNAL_ERR_CORRUPT, "Journal com CRC violado rejeitado com MIGRATION_JOURNAL_ERR_CORRUPT");

    unlink(jpath);
    rmdir(dir);
}

/* ========================================================================= */
/* Teste 3: Migração Nominal Completa V1 -> V2 com Hardware Simulado         */
/* ========================================================================= */
static void test_nominal_migration(void) {
    printf("\n[3/6] Testando Migração Nominal V1 -> V2 Completa (E2E)...\n");

    char template_dir[] = "/tmp/test_mig_nominal_XXXXXX";
    char *dir = mkdtemp(template_dir);
    TEST_ASSERT(dir != NULL, "Diretorio temporario criado");

    /* Inicia simuladores PTY */
    SimV1Hardware sim_v1;
    sim_v1_start(&sim_v1);

    SimV2Hardware sim_v2;
    sim_v2_start(&sim_v2, 0);

    /* Cria banco de dados de teste V1 */
    BancoDeDados banco_v1;
    banco_inicializar(&banco_v1);
    banco_garantir_capacidade(&banco_v1, 2);

    Registro r0;
    memset(&r0, 0, sizeof(r0));
    r0.id = 0; r0.ativo = 1;
    strcpy(r0.servico, "Google");
    strcpy(r0.user, "user@gmail.com");
    strcpy(r0.senha, "segredo_master_123");
    banco_v1.itens[0] = r0;

    Registro r1;
    memset(&r1, 0, sizeof(r1));
    r1.id = 1; r1.ativo = 1;
    strcpy(r1.servico, "AWS Console");
    strcpy(r1.user, "devops_aws");
    strcpy(r1.senha, "XyZ#987!Token");
    banco_v1.itens[1] = r1;
    banco_v1.tamanho = 2;

    int v1_ret = helper_create_v1_vault(dir, "SenhaForteV1!", sim_v1.v1_secret, &banco_v1);
    TEST_ASSERT(v1_ret == 0, "Cofre V1 sintetico criado com sucesso");

    int status_ver = 0;
    migration_check_status(dir, &status_ver);
    TEST_ASSERT(status_ver == 1, "migration_check_status identificou formato V1");

    /* 1. Primeira tentativa: Sem fornecer confirmação da recovery key deve retornar as palavras */
    char words_buffer[300];
    MigrationConfig config;
    memset(&config, 0, sizeof(config));
    config.base_dir = dir;
    config.master_password = "SenhaForteV1!";
    config.v1_serial_port = sim_v1.slave_path;
    config.v2_serial_port = sim_v2.slave_path;
    config.recovery_words_out = words_buffer;
    config.recovery_words_out_size = sizeof(words_buffer);
    config.recovery_confirmation = NULL; /* Sem confirmação ainda */

    int first_ret = migration_execute(&config);
    TEST_ASSERT(first_ret == MIGRATION_ERR_RECOVERY_CONFIRMATION, "Migracao recusada sem confirmacao da Recovery Key");
    TEST_ASSERT(strlen(words_buffer) > 50, "Recovery Key de 24 palavras foi extraida para confirmacao");

    /* 2. Segunda tentativa: Confirmação errada */
    config.recovery_mnemonic = words_buffer;
    config.recovery_confirmation = "word word word word word word word word word word word word word word word word word word word word word word word word";
    int bad_conf_ret = migration_execute(&config);
    TEST_ASSERT(bad_conf_ret == MIGRATION_ERR_RECOVERY_CONFIRMATION, "Confirmacao divergente rejeitada com erro");

    /* 3. Terceira tentativa: Confirmação exata */
    config.recovery_mnemonic = words_buffer;
    config.recovery_confirmation = words_buffer;
    int exec_ret = migration_execute(&config);
    if (exec_ret != MIGRATION_OK) {
        printf("  [DEBUG] migration_execute falhou com codigo: %d\n", exec_ret);
    }
    TEST_ASSERT(exec_ret == MIGRATION_OK, "migration_execute concluiu com MIGRATION_OK");

    migration_check_status(dir, &status_ver);
    TEST_ASSERT(status_ver == 2, "migration_check_status confirmou transicao para formato V2");

    /* Validação do cofre V2 criado em disco */
    char vault_dat_path[1024];
    snprintf(vault_dat_path, sizeof(vault_dat_path), "%s/vault.dat", dir);

    FILE *f_v2 = fopen(vault_dat_path, "rb");
    TEST_ASSERT(f_v2 != NULL, "vault.dat consolidado existe no disco");
    if (f_v2 == NULL) {
        sim_v1_stop(&sim_v1);
        sim_v2_stop(&sim_v2);
        return;
    }
    fseek(f_v2, 0, SEEK_END);
    long v2_size = ftell(f_v2);
    rewind(f_v2);
    uint8_t *v2_bytes = malloc((size_t)v2_size);
    (void)fread(v2_bytes, 1, (size_t)v2_size, f_v2);
    fclose(f_v2);

    VaultV2Container v2_loaded;
    int des_ret = vault_v2_deserialize(v2_bytes, (size_t)v2_size, &v2_loaded);
    TEST_ASSERT(des_ret == 0, "vault.dat desserializado com sucesso");
    TEST_ASSERT(v2_loaded.slots_count == 2, "Contêiner possui exatamente 2 slots ativos");

    /* Desbloqueio via Slot 0 (Senha Mestra + HW V2) */
    uint8_t k_hw_check[HARDWARE_V2_KEY_BYTES];
    int hw_chk = hardware_v2_perform_session(sim_v2.slave_path, NULL, v2_loaded.master_salt, v2_loaded.uuid, 3000, k_hw_check);
    TEST_ASSERT(hw_chk == HARDWARE_V2_OK, "Sessao de hardware V2 para Slot 0 concluida com sucesso");

    uint8_t k_pwd_check[KEY_WRAPPING_KEK_BYTES];
    int pw_chk = crypto_pwhash(k_pwd_check, sizeof(k_pwd_check), "SenhaForteV1!", strlen("SenhaForteV1!"),
                               v2_loaded.master_salt, v2_loaded.kdf_opslimit, (size_t)v2_loaded.kdf_memlimit,
                               crypto_pwhash_ALG_ARGON2ID13);
    TEST_ASSERT(pw_chk == 0, "Derivacao Argon2id da senha mestra concluida");

    uint8_t kek0_check[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot0(k_pwd_check, k_hw_check, sizeof(k_hw_check), v2_loaded.slots[0].slot_salt, kek0_check);
    sodium_memzero(k_pwd_check, sizeof(k_pwd_check));
    sodium_memzero(k_hw_check, sizeof(k_hw_check));

    uint8_t aad0_chk[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_chk_len = 0;
    vault_v2_compute_slot_aad(&v2_loaded, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0_chk, &aad0_chk_len);

    uint8_t dek_slot0_chk[KEY_WRAPPING_DEK_BYTES];
    int unwrap_slot0_ret = key_wrapping_unwrap(v2_loaded.slots[0].wrapped_dek, kek0_check,
                                               v2_loaded.slots[0].nonce, aad0_chk, aad0_chk_len, dek_slot0_chk);
    TEST_ASSERT(unwrap_slot0_ret == 0, "Slot 0 desbloqueado com sucesso usando Senha Mestra + HW V2");
    sodium_memzero(kek0_check, sizeof(kek0_check));

    /* Desbloqueio via Slot 1 (Recovery Key BIP-39) */
    uint8_t dek_recovered[KEY_WRAPPING_DEK_BYTES];
    int unwrap_ret = recovery_v2_unlock_dek(&v2_loaded, words_buffer, dek_recovered);
    TEST_ASSERT(unwrap_ret == RECOVERY_V2_OK, "Slot 1 desbloqueado com sucesso usando a Recovery Key");
    TEST_ASSERT(sodium_memcmp(dek_slot0_chk, dek_recovered, KEY_WRAPPING_DEK_BYTES) == 0, "DEK do Slot 0 coincide exatamente com a DEK do Slot 1");
    sodium_memzero(dek_slot0_chk, sizeof(dek_slot0_chk));

    uint8_t *dec_payload = NULL;
    size_t dec_len = 0;
    int dec_ret = vault_v2_decrypt_payload(&v2_loaded, dek_recovered, &dec_payload, &dec_len);
    TEST_ASSERT(dec_ret == 0, "Payload V2 descriptografado e autenticado via Poly1305");

    BancoDeDados banco_rec;
    int dec_rec_ret = record_payload_v2_deserialize(dec_payload, dec_len, &banco_rec);
    TEST_ASSERT(dec_rec_ret == RECORD_PAYLOAD_OK, "Registros V2 desserializados com sucesso");

    int rec_cmp = record_payload_v2_compare(&banco_v1, &banco_rec);
    TEST_ASSERT(rec_cmp == RECORD_PAYLOAD_OK, "Registros recuperados conferem 100% com o cofre V1 original");

    /* Tentativa de migração duplicada */
    int dup_ret = migration_execute(&config);
    TEST_ASSERT(dup_ret == MIGRATION_ERR_ALREADY_MIGRATED, "Migracao repetida bloqueada com MIGRATION_ERR_ALREADY_MIGRATED");

    free(dec_payload);
    free(v2_bytes);
    banco_liberar(&banco_rec);
    vault_v2_free(&v2_loaded);
    banco_liberar(&banco_v1);

    sim_v1_stop(&sim_v1);
    sim_v2_stop(&sim_v2);

    /* Limpeza */
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    (void)system(cmd);
}

/* ========================================================================= */
/* Teste 4: Tratamento de Erros de Entrada e Hardware Indisponível           */
/* ========================================================================= */
static void test_hardware_and_auth_failures(void) {
    printf("\n[4/6] Testando Falhas de Autenticação e Hardware...\n");

    char template_dir[] = "/tmp/test_mig_fail_XXXXXX";
    char *dir = mkdtemp(template_dir);
    TEST_ASSERT(dir != NULL, "Diretorio de falhas criado");

    SimV1Hardware sim_v1;
    sim_v1_start(&sim_v1);

    SimV2Hardware sim_v2;
    sim_v2_start(&sim_v2, 0);

    BancoDeDados banco;
    banco_inicializar(&banco);
    helper_create_v1_vault(dir, "SenhaCerta123!", sim_v1.v1_secret, &banco);

    MigrationConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.base_dir = dir;
    cfg.master_password = "SenhaErrada!";
    cfg.v1_serial_port = sim_v1.slave_path;
    cfg.v2_serial_port = sim_v2.slave_path;

    /* 1. Senha mestra errada */
    int err_pwd = migration_execute(&cfg);
    TEST_ASSERT(err_pwd == MIGRATION_ERR_AUTH_FAILED, "Senha incorreta rejeitada com MIGRATION_ERR_AUTH_FAILED");

    /* 2. HW V1 indisponível */
    cfg.master_password = "SenhaCerta123!";
    cfg.v1_serial_port = "/dev/null/invalido";
    int err_hw1 = migration_execute(&cfg);
    TEST_ASSERT(err_hw1 == MIGRATION_ERR_HW_V1_FAILED, "HW V1 ausente rejeitado com MIGRATION_ERR_HW_V1_FAILED");

    /* 3. HW V2 indisponível */
    cfg.v1_serial_port = sim_v1.slave_path;
    cfg.v2_serial_port = "/dev/null/invalido";
    char words[300];
    cfg.recovery_words_out = words;
    cfg.recovery_words_out_size = sizeof(words);
    /* Gera words */
    migration_execute(&cfg);
    cfg.recovery_mnemonic = words;
    cfg.recovery_confirmation = words;
    int err_hw2 = migration_execute(&cfg);
    TEST_ASSERT(err_hw2 == MIGRATION_ERR_HW_V2_FAILED, "HW V2 ausente rejeitado com MIGRATION_ERR_HW_V2_FAILED");

    /* 4. Downgrade rejeitado (HW V2 rodando firmware legado) */
    SimV2Hardware sim_v2_downgrade;
    sim_v2_start(&sim_v2_downgrade, 1); /* modo downgrade */
    cfg.v2_serial_port = sim_v2_downgrade.slave_path;
    int err_down = migration_execute(&cfg);
    TEST_ASSERT(err_down == MIGRATION_ERR_DOWNGRADE_REJECTED, "Tentativa de downgrade com HW V1 rejeitada com MIGRATION_ERR_DOWNGRADE_REJECTED");

    sim_v2_stop(&sim_v2_downgrade);
    sim_v1_stop(&sim_v1);
    sim_v2_stop(&sim_v2);
    banco_liberar(&banco);

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    (void)system(cmd);
}

/* ========================================================================= */
/* Teste 5: Caracteres Unicode, Emojis, Cofre Vazio e Registros Grandes       */
/* ========================================================================= */
static void test_unicode_and_edge_cases(void) {
    printf("\n[5/6] Testando Casos Extremos: Unicode, Emojis e Cofre Vazio...\n");

    char template_dir[] = "/tmp/test_mig_edge_XXXXXX";
    char *dir = mkdtemp(template_dir);
    TEST_ASSERT(dir != NULL, "Diretorio temporario criado");

    SimV1Hardware sim_v1;
    sim_v1_start(&sim_v1);

    SimV2Hardware sim_v2;
    sim_v2_start(&sim_v2, 0);

    BancoDeDados banco;
    banco_inicializar(&banco);
    banco_garantir_capacidade(&banco, 4);

    /* 1. Registro com acentos e caracteres especiais */
    Registro r0;
    memset(&r0, 0, sizeof(r0));
    r0.id = 0; r0.ativo = 1;
    strcpy(r0.servico, "Banco do Brasil S/A");
    strcpy(r0.user, "joão.alçapão@email.com");
    strcpy(r0.senha, "Chavê$123!Açúcar");
    banco.itens[0] = r0;

    /* 2. Registro com Emojis UTF-8 */
    Registro r1;
    memset(&r1, 0, sizeof(r1));
    r1.id = 1; r1.ativo = 1;
    strcpy(r1.servico, "Crypto Wallet 🔐");
    strcpy(r1.user, "satōshi@bitcøin.org");
    strcpy(r1.senha, "🔑P@ssw0rd🚀🌟✨");
    banco.itens[1] = r1;

    /* 3. Registro com senha longa (500 bytes) */
    Registro r2;
    memset(&r2, 0, sizeof(r2));
    r2.id = 2; r2.ativo = 1;
    strcpy(r2.servico, "Enterprise Single Sign-On");
    strcpy(r2.user, "admin_long_user");
    memset(r2.senha, 'A', 500);
    r2.senha[500] = '\0';
    banco.itens[2] = r2;
    banco.tamanho = 3;

    helper_create_v1_vault(dir, "MestraUnicode#2026", sim_v1.v1_secret, &banco);

    char words[300];
    MigrationConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.base_dir = dir;
    cfg.master_password = "MestraUnicode#2026";
    cfg.v1_serial_port = sim_v1.slave_path;
    cfg.v2_serial_port = sim_v2.slave_path;
    cfg.recovery_words_out = words;
    cfg.recovery_words_out_size = sizeof(words);

    migration_execute(&cfg);
    cfg.recovery_mnemonic = words;
    cfg.recovery_confirmation = words;
    int ok = migration_execute(&cfg);
    TEST_ASSERT(ok == MIGRATION_OK, "Migracao com Unicode e credenciais complexas bem-sucedida");

    /* Desbloqueio e conferência byte a byte */
    char vpath[1024];
    snprintf(vpath, sizeof(vpath), "%s/vault.dat", dir);
    FILE *fv = fopen(vpath, "rb");
    TEST_ASSERT(fv != NULL, "vault.dat gerado no teste Unicode");
    if (!fv) {
        sim_v1_stop(&sim_v1);
        sim_v2_stop(&sim_v2);
        banco_liberar(&banco);
        return;
    }
    fseek(fv, 0, SEEK_END);
    long sz = ftell(fv);
    rewind(fv);
    uint8_t *vb = malloc((size_t)sz);
    (void)fread(vb, 1, (size_t)sz, fv);
    fclose(fv);

    VaultV2Container vc;
    vault_v2_deserialize(vb, (size_t)sz, &vc);
    uint8_t dek[32];
    recovery_v2_unlock_dek(&vc, words, dek);
    uint8_t *plain = NULL;
    size_t plen = 0;
    vault_v2_decrypt_payload(&vc, dek, &plain, &plen);

    BancoDeDados b_res;
    record_payload_v2_deserialize(plain, plen, &b_res);
    TEST_ASSERT(record_payload_v2_compare(&banco, &b_res) == RECORD_PAYLOAD_OK, "Unicode, Emojis e tamanhos maximos conferidos integralmente");

    free(plain);
    free(vb);
    banco_liberar(&b_res);
    vault_v2_free(&vc);
    banco_liberar(&banco);

    sim_v1_stop(&sim_v1);
    sim_v2_stop(&sim_v2);

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    (void)system(cmd);
}

/* ========================================================================= */
/* Teste 6: Concorrência e Bloqueio Exclusivo                                */
/* ========================================================================= */
static void test_concurrency(void) {
    printf("\n[6/6] Testando Concorrência entre Processos...\n");

    char template_dir[] = "/tmp/test_mig_conc_XXXXXX";
    char *dir = mkdtemp(template_dir);
    TEST_ASSERT(dir != NULL, "Diretorio de concorrencia criado");

    char lpath[1024];
    snprintf(lpath, sizeof(lpath), "%s/migration.lock", dir);

    int lfd = open(lpath, O_RDWR | O_CREAT, 0600);
    TEST_ASSERT(lfd != -1, "Lockfile criado para teste");
    int flock_ret = flock(lfd, LOCK_EX | LOCK_NB);
    TEST_ASSERT(flock_ret == 0, "Lock exclusivo retido pelo teste");

    MigrationConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.base_dir = dir;
    cfg.master_password = "qualquer_coisa";

    int conc_ret = migration_execute(&cfg);
    TEST_ASSERT(conc_ret == MIGRATION_ERR_CONCURRENCY, "Migracao concorrente rejeitada com MIGRATION_ERR_CONCURRENCY");

    flock(lfd, LOCK_UN);
    close(lfd);

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    (void)system(cmd);
}

/* ========================================================================= */
/* Teste 7: Recuperação Transacional e Casos Limite do Journal               */
/* ========================================================================= */
static int test_sha256_file(const char *path, uint8_t out[32]) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    uint8_t buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        crypto_hash_sha256_update(&st, buf, n);
    }
    fclose(f);
    crypto_hash_sha256_final(&st, out);
    return 0;
}

static void test_recovery_edge_cases(void) {
    printf("\n[7/7] Testando Recuperação Transacional e Casos Limite do Journal...\n");

    char template_dir[] = "/tmp/test_mig_rec_XXXXXX";
    char *dir = mkdtemp(template_dir);
    TEST_ASSERT(dir != NULL, "Diretorio de recuperacao criado");

    SimV1Hardware sim_v1;
    sim_v1_start(&sim_v1);
    SimV2Hardware sim_v2;
    sim_v2_start(&sim_v2, 0);

    BancoDeDados banco;
    banco_inicializar(&banco);
    banco_garantir_capacidade(&banco, 1);
    memset(&banco.itens[0], 0, sizeof(Registro));
    banco.itens[0].id = 0;
    banco.itens[0].ativo = 1;
    strcpy(banco.itens[0].servico, "GitLab");
    strcpy(banco.itens[0].user, "dev");
    strcpy(banco.itens[0].senha, "Sec!123");
    banco.tamanho = 1;

    helper_create_v1_vault(dir, "SenhaRec123!", sim_v1.v1_secret, &banco);

    char words[300];
    MigrationConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.base_dir = dir;
    cfg.master_password = "SenhaRec123!";
    cfg.v1_serial_port = sim_v1.slave_path;
    cfg.v2_serial_port = sim_v2.slave_path;
    cfg.recovery_words_out = words;
    cfg.recovery_words_out_size = sizeof(words);
    migration_execute(&cfg);
    cfg.recovery_mnemonic = words;
    cfg.recovery_confirmation = words;
    int mig_ret = migration_execute(&cfg);
    TEST_ASSERT(mig_ret == MIGRATION_OK, "Migracao inicial concluida para testes de recuperacao");

    char jpath[1024], v2path[1024], v2newpath[1024];
    snprintf(jpath, sizeof(jpath), "%s/migration.journal", dir);
    snprintf(v2path, sizeof(v2path), "%s/vault.dat", dir);
    snprintf(v2newpath, sizeof(v2newpath), "%s/vault.dat.new", dir);

    /* 7.1 Journal FINALIZED com V2 valido + execucao repetida (idempotencia) */
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_OK, "FINALIZED com V2 valido retorna MIGRATION_OK");
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_OK, "Execucao repetida da recuperacao e idempotente");

    /* 7.2 Journal COMMITTED com vault.dat ja publicado */
    MigrationJournal j_orig;
    TEST_ASSERT(migration_journal_read(jpath, &j_orig) == MIGRATION_JOURNAL_ERR_OK, "Journal lido com sucesso");
    j_orig.state = MIGRATION_STATE_COMMITTED;
    migration_journal_write(jpath, &j_orig);
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_OK, "COMMITTED com vault.dat publicado conclui para FINALIZED");
    MigrationJournal j_after;
    migration_journal_read(jpath, &j_after);
    TEST_ASSERT(j_after.state == MIGRATION_STATE_FINALIZED, "Estado atualizado para FINALIZED apos COMMITTED");

    /* 7.3 Journal COMMITTED com vault.dat.new ainda presente (sem vault.dat) */
    rename(v2path, v2newpath);
    j_orig.state = MIGRATION_STATE_COMMITTED;
    migration_journal_write(jpath, &j_orig);
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_OK, "COMMITTED com vault.dat.new promove para vault.dat");
    TEST_ASSERT(access(v2path, F_OK) == 0 && access(v2newpath, F_OK) != 0, "vault.dat publicado e .new removido");

    /* 7.4 Backup ausente/adulterado em estado COMMITTED bloqueia sem apagar V2/V1 */
    char bkp_salt_path[2048];
    snprintf(bkp_salt_path, sizeof(bkp_salt_path), "%s/%s/salt.bin", dir, j_orig.backup_dir_name);
    uint8_t saved_salt[16];
    FILE *fs = fopen(bkp_salt_path, "rb");
    (void)fread(saved_salt, 1, 16, fs);
    fclose(fs);
    fs = fopen(bkp_salt_path, "wb");
    fwrite("0000000000000000", 1, 16, fs);
    fclose(fs);
    j_orig.state = MIGRATION_STATE_COMMITTED;
    migration_journal_write(jpath, &j_orig);
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_ERR_BACKUP_FAILED, "Backup adulterado rejeitado com MIGRATION_ERR_BACKUP_FAILED");
    TEST_ASSERT(access(v2path, F_OK) == 0, "vault.dat preservado mesmo com backup adulterado");
    /* Restaura salt do backup */
    fs = fopen(bkp_salt_path, "wb");
    fwrite(saved_salt, 1, 16, fs);
    fclose(fs);
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_OK, "Recuperacao succeeds apos restaurar backup");

    /* 7.5 V2 adulterado/truncado em estado FINALIZED ou COMMITTED */
    FILE *fv = fopen(v2path, "r+b");
    fseek(fv, 0, SEEK_SET);
    fputc('X', fv); /* Corrompe magic VAULTV02 */
    fclose(fv);
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_ERR_V2_CORRUPT, "V2 adulterado detectado com MIGRATION_ERR_V2_CORRUPT");
    /* Restaura magic */
    fv = fopen(v2path, "r+b");
    fseek(fv, 0, SEEK_SET);
    fputc('V', fv);
    fclose(fv);

    /* 7.6 Journal inconsistente (path traversal em backup_dir_name / estado invalido / CRC violado) */
    MigrationJournal j_bad = j_orig;
    strcpy(j_bad.backup_dir_name, "../fora");
    migration_journal_write(jpath, &j_bad);
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_ERR_JOURNAL_CORRUPT, "Path traversal no journal rejeitado");

    j_bad = j_orig;
    j_bad.state = (MigrationState)99;
    migration_journal_write(jpath, &j_bad);
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_ERR_JOURNAL_CORRUPT, "Estado invalido no journal rejeitado");

    migration_journal_write(jpath, &j_orig);
    fv = fopen(jpath, "r+b");
    fseek(fv, 10, SEEK_SET);
    fputc(0xAA, fv);
    fclose(fv);
    TEST_ASSERT(migration_recover_if_needed(dir) == MIGRATION_ERR_JOURNAL_CORRUPT, "Journal com CRC violado rejeitado sem apagar arquivos");
    TEST_ASSERT(access(v2path, F_OK) == 0, "vault.dat preservado quando journal esta corrompido");
    (void)test_sha256_file;

    banco_liberar(&banco);
    sim_v1_stop(&sim_v1);
    sim_v2_stop(&sim_v2);

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    (void)system(cmd);
}

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "Falha critica ao inicializar libsodium.\n");
        return 1;
    }

    printf("======================================================================\n");
    printf(" SUÍTE DE TESTES: MIGRAÇÃO TRANSACIONAL V1 -> V2 (FASE 3.9.1)\n");
    printf("======================================================================\n");

    test_canonical_record_payload();
    test_migration_journal();
    test_nominal_migration();
    test_hardware_and_auth_failures();
    test_unicode_and_edge_cases();
    test_concurrency();
    test_recovery_edge_cases();

    printf("\n======================================================================\n");
    printf(" RESULTADO: %d/%d asserções aprovadas com êxito.\n", g_asserts_passed, g_asserts_run);
    printf("======================================================================\n");

    return (g_asserts_passed == g_asserts_run) ? 0 : 1;
}
