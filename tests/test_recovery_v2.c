#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sodium.h>
#include "../core/crypto_v2/vault_v2.h"
#include "../core/crypto_v2/key_wrapping.h"
#include "../core/crypto_v2/recovery_key.h"
#include "../core/recovery_v2/recovery.h"
#include "../core/recovery_v2/recovery_session.h"
#include "../core/recovery_v2/reprovision.h"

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

/* Helper: cria um cofre V2 fictício com Slot 0 (senha + hw) e Slot 1 (recovery key) */
static int helper_create_test_vault(VaultV2Container *vault,
                                    uint8_t out_dek[KEY_WRAPPING_DEK_BYTES],
                                    char out_mnemonic[BIP39_MAX_MNEMONIC_LEN],
                                    const char *password,
                                    const uint8_t hw_factor[32],
                                    const char *sample_payload) {
    if (vault_v2_init(vault) != 0) return -1;

    /* 1. Gera DEK */
    key_wrapping_generate_dek(out_dek);

    /* 2. Slot 0: Senha + Hardware */
    uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES];
    if (crypto_pwhash(k_pwd, sizeof(k_pwd),
                      password, strlen(password),
                      vault->master_salt,
                      vault->kdf_opslimit, (size_t)vault->kdf_memlimit,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        return -1;
    }

    uint8_t slot0_salt[KEY_WRAPPING_SALT_BYTES];
    randombytes_buf(slot0_salt, sizeof(slot0_salt));

    uint8_t kek0[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot0(k_pwd, hw_factor, 32, slot0_salt, kek0);
    sodium_memzero(k_pwd, sizeof(k_pwd));

    uint8_t aad0[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_len = 0;
    vault_v2_compute_slot_aad(vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0, &aad0_len);

    uint8_t nonce0[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped0[KEY_WRAPPING_WRAPPED_BYTES];
    key_wrapping_wrap(out_dek, kek0, aad0, aad0_len, nonce0, wrapped0);
    sodium_memzero(kek0, sizeof(kek0));

    vault_v2_set_slot(vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, slot0_salt, nonce0, wrapped0);

    /* 3. Slot 1: Recovery Key BIP-39 (256 bits entropia) */
    uint8_t entropy[BIP39_ENTROPY_BYTES];
    bip39_generate_entropy(entropy);
    bip39_entropy_to_mnemonic(entropy, out_mnemonic, BIP39_MAX_MNEMONIC_LEN);

    uint8_t slot1_salt[KEY_WRAPPING_SALT_BYTES];
    randombytes_buf(slot1_salt, sizeof(slot1_salt));

    uint8_t kek1[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot1(entropy, slot1_salt, kek1);
    sodium_memzero(entropy, sizeof(entropy));

    uint8_t aad1[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad1_len = 0;
    vault_v2_compute_slot_aad(vault, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, aad1, &aad1_len);

    uint8_t nonce1[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped1[KEY_WRAPPING_WRAPPED_BYTES];
    key_wrapping_wrap(out_dek, kek1, aad1, aad1_len, nonce1, wrapped1);
    sodium_memzero(kek1, sizeof(kek1));

    vault_v2_set_slot(vault, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, slot1_salt, nonce1, wrapped1);

    /* 4. Cifra Payload com a DEK */
    vault_v2_encrypt_payload(vault, (const uint8_t *)sample_payload, strlen(sample_payload), out_dek);

    return 0;
}

/* ========================================================================= */
/* Teste 1: Recuperação Nominal via Recovery Key BIP-39 (Sem Hardware)       */
/* ========================================================================= */
static void test_nominal_recovery(void) {
    printf("\n[1/6] Testando Recuperacao Emergencial Nominal via Slot 1...\n");

    VaultV2Container vault;
    uint8_t original_dek[KEY_WRAPPING_DEK_BYTES];
    char mnemonic[BIP39_MAX_MNEMONIC_LEN];
    const char *payload_text = "CREDENCIAIS: user=admin, pass=S3cur3P@ssw0rd!2026";
    uint8_t original_hw[32] = {0x11, 0x22, 0x33, 0x44};

    int init_rc = helper_create_test_vault(&vault, original_dek, mnemonic,
                                           "SenhaOriginal123!", original_hw, payload_text);
    TEST_ASSERT(init_rc == 0, "Cofre de teste V2 com Slots 0 e 1 criado com sucesso");

    /* Descartamos completamente o hardware original e a senha mestra */
    sodium_memzero(original_hw, sizeof(original_hw));

    /* 1. Validação isolada do mnemônico */
    int val_rc = recovery_v2_validate_mnemonic(mnemonic);
    TEST_ASSERT(val_rc == RECOVERY_V2_OK, "Validacao formal de mnemonico BIP-39 de 24 palavras aprovada");

    /* 2. Desencapsulamento da DEK via Slot 1 */
    uint8_t recovered_dek[KEY_WRAPPING_DEK_BYTES];
    int unlock_rc = recovery_v2_unlock_dek(&vault, mnemonic, recovered_dek);
    TEST_ASSERT(unlock_rc == RECOVERY_V2_OK, "DEK desencapsulada com sucesso atraves do Slot 1");
    TEST_ASSERT(sodium_memcmp(recovered_dek, original_dek, KEY_WRAPPING_DEK_BYTES) == 0,
                "DEK recuperada e identica byte a byte a DEK original");

    /* 3. Verificação de integridade do payload com a DEK recuperada */
    int verify_rc = recovery_v2_verify_payload(&vault, recovered_dek);
    TEST_ASSERT(verify_rc == RECOVERY_V2_OK, "Payload decifrado e autenticado com sucesso via Poly1305 MAC");

    /* 4. Decifração completa do payload */
    uint8_t *decrypted = NULL;
    size_t decrypted_len = 0;
    int dec_rc = vault_v2_decrypt_payload(&vault, recovered_dek, &decrypted, &decrypted_len);
    TEST_ASSERT(dec_rc == 0, "Decifracao do payload executada com exito");
    TEST_ASSERT(decrypted_len == strlen(payload_text) &&
                memcmp(decrypted, payload_text, decrypted_len) == 0,
                "Texto claro recuperado corresponde integralmente ao payload original");

    sodium_memzero(decrypted, decrypted_len);
    free(decrypted);
    sodium_memzero(recovered_dek, sizeof(recovered_dek));
    sodium_memzero(original_dek, sizeof(original_dek));
    vault_v2_free(&vault);
}

/* ========================================================================= */
/* Teste 2: Rejeição de Chaves de Recuperação Inválidas e Adulteradas        */
/* ========================================================================= */
static void test_invalid_recovery_keys(void) {
    printf("\n[2/6] Testando Rejeicao de Chaves Invalidas, Adulteradas e Corrompidas...\n");

    VaultV2Container vault;
    uint8_t original_dek[KEY_WRAPPING_DEK_BYTES];
    char valid_mnemonic[BIP39_MAX_MNEMONIC_LEN];
    uint8_t hw[32] = {0xAA};
    helper_create_test_vault(&vault, original_dek, valid_mnemonic, "pwd", hw, "secret");

    uint8_t dek_out[KEY_WRAPPING_DEK_BYTES];

    /* Caso A: Mnemônico com menos de 24 palavras (ex.: 23 palavras) */
    char truncated_mnemonic[512];
    snprintf(truncated_mnemonic, sizeof(truncated_mnemonic), "%s", valid_mnemonic);
    char *last_space = strrchr(truncated_mnemonic, ' ');
    if (last_space) *last_space = '\0';

    int rc_trunc = recovery_v2_validate_mnemonic(truncated_mnemonic);
    TEST_ASSERT(rc_trunc == RECOVERY_V2_ERR_INVALID_WORD_COUNT,
                "Mnemonico truncado (23 palavras) rejeitado com RECOVERY_V2_ERR_INVALID_WORD_COUNT");

    int rc_unlock_trunc = recovery_v2_unlock_dek(&vault, truncated_mnemonic, dek_out);
    TEST_ASSERT(rc_unlock_trunc == RECOVERY_V2_ERR_INVALID_WORD_COUNT,
                "Desbloqueio com mnemonico truncado rejeitado");

    /* Caso B: Palavra desconhecida inexistente no dicionário BIP-39 */
    char bad_word_mnemonic[512];
    snprintf(bad_word_mnemonic, sizeof(bad_word_mnemonic), "invalidwordxyz %s", valid_mnemonic);
    /* mantem 24 cortando a ultima */
    last_space = strrchr(bad_word_mnemonic, ' ');
    if (last_space) *last_space = '\0';

    int rc_bad_word = recovery_v2_validate_mnemonic(bad_word_mnemonic);
    TEST_ASSERT(rc_bad_word == RECOVERY_V2_ERR_WORD_NOT_FOUND,
                "Palavra fora do dicionario BIP-39 rejeitada com RECOVERY_V2_ERR_WORD_NOT_FOUND");

    /* Caso C: Checksum inválido (troca da última palavra por outra palavra válida do BIP-39) */
    char bad_checksum_mnemonic[512];
    snprintf(bad_checksum_mnemonic, sizeof(bad_checksum_mnemonic), "%s", valid_mnemonic);
    last_space = strrchr(bad_checksum_mnemonic, ' ');
    if (last_space) {
        snprintf(last_space + 1, sizeof(bad_checksum_mnemonic) - (size_t)(last_space + 1 - bad_checksum_mnemonic), "abandon");
    }
    int rc_bad_cs = recovery_v2_validate_mnemonic(bad_checksum_mnemonic);
    TEST_ASSERT(rc_bad_cs == RECOVERY_V2_ERR_CHECKSUM_INVALID,
                "Mnemonico com checksum corrompido rejeitado com RECOVERY_V2_ERR_CHECKSUM_INVALID");

    /* Caso D: Mnemônico válido, porém pertencente a outro cofre */
    uint8_t other_entropy[32];
    char other_mnemonic[BIP39_MAX_MNEMONIC_LEN];
    bip39_generate_entropy(other_entropy);
    bip39_entropy_to_mnemonic(other_entropy, other_mnemonic, sizeof(other_mnemonic));

    int rc_wrong_vault = recovery_v2_unlock_dek(&vault, other_mnemonic, dek_out);
    TEST_ASSERT(rc_wrong_vault == RECOVERY_V2_ERR_UNWRAP_FAILED,
                "Mnemonico valido de outro cofre rejeitado com RECOVERY_V2_ERR_UNWRAP_FAILED");
    TEST_ASSERT(sodium_is_zero(dek_out, KEY_WRAPPING_DEK_BYTES) == 1,
                "Buffer de saida DEK zerado com seguranca apos falha de unwrap");

    /* Caso E: Slot 1 corrompido propositalmente (adulteração de ciphertext no wrapped_dek) */
    vault.slots[1].wrapped_dek[10] ^= 0xFF;
    int rc_tampered_slot = recovery_v2_unlock_dek(&vault, valid_mnemonic, dek_out);
    TEST_ASSERT(rc_tampered_slot == RECOVERY_V2_ERR_UNWRAP_FAILED,
                "Slot 1 adulterado rejeitado por violacao de integridade AEAD Poly1305");

    vault_v2_free(&vault);
}

/* ========================================================================= */
/* Teste 3: Máquina de Estados e Ciclo de Vida da Sessão de Recuperação      */
/* ========================================================================= */
static void test_recovery_session_lifecycle(void) {
    printf("\n[3/6] Testando Maquina de Estados e Ciclo de Vida da Sessao...\n");

    VaultV2Container vault;
    uint8_t dek[KEY_WRAPPING_DEK_BYTES];
    char mnemonic[BIP39_MAX_MNEMONIC_LEN];
    uint8_t hw[32] = {0x55};
    const char *payload_data = "dados ultra secretos da sessao";
    helper_create_test_vault(&vault, dek, mnemonic, "master_pwd", hw, payload_data);

    RecoverySession session;
    int init_rc = recovery_v2_session_init(&session);
    TEST_ASSERT(init_rc == RECOVERY_V2_OK && session.state == RECOVERY_STATE_IDLE,
                "Sessao inicializada com sucesso em RECOVERY_STATE_IDLE");

    /* Operação get_payload em sessão IDLE deve falhar */
    uint8_t *pt = NULL;
    size_t pt_len = 0;
    int fail_idle = recovery_v2_session_get_payload(&session, &pt, &pt_len);
    TEST_ASSERT(fail_idle == RECOVERY_V2_ERR_SESSION_INVALID,
                "Tentativa de ler payload em sessao IDLE bloqueada com RECOVERY_V2_ERR_SESSION_INVALID");

    /* Início da sessão com mnemônico legítimo */
    int begin_rc = recovery_v2_begin_session(&session, &vault, mnemonic);
    TEST_ASSERT(begin_rc == RECOVERY_V2_OK, "recovery_v2_begin_session executado com sucesso");
    TEST_ASSERT(session.state == RECOVERY_STATE_UNLOCKED,
                "Maquina de estados transicionou para RECOVERY_STATE_UNLOCKED");
    TEST_ASSERT(session.session_id != 0, "Identificador unico de sessao (session_id) gerado com sucesso");
    TEST_ASSERT(recovery_v2_session_is_active(&session) == 1,
                "recovery_v2_session_is_active confirma sessao ativa");

    /* Leitura do payload na sessão ativa */
    int get_rc = recovery_v2_session_get_payload(&session, &pt, &pt_len);
    TEST_ASSERT(get_rc == RECOVERY_V2_OK && pt != NULL && pt_len == strlen(payload_data),
                "Payload recuperado com sucesso sob sessao ativa");
    TEST_ASSERT(memcmp(pt, payload_data, pt_len) == 0,
                "Conteudo do payload recuperado confere com o original");
    sodium_memzero(pt, pt_len);
    free(pt);

    /* Tentativa de chamar begin_session sobre uma sessão já desbloqueada */
    int double_begin = recovery_v2_begin_session(&session, &vault, mnemonic);
    TEST_ASSERT(double_begin == RECOVERY_V2_ERR_BAD_STATE,
                "Chamada duplicada de begin_session rejeitada com RECOVERY_V2_ERR_BAD_STATE");

    /* Encerramento da sessão */
    int end_rc = recovery_v2_end_session(&session);
    TEST_ASSERT(end_rc == RECOVERY_V2_OK, "recovery_v2_end_session executado com sucesso");
    TEST_ASSERT(session.state == RECOVERY_STATE_ABORTED,
                "Estado da sessao transicionou para RECOVERY_STATE_ABORTED");
    TEST_ASSERT(session.session_id == 0, "session_id invalidado para 0");
    TEST_ASSERT(recovery_v2_session_is_active(&session) == 0,
                "recovery_v2_session_is_active confirma sessao inativa");
    TEST_ASSERT(session.has_dek == 0, "Flag has_dek desativada");
    TEST_ASSERT(sodium_is_zero(session.dek, KEY_WRAPPING_DEK_BYTES) == 1,
                "Memoria fisica da DEK zerada via sodium_memzero e destravada via sodium_munlock");

    /* Tentativa de reutilizar a sessão após encerramento */
    pt = NULL;
    pt_len = 0;
    int after_end = recovery_v2_session_get_payload(&session, &pt, &pt_len);
    TEST_ASSERT(after_end == RECOVERY_V2_ERR_SESSION_INVALID,
                "Operacao em sessao encerrada sumariamente rejeitada com RECOVERY_V2_ERR_SESSION_INVALID");

    vault_v2_free(&vault);
}

/* ========================================================================= */
/* Teste 4: Reprovisionamento de Hardware (Substituição de Slot 0)           */
/* ========================================================================= */
static void test_hardware_reprovisioning(void) {
    printf("\n[4/6] Testando Reprovisionamento e Substituicao Transacional de Hardware...\n");

    VaultV2Container vault;
    uint8_t original_dek[KEY_WRAPPING_DEK_BYTES];
    char mnemonic[BIP39_MAX_MNEMONIC_LEN];
    uint8_t old_hw[32] = {0x01, 0x02, 0x03, 0x04};
    uint8_t new_hw[32] = {0x99, 0x88, 0x77, 0x66}; /* Novo Pico W independente */
    const char *payload_text = "CREDENCIAIS PERMANENTES QUE DEVEM SER PRESERVADAS";
    const char *new_password = "NovaSenhaSegura2026!";

    helper_create_test_vault(&vault, original_dek, mnemonic, "SenhaAntiga!", old_hw, payload_text);

    /* Grava o cofre original em arquivo temporário de teste */
    char test_vault_path[] = "/tmp/test_vault_reprov_XXXXXX";
    int fd = mkstemp(test_vault_path);
    TEST_ASSERT(fd >= 0, "Arquivo temporario de teste criado em /tmp");

    uint8_t *ser = NULL;
    size_t ser_len = 0;
    vault_v2_serialize(&vault, &ser, &ser_len);
    ssize_t nw1 = write(fd, ser, ser_len);
    (void)nw1;
    close(fd);
    free(ser);

    /* 1. Inicia sessão de recuperação via Recovery Key (Pico W antigo perdido) */
    RecoverySession session;
    recovery_v2_session_init(&session);
    int begin_rc = recovery_v2_begin_session(&session, &vault, mnemonic);
    TEST_ASSERT(begin_rc == RECOVERY_V2_OK, "Sessao de recuperacao iniciada sem o Pico W original");

    /* 2. Prepara reprovisionamento com novo fator de hardware e nova senha mestra */
    int prep_rc = recovery_v2_prepare_reprovision(&session, NULL, new_hw,
                                                  new_password, strlen(new_password),
                                                  new_password, strlen(new_password),
                                                  0, 0);
    TEST_ASSERT(prep_rc == RECOVERY_V2_OK, "recovery_v2_prepare_reprovision executado com sucesso");
    TEST_ASSERT(session.state == RECOVERY_STATE_REPROVISION_PENDING,
                "Estado transicionou para RECOVERY_STATE_REPROVISION_PENDING");

    /* 3. Commit transacional da substituição do hardware */
    int commit_rc = recovery_v2_commit_reprovision(&session, test_vault_path);
    TEST_ASSERT(commit_rc == RECOVERY_V2_OK, "recovery_v2_commit_reprovision executado com sucesso");
    TEST_ASSERT(session.state == RECOVERY_STATE_COMMITTED,
                "Estado transicionou para RECOVERY_STATE_COMMITTED");

    /* 3.1 Verificação da preservação da versão anterior (.old) */
    char old_vault_path[1024];
    snprintf(old_vault_path, sizeof(old_vault_path), "%s.old", test_vault_path);
    struct stat st_old;
    int old_exists = stat(old_vault_path, &st_old);
    TEST_ASSERT(old_exists == 0, "Versao anterior do cofre foi preservada como backup (.old)");
    TEST_ASSERT((st_old.st_mode & 0777) == 0600, "Backup .old possui permissoes restritas 0600");

    /* 4. Leitura do arquivo do cofre resultante do disco para validação rigorosa */
    FILE *f = fopen(test_vault_path, "rb");
    TEST_ASSERT(f != NULL, "Arquivo do cofre re-aberto com sucesso do disco apos o commit");

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t *file_buf = (uint8_t *)malloc(fsize);
    size_t nr1 = fread(file_buf, 1, fsize, f);
    (void)nr1;
    fclose(f);

    VaultV2Container committed_vault;
    int deser_rc = vault_v2_deserialize(file_buf, fsize, &committed_vault);
    free(file_buf);
    TEST_ASSERT(deser_rc == 0, "Cofre persistido desserializado com sucesso");

    /* 5. Validação do Slot 0 com o NOVO Hardware e NOVA Senha */
    uint8_t k_pwd_new[KEY_WRAPPING_KEK_BYTES];
    int pwh_rc1 = crypto_pwhash(k_pwd_new, sizeof(k_pwd_new),
                                new_password, strlen(new_password),
                                committed_vault.master_salt,
                                committed_vault.kdf_opslimit, (size_t)committed_vault.kdf_memlimit,
                                crypto_pwhash_ALG_ARGON2ID13);
    (void)pwh_rc1;

    uint8_t kek0_new[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot0(k_pwd_new, new_hw, 32, committed_vault.slots[0].slot_salt, kek0_new);
    sodium_memzero(k_pwd_new, sizeof(k_pwd_new));

    uint8_t aad0_new[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_new_len = 0;
    vault_v2_compute_slot_aad(&committed_vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0_new, &aad0_new_len);

    uint8_t dek_from_new_hw[KEY_WRAPPING_DEK_BYTES];
    int unwrap_new_hw_rc = key_wrapping_unwrap(committed_vault.slots[0].wrapped_dek,
                                               kek0_new,
                                               committed_vault.slots[0].nonce,
                                               aad0_new, aad0_new_len,
                                               dek_from_new_hw);
    sodium_memzero(kek0_new, sizeof(kek0_new));
    TEST_ASSERT(unwrap_new_hw_rc == 0, "Novo Slot 0 desencapsulou a DEK com o novo Pico W e nova senha");
    TEST_ASSERT(sodium_memcmp(dek_from_new_hw, original_dek, KEY_WRAPPING_DEK_BYTES) == 0,
                "A DEK preservou exatamente o mesmo valor original (sem recriptografar payload!)");

    /* 6. Confirmação de que o hardware antigo NÃO consegue mais abrir o cofre */
    uint8_t k_pwd_old[KEY_WRAPPING_KEK_BYTES];
    int pwh_rc2 = crypto_pwhash(k_pwd_old, sizeof(k_pwd_old),
                                "SenhaAntiga!", strlen("SenhaAntiga!"),
                                committed_vault.master_salt,
                                committed_vault.kdf_opslimit, (size_t)committed_vault.kdf_memlimit,
                                crypto_pwhash_ALG_ARGON2ID13);
    (void)pwh_rc2;

    uint8_t kek0_old[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot0(k_pwd_old, old_hw, 32, committed_vault.slots[0].slot_salt, kek0_old);
    sodium_memzero(k_pwd_old, sizeof(k_pwd_old));

    uint8_t fake_dek[KEY_WRAPPING_DEK_BYTES];
    int unwrap_old_hw_rc = key_wrapping_unwrap(committed_vault.slots[0].wrapped_dek,
                                               kek0_old,
                                               committed_vault.slots[0].nonce,
                                               aad0_new, aad0_new_len,
                                               fake_dek);
    sodium_memzero(kek0_old, sizeof(kek0_old));
    TEST_ASSERT(unwrap_old_hw_rc != 0, "Hardware antigo e senha antiga foram REJEITADOS pelo novo Slot 0");

    /* 7. Validação de que o Slot 1 (Recovery Key) PERMANECE 100% FUNCIONAL */
    uint8_t dek_from_slot1[KEY_WRAPPING_DEK_BYTES];
    int slot1_rc = recovery_v2_unlock_dek(&committed_vault, mnemonic, dek_from_slot1);
    TEST_ASSERT(slot1_rc == RECOVERY_V2_OK, "Slot 1 (Recovery Key) permaneceu 100% funcional apos o reprovisionamento");
    TEST_ASSERT(sodium_memcmp(dek_from_slot1, original_dek, KEY_WRAPPING_DEK_BYTES) == 0,
                "DEK recuperada pelo Slot 1 e identica a DEK ativa no novo Slot 0");

    /* 8. Validação de que o payload permanece intacto */
    uint8_t *dec_payload = NULL;
    size_t dec_payload_len = 0;
    vault_v2_decrypt_payload(&committed_vault, dek_from_new_hw, &dec_payload, &dec_payload_len);
    TEST_ASSERT(dec_payload_len == strlen(payload_text) &&
                memcmp(dec_payload, payload_text, dec_payload_len) == 0,
                "Payload descriptografado confere exatamente com o texto claro original");
    sodium_memzero(dec_payload, dec_payload_len);
    free(dec_payload);

    unlink(test_vault_path);
    unlink(old_vault_path);
    char lock_path[1024];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", test_vault_path);
    unlink(lock_path);
    recovery_v2_end_session(&session);
    vault_v2_free(&committed_vault);
    vault_v2_free(&vault);
}

/* ========================================================================= */
/* Teste 5: Injeção de Falhas Transacionais em Reprovisionamento             */
/* ========================================================================= */
static void test_fault_injection_reprovisioning(void) {
    printf("\n[5/6] Testando Injecao de Falhas Transacionais (8 Pontos de Interrupcao)...\n");

    const char *fault_names[] = {
        "NENHUMA",
        "Ponto 1: Antes da criacao do arquivo temporario",
        "Ponto 2: Apos a criacao do arquivo temporario",
        "Ponto 3: Durante a escrita de dados no temporario",
        "Ponto 4: Apos a escrita completa de dados",
        "Ponto 5: Apos fsync() dos blocos",
        "Ponto 6: Antes da substituicao atomica via rename()",
        "Ponto 7: Apos a substituicao atomica via rename()",
        "Ponto 8: Durante a verificacao final pos-rename"
    };

    for (int pt = 1; pt <= 8; pt++) {
        VaultV2Container vault;
        uint8_t original_dek[KEY_WRAPPING_DEK_BYTES];
        char mnemonic[BIP39_MAX_MNEMONIC_LEN];
        uint8_t old_hw[32] = {0x10, (uint8_t)pt, 0x30, 0x40};
        uint8_t new_hw[32] = {0x90, (uint8_t)pt, 0x70, 0x60};
        const char *sample_text = "TEXTO CONFIDENCIAL SOB TESTE DE FALHA";

        helper_create_test_vault(&vault, original_dek, mnemonic, "senha_teste", old_hw, sample_text);

        char temp_vault_file[] = "/tmp/test_fault_vault_XXXXXX";
        int fd = mkstemp(temp_vault_file);
        uint8_t *ser = NULL;
        size_t ser_len = 0;
        vault_v2_serialize(&vault, &ser, &ser_len);
        ssize_t nw_f = write(fd, ser, ser_len);
        (void)nw_f;
        close(fd);
        free(ser);

        RecoverySession session;
        recovery_v2_session_init(&session);
        recovery_v2_begin_session(&session, &vault, mnemonic);

        recovery_v2_prepare_reprovision(&session, NULL, new_hw,
                                        "nova_senha", strlen("nova_senha"),
                                        "nova_senha", strlen("nova_senha"),
                                        0, 0);

        /* Dispara o commit com injeção de falha no ponto 'pt' */
        int rc_fault = recovery_v2_commit_reprovision_with_fault(&session, temp_vault_file, (ReprovisionFaultPoint)pt);
        TEST_ASSERT(rc_fault == RECOVERY_V2_ERR_FAULT_INJECTED, fault_names[pt]);

        /* Verificação da integridade no disco após a falha forçada */
        FILE *f = fopen(temp_vault_file, "rb");
        TEST_ASSERT(f != NULL, "Arquivo canônico do cofre no disco permanece legivel e existente");
        fseek(f, 0, SEEK_END);
        long fsize = ftell(f);
        fseek(f, 0, SEEK_SET);
        uint8_t *check_buf = (uint8_t *)malloc(fsize);
        size_t nr_f2 = fread(check_buf, 1, fsize, f);
        (void)nr_f2;
        fclose(f);

        VaultV2Container disk_vault;
        int deser_rc = vault_v2_deserialize(check_buf, fsize, &disk_vault);
        free(check_buf);
        TEST_ASSERT(deser_rc == 0, "Cofre no disco permanece estruturalmente integro e valido");

        /* Para os pontos 1 a 6 (antes do rename), o cofre deve ser a versão original */
        if (pt <= 6) {
            uint8_t check_dek[KEY_WRAPPING_DEK_BYTES];
            int rec_rc = recovery_v2_unlock_dek(&disk_vault, mnemonic, check_dek);
            TEST_ASSERT(rec_rc == RECOVERY_V2_OK,
                        "Cofre original preservado intacto: Slot 1 recuperavel com a Recovery Key");
            TEST_ASSERT(sodium_memcmp(check_dek, original_dek, KEY_WRAPPING_DEK_BYTES) == 0,
                        "DEK no cofre original inalterada apos a interrupcao");
        }
        /* Para os pontos 7 e 8 (pós-rename), a nova geração foi ativada com sucesso */
        else {
            uint8_t check_dek[KEY_WRAPPING_DEK_BYTES];
            int rec_rc = recovery_v2_unlock_dek(&disk_vault, mnemonic, check_dek);
            TEST_ASSERT(rec_rc == RECOVERY_V2_OK,
                        "Nova geracao ativada no disco: Slot 1 continua 100% funcional");
            TEST_ASSERT(sodium_memcmp(check_dek, original_dek, KEY_WRAPPING_DEK_BYTES) == 0,
                        "DEK na nova geracao coincide com a original");
        }

        unlink(temp_vault_file);
        char f_path[1024];
        snprintf(f_path, sizeof(f_path), "%s.old", temp_vault_file);
        unlink(f_path);
        snprintf(f_path, sizeof(f_path), "%s.lock", temp_vault_file);
        unlink(f_path);
        recovery_v2_end_session(&session);
        vault_v2_free(&disk_vault);
        vault_v2_free(&vault);
    }
}

/* ========================================================================= */
/* Teste 6: Testes de Limites de Memória e Sanitização                       */
/* ========================================================================= */
static void test_memory_and_bounds(void) {
    printf("\n[6/6] Testando Limites, Parametros Nulos e Seguranca de Memoria...\n");

    /* 1. recovery_v2_validate_mnemonic com NULL */
    TEST_ASSERT(recovery_v2_validate_mnemonic(NULL) == RECOVERY_V2_ERR_NULL_PARAM,
                "recovery_v2_validate_mnemonic(NULL) retorna RECOVERY_V2_ERR_NULL_PARAM");

    /* 2. recovery_v2_unlock_dek com parâmetros NULL */
    uint8_t dek[32];
    VaultV2Container dummy_vault;
    memset(&dummy_vault, 0, sizeof(dummy_vault));
    TEST_ASSERT(recovery_v2_unlock_dek(NULL, "word", dek) == RECOVERY_V2_ERR_NULL_PARAM,
                "recovery_v2_unlock_dek com vault=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");
    TEST_ASSERT(recovery_v2_unlock_dek(&dummy_vault, NULL, dek) == RECOVERY_V2_ERR_NULL_PARAM,
                "recovery_v2_unlock_dek com mnemonic=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");
    TEST_ASSERT(recovery_v2_unlock_dek(&dummy_vault, "word", NULL) == RECOVERY_V2_ERR_NULL_PARAM,
                "recovery_v2_unlock_dek com dek_out=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");

    /* 3. recovery_v2_verify_payload com NULL */
    TEST_ASSERT(recovery_v2_verify_payload(NULL, dek) == RECOVERY_V2_ERR_NULL_PARAM,
                "recovery_v2_verify_payload com vault=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");
    TEST_ASSERT(recovery_v2_verify_payload(&dummy_vault, NULL) == RECOVERY_V2_ERR_NULL_PARAM,
                "recovery_v2_verify_payload com dek=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");

    /* 4. recovery_v2_prepare_reprovision com sessão nula ou senha nula */
    TEST_ASSERT(recovery_v2_prepare_reprovision(NULL, NULL, dek, "p", 1, "p", 1, 0, 0) == RECOVERY_V2_ERR_NULL_PARAM,
                "prepare_reprovision com session=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");

    RecoverySession sess;
    recovery_v2_session_init(&sess);
    TEST_ASSERT(recovery_v2_prepare_reprovision(&sess, NULL, dek, NULL, 0, "p", 1, 0, 0) == RECOVERY_V2_ERR_NULL_PARAM,
                "prepare_reprovision com password=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");
    TEST_ASSERT(recovery_v2_prepare_reprovision(&sess, NULL, dek, "p", 1, NULL, 0, 0, 0) == RECOVERY_V2_ERR_NULL_PARAM,
                "prepare_reprovision com confirm_password=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");

    /* 4.1 Validação de divergência entre senha e confirmação */
    TEST_ASSERT(recovery_v2_prepare_reprovision(&sess, NULL, dek, "senha1", 6, "senha2", 6, 0, 0) == RECOVERY_V2_ERR_PASSWORD_MISMATCH,
                "prepare_reprovision com senhas divergentes retorna RECOVERY_V2_ERR_PASSWORD_MISMATCH");

    /* 4.2 Validação de parâmetros KDF arbitrários / divergentes */
    VaultV2Container t_vault;
    uint8_t t_dek[32];
    char t_mnem[256];
    uint8_t t_hw[32] = {0x07};
    helper_create_test_vault(&t_vault, t_dek, t_mnem, "pwd", t_hw, "test");
    recovery_v2_begin_session(&sess, &t_vault, t_mnem);

    TEST_ASSERT(recovery_v2_prepare_reprovision(&sess, NULL, t_hw, "pwd", 3, "pwd", 3,
                                                t_vault.kdf_opslimit + 10, 0) == RECOVERY_V2_ERR_KDF_PARAM_MISMATCH,
                "prepare_reprovision com opslimit divergente do cofre rejeitado com RECOVERY_V2_ERR_KDF_PARAM_MISMATCH");
    TEST_ASSERT(recovery_v2_prepare_reprovision(&sess, NULL, t_hw, "pwd", 3, "pwd", 3,
                                                0, t_vault.kdf_memlimit + 1024) == RECOVERY_V2_ERR_KDF_PARAM_MISMATCH,
                "prepare_reprovision com memlimit divergente do cofre rejeitado com RECOVERY_V2_ERR_KDF_PARAM_MISMATCH");

    /* 5. recovery_v2_commit_reprovision com sessão nula ou path nulo */
    TEST_ASSERT(recovery_v2_commit_reprovision(NULL, "/tmp/x") == RECOVERY_V2_ERR_NULL_PARAM,
                "commit_reprovision com session=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");
    TEST_ASSERT(recovery_v2_commit_reprovision(&sess, NULL) == RECOVERY_V2_ERR_NULL_PARAM,
                "commit_reprovision com path=NULL retorna RECOVERY_V2_ERR_NULL_PARAM");

    /* 6. Teste de Concorrência: bloqueio exclusivo via flock */
    recovery_v2_prepare_reprovision(&sess, NULL, t_hw, "pwd", 3, "pwd", 3, 0, 0);
    char conc_vault_path[] = "/tmp/test_conc_vault_XXXXXX";
    int conc_fd = mkstemp(conc_vault_path);
    close(conc_fd);

    char conc_lock_path[1024];
    snprintf(conc_lock_path, sizeof(conc_lock_path), "%s.lock", conc_vault_path);
    int conc_lock_fd = open(conc_lock_path, O_RDWR | O_CREAT, 0600);
    int flock_rc = flock(conc_lock_fd, LOCK_EX);
    TEST_ASSERT(flock_rc == 0, "Trava exclusiva de concorrencia adquirida manualmente para teste");

    int conc_commit_rc = recovery_v2_commit_reprovision(&sess, conc_vault_path);
    TEST_ASSERT(conc_commit_rc == RECOVERY_V2_ERR_CONCURRENCY,
                "commit_reprovision sob concorrencia bloqueado com RECOVERY_V2_ERR_CONCURRENCY");

    flock(conc_lock_fd, LOCK_UN);
    close(conc_lock_fd);
    unlink(conc_lock_path);
    unlink(conc_vault_path);

    /* 7. Teste de deep clone bounds */
    TEST_ASSERT(recovery_v2_vault_clone(NULL, NULL) == RECOVERY_V2_ERR_NULL_PARAM,
                "recovery_v2_vault_clone(NULL, NULL) retorna RECOVERY_V2_ERR_NULL_PARAM");

    recovery_v2_end_session(&sess);
    vault_v2_free(&t_vault);
}

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "Falha crítica ao inicializar libsodium.\n");
        return 1;
    }

    printf("======================================================================\n");
    printf(" SUÍTE DE TESTES: SISTEMA DE RECUPERAÇÃO E REPROVISIONAMENTO V2\n");
    printf("======================================================================\n");

    test_nominal_recovery();
    test_invalid_recovery_keys();
    test_recovery_session_lifecycle();
    test_hardware_reprovisioning();
    test_fault_injection_reprovisioning();
    test_memory_and_bounds();

    printf("\n======================================================================\n");
    printf(" RESULTADO: %d/%d assercoes aprovadas com exito.\n", g_asserts_passed, g_asserts_run);
    printf("======================================================================\n");

    if (g_asserts_passed != g_asserts_run) {
        return 1;
    }

    return 0;
}
