#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <sodium.h>

#include "../core/hardware_v2/protocol_v2.h"
#include "../core/hardware_v2/serial_transport_v2.h"
#include "../core/hardware_v2/hardware_v2.h"
#include "../core/crypto_v2/hkdf.h"
#include "../core/crypto_v2/key_wrapping.h"
#include "../core/crypto_v2/vault_v2.h"

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(expr, msg) do { \
    g_tests_run++; \
    if (!(expr)) { \
        fprintf(stderr, "\033[31m[FALHA]\033[0m %s:%d: %s (%s)\n", __FILE__, __LINE__, msg, #expr); \
        return -1; \
    } else { \
        g_tests_passed++; \
    } \
} while (0)

/* ========================================================================= */
/* 1. TESTES DE PROTOCOLO E CRC16                                            */
/* ========================================================================= */
static int test_protocol_crc16(void) {
    const uint8_t data[] = "PICOV02:0001:HELLO:010203:";
    uint16_t crc = protocol_v2_crc16(data, strlen((const char *)data));
    TEST_ASSERT(crc == 0x5D0A, "CRC16-CCITT confere com vetor de referencia");
    return 0;
}

static int test_protocol_formatting_and_parsing(void) {
    /* Teste Formatação HELLO */
    uint8_t n_host[32];
    memset(n_host, 0x11, sizeof(n_host));
    char frame_hello[HARDWARE_V2_MAX_FRAME_LEN];
    int ret = protocol_v2_format_hello(0x0001, n_host, 1700000000ULL, frame_hello, sizeof(frame_hello));
    TEST_ASSERT(ret == PROTOCOL_V2_OK, "protocol_v2_format_hello retornou OK");
    TEST_ASSERT(strstr(frame_hello, "PICOV02:0001:HELLO:") != NULL, "Frame contem magic e cmd");

    /* Teste Parsing LIVENESS nominal */
    uint8_t n_token_in[32], tag_in[32];
    memset(n_token_in, 0x22, 32);
    memset(tag_in, 0x33, 32);

    char frame_liveness[HARDWARE_V2_MAX_FRAME_LEN];
    char n_token_hex[65], tag_hex[65];
    for (int i = 0; i < 32; i++) {
        sprintf(n_token_hex + (i * 2), "%02x", n_token_in[i]);
        sprintf(tag_hex + (i * 2), "%02x", tag_in[i]);
    }
    char corpo_liveness[HARDWARE_V2_MAX_FRAME_LEN];
    snprintf(corpo_liveness, sizeof(corpo_liveness), "PICOV02:0001:LIVENESS:%s;%s:", n_token_hex, tag_hex);
    uint16_t crc_liv = protocol_v2_crc16((const uint8_t *)corpo_liveness, strlen(corpo_liveness));
    snprintf(frame_liveness, sizeof(frame_liveness), "%s%04X\n", corpo_liveness, crc_liv);

    uint8_t n_token_out[32], tag_out[32];
    ret = protocol_v2_parse_liveness(frame_liveness, 0x0001, n_token_out, tag_out);
    TEST_ASSERT(ret == PROTOCOL_V2_OK, "protocol_v2_parse_liveness nominal retornou OK");
    TEST_ASSERT(memcmp(n_token_in, n_token_out, 32) == 0, "N_token extraido confere");
    TEST_ASSERT(memcmp(tag_in, tag_out, 32) == 0, "Auth_Tag extraida confere");

    /* Teste Rejeição: CRC Invalido */
    frame_liveness[strlen(frame_liveness) - 2] ^= 0x01;
    ret = protocol_v2_parse_liveness(frame_liveness, 0x0001, n_token_out, tag_out);
    TEST_ASSERT(ret == PROTOCOL_V2_ERR_BAD_CRC, "CRC adulterado rejeitado com PROTOCOL_V2_ERR_BAD_CRC");

    /* Teste Rejeição: Magic Invalido */
    char bad_magic_frame[] = "BADV002:0001:LIVENESS:11;22:0000\n";
    ret = protocol_v2_parse_liveness(bad_magic_frame, 0x0001, n_token_out, tag_out);
    TEST_ASSERT(ret == PROTOCOL_V2_ERR_BAD_CRC || ret == PROTOCOL_V2_ERR_BAD_MAGIC, "Magic incorreto rejeitado");

    /* Teste Formatação DERIVE */
    uint8_t salt[32], uuid[16], thash[32];
    memset(salt, 0x44, 32);
    memset(uuid, 0x55, 16);
    memset(thash, 0x66, 32);

    char frame_derive[HARDWARE_V2_MAX_FRAME_LEN];
    ret = protocol_v2_format_derive(0x0001, salt, uuid, thash, frame_derive, sizeof(frame_derive));
    TEST_ASSERT(ret == PROTOCOL_V2_OK, "protocol_v2_format_derive retornou OK");

    /* Teste Parsing KEY nominal */
    uint8_t khw_in[32], key_tag_in[32];
    memset(khw_in, 0x77, 32);
    memset(key_tag_in, 0x88, 32);

    char khw_hex[65], key_tag_hex[65];
    for (int i = 0; i < 32; i++) {
        sprintf(khw_hex + (i * 2), "%02x", khw_in[i]);
        sprintf(key_tag_hex + (i * 2), "%02x", key_tag_in[i]);
    }
    char corpo_key[HARDWARE_V2_MAX_FRAME_LEN];
    snprintf(corpo_key, sizeof(corpo_key), "PICOV02:0001:KEY:%s;%s:", khw_hex, key_tag_hex);
    uint16_t crc_key = protocol_v2_crc16((const uint8_t *)corpo_key, strlen(corpo_key));
    char frame_key[HARDWARE_V2_MAX_FRAME_LEN];
    snprintf(frame_key, sizeof(frame_key), "%s%04X\n", corpo_key, crc_key);

    uint8_t khw_out[32], key_tag_out[32];
    ret = protocol_v2_parse_key(frame_key, 0x0001, khw_out, key_tag_out);
    TEST_ASSERT(ret == PROTOCOL_V2_OK, "protocol_v2_parse_key nominal retornou OK");
    TEST_ASSERT(memcmp(khw_in, khw_out, 32) == 0, "K_hw extraido confere");

    return 0;
}

/* ========================================================================= */
/* 2. FUZZING DE PARSING SERIAL (Resiliência a Entradas Arbitrárias)          */
/* ========================================================================= */
static int test_protocol_parser_fuzzing(void) {
    uint8_t dummy1[32], dummy2[32];
    char err_buf[64];

    /* Teste de entradas nulas e vazias */
    int ret = protocol_v2_parse_liveness("", 1, dummy1, dummy2);
    TEST_ASSERT(ret != PROTOCOL_V2_OK, "String vazia rejeitada");

    ret = protocol_v2_parse_liveness(":::", 1, dummy1, dummy2);
    TEST_ASSERT(ret != PROTOCOL_V2_OK, "Frame sem campos rejeitado");

    /* Fuzzing com 2000 mutações aleatórias geradas por CSPRNG */
    for (int i = 0; i < 2000; i++) {
        char fuzz_buf[HARDWARE_V2_MAX_FRAME_LEN + 32];
        size_t len = (randombytes_random() % (HARDWARE_V2_MAX_FRAME_LEN + 20)) + 1;
        randombytes_buf(fuzz_buf, len);
        fuzz_buf[len] = '\0';

        /* O parser deve rejeitar com segurança sem travar ou vazar memória */
        protocol_v2_parse_liveness(fuzz_buf, (uint16_t)i, dummy1, dummy2);
        protocol_v2_parse_key(fuzz_buf, (uint16_t)i, dummy1, dummy2);
        protocol_v2_parse_error(fuzz_buf, err_buf, sizeof(err_buf));
    }
    TEST_ASSERT(1, "2000 iteracoes de fuzzing de parsing completadas com total estabilidade");
    return 0;
}

/* ========================================================================= */
/* 3. TESTE DE SESSÃO COM PTY VIRTUAL PASSADO VIA ARGUMENTO                  */
/* ========================================================================= */
static int test_pty_session(const char *port, const char *k_auth_hex, const char *mode) {
    printf("  [PTY] Conectando a porta virtual: %s (modo: %s)\n", port, mode ? mode : "normal");

    uint8_t k_auth[32];
    uint8_t *k_auth_ptr = NULL;
    if (k_auth_hex != NULL && strlen(k_auth_hex) == 64) {
        for (int i = 0; i < 32; i++) {
            unsigned int v;
            sscanf(k_auth_hex + (i * 2), "%02x", &v);
            k_auth[i] = (uint8_t)v;
        }
        k_auth_ptr = k_auth;
    }

    uint8_t salt[32], uuid[16], hw_factor[32];
    memset(salt, 0x5a, sizeof(salt));
    memset(uuid, 0x3c, sizeof(uuid));

    if (mode != NULL && strcmp(mode, "probe_v1") == 0) {
        int ver = 0;
        int p_ret = hardware_v2_probe_version(port, 1000, &ver);
        TEST_ASSERT(p_ret == HARDWARE_V2_OK && ver == 1, "Dispositivo V1 legado detectado corretamente com probe_version");
        return 0;
    }

    if (mode != NULL && strcmp(mode, "probe_v2") == 0) {
        int ver = 0;
        int p_ret = hardware_v2_probe_version(port, 1000, &ver);
        TEST_ASSERT(p_ret == HARDWARE_V2_OK && ver == 2, "Dispositivo V2 detectado corretamente com probe_version");
        return 0;
    }

    int ret = hardware_v2_perform_session(port, k_auth_ptr, salt, uuid, 1500, hw_factor);

    if (mode != NULL && strcmp(mode, "expect_auth_fail") == 0) {
        TEST_ASSERT(ret == HARDWARE_V2_ERR_AUTH_FAILED, "Sessao com HMAC forjado rejeitada com HARDWARE_V2_ERR_AUTH_FAILED");
        return 0;
    }

    if (mode != NULL && strcmp(mode, "expect_timeout") == 0) {
        TEST_ASSERT(ret == HARDWARE_V2_ERR_TIMEOUT, "Sessao com atraso excessivo abortada com HARDWARE_V2_ERR_TIMEOUT");
        return 0;
    }

    if (mode != NULL && strcmp(mode, "expect_disconnect") == 0) {
        TEST_ASSERT(ret == HARDWARE_V2_ERR_DISCONNECTED || ret == HARDWARE_V2_ERR_PROTOCOL, "Desconexao abrupta detectada de forma segura");
        return 0;
    }

    if (mode != NULL && strcmp(mode, "expect_downgrade_rejected") == 0) {
        TEST_ASSERT(ret == HARDWARE_V2_ERR_DOWNGRADE_REJECTED, "Sessao V2 contra dispositivo legado V1 rejeitada com HARDWARE_V2_ERR_DOWNGRADE_REJECTED (prevencao de downgrade)");
        return 0;
    }

    if (mode != NULL && strcmp(mode, "adversarial_sniff_test") == 0) {
        /*
         * =====================================================================
         * TESTE ADVERSARIAL (OBJETIVO 4 - FASE 3.7.1):
         * Demonstração de que a captura passiva de K_hw na comunicação serial
         * permite o desbloqueio posterior offline do cofre SEM o hardware físico!
         * =====================================================================
         */
        TEST_ASSERT(ret == HARDWARE_V2_OK, "Sessao inicial de captura serial de K_hw bem-sucedida");

        /* 1. Criar um cofre V2 legítimo protegido com Senha Mestra + K_hw capturado */
        VaultV2Container vault;
        vault_v2_init(&vault);

        uint8_t dek[KEY_WRAPPING_DEK_BYTES];
        key_wrapping_generate_dek(dek);

        uint8_t pwd_key[32];
        memset(pwd_key, 0x99, sizeof(pwd_key)); /* Senha mestra simulada */

        uint8_t kek_slot0[32];
        key_wrapping_derive_kek_slot0(pwd_key, hw_factor, 32, salt, kek_slot0);

        uint8_t aad0[VAULT_V2_SLOT_AAD_BYTES];
        size_t aad0_len = 0;
        vault_v2_compute_slot_aad(&vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0, &aad0_len);

        uint8_t nonce0[KEY_WRAPPING_NONCE_BYTES], wrapped0[KEY_WRAPPING_WRAPPED_BYTES];
        key_wrapping_wrap(dek, kek_slot0, aad0, aad0_len, nonce0, wrapped0);
        vault_v2_set_slot(&vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, salt, nonce0, wrapped0);

        const char secret_msg[] = "SEGREDO_VULNERAVEL_A_SNIFFING_SERIAL";
        vault_v2_encrypt_payload(&vault, (const uint8_t *)secret_msg, strlen(secret_msg) + 1, dek);

        uint8_t *buf_cofre = NULL;
        size_t len_cofre = 0;
        vault_v2_serialize(&vault, &buf_cofre, &len_cofre);
        vault_v2_free(&vault);

        /* 2. Simulação do Atacante Offline (SEM DISPOSITIVO FÍSICO / PICO W DESCONECTADO):
         * O atacante possui o cofre e descobriu a senha mestra pwd_key.
         * Ele reutiliza o K_hw capturado da serial na sessão anterior. */
        VaultV2Container atacante_vault;
        int d_ret = vault_v2_deserialize(buf_cofre, len_cofre, &atacante_vault);
        TEST_ASSERT(d_ret == 0, "Atacante desserializa o cofre alvo");

        uint8_t atacante_kek[32];
        key_wrapping_derive_kek_slot0(pwd_key, hw_factor, 32, atacante_vault.slots[0].slot_salt, atacante_kek);

        uint8_t atacante_dek[32];
        uint8_t atacante_aad[VAULT_V2_SLOT_AAD_BYTES];
        size_t atacante_aad_len = 0;
        vault_v2_compute_slot_aad(&atacante_vault, 0, atacante_vault.slots[0].slot_type, atacante_aad, &atacante_aad_len);

        int unwrap_ret = key_wrapping_unwrap(atacante_vault.slots[0].wrapped_dek, atacante_kek,
                                            atacante_vault.slots[0].nonce, atacante_aad, atacante_aad_len, atacante_dek);
        TEST_ASSERT(unwrap_ret == 0, "VULNERABILIDADE CONFIRMADA: Atacante desencapsula DEK com K_hw capturado sem o token fisico!");

        uint8_t *decrypted_data = NULL;
        size_t decrypted_len = 0;
        int dec_ret = vault_v2_decrypt_payload(&atacante_vault, atacante_dek, &decrypted_data, &decrypted_len);
        TEST_ASSERT(dec_ret == 0, "VULNERABILIDADE CONFIRMADA: Atacante decifra payload completo sem o token fisico!");
        TEST_ASSERT(strcmp((char *)decrypted_data, secret_msg) == 0, "Dados confidenciais extraidos com sucesso via K_hw interceptado!");

        printf("  \033[33m[AUDITORIA 3.7.1]\033[0m Reutilizacao de K_hw comprovada empiricamente: cofre aberto SEM o hardware!\n");

        free(decrypted_data);
        free(buf_cofre);
        vault_v2_free(&atacante_vault);
        sodium_memzero(pwd_key, sizeof(pwd_key));
        sodium_memzero(kek_slot0, sizeof(kek_slot0));
        sodium_memzero(atacante_kek, sizeof(atacante_kek));
        sodium_memzero(atacante_dek, sizeof(atacante_dek));
        return 0;
    }

    TEST_ASSERT(ret == HARDWARE_V2_OK, "hardware_v2_perform_session nominal concluida com sucesso");
    TEST_ASSERT(!sodium_is_zero(hw_factor, 32), "Fator Khw gerado eh nao-nulo");

    sodium_memzero(hw_factor, sizeof(hw_factor));
    if (k_auth_ptr != NULL) sodium_memzero(k_auth, sizeof(k_auth));
    return 0;
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) {
        fprintf(stderr, "Erro ao inicializar libsodium!\n");
        return 1;
    }

    if (argc >= 2) {
        /* Modo PTY Runner */
        const char *port = argv[1];
        const char *k_auth_hex = (argc >= 3) ? argv[2] : NULL;
        const char *mode = (argc >= 4) ? argv[3] : "normal";
        return test_pty_session(port, k_auth_hex, mode);
    }

    printf("======================================================================\n");
    printf(" SUITE DE TESTES: HARDWARE PROTOCOL V2 (C BACKEND)\n");
    printf("======================================================================\n");

    printf("\n[1/3] Testando CRC16-CCITT...\n");
    if (test_protocol_crc16() != 0) return 1;

    printf("\n[2/3] Testando formatacao e parsing estruturado...\n");
    if (test_protocol_formatting_and_parsing() != 0) return 1;

    printf("\n[3/3] Testando resiliencia e fuzzing do parser serial (2000 iteracoes)...\n");
    if (test_protocol_parser_fuzzing() != 0) return 1;

    printf("\n======================================================================\n");
    printf("\033[32m[SUCESSO COMPLETO]\033[0m %d/%d assercoes aprovadas.\n", g_tests_passed, g_tests_run);
    printf("======================================================================\n");

    return 0;
}
