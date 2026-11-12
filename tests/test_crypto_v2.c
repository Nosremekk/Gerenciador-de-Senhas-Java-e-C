#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <sodium.h>

#include "../core/crypto_v2/hkdf.h"
#include "../core/crypto_v2/recovery_key.h"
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

/* Helper para converter hex string em buffer de bytes */
static int hex2bin_custom(const char *hex, uint8_t *bin, size_t bin_max_len, size_t *bin_len) {
    size_t hex_len = strlen(hex);
    if (hex_len % 2 != 0 || hex_len / 2 > bin_max_len) {
        return -1;
    }
    for (size_t i = 0; i < hex_len / 2; i++) {
        unsigned int byte_val;
        if (sscanf(hex + (i * 2), "%02x", &byte_val) != 1) {
            return -1;
        }
        bin[i] = (uint8_t)byte_val;
    }
    if (bin_len != NULL) {
        *bin_len = hex_len / 2;
    }
    return 0;
}

/* ========================================================================= */
/* 1. TESTES HKDF-SHA256 (RFC 5869: Casos 1, 2 e 3)                          */
/* ========================================================================= */
static int test_hkdf_rfc5869_case1(void) {
    /* Test Case 1 */
    uint8_t ikm[22];
    memset(ikm, 0x0b, sizeof(ikm));

    uint8_t salt[13];
    for (size_t i = 0; i < sizeof(salt); i++) salt[i] = (uint8_t)i;

    uint8_t info[10];
    for (size_t i = 0; i < sizeof(info); i++) info[i] = (uint8_t)(0xf0 + i);

    uint8_t expected_prk[32];
    hex2bin_custom("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", expected_prk, 32, NULL);

    uint8_t expected_okm[42];
    hex2bin_custom("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", expected_okm, 42, NULL);

    uint8_t prk[32];
    int ret = hkdf_sha256_extract(prk, salt, sizeof(salt), ikm, sizeof(ikm));
    TEST_ASSERT(ret == 0, "HKDF Case 1 extract retornou 0");
    TEST_ASSERT(memcmp(prk, expected_prk, 32) == 0, "HKDF Case 1 PRK confere com RFC 5869");

    uint8_t okm[42];
    ret = hkdf_sha256_expand(okm, sizeof(okm), info, sizeof(info), prk);
    TEST_ASSERT(ret == 0, "HKDF Case 1 expand retornou 0");
    TEST_ASSERT(memcmp(okm, expected_okm, 42) == 0, "HKDF Case 1 OKM confere com RFC 5869");

    /* Teste direto do pipeline hkdf_sha256 */
    uint8_t okm_direct[42];
    ret = hkdf_sha256(okm_direct, sizeof(okm_direct), salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info));
    TEST_ASSERT(ret == 0, "HKDF Case 1 pipeline retornou 0");
    TEST_ASSERT(memcmp(okm_direct, expected_okm, 42) == 0, "HKDF Case 1 pipeline OKM confere");

    return 0;
}

static int test_hkdf_rfc5869_case2(void) {
    /* Test Case 2 */
    uint8_t ikm[80];
    for (size_t i = 0; i < sizeof(ikm); i++) ikm[i] = (uint8_t)i;

    uint8_t salt[80];
    for (size_t i = 0; i < sizeof(salt); i++) salt[i] = (uint8_t)(0x60 + i);

    uint8_t info[80];
    for (size_t i = 0; i < sizeof(info); i++) info[i] = (uint8_t)(0xb0 + i);

    uint8_t expected_prk[32];
    hex2bin_custom("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244", expected_prk, 32, NULL);

    uint8_t expected_okm[82];
    hex2bin_custom("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87", expected_okm, 82, NULL);

    uint8_t prk[32];
    int ret = hkdf_sha256_extract(prk, salt, sizeof(salt), ikm, sizeof(ikm));
    TEST_ASSERT(ret == 0, "HKDF Case 2 extract retornou 0");
    TEST_ASSERT(memcmp(prk, expected_prk, 32) == 0, "HKDF Case 2 PRK confere");

    uint8_t okm[82];
    ret = hkdf_sha256_expand(okm, sizeof(okm), info, sizeof(info), prk);
    TEST_ASSERT(ret == 0, "HKDF Case 2 expand retornou 0");
    TEST_ASSERT(memcmp(okm, expected_okm, 82) == 0, "HKDF Case 2 OKM confere");

    return 0;
}

static int test_hkdf_rfc5869_case3(void) {
    /* Test Case 3 (salt e info vazios / zero) */
    uint8_t ikm[22];
    memset(ikm, 0x0b, sizeof(ikm));

    uint8_t expected_prk[32];
    hex2bin_custom("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04", expected_prk, 32, NULL);

    uint8_t expected_okm[42];
    hex2bin_custom("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", expected_okm, 42, NULL);

    uint8_t prk[32];
    int ret = hkdf_sha256_extract(prk, NULL, 0, ikm, sizeof(ikm));
    TEST_ASSERT(ret == 0, "HKDF Case 3 extract (salt vazio) retornou 0");
    TEST_ASSERT(memcmp(prk, expected_prk, 32) == 0, "HKDF Case 3 PRK com salt vazio confere");

    uint8_t okm[42];
    ret = hkdf_sha256_expand(okm, sizeof(okm), NULL, 0, prk);
    TEST_ASSERT(ret == 0, "HKDF Case 3 expand (info vazio) retornou 0");
    TEST_ASSERT(memcmp(okm, expected_okm, 42) == 0, "HKDF Case 3 OKM confere");

    return 0;
}

/* ========================================================================= */
/* 2. TESTES RECOVERY KEY BIP-39 (Vetores Oficiais Trezor e Robustez)        */
/* ========================================================================= */
static int test_bip39_trezor_vectors(void) {
    struct {
        const char *hex_entropy;
        const char *mnemonic;
    } vectors[] = {
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
        },
        {
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
        },
        {
            "8080808080808080808080808080808080808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"
        },
        {
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
        },
        {
            "68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
            "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length"
        },
        {
            "9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863",
            "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside"
        },
        {
            "066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad",
            "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform"
        },
        {
            "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
            "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold"
        }
    };

    size_t count = sizeof(vectors) / sizeof(vectors[0]);
    for (size_t i = 0; i < count; i++) {
        uint8_t expected_entropy[32];
        hex2bin_custom(vectors[i].hex_entropy, expected_entropy, 32, NULL);

        /* 1. Entropia -> Mnemonic */
        char m_out[BIP39_MAX_MNEMONIC_LEN];
        int ret = recovery_key_entropy_to_mnemonic(expected_entropy, m_out, sizeof(m_out));
        TEST_ASSERT(ret == 0, "Conversao entropy->mnemonic bem-sucedida");
        if (strcmp(m_out, vectors[i].mnemonic) != 0) {
            fprintf(stderr, "Vetor %zu falhou:\n  Esperado: [%s]\n  Obtido:   [%s]\n", i, vectors[i].mnemonic, m_out);
        }
        TEST_ASSERT(strcmp(m_out, vectors[i].mnemonic) == 0, "Mnemonic gerado confere com vetor Trezor");

        /* 2. Mnemonic -> Entropia */
        uint8_t ent_out[32];
        ret = recovery_key_mnemonic_to_entropy(vectors[i].mnemonic, ent_out);
        TEST_ASSERT(ret == 0, "Conversao mnemonic->entropy bem-sucedida");
        TEST_ASSERT(memcmp(ent_out, expected_entropy, 32) == 0, "Entropia recuperada confere com original");

        /* 3. Validacao de frase */
        ret = recovery_key_validate_mnemonic(vectors[i].mnemonic);
        TEST_ASSERT(ret == 1, "Mnemonic valido passa na validacao");
    }

    return 0;
}

static int test_bip39_validation_and_normalization(void) {
    /* Teste: Palavra fora do dicionario */
    const char *bad_word = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon foobar";
    uint8_t ent[32];
    int ret = recovery_key_mnemonic_to_entropy(bad_word, ent);
    TEST_ASSERT(ret == RECOVERY_KEY_ERR_WORD_NOT_FOUND, "Palavra invalida rejeitada com RECOVERY_KEY_ERR_WORD_NOT_FOUND");

    /* Teste: Checksum corrompido (ultima palavra "art" alterada para "abandon") */
    const char *bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    ret = recovery_key_mnemonic_to_entropy(bad_checksum, ent);
    TEST_ASSERT(ret == RECOVERY_KEY_ERR_CHECKSUM_INVALID, "Checksum corrompido rejeitado com RECOVERY_KEY_ERR_CHECKSUM_INVALID");

    /* Teste: Contagem incorreta de palavras (23 palavras) */
    const char *too_few = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    ret = recovery_key_mnemonic_to_entropy(too_few, ent);
    TEST_ASSERT(ret == RECOVERY_KEY_ERR_INVALID_WORD_COUNT, "23 palavras rejeitadas com RECOVERY_KEY_ERR_INVALID_WORD_COUNT");

    /* Teste: Normalizacao de espacos, quebras de linha e maiusculas */
    const char *unnormalized = "  ABANDON\tabandon   abandon abandon\n abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ART \n";
    uint8_t expected_entropy[32] = {0};
    ret = recovery_key_mnemonic_to_entropy(unnormalized, ent);
    TEST_ASSERT(ret == 0, "Mnemonic com maiusculas e espacos irregulares aceito e normalizado");
    TEST_ASSERT(memcmp(ent, expected_entropy, 32) == 0, "Entropia extraida de mnemonic normalizado confere");

    return 0;
}

/* ========================================================================= */
/* 3. TESTES KEY WRAPPING (DEK, KEK Slot 0, KEK Slot 1, AEAD XChaCha20)       */
/* ========================================================================= */
static int test_key_wrapping_roundtrip(void) {
    uint8_t dek[KEY_WRAPPING_DEK_BYTES];
    int ret = key_wrapping_generate_dek(dek);
    TEST_ASSERT(ret == 0, "Geracao de DEK bem-sucedida");

    /* Slot 0: KEK derivada de senha + hardware */
    uint8_t k_pwd[32];
    randombytes_buf(k_pwd, sizeof(k_pwd));
    uint8_t k_hw[32];
    randombytes_buf(k_hw, sizeof(k_hw));
    uint8_t slot0_salt[32];
    randombytes_buf(slot0_salt, sizeof(slot0_salt));

    uint8_t kek_slot0[32];
    ret = key_wrapping_derive_kek_slot0(k_pwd, k_hw, sizeof(k_hw), slot0_salt, kek_slot0);
    TEST_ASSERT(ret == 0, "Derivacao KEK Slot 0 bem-sucedida");

    /* Wrap no Slot 0 */
    uint8_t nonce_slot0[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped_slot0[KEY_WRAPPING_WRAPPED_BYTES];
    const char *aad_str = "slot0_test_aad";
    ret = key_wrapping_wrap(dek, kek_slot0, (const uint8_t *)aad_str, strlen(aad_str), nonce_slot0, wrapped_slot0);
    TEST_ASSERT(ret == 0, "Encapsulamento (wrap) no Slot 0 bem-sucedido");

    /* Unwrap no Slot 0 */
    uint8_t recovered_dek_0[KEY_WRAPPING_DEK_BYTES];
    ret = key_wrapping_unwrap(wrapped_slot0, kek_slot0, nonce_slot0, (const uint8_t *)aad_str, strlen(aad_str), recovered_dek_0);
    TEST_ASSERT(ret == 0, "Desencapsulamento (unwrap) no Slot 0 bem-sucedido");
    TEST_ASSERT(memcmp(dek, recovered_dek_0, KEY_WRAPPING_DEK_BYTES) == 0, "DEK recuperada confere integralmente com original");

    /* Slot 1: KEK derivada de Recovery Key (BIP-39) */
    uint8_t recovery_entropy[32];
    randombytes_buf(recovery_entropy, sizeof(recovery_entropy));
    uint8_t slot1_salt[32];
    randombytes_buf(slot1_salt, sizeof(slot1_salt));

    uint8_t kek_slot1[32];
    ret = key_wrapping_derive_kek_slot1(recovery_entropy, slot1_salt, kek_slot1);
    TEST_ASSERT(ret == 0, "Derivacao KEK Slot 1 bem-sucedida");

    /* Wrap no Slot 1 com a MESMA DEK */
    uint8_t nonce_slot1[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped_slot1[KEY_WRAPPING_WRAPPED_BYTES];
    ret = key_wrapping_wrap(dek, kek_slot1, NULL, 0, nonce_slot1, wrapped_slot1);
    TEST_ASSERT(ret == 0, "Encapsulamento (wrap) no Slot 1 bem-sucedido");

    /* Unwrap no Slot 1 */
    uint8_t recovered_dek_1[KEY_WRAPPING_DEK_BYTES];
    ret = key_wrapping_unwrap(wrapped_slot1, kek_slot1, nonce_slot1, NULL, 0, recovered_dek_1);
    TEST_ASSERT(ret == 0, "Desencapsulamento (unwrap) no Slot 1 bem-sucedido");
    TEST_ASSERT(memcmp(dek, recovered_dek_1, KEY_WRAPPING_DEK_BYTES) == 0, "DEK recuperada no Slot 1 confere com original");

    /* Teste de rejeicao: KEK errada */
    uint8_t bad_kek[32];
    randombytes_buf(bad_kek, sizeof(bad_kek));
    uint8_t fail_dek[32];
    ret = key_wrapping_unwrap(wrapped_slot0, bad_kek, nonce_slot0, (const uint8_t *)aad_str, strlen(aad_str), fail_dek);
    TEST_ASSERT(ret != 0, "Unwrap com KEK incorreta rejeitado com erro");

    /* Teste de rejeicao: Adulteracao de 1 bit no ciphertext */
    wrapped_slot0[5] ^= 0x01;
    ret = key_wrapping_unwrap(wrapped_slot0, kek_slot0, nonce_slot0, (const uint8_t *)aad_str, strlen(aad_str), fail_dek);
    TEST_ASSERT(ret != 0, "Unwrap com ciphertext adulterado rejeitado por falha de Poly1305 MAC");
    wrapped_slot0[5] ^= 0x01; /* restaurar */

    /* Teste de rejeicao: Adulteracao no AAD */
    const char *bad_aad = "bad_aad";
    ret = key_wrapping_unwrap(wrapped_slot0, kek_slot0, nonce_slot0, (const uint8_t *)bad_aad, strlen(bad_aad), fail_dek);
    TEST_ASSERT(ret != 0, "Unwrap com AAD adulterado rejeitado");

    /* Higiene de memoria */
    sodium_memzero(dek, sizeof(dek));
    sodium_memzero(k_pwd, sizeof(k_pwd));
    sodium_memzero(k_hw, sizeof(k_hw));
    sodium_memzero(kek_slot0, sizeof(kek_slot0));
    sodium_memzero(recovery_entropy, sizeof(recovery_entropy));
    sodium_memzero(kek_slot1, sizeof(kek_slot1));
    sodium_memzero(recovered_dek_0, sizeof(recovered_dek_0));
    sodium_memzero(recovered_dek_1, sizeof(recovered_dek_1));

    return 0;
}

/* ========================================================================= */
/* 4. TESTES CONTAINER V2, SERIALIZACAO E INDEPENDENCIA DE SLOTS             */
/* ========================================================================= */
static int test_vault_v2_container_and_serialization(void) {
    VaultV2Container vault;
    int ret = vault_v2_init(&vault);
    TEST_ASSERT(ret == 0, "vault_v2_init bem-sucedido");
    TEST_ASSERT(vault.version == 2, "Versao do cofre eh 2");
    TEST_ASSERT(memcmp(vault.magic, VAULT_V2_MAGIC, VAULT_V2_MAGIC_LEN) == 0, "Magic eh VAULTV02");

    /* Criar DEK */
    uint8_t dek[32];
    key_wrapping_generate_dek(dek);

    /* Configurar Slot 0 */
    uint8_t slot0_salt[32], nonce0[24], wrapped0[48], kek0[32];
    randombytes_buf(slot0_salt, 32);
    uint8_t pwd_key[32];
    randombytes_buf(pwd_key, 32);
    key_wrapping_derive_kek_slot0(pwd_key, NULL, 0, slot0_salt, kek0);

    uint8_t aad0[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_len = 0;
    vault_v2_compute_slot_aad(&vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0, &aad0_len);
    key_wrapping_wrap(dek, kek0, aad0, aad0_len, nonce0, wrapped0);
    vault_v2_set_slot(&vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, slot0_salt, nonce0, wrapped0);

    /* Configurar Slot 1 (Recovery Key) */
    uint8_t rec_entropy[32], slot1_salt[32], nonce1[24], wrapped1[48], kek1[32];
    randombytes_buf(rec_entropy, 32);
    randombytes_buf(slot1_salt, 32);
    key_wrapping_derive_kek_slot1(rec_entropy, slot1_salt, kek1);

    uint8_t aad1[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad1_len = 0;
    vault_v2_compute_slot_aad(&vault, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, aad1, &aad1_len);
    key_wrapping_wrap(dek, kek1, aad1, aad1_len, nonce1, wrapped1);
    vault_v2_set_slot(&vault, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, slot1_salt, nonce1, wrapped1);

    /* Cifrar Payload Secreto com a DEK */
    const char *secret_payload = "SEGREDO_DE_PRODUCAO: senhas do banco de dados e certificados!";
    size_t secret_len = strlen(secret_payload) + 1;
    ret = vault_v2_encrypt_payload(&vault, (const uint8_t *)secret_payload, secret_len, dek);
    TEST_ASSERT(ret == 0, "vault_v2_encrypt_payload bem-sucedido");
    TEST_ASSERT(vault.payload_len == secret_len + crypto_aead_xchacha20poly1305_ietf_ABYTES, "Payload len confere");

    /* Serializar o contêiner */
    uint8_t *serialized = NULL;
    size_t serialized_len = 0;
    ret = vault_v2_serialize(&vault, &serialized, &serialized_len);
    TEST_ASSERT(ret == 0 && serialized != NULL, "Serializacao do cofre V2 bem-sucedida");

    /* Desserializar em novo contêiner */
    VaultV2Container loaded_vault;
    ret = vault_v2_deserialize(serialized, serialized_len, &loaded_vault);
    TEST_ASSERT(ret == 0, "Desserializacao do cofre V2 bem-sucedida");
    TEST_ASSERT(loaded_vault.version == 2, "Versao carregada eh 2");
    TEST_ASSERT(loaded_vault.slots_count == 2, "2 slots carregados");
    TEST_ASSERT(memcmp(loaded_vault.uuid, vault.uuid, 16) == 0, "UUID carregado identico");

    /* Decifrar payload do loaded_vault via Slot 0 */
    VaultV2Slot slot0_out;
    ret = vault_v2_get_slot(&loaded_vault, 0, &slot0_out);
    TEST_ASSERT(ret == 0, "Slot 0 obtido com sucesso");

    uint8_t slot0_check_aad[VAULT_V2_SLOT_AAD_BYTES];
    size_t slot0_check_aad_len = 0;
    vault_v2_compute_slot_aad(&loaded_vault, 0, slot0_out.slot_type, slot0_check_aad, &slot0_check_aad_len);

    uint8_t dek_from_slot0[32];
    ret = key_wrapping_unwrap(slot0_out.wrapped_dek, kek0, slot0_out.nonce, slot0_check_aad, slot0_check_aad_len, dek_from_slot0);
    TEST_ASSERT(ret == 0, "DEK desencapsulada com sucesso via Slot 0");
    TEST_ASSERT(memcmp(dek, dek_from_slot0, 32) == 0, "DEK do Slot 0 coincide com a original");

    uint8_t *decrypted_data = NULL;
    size_t decrypted_len = 0;
    ret = vault_v2_decrypt_payload(&loaded_vault, dek_from_slot0, &decrypted_data, &decrypted_len);
    TEST_ASSERT(ret == 0, "Decifracao do payload via DEK do Slot 0 bem-sucedida");
    TEST_ASSERT(decrypted_len == secret_len, "Tamanho decifrado confere");
    TEST_ASSERT(strcmp((char *)decrypted_data, secret_payload) == 0, "Conteudo decifrado confere com o original");
    free(decrypted_data);

    /* Decifrar payload do loaded_vault via Slot 1 (Recovery Key) */
    VaultV2Slot slot1_out;
    ret = vault_v2_get_slot(&loaded_vault, 1, &slot1_out);
    TEST_ASSERT(ret == 0, "Slot 1 obtido com sucesso");

    uint8_t slot1_check_aad[VAULT_V2_SLOT_AAD_BYTES];
    size_t slot1_check_aad_len = 0;
    vault_v2_compute_slot_aad(&loaded_vault, 1, slot1_out.slot_type, slot1_check_aad, &slot1_check_aad_len);

    uint8_t dek_from_slot1[32];
    ret = key_wrapping_unwrap(slot1_out.wrapped_dek, kek1, slot1_out.nonce, slot1_check_aad, slot1_check_aad_len, dek_from_slot1);
    TEST_ASSERT(ret == 0, "DEK desencapsulada com sucesso via Slot 1 (Recovery Key)");
    TEST_ASSERT(memcmp(dek, dek_from_slot1, 32) == 0, "DEK do Slot 1 coincide com a original");

    decrypted_data = NULL;
    decrypted_len = 0;
    ret = vault_v2_decrypt_payload(&loaded_vault, dek_from_slot1, &decrypted_data, &decrypted_len);
    TEST_ASSERT(ret == 0, "Decifracao do payload via DEK do Slot 1 bem-sucedida");
    TEST_ASSERT(strcmp((char *)decrypted_data, secret_payload) == 0, "Conteudo decifrado via Slot 1 confere");
    free(decrypted_data);

    /* ===================================================================== */
    /* TESTE DE INDEPENDENCIA DE SLOTS (Rotacao de Senha Mestra)             */
    /* ===================================================================== */
    /*
     * O usuario troca a senha mestra.
     * Gera nova chave pwd_key_nova e nova KEK0_nova.
     * Re-encapsula a DEK (sem tocar no payload e sem tocar no Slot 1).
     * Salva apenas o novo Slot 0.
     */
    uint8_t new_pwd_key[32];
    randombytes_buf(new_pwd_key, 32);
    uint8_t new_slot0_salt[32];
    randombytes_buf(new_slot0_salt, 32);
    uint8_t new_kek0[32];
    key_wrapping_derive_kek_slot0(new_pwd_key, NULL, 0, new_slot0_salt, new_kek0);

    uint8_t new_nonce0[24], new_wrapped0[48];
    key_wrapping_wrap(dek, new_kek0, aad0, aad0_len, new_nonce0, new_wrapped0);

    /* Atualiza apenas o Slot 0 no contêiner carregado */
    ret = vault_v2_set_slot(&loaded_vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, new_slot0_salt, new_nonce0, new_wrapped0);
    TEST_ASSERT(ret == 0, "Atualizacao do Slot 0 sem re-cifragem de payload bem-sucedida");

    /* Re-serializar e desserializar para simular gravacao e recarga */
    uint8_t *re_serialized = NULL;
    size_t re_serialized_len = 0;
    vault_v2_serialize(&loaded_vault, &re_serialized, &re_serialized_len);

    VaultV2Container rotated_vault;
    vault_v2_deserialize(re_serialized, re_serialized_len, &rotated_vault);

    /* 1. Senha antiga DEVE FALHAR ao abrir o Slot 0 */
    uint8_t bad_dek[32];
    ret = key_wrapping_unwrap(rotated_vault.slots[0].wrapped_dek, kek0, rotated_vault.slots[0].nonce, aad0, aad0_len, bad_dek);
    TEST_ASSERT(ret != 0, "Senha antiga falha ao desencapsular o Slot 0 atualizado");

    /* 2. Nova senha DEVE FUNCIONAR no Slot 0 */
    uint8_t unwrap_new_dek[32];
    ret = key_wrapping_unwrap(rotated_vault.slots[0].wrapped_dek, new_kek0, rotated_vault.slots[0].nonce, aad0, aad0_len, unwrap_new_dek);
    TEST_ASSERT(ret == 0, "Nova senha abre o Slot 0 com sucesso");
    TEST_ASSERT(memcmp(dek, unwrap_new_dek, 32) == 0, "DEK obtida com nova senha coincide");

    /* 3. Payload decifra perfeitamente com a nova senha (sem re-cifragem) */
    decrypted_data = NULL;
    ret = vault_v2_decrypt_payload(&rotated_vault, unwrap_new_dek, &decrypted_data, &decrypted_len);
    TEST_ASSERT(ret == 0, "Payload original decifra com sucesso apos rotacao do Slot 0 (AAD intacto)");
    TEST_ASSERT(strcmp((char *)decrypted_data, secret_payload) == 0, "Dados do payload preservados integralmente");
    free(decrypted_data);

    /* 4. Slot 1 (Recovery Key) continua 100% operacional */
    uint8_t slot1_rec_dek[32];
    ret = key_wrapping_unwrap(rotated_vault.slots[1].wrapped_dek, kek1, rotated_vault.slots[1].nonce, aad1, aad1_len, slot1_rec_dek);
    TEST_ASSERT(ret == 0, "Slot 1 (Recovery Key) permanece funcional e intacto apos rotacao da senha");
    TEST_ASSERT(memcmp(dek, slot1_rec_dek, 32) == 0, "DEK obtida via Recovery Key coincide");

    /* ===================================================================== */
    /* TESTES DE VINCULO CRIPTOGRAFICO DO AAD DO SLOT                        */
    /* (Identificador do cofre, Versao do formato e Finalidade criptografica)*/
    /* ===================================================================== */
    uint8_t tampered_aad[VAULT_V2_SLOT_AAD_BYTES];
    memcpy(tampered_aad, slot0_check_aad, slot0_check_aad_len);

    /* 1. Adulterar UUID do cofre (bytes 0..15) */
    tampered_aad[0] ^= 0x55;
    uint8_t dummy_dek[32];
    ret = key_wrapping_unwrap(slot0_out.wrapped_dek, kek0, slot0_out.nonce, tampered_aad, slot0_check_aad_len, dummy_dek);
    TEST_ASSERT(ret != 0, "Slot unwrap rejeitado quando UUID no AAD eh adulterado (prevencao de slot-swapping entre cofres)");
    tampered_aad[0] ^= 0x55;

    /* 2. Adulterar Versao do formato (bytes 16..19) */
    tampered_aad[16] ^= 0x01;
    ret = key_wrapping_unwrap(slot0_out.wrapped_dek, kek0, slot0_out.nonce, tampered_aad, slot0_check_aad_len, dummy_dek);
    TEST_ASSERT(ret != 0, "Slot unwrap rejeitado quando Versao no AAD eh adulterada (prevencao de confusao de versao)");
    tampered_aad[16] ^= 0x01;

    /* 3. Adulterar Slot ID (bytes 20..21) */
    tampered_aad[20] ^= 0x01;
    ret = key_wrapping_unwrap(slot0_out.wrapped_dek, kek0, slot0_out.nonce, tampered_aad, slot0_check_aad_len, dummy_dek);
    TEST_ASSERT(ret != 0, "Slot unwrap rejeitado quando Slot ID no AAD eh adulterado (prevencao de reposicionamento de slots)");
    tampered_aad[20] ^= 0x01;

    /* 4. Adulterar Finalidade Criptografica / Slot Type (bytes 22..23) */
    tampered_aad[22] ^= 0x01;
    ret = key_wrapping_unwrap(slot0_out.wrapped_dek, kek0, slot0_out.nonce, tampered_aad, slot0_check_aad_len, dummy_dek);
    TEST_ASSERT(ret != 0, "Slot unwrap rejeitado quando Finalidade Criptografica no AAD eh adulterada");
    tampered_aad[22] ^= 0x01;

    /* ===================================================================== */
    /* TESTES DE RESISTENCIA A ADULTERACAO E ENTRADAS CORROMPIDAS            */
    /* ===================================================================== */
    /* Teste de rejeicao: Magic invalido */
    re_serialized[0] = 'X';
    VaultV2Container bad_vault;
    ret = vault_v2_deserialize(re_serialized, re_serialized_len, &bad_vault);
    TEST_ASSERT(ret == -1, "Desserializacao com magic incorreto rejeitada");
    re_serialized[0] = 'V';

    /* Teste de rejeicao: Versao incompativel (version = 3) */
    re_serialized[8] = 3;
    ret = vault_v2_deserialize(re_serialized, re_serialized_len, &bad_vault);
    TEST_ASSERT(ret == -2, "Desserializacao com versao superior rejeitada com codigo -2");
    re_serialized[8] = 2;

    /* Teste de rejeicao: Buffer truncado */
    ret = vault_v2_deserialize(re_serialized, 40, &bad_vault);
    TEST_ASSERT(ret == -1, "Buffer truncado rejeitado com seguranca");

    /* Limpeza de memoria */
    sodium_memzero(dek, sizeof(dek));
    sodium_memzero(kek0, sizeof(kek0));
    sodium_memzero(pwd_key, sizeof(pwd_key));
    sodium_memzero(rec_entropy, sizeof(rec_entropy));
    sodium_memzero(kek1, sizeof(kek1));
    sodium_memzero(dek_from_slot0, sizeof(dek_from_slot0));
    sodium_memzero(dek_from_slot1, sizeof(dek_from_slot1));
    sodium_memzero(new_pwd_key, sizeof(new_pwd_key));
    sodium_memzero(new_kek0, sizeof(new_kek0));
    sodium_memzero(unwrap_new_dek, sizeof(unwrap_new_dek));
    sodium_memzero(slot1_rec_dek, sizeof(slot1_rec_dek));

    free(serialized);
    free(re_serialized);
    vault_v2_free(&vault);
    vault_v2_free(&loaded_vault);
    vault_v2_free(&rotated_vault);

    return 0;
}

/* ========================================================================= */
/* MAIN RUNNER                                                               */
/* ========================================================================= */
int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "Erro critico: Falha ao inicializar libsodium!\n");
        return 1;
    }

    printf("======================================================================\n");
    printf(" SUITE DE TESTES CRIPTOGRAFICOS V2 (FASE 3.6)\n");
    printf("======================================================================\n");

    printf("\n[1/4] Executando testes HKDF-SHA256 (RFC 5869)...\n");
    if (test_hkdf_rfc5869_case1() != 0) return 1;
    if (test_hkdf_rfc5869_case2() != 0) return 1;
    if (test_hkdf_rfc5869_case3() != 0) return 1;
    printf("  -> HKDF-SHA256: Todos os casos RFC 5869 passaram com sucesso.\n");

    printf("\n[2/4] Executando testes Recovery Key BIP-39 (Vetores Trezor e Validacao)...\n");
    if (test_bip39_trezor_vectors() != 0) return 1;
    if (test_bip39_validation_and_normalization() != 0) return 1;
    printf("  -> BIP-39: Vetores oficiais e casos de erro passaram com sucesso.\n");

    printf("\n[3/4] Executando testes de Key Wrapping (DEK, KEK Slot 0/1, AEAD)...\n");
    if (test_key_wrapping_roundtrip() != 0) return 1;
    printf("  -> Key Wrapping: Round-trip e deteccao de adulteracao passaram.\n");

    printf("\n[4/4] Executando testes Container V2, Serializacao e Independencia de Slots...\n");
    if (test_vault_v2_container_and_serialization() != 0) return 1;
    printf("  -> Container V2: Serializacao, AAD e Independencia de Slots passaram.\n");

    printf("\n======================================================================\n");
    printf("\033[32m[SUCESSO COMPLETO]\033[0m %d/%d assercoes criptograficas validadas.\n", g_tests_passed, g_tests_run);
    printf("======================================================================\n");

    return 0;
}
