#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sodium.h>
#include "../core/crypto_v2/vault_v2.h"
#include "../core/crypto_v2/key_wrapping.h"
#include "../core/crypto_v2/recovery_key.h"
#include "../core/recovery_v2/recovery.h"
#include "../core/recovery_v2/recovery_session.h"
#include "../core/recovery_v2/reprovision.h"

static const uint8_t HW_FACTOR_OLD[32] = {
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48
};

static const uint8_t HW_FACTOR_NEW[32] = {
    0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
    0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
    0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68
};

static const char *SAMPLE_PAYLOAD = "CONFIDENCIAL: token_bancario=99887766, segredo=FASE_3.8_SUCESSO";

static int cmd_create_vault(const char *vault_path, const char *password, const char *mnemonic_path) {
    VaultV2Container vault;
    if (vault_v2_init(&vault) != 0) {
        return 1;
    }

    uint8_t dek[KEY_WRAPPING_DEK_BYTES];
    key_wrapping_generate_dek(dek);

    /* Slot 0 */
    uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES];
    if (crypto_pwhash(k_pwd, sizeof(k_pwd),
                      password, strlen(password),
                      vault.master_salt,
                      vault.kdf_opslimit, (size_t)vault.kdf_memlimit,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        return 2;
    }

    uint8_t slot0_salt[KEY_WRAPPING_SALT_BYTES];
    randombytes_buf(slot0_salt, sizeof(slot0_salt));

    uint8_t kek0[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot0(k_pwd, HW_FACTOR_OLD, sizeof(HW_FACTOR_OLD), slot0_salt, kek0);
    sodium_memzero(k_pwd, sizeof(k_pwd));

    uint8_t aad0[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_len = 0;
    vault_v2_compute_slot_aad(&vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0, &aad0_len);

    uint8_t nonce0[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped0[KEY_WRAPPING_WRAPPED_BYTES];
    key_wrapping_wrap(dek, kek0, aad0, aad0_len, nonce0, wrapped0);
    sodium_memzero(kek0, sizeof(kek0));

    vault_v2_set_slot(&vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, slot0_salt, nonce0, wrapped0);

    /* Slot 1 */
    uint8_t entropy[BIP39_ENTROPY_BYTES];
    bip39_generate_entropy(entropy);

    char mnemonic[BIP39_MAX_MNEMONIC_LEN];
    bip39_entropy_to_mnemonic(entropy, mnemonic, sizeof(mnemonic));

    uint8_t slot1_salt[KEY_WRAPPING_SALT_BYTES];
    randombytes_buf(slot1_salt, sizeof(slot1_salt));

    uint8_t kek1[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot1(entropy, slot1_salt, kek1);
    sodium_memzero(entropy, sizeof(entropy));

    uint8_t aad1[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad1_len = 0;
    vault_v2_compute_slot_aad(&vault, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, aad1, &aad1_len);

    uint8_t nonce1[KEY_WRAPPING_NONCE_BYTES];
    uint8_t wrapped1[KEY_WRAPPING_WRAPPED_BYTES];
    key_wrapping_wrap(dek, kek1, aad1, aad1_len, nonce1, wrapped1);
    sodium_memzero(kek1, sizeof(kek1));

    vault_v2_set_slot(&vault, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, slot1_salt, nonce1, wrapped1);

    /* Encrypt payload */
    vault_v2_encrypt_payload(&vault, (const uint8_t *)SAMPLE_PAYLOAD, strlen(SAMPLE_PAYLOAD), dek);
    sodium_memzero(dek, sizeof(dek));

    /* Serialize to file */
    uint8_t *ser = NULL;
    size_t ser_len = 0;
    vault_v2_serialize(&vault, &ser, &ser_len);

    FILE *f = fopen(vault_path, "wb");
    if (!f) {
        free(ser);
        vault_v2_free(&vault);
        return 3;
    }
    fwrite(ser, 1, ser_len, f);
    fclose(f);
    free(ser);
    vault_v2_free(&vault);

    FILE *mf = fopen(mnemonic_path, "w");
    if (!mf) {
        return 4;
    }
    fputs(mnemonic, mf);
    fclose(mf);

    return 0;
}

static int cmd_reprovision(const char *vault_path, const char *mnemonic, const char *new_password, int fault_point) {
    FILE *f = fopen(vault_path, "rb");
    if (!f) return 10;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t *buf = (uint8_t *)malloc(fsize);
    if (!buf) {
        fclose(f);
        return 11;
    }
    if (fread(buf, 1, fsize, f) != (size_t)fsize) {
        free(buf);
        fclose(f);
        return 12;
    }
    fclose(f);

    VaultV2Container vault;
    if (vault_v2_deserialize(buf, fsize, &vault) != 0) {
        free(buf);
        return 13;
    }
    free(buf);

    RecoverySession session;
    recovery_v2_session_init(&session);

    int beg = recovery_v2_begin_session(&session, &vault, mnemonic);
    if (beg != RECOVERY_V2_OK) {
        vault_v2_free(&vault);
        return 14;
    }

    int prep = recovery_v2_prepare_reprovision(&session, NULL, HW_FACTOR_NEW,
                                               new_password, strlen(new_password),
                                               new_password, strlen(new_password),
                                               0, 0);
    if (prep != RECOVERY_V2_OK) {
        recovery_v2_end_session(&session);
        vault_v2_free(&vault);
        return 15;
    }

    int com = recovery_v2_commit_reprovision_with_fault(&session, vault_path, (ReprovisionFaultPoint)fault_point);

    recovery_v2_end_session(&session);
    vault_v2_free(&vault);

    if (com == RECOVERY_V2_OK) return 0;
    if (com == RECOVERY_V2_ERR_FAULT_INJECTED) return 99;
    return 16;
}

static int cmd_verify_vault(const char *vault_path, const char *mnemonic, const char *expected_mode, const char *password) {
    FILE *f = fopen(vault_path, "rb");
    if (!f) return 20;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t *buf = (uint8_t *)malloc(fsize);
    if (!buf) {
        fclose(f);
        return 21;
    }
    if (fread(buf, 1, fsize, f) != (size_t)fsize) {
        free(buf);
        fclose(f);
        return 22;
    }
    fclose(f);

    VaultV2Container vault;
    if (vault_v2_deserialize(buf, fsize, &vault) != 0) {
        free(buf);
        return 23;
    }
    free(buf);

    /* 1. Valida Slot 1 com Recovery Key */
    uint8_t dek1[KEY_WRAPPING_DEK_BYTES];
    if (recovery_v2_unlock_dek(&vault, mnemonic, dek1) != RECOVERY_V2_OK) {
        vault_v2_free(&vault);
        return 24;
    }

    uint8_t *pt1 = NULL;
    size_t pt1_len = 0;
    if (vault_v2_decrypt_payload(&vault, dek1, &pt1, &pt1_len) != 0) {
        vault_v2_free(&vault);
        return 25;
    }
    if (pt1_len != strlen(SAMPLE_PAYLOAD) || memcmp(pt1, SAMPLE_PAYLOAD, pt1_len) != 0) {
        sodium_memzero(pt1, pt1_len);
        free(pt1);
        vault_v2_free(&vault);
        return 26;
    }
    sodium_memzero(pt1, pt1_len);
    free(pt1);

    /* 2. Valida Slot 0 conforme expected_mode ("old" ou "new") */
    const uint8_t *expected_hw = (strcmp(expected_mode, "new") == 0) ? HW_FACTOR_NEW : HW_FACTOR_OLD;

    uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES];
    if (crypto_pwhash(k_pwd, sizeof(k_pwd),
                      password, strlen(password),
                      vault.master_salt,
                      vault.kdf_opslimit, (size_t)vault.kdf_memlimit,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        vault_v2_free(&vault);
        return 27;
    }

    uint8_t kek0[KEY_WRAPPING_KEK_BYTES];
    key_wrapping_derive_kek_slot0(k_pwd, expected_hw, 32, vault.slots[0].slot_salt, kek0);
    sodium_memzero(k_pwd, sizeof(k_pwd));

    uint8_t aad0[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_len = 0;
    vault_v2_compute_slot_aad(&vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0, &aad0_len);

    uint8_t dek0[KEY_WRAPPING_DEK_BYTES];
    int unwrap0 = key_wrapping_unwrap(vault.slots[0].wrapped_dek, kek0, vault.slots[0].nonce, aad0, aad0_len, dek0);
    sodium_memzero(kek0, sizeof(kek0));

    if (unwrap0 != 0) {
        vault_v2_free(&vault);
        return 28;
    }

    if (sodium_memcmp(dek0, dek1, KEY_WRAPPING_DEK_BYTES) != 0) {
        vault_v2_free(&vault);
        return 29;
    }

    vault_v2_free(&vault);
    return 0;
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) {
        return 1;
    }

    if (argc < 2) {
        fprintf(stderr, "Uso: %s <create_vault|reprovision|verify_vault> [args...]\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "create_vault") == 0) {
        if (argc < 5) return 1;
        return cmd_create_vault(argv[2], argv[3], argv[4]);
    } else if (strcmp(argv[1], "reprovision") == 0) {
        if (argc < 6) return 1;
        return cmd_reprovision(argv[2], argv[3], argv[4], atoi(argv[5]));
    } else if (strcmp(argv[1], "verify_vault") == 0) {
        if (argc < 6) return 1;
        return cmd_verify_vault(argv[2], argv[3], argv[4], argv[5]);
    }

    return 1;
}
