#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <libgen.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <signal.h>
#include <sodium.h>
#include "reprovision.h"

static void check_crash_mode(void) {
    const char *cm = getenv("REPROVISION_CRASH_MODE");
    if (cm != NULL && strcmp(cm, "SIGKILL") == 0) {
        kill(getpid(), SIGKILL);
    }
}

static int fsync_parent_dir(const char *file_path) {
    if (file_path == NULL) {
        return -1;
    }
    char path_copy[1024];
    strncpy(path_copy, file_path, sizeof(path_copy) - 1);
    path_copy[sizeof(path_copy) - 1] = '\0';
    char *dir_name = dirname(path_copy);
    if (dir_name == NULL) {
        return -1;
    }

    int dir_fd = open(dir_name, O_RDONLY | O_DIRECTORY);
    if (dir_fd >= 0) {
        fsync(dir_fd);
        close(dir_fd);
        return 0;
    }
    return -1;
}

static int write_all_bytes(int fd, const uint8_t *data, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return -1;
        }
        written += (size_t)n;
    }
    return 0;
}

static int backup_existing_vault(const char *vault_file_path) {
    if (access(vault_file_path, F_OK) != 0) {
        return 0; /* Arquivo canônico ainda não existia, nada para arquivar */
    }

    char backup_path[1024];
    if (snprintf(backup_path, sizeof(backup_path), "%s.old", vault_file_path) >= (int)sizeof(backup_path)) {
        return -1;
    }

    unlink(backup_path);

    /* Tenta hardlink atômico para eficiência */
    if (link(vault_file_path, backup_path) == 0) {
        chmod(backup_path, S_IRUSR | S_IWUSR);
        return 0;
    }

    /* Fallback para cópia integral com permissões restritas */
    int in_fd = open(vault_file_path, O_RDONLY);
    if (in_fd < 0) {
        return -1;
    }

    int out_fd = open(backup_path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    if (out_fd < 0) {
        close(in_fd);
        return -1;
    }
    fchmod(out_fd, S_IRUSR | S_IWUSR);

    uint8_t buffer[4096];
    ssize_t bytes_read;
    int success = 1;

    while ((bytes_read = read(in_fd, buffer, sizeof(buffer))) > 0) {
        if (write_all_bytes(out_fd, buffer, (size_t)bytes_read) != 0) {
            success = 0;
            break;
        }
    }

    if (bytes_read < 0) {
        success = 0;
    }
    if (fsync(out_fd) != 0) {
        success = 0;
    }

    close(in_fd);
    close(out_fd);
    sodium_memzero(buffer, sizeof(buffer));

    if (!success) {
        unlink(backup_path);
        return -1;
    }
    return 0;
}

static int verify_temp_vault_file(const char *temp_path,
                                  const uint8_t *expected_uuid,
                                  const uint8_t *expected_dek) {
    int fd = open(temp_path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        return -1;
    }

    size_t file_len = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(file_len);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t read_bytes = 0;
    while (read_bytes < file_len) {
        ssize_t n = read(fd, buf + read_bytes, file_len - read_bytes);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1;
        }
        read_bytes += (size_t)n;
    }
    close(fd);

    VaultV2Container test_vault;
    if (vault_v2_deserialize(buf, file_len, &test_vault) != 0) {
        free(buf);
        return -1;
    }
    free(buf);

    int ok = 1;
    if (test_vault.version != VAULT_V2_VERSION ||
        memcmp(test_vault.magic, VAULT_V2_MAGIC, VAULT_V2_MAGIC_LEN) != 0 ||
        memcmp(test_vault.uuid, expected_uuid, VAULT_V2_UUID_BYTES) != 0 ||
        test_vault.slots_count < 2) {
        ok = 0;
    }

    if (ok) {
        if (recovery_v2_verify_payload(&test_vault, expected_dek) != RECOVERY_V2_OK ||
            vault_v2_verify_hw_identity(&test_vault, expected_dek) != 0) {
            ok = 0;
        }
    }

    vault_v2_free(&test_vault);
    return ok ? 0 : -1;
}

static int prepare_reprovision_with_khw(RecoverySession *session,
                                        const uint8_t new_hw_factor[HARDWARE_V2_KEY_BYTES],
                                        const uint8_t *strict_dev_pub,
                                        const char *master_password,
                                        size_t master_password_len) {
    uint32_t ops = session->vault.kdf_opslimit;
    uint64_t mem = session->vault.kdf_memlimit;
    if (ops == 0) ops = crypto_pwhash_OPSLIMIT_INTERACTIVE;
    if (mem == 0) mem = crypto_pwhash_MEMLIMIT_INTERACTIVE;

    uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES];
    if (crypto_pwhash(k_pwd, sizeof(k_pwd),
                      master_password, master_password_len,
                      session->vault.master_salt,
                      ops, (size_t)mem,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        return RECOVERY_V2_ERR_KDF_FAILED;
    }

    uint8_t new_slot_salt[KEY_WRAPPING_SALT_BYTES];
    randombytes_buf(new_slot_salt, sizeof(new_slot_salt));

    uint8_t new_kek0[KEY_WRAPPING_KEK_BYTES];
    if (key_wrapping_derive_kek_slot0(k_pwd, new_hw_factor, HARDWARE_V2_KEY_BYTES,
                                     new_slot_salt, new_kek0) != 0) {
        sodium_memzero(k_pwd, sizeof(k_pwd));
        sodium_memzero(new_slot_salt, sizeof(new_slot_salt));
        return RECOVERY_V2_ERR_KDF_FAILED;
    }
    sodium_memzero(k_pwd, sizeof(k_pwd));

    if (session->has_staged_vault) {
        vault_v2_free(&session->staged_vault);
        session->has_staged_vault = 0;
    }

    if (recovery_v2_vault_clone(&session->vault, &session->staged_vault) != RECOVERY_V2_OK) {
        sodium_memzero(new_kek0, sizeof(new_kek0));
        sodium_memzero(new_slot_salt, sizeof(new_slot_salt));
        return RECOVERY_V2_ERR_MEM_ALLOC;
    }
    session->has_staged_vault = 1;

    uint8_t aad0[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_len = 0;
    vault_v2_compute_slot_aad(&session->staged_vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0, &aad0_len);

    uint8_t new_nonce[KEY_WRAPPING_NONCE_BYTES];
    uint8_t new_wrapped_dek[KEY_WRAPPING_WRAPPED_BYTES];
    if (key_wrapping_wrap(session->dek, new_kek0, aad0, aad0_len, new_nonce, new_wrapped_dek) != 0) {
        sodium_memzero(new_kek0, sizeof(new_kek0));
        vault_v2_free(&session->staged_vault);
        session->has_staged_vault = 0;
        return RECOVERY_V2_ERR_UNWRAP_FAILED;
    }

    vault_v2_set_slot(&session->staged_vault, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD,
                      new_slot_salt, new_nonce, new_wrapped_dek);

    if (strict_dev_pub != NULL) {
        if (vault_v2_set_hw_identity(&session->staged_vault, session->dek, strict_dev_pub) != 0) {
            sodium_memzero(new_kek0, sizeof(new_kek0));
            vault_v2_free(&session->staged_vault);
            session->has_staged_vault = 0;
            return RECOVERY_V2_ERR_VERIFICATION_FAILED;
        }
    }

    uint8_t check_dek[KEY_WRAPPING_DEK_BYTES];
    if (key_wrapping_unwrap(new_wrapped_dek, new_kek0, new_nonce, aad0, aad0_len, check_dek) != 0 ||
        sodium_memcmp(check_dek, session->dek, KEY_WRAPPING_DEK_BYTES) != 0 ||
        (strict_dev_pub != NULL && vault_v2_verify_hw_identity(&session->staged_vault, session->dek) != 0)) {
        sodium_memzero(check_dek, sizeof(check_dek));
        sodium_memzero(new_kek0, sizeof(new_kek0));
        vault_v2_free(&session->staged_vault);
        session->has_staged_vault = 0;
        return RECOVERY_V2_ERR_VERIFICATION_FAILED;
    }
    sodium_memzero(check_dek, sizeof(check_dek));
    sodium_memzero(new_kek0, sizeof(new_kek0));

    session->state = RECOVERY_STATE_REPROVISION_PENDING;
    return RECOVERY_V2_OK;
}

static int validate_reprovision_inputs(const RecoverySession *session,
                                       const char *master_password,
                                       size_t master_password_len,
                                       const char *confirm_password,
                                       size_t confirm_password_len,
                                       uint32_t kdf_opslimit,
                                       uint64_t kdf_memlimit) {
    if (session == NULL || master_password == NULL || master_password_len == 0 ||
        confirm_password == NULL || confirm_password_len == 0) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }
    if (master_password_len != confirm_password_len ||
        sodium_memcmp(master_password, confirm_password, master_password_len) != 0) {
        return RECOVERY_V2_ERR_PASSWORD_MISMATCH;
    }
    if (!recovery_v2_session_is_active(session)) {
        return RECOVERY_V2_ERR_SESSION_INVALID;
    }
    if (session->state != RECOVERY_STATE_UNLOCKED) {
        return RECOVERY_V2_ERR_BAD_STATE;
    }
    if (kdf_opslimit != 0 && kdf_opslimit != session->vault.kdf_opslimit) {
        return RECOVERY_V2_ERR_KDF_PARAM_MISMATCH;
    }
    if (kdf_memlimit != 0 && kdf_memlimit != session->vault.kdf_memlimit) {
        return RECOVERY_V2_ERR_KDF_PARAM_MISMATCH;
    }
    return RECOVERY_V2_OK;
}

int recovery_v2_prepare_reprovision(RecoverySession *session,
                                    const char *serial_port,
                                    const uint8_t *simulated_hw_factor,
                                    const char *master_password,
                                    size_t master_password_len,
                                    const char *confirm_password,
                                    size_t confirm_password_len,
                                    uint32_t kdf_opslimit,
                                    uint64_t kdf_memlimit) {
    int vrc = validate_reprovision_inputs(session, master_password, master_password_len,
                                          confirm_password, confirm_password_len,
                                          kdf_opslimit, kdf_memlimit);
    if (vrc != RECOVERY_V2_OK) {
        return vrc;
    }

    uint8_t new_hw_factor[HARDWARE_V2_KEY_BYTES];
    if (simulated_hw_factor != NULL) {
        memcpy(new_hw_factor, simulated_hw_factor, sizeof(new_hw_factor));
    } else if (serial_port != NULL) {
        int hw_res = hardware_v2_perform_session(serial_port, NULL,
                                                 session->vault.master_salt,
                                                 session->vault.uuid,
                                                 2000, new_hw_factor);
        if (hw_res != HARDWARE_V2_OK) {
            return RECOVERY_V2_ERR_HARDWARE_FAILED;
        }
    } else {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    int rc = prepare_reprovision_with_khw(session, new_hw_factor, NULL,
                                          master_password, master_password_len);
    sodium_memzero(new_hw_factor, sizeof(new_hw_factor));
    return rc;
}

int recovery_v2_prepare_reprovision_strict(RecoverySession *session,
                                           const char *serial_port,
                                           const char *identity_dir,
                                           const char *host_name,
                                           const uint8_t expected_dev_pub[32],
                                           const char *master_password,
                                           size_t master_password_len,
                                           const char *confirm_password,
                                           size_t confirm_password_len,
                                           uint32_t kdf_opslimit,
                                           uint64_t kdf_memlimit) {
    int vrc = validate_reprovision_inputs(session, master_password, master_password_len,
                                          confirm_password, confirm_password_len,
                                          kdf_opslimit, kdf_memlimit);
    if (vrc != RECOVERY_V2_OK) {
        return vrc;
    }
    if (serial_port == NULL || expected_dev_pub == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    hardware_v2_cand_req_t req;
    memset(&req, 0, sizeof(req));
    req.expected_policy = HW_V2_POLICY_PICOV02M_STRICT;
    req.port = serial_port;
    req.identity_dir = identity_dir;
    req.host_name = (host_name != NULL && host_name[0] != '\0') ? host_name : "default";
    memcpy(req.expected_dev_pub, expected_dev_pub, HARDWARE_V2_KEY_BYTES);
    memcpy(req.vault_uuid, session->vault.uuid, HARDWARE_V2_UUID_BYTES);
    memcpy(req.vault_salt, session->vault.master_salt, HARDWARE_V2_SALT_BYTES);
    req.timeout_ms = 12000u;

    uint8_t new_hw_factor[HARDWARE_V2_KEY_BYTES];
    if (hardware_v2_candidate_get_khw(&req, new_hw_factor, NULL) != HARDWARE_V2_OK) {
        sodium_memzero(new_hw_factor, sizeof(new_hw_factor));
        return RECOVERY_V2_ERR_HARDWARE_FAILED;
    }

    int rc = prepare_reprovision_with_khw(session, new_hw_factor, expected_dev_pub,
                                          master_password, master_password_len);
    sodium_memzero(new_hw_factor, sizeof(new_hw_factor));
    return rc;
}

int recovery_v2_commit_reprovision_with_fault(RecoverySession *session,
                                              const char *vault_file_path,
                                              ReprovisionFaultPoint fault_point) {
    if (session == NULL || vault_file_path == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    if (session->state != RECOVERY_STATE_REPROVISION_PENDING || !session->has_staged_vault) {
        return RECOVERY_V2_ERR_BAD_STATE;
    }

    /* 1. Bloqueio exclusivo contra operações concorrentes */
    char lock_path[1024];
    if (snprintf(lock_path, sizeof(lock_path), "%s.lock", vault_file_path) >= (int)sizeof(lock_path)) {
        return RECOVERY_V2_ERR_IO_FAILED;
    }

    int lock_fd = open(lock_path, O_RDWR | O_CREAT, S_IRUSR | S_IWUSR);
    if (lock_fd < 0) {
        return RECOVERY_V2_ERR_IO_FAILED;
    }

    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        close(lock_fd);
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            return RECOVERY_V2_ERR_CONCURRENCY;
        }
        return RECOVERY_V2_ERR_IO_FAILED;
    }

    /* Ponto de Injeção 1: Antes da criação do arquivo temporário */
    if (fault_point == REPROVISION_FAULT_BEFORE_TEMP_CREATE) {
        check_crash_mode();
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_FAULT_INJECTED;
    }

    /* 2. Serialização do cofre preparado */
    uint8_t *serialized = NULL;
    size_t serialized_len = 0;
    if (vault_v2_serialize(&session->staged_vault, &serialized, &serialized_len) != 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_MEM_ALLOC;
    }

    /* 3. Criação do arquivo temporário com permissões restritivas 0600 */
    char temp_path[1024];
    if (snprintf(temp_path, sizeof(temp_path), "%s.reprov.tmp.XXXXXX", vault_file_path) >= (int)sizeof(temp_path)) {
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_IO_FAILED;
    }

    int fd = mkstemp(temp_path);
    if (fd < 0) {
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_IO_FAILED;
    }
    fchmod(fd, S_IRUSR | S_IWUSR);

    /* Ponto de Injeção 2: Após a criação do arquivo temporário */
    if (fault_point == REPROVISION_FAULT_AFTER_TEMP_CREATE) {
        check_crash_mode();
        close(fd);
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_FAULT_INJECTED;
    }

    /* 4. Escrita segura com tratamento de interrupções e falhas */
    if (fault_point == REPROVISION_FAULT_DURING_WRITE) {
        size_t partial = serialized_len > 32 ? 32 : serialized_len / 2;
        write_all_bytes(fd, serialized, partial);
        check_crash_mode();
        close(fd);
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_FAULT_INJECTED;
    }

    if (write_all_bytes(fd, serialized, serialized_len) != 0) {
        close(fd);
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_IO_FAILED;
    }

    /* Ponto de Injeção 4: Após a escrita */
    if (fault_point == REPROVISION_FAULT_AFTER_WRITE) {
        check_crash_mode();
        close(fd);
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_FAULT_INJECTED;
    }

    /* 5. Sincronização dos blocos no disco via fsync() */
    if (fsync(fd) != 0) {
        close(fd);
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_IO_FAILED;
    }
    close(fd);

    /* Ponto de Injeção 5: Após fsync */
    if (fault_point == REPROVISION_FAULT_AFTER_FSYNC) {
        check_crash_mode();
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_FAULT_INJECTED;
    }

    /* 6. Leitura e verificação estrita do arquivo temporário antes de substituir o original */
    if (verify_temp_vault_file(temp_path, session->vault.uuid, session->dek) != 0) {
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_VERIFICATION_FAILED;
    }

    /* 7. Preservação de backup criptografado (.old) da geração anterior */
    if (backup_existing_vault(vault_file_path) != 0) {
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_IO_FAILED;
    }

    /* Ponto de Injeção 6: Antes da substituição atômica */
    if (fault_point == REPROVISION_FAULT_BEFORE_RENAME) {
        check_crash_mode();
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_FAULT_INJECTED;
    }

    /* 8. Substituição atômica via rename() POSIX */
    if (rename(temp_path, vault_file_path) != 0) {
        unlink(temp_path);
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_IO_FAILED;
    }

    /* Ponto de Injeção 7: Após a substituição atômica (Rename já ocorreu no disco) */
    if (fault_point == REPROVISION_FAULT_AFTER_RENAME) {
        check_crash_mode();
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_FAULT_INJECTED;
    }

    /* 9. Fsync no diretório pai para durabilidade dos metadados */
    fsync_parent_dir(vault_file_path);

    /* Ponto de Injeção 8: Durante a verificação final */
    if (fault_point == REPROVISION_FAULT_DURING_VERIFY) {
        check_crash_mode();
        free(serialized);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return RECOVERY_V2_ERR_FAULT_INJECTED;
    }

    /* 10. Transição consolidada */
    vault_v2_free(&session->vault);
    session->vault = session->staged_vault;
    session->has_staged_vault = 0; /* Propriedade assumida por session->vault */
    session->state = RECOVERY_STATE_COMMITTED;

    free(serialized);
    flock(lock_fd, LOCK_UN);
    close(lock_fd);
    return RECOVERY_V2_OK;
}

int recovery_v2_commit_reprovision(RecoverySession *session,
                                   const char *vault_file_path) {
    return recovery_v2_commit_reprovision_with_fault(session, vault_file_path, REPROVISION_FAULT_NONE);
}

int recovery_v2_abort_reprovision(RecoverySession *session) {
    if (session == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    if (session->state != RECOVERY_STATE_REPROVISION_PENDING) {
        return RECOVERY_V2_ERR_BAD_STATE;
    }

    if (session->has_staged_vault) {
        vault_v2_free(&session->staged_vault);
        session->has_staged_vault = 0;
    }

    session->state = RECOVERY_STATE_UNLOCKED;
    return RECOVERY_V2_OK;
}
