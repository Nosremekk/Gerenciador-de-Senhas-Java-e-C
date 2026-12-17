#define _POSIX_C_SOURCE 200809L
#include "vault_service_v2.h"
#include "crypto_v2/hkdf.h"
#include "crypto_v2/key_wrapping.h"
#include "crypto_v2/record_payload_v2.h"
#include "hardware_v2/hardware_v2.h"
#include "recovery_v2/recovery.h"
#include "recovery_v2/reprovision.h"
#include "migration_v2/migration.h"
#include "migration_v2/migration_journal.h"
#include "arquivo.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define VAULT_V2_MAX_FILE_BYTES (64U * 1024U * 1024U)
#define HW_PROBE_TIMEOUT_MS     1500
#define HW_SESSION_TIMEOUT_MS   3000

static int acquire_vault_lock(const char *base_dir) {
    if (base_dir == NULL) return -1;
    char lock_path[1100];
    snprintf(lock_path, sizeof(lock_path), "%s/.vault.lock", base_dir);
    int fd = open(lock_path, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return -1;

    for (int i = 0; i < 50; i++) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            return fd;
        }
        struct timespec ts = {0, 100000000L}; /* 100 ms */
        nanosleep(&ts, NULL);
    }
    close(fd);
    return -1;
}

static void release_vault_lock(int fd) {
    if (fd >= 0) {
        flock(fd, LOCK_UN);
        close(fd);
    }
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        written += (size_t)n;
    }
    return 0;
}

static int read_entire_file(const char *path, uint8_t **out_buf, size_t *out_len) {
    if (path == NULL || out_buf == NULL || out_len == NULL) return VS_ERR_NULL_PARAM;
    *out_buf = NULL;
    *out_len = 0;

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        if (errno == ENOENT) return VS_ERR_VAULT_NOT_FOUND;
        return VS_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || (uint64_t)st.st_size > VAULT_V2_MAX_FILE_BYTES) {
        close(fd);
        return VS_ERR_VAULT_CORRUPT;
    }

    size_t len = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (buf == NULL) {
        close(fd);
        return VS_ERR_MEM;
    }

    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, buf + total, len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            sodium_memzero(buf, len);
            free(buf);
            close(fd);
            return VS_ERR_IO;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);

    if (total != len) {
        sodium_memzero(buf, len);
        free(buf);
        return VS_ERR_VAULT_CORRUPT;
    }

    *out_buf = buf;
    *out_len = len;
    return VS_OK;
}

static int fsync_directory(const char *dir_path) {
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY);
    if (dfd < 0) return -1;
    int rc = fsync(dfd);
    close(dfd);
    return rc;
}

static void cleanup_finalized_migration_journal(const char *base_dir) {
    if (base_dir == NULL) return;
    char journal_path[1100];
    snprintf(journal_path, sizeof(journal_path), "%s/migration.journal", base_dir);
    MigrationJournal j;
    if (migration_journal_read(journal_path, &j) == MIGRATION_JOURNAL_ERR_OK &&
        j.state == MIGRATION_STATE_FINALIZED) {
        unlink(journal_path);
        (void)fsync_directory(base_dir);
    }
}

static int atomic_write_and_verify_vault(const char *base_dir,
                                         const VaultV2Container *vault,
                                         const uint8_t *expected_prev_sha256,
                                         uint8_t new_sha256_out[crypto_hash_sha256_BYTES]) {
    if (base_dir == NULL || vault == NULL) return VS_ERR_NULL_PARAM;

    char tmp_path[1100];
    char final_path[1100];
    snprintf(tmp_path, sizeof(tmp_path), "%s/vault.dat.tmp", base_dir);
    snprintf(final_path, sizeof(final_path), "%s/vault.dat", base_dir);

    /* Detecção de lost update: sob o lock exclusivo, verificar se vault.dat mudou em disco */
    if (expected_prev_sha256 != NULL) {
        uint8_t *cur_raw = NULL;
        size_t cur_len = 0;
        int rrc = read_entire_file(final_path, &cur_raw, &cur_len);
        if (rrc != VS_OK) {
            return rrc;
        }
        uint8_t cur_sha[crypto_hash_sha256_BYTES];
        crypto_hash_sha256(cur_sha, cur_raw, cur_len);
        sodium_memzero(cur_raw, cur_len);
        free(cur_raw);
        if (sodium_memcmp(cur_sha, expected_prev_sha256, crypto_hash_sha256_BYTES) != 0) {
            return VS_ERR_CONFLICT;
        }
    }

    uint8_t *serialized = NULL;
    size_t serialized_len = 0;
    if (vault_v2_serialize(vault, &serialized, &serialized_len) != 0) {
        return VS_ERR_IO;
    }

    uint8_t next_sha[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(next_sha, serialized, serialized_len);

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        sodium_memzero(serialized, serialized_len);
        free(serialized);
        return VS_ERR_IO;
    }

    if (write_all_fd(fd, serialized, serialized_len) != 0 || fsync(fd) != 0) {
        close(fd);
        unlink(tmp_path);
        sodium_memzero(serialized, serialized_len);
        free(serialized);
        return VS_ERR_IO;
    }
    close(fd);
    sodium_memzero(serialized, serialized_len);
    free(serialized);

    /* Reabrir do disco e verificar desserialização antes da promoção atômica */
    uint8_t *disk_buf = NULL;
    size_t disk_len = 0;
    if (read_entire_file(tmp_path, &disk_buf, &disk_len) != VS_OK) {
        unlink(tmp_path);
        return VS_ERR_IO;
    }

    VaultV2Container verify_vault;
    int deser_rc = vault_v2_deserialize(disk_buf, disk_len, &verify_vault);
    sodium_memzero(disk_buf, disk_len);
    free(disk_buf);
    if (deser_rc != 0) {
        unlink(tmp_path);
        return VS_ERR_VAULT_CORRUPT;
    }
    vault_v2_free(&verify_vault);

    if (rename(tmp_path, final_path) != 0) {
        unlink(tmp_path);
        return VS_ERR_IO;
    }

    (void)fsync_directory(base_dir);
    cleanup_finalized_migration_journal(base_dir);
    if (new_sha256_out != NULL) {
        memcpy(new_sha256_out, next_sha, crypto_hash_sha256_BYTES);
    }
    return VS_OK;
}

static int map_hw_error(int hw_rc) {
    switch (hw_rc) {
        case HARDWARE_V2_OK:                    return VS_OK;
        case HARDWARE_V2_ERR_TIMEOUT:           return VS_ERR_HW_TIMEOUT;
        case HARDWARE_V2_ERR_PHYS_TIMEOUT:      return VS_ERR_HW_PHYS_TIMEOUT;
        case HARDWARE_V2_ERR_PHYS_HELD:         return VS_ERR_HW_PHYS_HELD;
        case HARDWARE_V2_ERR_PIN_MISMATCH:      return VS_ERR_HW_PIN_MISMATCH;
        case HARDWARE_V2_ERR_UNAUTH_HOST:       return VS_ERR_HW_UNAUTH_HOST;
        case HARDWARE_V2_ERR_POP_REQUIRED:      return VS_ERR_HW_POP_REQUIRED;
        case HARDWARE_V2_ERR_NOT_PROVISIONED:   return VS_ERR_HW_NOT_PROVISIONED;
        case HARDWARE_V2_ERR_CRITICAL_FAIL:     return VS_ERR_HW_CRITICAL_FAIL;
        case HARDWARE_V2_ERR_OPEN_FAILED:
        case HARDWARE_V2_ERR_DISCONNECTED:      return VS_ERR_HW_NOT_CONNECTED;
        case HARDWARE_V2_ERR_DOWNGRADE_REJECTED:return VS_ERR_DOWNGRADE_REJECTED;
        case HARDWARE_V2_ERR_TEST_FW_REJECTED:  return VS_ERR_HW_TEST_FW_REJECTED;
        case HARDWARE_V2_ERR_AUTH_FAILED:       return VS_ERR_AUTH_FAILED;
        default:                                return VS_ERR_HW_FAILED;
    }
}

static int map_migration_error(int mig_rc) {
    switch (mig_rc) {
        case MIGRATION_OK:                      return VS_OK;
        case MIGRATION_ERR_CONCURRENCY:         return VS_ERR_VAULT_LOCKED;
        case MIGRATION_ERR_ALREADY_MIGRATED:    return VS_ERR_ALREADY_MIGRATED;
        case MIGRATION_ERR_V1_NOT_FOUND:        return VS_ERR_VAULT_NOT_FOUND;
        case MIGRATION_ERR_AUTH_FAILED:         return VS_ERR_AUTH_FAILED;
        case MIGRATION_ERR_HW_V1_FAILED:
        case MIGRATION_ERR_HW_V2_FAILED:        return VS_ERR_HW_FAILED;
        case MIGRATION_ERR_RECOVERY_CONFIRMATION:return VS_ERR_RECOVERY_CONFIRMATION;
        case MIGRATION_ERR_DOWNGRADE_REJECTED:  return VS_ERR_DOWNGRADE_REJECTED;
        case MIGRATION_ERR_RECORD_VALIDATION:   return VS_ERR_INVALID_INPUT;
        case MIGRATION_ERR_V1_CORRUPTED:
        case MIGRATION_ERR_V2_CORRUPT:
        case MIGRATION_ERR_JOURNAL_CORRUPT:     return VS_ERR_VAULT_CORRUPT;
        default:                                return VS_ERR_MIGRATION_FAILED;
    }
}

int vault_service_v2_is_valid_utf8(const char *str) {
    if (str == NULL) return 0;
    const unsigned char *s = (const unsigned char *)str;
    while (*s) {
        unsigned char c = *s;
        if (c < 0x20 || c == 0x7F) {
            return 0; /* Rejeita caracteres de controle ASCII (inclui \n, \r, \0 embutido) */
        }
        if (c <= 0x7F) {
            s++;
        } else if ((c & 0xE0) == 0xC0) {
            if (c < 0xC2 || (s[1] & 0xC0) != 0x80) return 0;
            s += 2;
        } else if ((c & 0xF0) == 0xE0) {
            if ((s[1] & 0xC0) != 0x80 || (s[2] & 0xC0) != 0x80) return 0;
            if (c == 0xE0 && s[1] < 0xA0) return 0;
            if (c == 0xED && s[1] >= 0xA0) return 0; /* UTF-16 surrogates */
            s += 3;
        } else if ((c & 0xF8) == 0xF0) {
            if (c > 0xF4 || (s[1] & 0xC0) != 0x80 ||
                (s[2] & 0xC0) != 0x80 || (s[3] & 0xC0) != 0x80) return 0;
            if (c == 0xF0 && s[1] < 0x90) return 0;
            if (c == 0xF4 && s[1] > 0x8F) return 0;
            s += 4;
        } else {
            return 0;
        }
    }
    return 1;
}

int vault_service_v2_resolve_base_dir(char *out, size_t out_size) {
    if (out == NULL || out_size == 0) return VS_ERR_NULL_PARAM;
    const char *home = getenv("HOME");
    if (home == NULL || home[0] == '\0') return VS_ERR_IO;
    int n = snprintf(out, out_size, "%s/%s", home, PASTA_CONFIG);
    if (n < 0 || (size_t)n >= out_size) return VS_ERR_INVALID_INPUT;
    return VS_OK;
}

int vault_service_v2_resolve_serial_port(char *out, size_t out_size) {
    if (out == NULL || out_size == 0) return VS_ERR_NULL_PARAM;
    const char *env_port = getenv("PICO_SERIAL_PORT");
    const char *port = (env_port != NULL && env_port[0] != '\0') ? env_port : "/dev/ttyACM0";
    int n = snprintf(out, out_size, "%s", port);
    if (n < 0 || (size_t)n >= out_size) return VS_ERR_INVALID_INPUT;
    return VS_OK;
}

int vault_service_v2_status(const char *base_dir, int *out_version) {
    if (base_dir == NULL || out_version == NULL) return VS_ERR_NULL_PARAM;
    *out_version = 0;

    int rec_rc = migration_recover_if_needed(base_dir);
    if (rec_rc != MIGRATION_OK) {
        return map_migration_error(rec_rc);
    }

    int ver = 0;
    int chk_rc = migration_check_status(base_dir, &ver);
    if (chk_rc != MIGRATION_OK) {
        return map_migration_error(chk_rc);
    }
    *out_version = ver;
    return VS_OK;
}

int vault_service_v2_probe_hw(const char *port, int timeout_ms, int *out_version) {
    if (port == NULL || out_version == NULL) return VS_ERR_NULL_PARAM;
    if (timeout_ms <= 0) timeout_ms = HW_PROBE_TIMEOUT_MS;
    *out_version = 0;

    hardware_v2_detected_proto_t proto = HW_V2_PROTO_UNKNOWN;
    if (hardware_v2_probe_protocol(port, (uint32_t)timeout_ms, &proto) == HARDWARE_V2_OK) {
        if (proto == HW_V2_PROTO_PICOV02M || proto == HW_V2_PROTO_PICOV02_LEGACY) {
            *out_version = 2;
            return VS_OK;
        }
        if (proto == HW_V2_PROTO_V1_LEGACY) {
            *out_version = 1;
            return VS_OK;
        }
    }

    int ver = 0;
    int rc = hardware_v2_probe_version(port, timeout_ms, &ver);
    if (rc == HARDWARE_V2_OK) {
        *out_version = ver;
        return VS_OK;
    }
    if (rc == HARDWARE_V2_ERR_OPEN_FAILED || rc == HARDWARE_V2_ERR_DISCONNECTED || rc == HARDWARE_V2_ERR_TIMEOUT) {
        *out_version = 0;
        return VS_OK;
    }
    return map_hw_error(rc);
}

int vault_service_v2_session_init(VaultServiceV2Session *s) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    memset(s, 0, sizeof(*s));
    s->state = VS_STATE_LOCKED;
    recovery_v2_session_init(&s->recovery_session);
    return VS_OK;
}

int vault_service_v2_set_hw_client_config(VaultServiceV2Session *s,
                                          const char *identity_dir,
                                          const char *host_name) {
    if (s == NULL || identity_dir == NULL || host_name == NULL ||
        identity_dir[0] == '\0' || host_name[0] == '\0') {
        return VS_ERR_NULL_PARAM;
    }
    snprintf(s->hw_identity_dir, sizeof(s->hw_identity_dir), "%s", identity_dir);
    snprintf(s->hw_host_name, sizeof(s->hw_host_name), "%s", host_name);
    return VS_OK;
}

int vault_service_v2_set_phys_callback(VaultServiceV2Session *s,
                                       hardware_v2_phys_cb_t cb,
                                       void *user) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    s->phys_cb = cb;
    s->phys_user = user;
    return VS_OK;
}

static void clear_unlocked_data(VaultServiceV2Session *s) {
    if (s == NULL) return;
    if (s->has_banco) {
        banco_liberar(&s->banco);
        s->has_banco = 0;
    }
    if (s->has_vault) {
        vault_v2_free(&s->vault);
        s->has_vault = 0;
    }
    if (s->dek_locked != NULL) {
        sodium_free(s->dek_locked);
        s->dek_locked = NULL;
    }
    if (recovery_v2_session_is_active(&s->recovery_session) ||
        s->recovery_session.has_vault ||
        s->recovery_session.has_staged_vault ||
        s->recovery_session.has_dek) {
        recovery_v2_end_session(&s->recovery_session);
    }
    sodium_memzero(s->pending_password, sizeof(s->pending_password));
    sodium_memzero(s->pending_v1_port, sizeof(s->pending_v1_port));
    sodium_memzero(s->pending_v2_port, sizeof(s->pending_v2_port));
    sodium_memzero(s->pending_mnemonic, sizeof(s->pending_mnemonic));
    sodium_memzero(s->confirmed_mnemonic, sizeof(s->confirmed_mnemonic));
    sodium_memzero(s->base_dir, sizeof(s->base_dir));
    sodium_memzero(s->serial_port, sizeof(s->serial_port));
    sodium_memzero(s->loaded_vault_sha256, sizeof(s->loaded_vault_sha256));
}

void vault_service_v2_session_cleanup(VaultServiceV2Session *s) {
    if (s == NULL) return;
    clear_unlocked_data(s);
    s->state = VS_STATE_LOCKED;
}

int vault_service_v2_lock(VaultServiceV2Session *s) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    if (s->state == VS_STATE_TRANSACTION_IN_PROGRESS) {
        return VS_ERR_INVALID_STATE;
    }
    clear_unlocked_data(s);
    s->state = VS_STATE_LOCKED;
    return VS_OK;
}

static int load_vault_from_disk(const char *base_dir,
                                VaultV2Container *vault_out,
                                uint8_t sha256_out[crypto_hash_sha256_BYTES]) {
    char vault_path[1100];
    snprintf(vault_path, sizeof(vault_path), "%s/vault.dat", base_dir);

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = read_entire_file(vault_path, &raw, &raw_len);
    if (rc != VS_OK) return rc;

    if (sha256_out != NULL) {
        crypto_hash_sha256(sha256_out, raw, raw_len);
    }

    int drc = vault_v2_deserialize(raw, raw_len, vault_out);
    sodium_memzero(raw, raw_len);
    free(raw);
    if (drc != 0) {
        return VS_ERR_VAULT_CORRUPT;
    }
    return VS_OK;
}

static int derive_slot0_kek_for_vault(const VaultServiceV2Session *s,
                                      const VaultV2Container *vault,
                                      const char *port,
                                      const char *password,
                                      const VaultV2Slot *slot0,
                                      uint8_t kek0_out[KEY_WRAPPING_KEK_BYTES]) {
    if (vault->kdf_algorithm != 0x0001U) {
        return VS_ERR_VAULT_CORRUPT;
    }

    uint8_t expected_p_dev[HARDWARE_V2_KEY_BYTES];
    int has_strict_hw = 0;
    if (vault_v2_get_hw_identity(vault, expected_p_dev, &has_strict_hw) != 0) {
        sodium_memzero(expected_p_dev, sizeof(expected_p_dev));
        return VS_ERR_VAULT_CORRUPT;
    }

    uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES];
    uint8_t k_hw[HARDWARE_V2_KEY_BYTES];
    int rc = VS_ERR_AUTH_FAILED;

    if (crypto_pwhash(k_pwd, sizeof(k_pwd),
                      password, strlen(password),
                      vault->master_salt,
                      vault->kdf_opslimit,
                      (size_t)vault->kdf_memlimit,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        sodium_memzero(k_pwd, sizeof(k_pwd));
        sodium_memzero(expected_p_dev, sizeof(expected_p_dev));
        return VS_ERR_MEM;
    }

    int hw_rc = HARDWARE_V2_ERR_PROTOCOL;
    if (has_strict_hw) {
        char id_dir_buf[1024];
        const char *id_dir = (s != NULL && s->hw_identity_dir[0] != '\0') ? s->hw_identity_dir : NULL;
        const char *host_name = (s != NULL && s->hw_host_name[0] != '\0') ? s->hw_host_name : "default";
        if (id_dir == NULL) {
            const char *home = getenv("HOME");
            if (home == NULL) {
                rc = VS_ERR_HW_FAILED;
                goto cleanup;
            }
            snprintf(id_dir_buf, sizeof(id_dir_buf), "%s/.gerenciador_senhas/pico_hosts", home);
            id_dir = id_dir_buf;
        }
        hardware_v2_cand_req_t req;
        memset(&req, 0, sizeof(req));
        req.expected_policy = HW_V2_POLICY_PICOV02M_STRICT;
        req.port = port;
        req.identity_dir = id_dir;
        req.host_name = host_name;
        memcpy(req.expected_dev_pub, expected_p_dev, HARDWARE_V2_KEY_BYTES);
        memcpy(req.vault_uuid, vault->uuid, HARDWARE_V2_UUID_BYTES);
        memcpy(req.vault_salt, vault->master_salt, HARDWARE_V2_SALT_BYTES);
        req.timeout_ms = HW_SESSION_TIMEOUT_MS;
        if (s != NULL) {
            req.phys_cb = s->phys_cb;
            req.phys_user = s->phys_user;
        }
        hw_rc = hardware_v2_candidate_get_khw(&req, k_hw, NULL);
    } else {
        hw_rc = hardware_v2_perform_session(port, NULL,
                                            vault->master_salt,
                                            vault->uuid,
                                            HW_SESSION_TIMEOUT_MS,
                                            k_hw);
    }
    if (hw_rc != HARDWARE_V2_OK) {
        rc = map_hw_error(hw_rc);
        goto cleanup;
    }

    if (key_wrapping_derive_kek_slot0(k_pwd, k_hw, sizeof(k_hw),
                                      slot0->slot_salt, kek0_out) != 0) {
        rc = VS_ERR_AUTH_FAILED;
        goto cleanup;
    }

    rc = VS_OK;

cleanup:
    sodium_memzero(expected_p_dev, sizeof(expected_p_dev));
    sodium_memzero(k_pwd, sizeof(k_pwd));
    sodium_memzero(k_hw, sizeof(k_hw));
    return rc;
}

int vault_service_v2_auth_hw(VaultServiceV2Session *s,
                             const char *base_dir,
                             const char *port,
                             const char *password) {
    if (s == NULL || base_dir == NULL || port == NULL || password == NULL) {
        return VS_ERR_NULL_PARAM;
    }
    if (s->state != VS_STATE_LOCKED) {
        return VS_ERR_INVALID_STATE;
    }
    if (password[0] == '\0') {
        return VS_ERR_AUTH_FAILED;
    }

    int ver = 0;
    int st_rc = vault_service_v2_status(base_dir, &ver);
    if (st_rc != VS_OK) return st_rc;
    if (ver != 2) return VS_ERR_VAULT_NOT_FOUND;

    int lock_fd = acquire_vault_lock(base_dir);
    if (lock_fd < 0) return VS_ERR_VAULT_LOCKED;

    VaultV2Container tmp_vault;
    memset(&tmp_vault, 0, sizeof(tmp_vault));
    uint8_t disk_sha[crypto_hash_sha256_BYTES];
    int rc = load_vault_from_disk(base_dir, &tmp_vault, disk_sha);
    release_vault_lock(lock_fd);
    if (rc != VS_OK) {
        return rc;
    }

    uint8_t dummy_p_dev[HARDWARE_V2_KEY_BYTES];
    int has_strict_hw = 0;
    if (vault_v2_get_hw_identity(&tmp_vault, dummy_p_dev, &has_strict_hw) != 0) {
        sodium_memzero(dummy_p_dev, sizeof(dummy_p_dev));
        vault_v2_free(&tmp_vault);
        return VS_ERR_VAULT_CORRUPT;
    }
    sodium_memzero(dummy_p_dev, sizeof(dummy_p_dev));

    if (!has_strict_hw) {
        int hw_ver = 0;
        int pr_rc = hardware_v2_probe_version(port, HW_PROBE_TIMEOUT_MS, &hw_ver);
        if (pr_rc != HARDWARE_V2_OK) {
            vault_v2_free(&tmp_vault);
            return map_hw_error(pr_rc);
        }
        if (hw_ver == 1) {
            vault_v2_free(&tmp_vault);
            return VS_ERR_DOWNGRADE_REJECTED;
        }
        if (hw_ver != 2) {
            vault_v2_free(&tmp_vault);
            return VS_ERR_HW_VERSION_MISMATCH;
        }
    }

    VaultV2Slot slot0;
    if (vault_v2_get_slot(&tmp_vault, 0, &slot0) != 0 ||
        slot0.slot_status != VAULT_V2_SLOT_STATUS_ACTIVE ||
        slot0.slot_type != VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD) {
        vault_v2_free(&tmp_vault);
        return VS_ERR_VAULT_CORRUPT;
    }

    uint8_t kek0[KEY_WRAPPING_KEK_BYTES];
    rc = derive_slot0_kek_for_vault(s, &tmp_vault, port, password, &slot0, kek0);
    if (rc != VS_OK) {
        sodium_memzero(kek0, sizeof(kek0));
        vault_v2_free(&tmp_vault);
        return rc;
    }

    uint8_t *dek = (uint8_t *)sodium_malloc(KEY_WRAPPING_DEK_BYTES);
    if (dek == NULL) {
        sodium_memzero(kek0, sizeof(kek0));
        vault_v2_free(&tmp_vault);
        return VS_ERR_MEM;
    }

    uint8_t slot_aad[VAULT_V2_SLOT_AAD_BYTES];
    size_t slot_aad_len = 0;
    if (vault_v2_compute_slot_aad(&tmp_vault, 0, slot0.slot_type, slot_aad, &slot_aad_len) != 0 ||
        key_wrapping_unwrap(slot0.wrapped_dek, kek0, slot0.nonce, slot_aad, slot_aad_len, dek) != 0) {
        sodium_memzero(kek0, sizeof(kek0));
        sodium_free(dek);
        vault_v2_free(&tmp_vault);
        return VS_ERR_AUTH_FAILED;
    }
    sodium_memzero(kek0, sizeof(kek0));

    if (vault_v2_verify_hw_identity(&tmp_vault, dek) != 0) {
        sodium_free(dek);
        vault_v2_free(&tmp_vault);
        return VS_ERR_VAULT_CORRUPT;
    }

    uint8_t *plaintext = NULL;
    size_t plaintext_len = 0;
    if (vault_v2_decrypt_payload(&tmp_vault, dek, &plaintext, &plaintext_len) != 0) {
        sodium_free(dek);
        vault_v2_free(&tmp_vault);
        return VS_ERR_VAULT_CORRUPT;
    }

    BancoDeDados tmp_banco;
    banco_inicializar(&tmp_banco);
    int rec_rc = record_payload_v2_deserialize(plaintext, plaintext_len, &tmp_banco);
    sodium_memzero(plaintext, plaintext_len);
    free(plaintext);

    if (rec_rc != RECORD_PAYLOAD_OK) {
        banco_liberar(&tmp_banco);
        sodium_free(dek);
        vault_v2_free(&tmp_vault);
        return VS_ERR_VAULT_CORRUPT;
    }

    s->vault = tmp_vault;
    s->has_vault = 1;
    memcpy(s->loaded_vault_sha256, disk_sha, crypto_hash_sha256_BYTES);
    s->dek_locked = dek;
    s->banco = tmp_banco;
    s->has_banco = 1;
    snprintf(s->base_dir, sizeof(s->base_dir), "%s", base_dir);
    snprintf(s->serial_port, sizeof(s->serial_port), "%s", port);
    s->state = VS_STATE_UNLOCKED_HW;
    return VS_OK;
}

static int persist_unlocked_hw_vault(VaultServiceV2Session *s) {
    if (s == NULL || s->state != VS_STATE_UNLOCKED_HW || !s->has_vault || !s->has_banco || s->dek_locked == NULL) {
        return VS_ERR_INVALID_STATE;
    }
    if (record_payload_v2_validate(&s->banco) != RECORD_PAYLOAD_OK) {
        return VS_ERR_INVALID_INPUT;
    }

    uint8_t *plain = NULL;
    size_t plain_len = 0;
    if (record_payload_v2_serialize(&s->banco, &plain, &plain_len) != RECORD_PAYLOAD_OK) {
        return VS_ERR_MEM;
    }

    int enc_rc = vault_v2_encrypt_payload(&s->vault, plain, plain_len, s->dek_locked);
    sodium_memzero(plain, plain_len);
    free(plain);
    if (enc_rc != 0) {
        return VS_ERR_IO;
    }

    int lock_fd = acquire_vault_lock(s->base_dir);
    if (lock_fd < 0) return VS_ERR_VAULT_LOCKED;

    VaultSessionState prev = s->state;
    s->state = VS_STATE_TRANSACTION_IN_PROGRESS;
    uint8_t new_sha[crypto_hash_sha256_BYTES];
    int wr_rc = atomic_write_and_verify_vault(s->base_dir, &s->vault, s->loaded_vault_sha256, new_sha);
    if (wr_rc == VS_OK) {
        memcpy(s->loaded_vault_sha256, new_sha, crypto_hash_sha256_BYTES);
    }
    s->state = prev;
    release_vault_lock(lock_fd);
    return wr_rc;
}

static int validate_record_inputs(const char *servico, const char *usuario, const char *senha) {
    if (servico == NULL || usuario == NULL || senha == NULL) return 0;
    if (servico[0] == '\0' || senha[0] == '\0') return 0;
    if (strlen(servico) > RECORD_PAYLOAD_V2_MAX_SERVICO ||
        strlen(usuario) > RECORD_PAYLOAD_V2_MAX_USER ||
        strlen(senha) > RECORD_PAYLOAD_V2_MAX_SENHA) {
        return 0;
    }
    if (!vault_service_v2_is_valid_utf8(servico) ||
        !vault_service_v2_is_valid_utf8(usuario) ||
        !vault_service_v2_is_valid_utf8(senha)) {
        return 0;
    }
    return 1;
}

int vault_service_v2_audit(const VaultServiceV2Session *s,
                           int *total_out,
                           int *fracas_out,
                           int *medias_out,
                           int *fortes_out,
                           int *muito_fortes_out,
                           int *repetidas_out) {
    if (s == NULL || !s->has_banco) return VS_ERR_INVALID_STATE;
    if (s->state != VS_STATE_UNLOCKED_HW && s->state != VS_STATE_UNLOCKED_RECOVERY) {
        return VS_ERR_INVALID_STATE;
    }
    int total = 0, fracas = 0, medias = 0, fortes = 0, muito_fortes = 0, repetidas = 0;
    for (size_t i = 0; i < s->banco.tamanho; i++) {
        if (!s->banco.itens[i].ativo) continue;
        total++;
        AnaliseSenha a = auditar_senha_individual(s->banco.itens[i].senha);
        if (a.pontuacao == 1) fracas++;
        else if (a.pontuacao == 2) medias++;
        else if (a.pontuacao == 3) fortes++;
        else muito_fortes++;

        for (size_t j = i + 1; j < s->banco.tamanho; j++) {
            if (s->banco.itens[j].ativo && strcmp(s->banco.itens[i].senha, s->banco.itens[j].senha) == 0) {
                repetidas++;
                break;
            }
        }
    }
    if (total_out) *total_out = total;
    if (fracas_out) *fracas_out = fracas;
    if (medias_out) *medias_out = medias;
    if (fortes_out) *fortes_out = fortes;
    if (muito_fortes_out) *muito_fortes_out = muito_fortes;
    if (repetidas_out) *repetidas_out = repetidas;
    return VS_OK;
}

int vault_service_v2_add(VaultServiceV2Session *s,
                         const char *servico,
                         const char *usuario,
                         const char *senha,
                         int *out_id) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    if (s->state == VS_STATE_UNLOCKED_RECOVERY) return VS_ERR_READ_ONLY;
    if (s->state != VS_STATE_UNLOCKED_HW) return VS_ERR_INVALID_STATE;
    if (!validate_record_inputs(servico, usuario, senha)) return VS_ERR_INVALID_INPUT;

    int id_livre = retorna_id(&s->banco);
    if (!banco_garantir_capacidade(&s->banco, (size_t)id_livre + 1)) {
        return VS_ERR_CAPACITY_EXCEEDED;
    }

    Registro *novo = &s->banco.itens[id_livre];
    novo->id = id_livre;
    snprintf(novo->servico, sizeof(novo->servico), "%s", servico);
    snprintf(novo->user, sizeof(novo->user), "%s", usuario);
    snprintf(novo->senha, sizeof(novo->senha), "%s", senha);
    novo->ativo = 1;

    size_t old_tamanho = s->banco.tamanho;
    if ((size_t)id_livre >= s->banco.tamanho) {
        s->banco.tamanho = (size_t)id_livre + 1;
    }

    int rc = persist_unlocked_hw_vault(s);
    if (rc != VS_OK) {
        sodium_memzero(novo, sizeof(*novo));
        s->banco.tamanho = old_tamanho;
        return rc;
    }
    if (out_id) *out_id = id_livre;
    return VS_OK;
}

int vault_service_v2_update(VaultServiceV2Session *s,
                            int id,
                            const char *servico,
                            const char *usuario,
                            const char *senha) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    if (s->state == VS_STATE_UNLOCKED_RECOVERY) return VS_ERR_READ_ONLY;
    if (s->state != VS_STATE_UNLOCKED_HW) return VS_ERR_INVALID_STATE;
    if (id < 0 || !validate_record_inputs(servico, usuario, senha)) return VS_ERR_INVALID_INPUT;

    Registro *alvo = NULL;
    for (size_t i = 0; i < s->banco.tamanho; i++) {
        if (s->banco.itens[i].id == id && s->banco.itens[i].ativo) {
            alvo = &s->banco.itens[i];
            break;
        }
    }
    if (alvo == NULL) return VS_ERR_NOT_FOUND;

    Registro backup = *alvo;
    snprintf(alvo->servico, sizeof(alvo->servico), "%s", servico);
    snprintf(alvo->user, sizeof(alvo->user), "%s", usuario);
    snprintf(alvo->senha, sizeof(alvo->senha), "%s", senha);

    int rc = persist_unlocked_hw_vault(s);
    if (rc != VS_OK) {
        *alvo = backup;
        sodium_memzero(&backup, sizeof(backup));
        return rc;
    }
    sodium_memzero(&backup, sizeof(backup));
    return VS_OK;
}

int vault_service_v2_delete(VaultServiceV2Session *s, int id) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    if (s->state == VS_STATE_UNLOCKED_RECOVERY) return VS_ERR_READ_ONLY;
    if (s->state != VS_STATE_UNLOCKED_HW) return VS_ERR_INVALID_STATE;
    if (id < 0) return VS_ERR_INVALID_INPUT;

    Registro *alvo = NULL;
    for (size_t i = 0; i < s->banco.tamanho; i++) {
        if (s->banco.itens[i].id == id && s->banco.itens[i].ativo) {
            alvo = &s->banco.itens[i];
            break;
        }
    }
    if (alvo == NULL) return VS_ERR_NOT_FOUND;

    Registro backup = *alvo;
    alvo->ativo = 0;
    sodium_memzero(alvo->senha, sizeof(alvo->senha));

    int rc = persist_unlocked_hw_vault(s);
    if (rc != VS_OK) {
        *alvo = backup;
        sodium_memzero(&backup, sizeof(backup));
        return rc;
    }
    sodium_memzero(&backup, sizeof(backup));
    return VS_OK;
}

int vault_service_v2_change_master(VaultServiceV2Session *s,
                                   const char *current_password,
                                   const char *new_password) {
    if (s == NULL || current_password == NULL || new_password == NULL) return VS_ERR_NULL_PARAM;
    if (s->state == VS_STATE_UNLOCKED_RECOVERY) return VS_ERR_READ_ONLY;
    if (s->state != VS_STATE_UNLOCKED_HW || !s->has_vault || s->dek_locked == NULL) {
        return VS_ERR_INVALID_STATE;
    }
    if (current_password[0] == '\0' || strlen(new_password) < 8) {
        return VS_ERR_INVALID_INPUT;
    }

    VaultV2Slot slot0;
    if (vault_v2_get_slot(&s->vault, 0, &slot0) != 0) {
        return VS_ERR_VAULT_CORRUPT;
    }

    /* Confirma senha atual + hardware verificando desencapsulamento do Slot 0 */
    uint8_t kek_cur[KEY_WRAPPING_KEK_BYTES];
    int rc = derive_slot0_kek_for_vault(s, &s->vault, s->serial_port, current_password, &slot0, kek_cur);
    if (rc != VS_OK) {
        sodium_memzero(kek_cur, sizeof(kek_cur));
        return rc;
    }

    uint8_t slot_aad[VAULT_V2_SLOT_AAD_BYTES];
    size_t slot_aad_len = 0;
    uint8_t check_dek[KEY_WRAPPING_DEK_BYTES];
    if (vault_v2_compute_slot_aad(&s->vault, 0, slot0.slot_type, slot_aad, &slot_aad_len) != 0 ||
        key_wrapping_unwrap(slot0.wrapped_dek, kek_cur, slot0.nonce, slot_aad, slot_aad_len, check_dek) != 0) {
        sodium_memzero(kek_cur, sizeof(kek_cur));
        sodium_memzero(check_dek, sizeof(check_dek));
        return VS_ERR_AUTH_FAILED;
    }
    sodium_memzero(kek_cur, sizeof(kek_cur));
    sodium_memzero(check_dek, sizeof(check_dek));

    /* Reencapsula somente o Slot 0 com a nova senha + novo slot_salt (preservando DEK e Slot 1) */
    uint8_t new_slot_salt[KEY_WRAPPING_SALT_BYTES];
    randombytes_buf(new_slot_salt, sizeof(new_slot_salt));

    VaultV2Slot new_slot0 = slot0;
    memcpy(new_slot0.slot_salt, new_slot_salt, sizeof(new_slot_salt));

    uint8_t kek_new[KEY_WRAPPING_KEK_BYTES];
    rc = derive_slot0_kek_for_vault(s, &s->vault, s->serial_port, new_password, &new_slot0, kek_new);
    if (rc != VS_OK) {
        sodium_memzero(kek_new, sizeof(kek_new));
        return rc;
    }

    uint8_t new_nonce[KEY_WRAPPING_NONCE_BYTES];
    uint8_t new_wrapped[KEY_WRAPPING_WRAPPED_BYTES];
    if (key_wrapping_wrap(s->dek_locked, kek_new, slot_aad, slot_aad_len, new_nonce, new_wrapped) != 0) {
        sodium_memzero(kek_new, sizeof(kek_new));
        return VS_ERR_IO;
    }
    sodium_memzero(kek_new, sizeof(kek_new));

    VaultV2Container staged;
    memset(&staged, 0, sizeof(staged));
    if (recovery_v2_vault_clone(&s->vault, &staged) != RECOVERY_V2_OK) {
        return VS_ERR_MEM;
    }
    if (vault_v2_set_slot(&staged, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD,
                          new_slot_salt, new_nonce, new_wrapped) != 0) {
        vault_v2_free(&staged);
        return VS_ERR_IO;
    }

    int lock_fd = acquire_vault_lock(s->base_dir);
    if (lock_fd < 0) {
        vault_v2_free(&staged);
        return VS_ERR_VAULT_LOCKED;
    }

    VaultSessionState prev = s->state;
    s->state = VS_STATE_TRANSACTION_IN_PROGRESS;
    uint8_t new_sha[crypto_hash_sha256_BYTES];
    rc = atomic_write_and_verify_vault(s->base_dir, &staged, s->loaded_vault_sha256, new_sha);
    if (rc == VS_OK) {
        memcpy(s->loaded_vault_sha256, new_sha, crypto_hash_sha256_BYTES);
    }
    s->state = prev;
    release_vault_lock(lock_fd);

    if (rc != VS_OK) {
        vault_v2_free(&staged);
        return rc;
    }

    vault_v2_free(&s->vault);
    s->vault = staged;
    return VS_OK;
}

int vault_service_v2_recovery_unlock(VaultServiceV2Session *s,
                                     const char *base_dir,
                                     const char *mnemonic) {
    if (s == NULL || base_dir == NULL || mnemonic == NULL) return VS_ERR_NULL_PARAM;
    if (s->state != VS_STATE_LOCKED) return VS_ERR_INVALID_STATE;

    int ver = 0;
    int st_rc = vault_service_v2_status(base_dir, &ver);
    if (st_rc != VS_OK) return st_rc;
    if (ver != 2) return VS_ERR_VAULT_NOT_FOUND;

    if (recovery_v2_validate_mnemonic(mnemonic) != RECOVERY_V2_OK) {
        return VS_ERR_INVALID_INPUT;
    }

    int lock_fd = acquire_vault_lock(base_dir);
    if (lock_fd < 0) return VS_ERR_VAULT_LOCKED;

    VaultV2Container disk_vault;
    memset(&disk_vault, 0, sizeof(disk_vault));
    int rc = load_vault_from_disk(base_dir, &disk_vault, NULL);
    release_vault_lock(lock_fd);
    if (rc != VS_OK) return rc;

    recovery_v2_session_init(&s->recovery_session);
    int rec_rc = recovery_v2_begin_session(&s->recovery_session, &disk_vault, mnemonic);
    vault_v2_free(&disk_vault);
    if (rec_rc != RECOVERY_V2_OK) {
        return VS_ERR_AUTH_FAILED;
    }

    uint8_t *plain = NULL;
    size_t plain_len = 0;
    if (recovery_v2_session_get_payload(&s->recovery_session, &plain, &plain_len) != RECOVERY_V2_OK) {
        recovery_v2_end_session(&s->recovery_session);
        return VS_ERR_VAULT_CORRUPT;
    }

    BancoDeDados tmp_banco;
    banco_inicializar(&tmp_banco);
    int drc = record_payload_v2_deserialize(plain, plain_len, &tmp_banco);
    sodium_memzero(plain, plain_len);
    free(plain);

    if (drc != RECORD_PAYLOAD_OK) {
        banco_liberar(&tmp_banco);
        recovery_v2_end_session(&s->recovery_session);
        return VS_ERR_VAULT_CORRUPT;
    }

    s->banco = tmp_banco;
    s->has_banco = 1;
    snprintf(s->base_dir, sizeof(s->base_dir), "%s", base_dir);
    s->state = VS_STATE_UNLOCKED_RECOVERY;
    return VS_OK;
}

int vault_service_v2_recovery_abort(VaultServiceV2Session *s) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    if (s->state != VS_STATE_UNLOCKED_RECOVERY && s->state != VS_STATE_REPROVISION_PENDING) {
        return VS_ERR_INVALID_STATE;
    }
    if (s->state == VS_STATE_REPROVISION_PENDING) {
        recovery_v2_abort_reprovision(&s->recovery_session);
    }
    clear_unlocked_data(s);
    s->state = VS_STATE_LOCKED;
    return VS_OK;
}

int vault_service_v2_reprovision_prepare(VaultServiceV2Session *s,
                                         const char *port,
                                         const char *master_password,
                                         const char *confirm_password) {
    if (s == NULL || port == NULL || master_password == NULL || confirm_password == NULL) {
        return VS_ERR_NULL_PARAM;
    }
    if (s->state != VS_STATE_UNLOCKED_RECOVERY) return VS_ERR_INVALID_STATE;
    if (master_password[0] == '\0' || strcmp(master_password, confirm_password) != 0) {
        return VS_ERR_INVALID_INPUT;
    }

    uint8_t dummy_p[HARDWARE_V2_KEY_BYTES];
    int has_strict = 0;
    if (vault_v2_get_hw_identity(&s->recovery_session.vault, dummy_p, &has_strict) != 0) {
        sodium_memzero(dummy_p, sizeof(dummy_p));
        return VS_ERR_VAULT_CORRUPT;
    }
    sodium_memzero(dummy_p, sizeof(dummy_p));
    if (has_strict) {
        return VS_ERR_DOWNGRADE_REJECTED;
    }

    int hw_ver = 0;
    int pr_rc = hardware_v2_probe_version(port, HW_PROBE_TIMEOUT_MS, &hw_ver);
    if (pr_rc != HARDWARE_V2_OK) return map_hw_error(pr_rc);
    if (hw_ver == 1) return VS_ERR_DOWNGRADE_REJECTED;
    if (hw_ver != 2) return VS_ERR_HW_VERSION_MISMATCH;

    int rc = recovery_v2_prepare_reprovision(&s->recovery_session,
                                             port,
                                             NULL,
                                             master_password,
                                             strlen(master_password),
                                             confirm_password,
                                             strlen(confirm_password),
                                             0, 0);
    if (rc != RECOVERY_V2_OK) {
        if (rc == RECOVERY_V2_ERR_HARDWARE_FAILED) {
            return VS_ERR_HW_FAILED;
        }
        return VS_ERR_INVALID_INPUT;
    }

    s->state = VS_STATE_REPROVISION_PENDING;
    return VS_OK;
}

int vault_service_v2_reprovision_prepare_strict(VaultServiceV2Session *s,
                                                const char *port,
                                                const uint8_t expected_dev_pub[32],
                                                const char *master_password,
                                                const char *confirm_password) {
    if (s == NULL || port == NULL || expected_dev_pub == NULL ||
        master_password == NULL || confirm_password == NULL) {
        return VS_ERR_NULL_PARAM;
    }
    if (s->state != VS_STATE_UNLOCKED_RECOVERY) return VS_ERR_INVALID_STATE;
    if (master_password[0] == '\0' || strcmp(master_password, confirm_password) != 0) {
        return VS_ERR_INVALID_INPUT;
    }

    char id_dir_buf[1024];
    const char *id_dir = (s->hw_identity_dir[0] != '\0') ? s->hw_identity_dir : NULL;
    const char *host_name = (s->hw_host_name[0] != '\0') ? s->hw_host_name : "default";
    if (id_dir == NULL) {
        const char *home = getenv("HOME");
        if (home == NULL) return VS_ERR_HW_FAILED;
        snprintf(id_dir_buf, sizeof(id_dir_buf), "%s/.gerenciador_senhas/pico_hosts", home);
        id_dir = id_dir_buf;
    }

    int rc = recovery_v2_prepare_reprovision_strict(&s->recovery_session,
                                                    port,
                                                    id_dir,
                                                    host_name,
                                                    expected_dev_pub,
                                                    master_password,
                                                    strlen(master_password),
                                                    confirm_password,
                                                    strlen(confirm_password),
                                                    0, 0);
    if (rc != RECOVERY_V2_OK) {
        if (rc == RECOVERY_V2_ERR_HARDWARE_FAILED) {
            return VS_ERR_HW_FAILED;
        }
        return VS_ERR_INVALID_INPUT;
    }

    s->state = VS_STATE_REPROVISION_PENDING;
    return VS_OK;
}

int vault_service_v2_upgrade_hw_strict(VaultServiceV2Session *s,
                                       const char *new_port,
                                       const uint8_t expected_dev_pub[32],
                                       const char *master_password,
                                       const char *confirm_password) {
    if (s == NULL || new_port == NULL || expected_dev_pub == NULL ||
        master_password == NULL || confirm_password == NULL) {
        return VS_ERR_NULL_PARAM;
    }
    if (s->state != VS_STATE_UNLOCKED_HW && s->state != VS_STATE_UNLOCKED_RECOVERY) {
        return VS_ERR_INVALID_STATE;
    }
    if (master_password[0] == '\0' || strcmp(master_password, confirm_password) != 0) {
        return VS_ERR_INVALID_INPUT;
    }

    const VaultV2Container *src_vault = (s->state == VS_STATE_UNLOCKED_HW)
                                            ? &s->vault
                                            : &s->recovery_session.vault;
    const uint8_t *dek = (s->state == VS_STATE_UNLOCKED_HW)
                             ? s->dek_locked
                             : s->recovery_session.dek;
    if (dek == NULL) return VS_ERR_INVALID_STATE;

    if (s->state == VS_STATE_UNLOCKED_HW) {
        uint8_t dummy_p[HARDWARE_V2_KEY_BYTES];
        int has_strict = 0;
        if (vault_v2_get_hw_identity(src_vault, dummy_p, &has_strict) != 0) {
            sodium_memzero(dummy_p, sizeof(dummy_p));
            return VS_ERR_VAULT_CORRUPT;
        }
        sodium_memzero(dummy_p, sizeof(dummy_p));
        if (has_strict) {
            return VS_ERR_INVALID_STATE;
        }
    }

    char id_dir_buf[1024];
    const char *id_dir = (s->hw_identity_dir[0] != '\0') ? s->hw_identity_dir : NULL;
    const char *host_name = (s->hw_host_name[0] != '\0') ? s->hw_host_name : "default";
    if (id_dir == NULL) {
        const char *home = getenv("HOME");
        if (home == NULL) return VS_ERR_HW_FAILED;
        snprintf(id_dir_buf, sizeof(id_dir_buf), "%s/.gerenciador_senhas/pico_hosts", home);
        id_dir = id_dir_buf;
    }

    hardware_v2_cand_req_t req;
    memset(&req, 0, sizeof(req));
    req.expected_policy = HW_V2_POLICY_PICOV02M_STRICT;
    req.port = new_port;
    req.identity_dir = id_dir;
    req.host_name = host_name;
    memcpy(req.expected_dev_pub, expected_dev_pub, HARDWARE_V2_KEY_BYTES);
    memcpy(req.vault_uuid, src_vault->uuid, HARDWARE_V2_UUID_BYTES);
    memcpy(req.vault_salt, src_vault->master_salt, HARDWARE_V2_SALT_BYTES);
    req.timeout_ms = HW_SESSION_TIMEOUT_MS;
    req.phys_cb = s->phys_cb;
    req.phys_user = s->phys_user;

    uint8_t new_k_hw[HARDWARE_V2_KEY_BYTES];
    int hw_rc = hardware_v2_candidate_get_khw(&req, new_k_hw, NULL);
    if (hw_rc != HARDWARE_V2_OK) {
        sodium_memzero(new_k_hw, sizeof(new_k_hw));
        return map_hw_error(hw_rc);
    }

    uint32_t ops = src_vault->kdf_opslimit ? src_vault->kdf_opslimit : crypto_pwhash_OPSLIMIT_INTERACTIVE;
    uint64_t mem = src_vault->kdf_memlimit ? src_vault->kdf_memlimit : crypto_pwhash_MEMLIMIT_INTERACTIVE;
    uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES];
    if (crypto_pwhash(k_pwd, sizeof(k_pwd),
                      master_password, strlen(master_password),
                      src_vault->master_salt,
                      ops, (size_t)mem,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        sodium_memzero(new_k_hw, sizeof(new_k_hw));
        return VS_ERR_MEM;
    }

    uint8_t new_slot_salt[KEY_WRAPPING_SALT_BYTES];
    uint8_t new_kek0[KEY_WRAPPING_KEK_BYTES];
    randombytes_buf(new_slot_salt, sizeof(new_slot_salt));
    if (key_wrapping_derive_kek_slot0(k_pwd, new_k_hw, sizeof(new_k_hw),
                                      new_slot_salt, new_kek0) != 0) {
        sodium_memzero(k_pwd, sizeof(k_pwd));
        sodium_memzero(new_k_hw, sizeof(new_k_hw));
        return VS_ERR_AUTH_FAILED;
    }
    sodium_memzero(k_pwd, sizeof(k_pwd));
    sodium_memzero(new_k_hw, sizeof(new_k_hw));

    VaultV2Container staged;
    if (recovery_v2_vault_clone(src_vault, &staged) != RECOVERY_V2_OK) {
        sodium_memzero(new_kek0, sizeof(new_kek0));
        return VS_ERR_MEM;
    }

    uint8_t aad0[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad0_len = 0;
    uint8_t new_nonce[KEY_WRAPPING_NONCE_BYTES];
    uint8_t new_wrapped[KEY_WRAPPING_WRAPPED_BYTES];
    uint8_t check_dek[KEY_WRAPPING_DEK_BYTES];
    int rc = VS_ERR_AUTH_FAILED;

    if (vault_v2_compute_slot_aad(&staged, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad0, &aad0_len) == 0 &&
        key_wrapping_wrap(dek, new_kek0, aad0, aad0_len, new_nonce, new_wrapped) == 0 &&
        vault_v2_set_slot(&staged, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD,
                          new_slot_salt, new_nonce, new_wrapped) == 0 &&
        vault_v2_set_hw_identity(&staged, dek, expected_dev_pub) == 0 &&
        key_wrapping_unwrap(new_wrapped, new_kek0, new_nonce, aad0, aad0_len, check_dek) == 0 &&
        sodium_memcmp(check_dek, dek, KEY_WRAPPING_DEK_BYTES) == 0 &&
        vault_v2_verify_hw_identity(&staged, dek) == 0) {
        int lock_fd = acquire_vault_lock(s->base_dir);
        if (lock_fd < 0) {
            rc = VS_ERR_VAULT_LOCKED;
        } else {
            const uint8_t *prev_sha = (s->state == VS_STATE_UNLOCKED_HW) ? s->loaded_vault_sha256 : NULL;
            rc = atomic_write_and_verify_vault(s->base_dir, &staged, prev_sha, NULL);
            release_vault_lock(lock_fd);
            if (rc == VS_OK) {
                cleanup_finalized_migration_journal(s->base_dir);
            }
        }
    }

    sodium_memzero(check_dek, sizeof(check_dek));
    sodium_memzero(new_kek0, sizeof(new_kek0));
    vault_v2_free(&staged);

    if (rc == VS_OK) {
        clear_unlocked_data(s);
        s->state = VS_STATE_LOCKED;
    }
    return rc;
}

int vault_service_v2_create_strict(VaultServiceV2Session *s,
                                   const char *base_dir,
                                   const char *port,
                                   const uint8_t expected_dev_pub[32],
                                   const char *master_password,
                                   const char *confirm_password,
                                   char *mnemonic_out,
                                   size_t mnemonic_out_size) {
    if (s == NULL || base_dir == NULL || port == NULL || expected_dev_pub == NULL ||
        master_password == NULL || confirm_password == NULL ||
        mnemonic_out == NULL || mnemonic_out_size < BIP39_MAX_MNEMONIC_LEN) {
        return VS_ERR_NULL_PARAM;
    }
    if (s->state != VS_STATE_LOCKED) return VS_ERR_INVALID_STATE;
    if (master_password[0] == '\0' || strcmp(master_password, confirm_password) != 0) {
        return VS_ERR_INVALID_INPUT;
    }

    if (mkdir(base_dir, 0700) != 0 && errno != EEXIST) {
        return VS_ERR_IO;
    }

    int existing_ver = 0;
    int st_rc = vault_service_v2_status(base_dir, &existing_ver);
    if (st_rc != VS_OK) return st_rc;
    if (existing_ver != 0) return VS_ERR_ALREADY_MIGRATED;

    char id_dir_buf[1024];
    const char *id_dir = (s->hw_identity_dir[0] != '\0') ? s->hw_identity_dir : NULL;
    const char *host_name = (s->hw_host_name[0] != '\0') ? s->hw_host_name : "default";
    if (id_dir == NULL) {
        const char *home = getenv("HOME");
        if (home == NULL) return VS_ERR_HW_FAILED;
        snprintf(id_dir_buf, sizeof(id_dir_buf), "%s/.gerenciador_senhas/pico_hosts", home);
        id_dir = id_dir_buf;
    }

    VaultV2Container v;
    if (vault_v2_init(&v) != 0) return VS_ERR_MEM;

    hardware_v2_cand_req_t req;
    memset(&req, 0, sizeof(req));
    req.expected_policy = HW_V2_POLICY_PICOV02M_STRICT;
    req.port = port;
    req.identity_dir = id_dir;
    req.host_name = host_name;
    memcpy(req.expected_dev_pub, expected_dev_pub, HARDWARE_V2_KEY_BYTES);
    memcpy(req.vault_uuid, v.uuid, HARDWARE_V2_UUID_BYTES);
    memcpy(req.vault_salt, v.master_salt, HARDWARE_V2_SALT_BYTES);
    req.timeout_ms = HW_SESSION_TIMEOUT_MS;
    req.phys_cb = s->phys_cb;
    req.phys_user = s->phys_user;

    uint8_t k_hw[HARDWARE_V2_KEY_BYTES];
    int hw_rc = hardware_v2_candidate_get_khw(&req, k_hw, NULL);
    if (hw_rc != HARDWARE_V2_OK) {
        sodium_memzero(k_hw, sizeof(k_hw));
        vault_v2_free(&v);
        return map_hw_error(hw_rc);
    }

    uint8_t dek[KEY_WRAPPING_DEK_BYTES];
    uint8_t rec_ent[BIP39_ENTROPY_BYTES];
    uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES];
    uint8_t kek0[KEY_WRAPPING_KEK_BYTES];
    uint8_t kek1[KEY_WRAPPING_KEK_BYTES];
    uint8_t s0_salt[KEY_WRAPPING_SALT_BYTES];
    uint8_t s1_salt[KEY_WRAPPING_SALT_BYTES];
    uint8_t s0_nonce[KEY_WRAPPING_NONCE_BYTES];
    uint8_t s1_nonce[KEY_WRAPPING_NONCE_BYTES];
    uint8_t s0_wrap[KEY_WRAPPING_WRAPPED_BYTES];
    uint8_t s1_wrap[KEY_WRAPPING_WRAPPED_BYTES];
    uint8_t aad[VAULT_V2_SLOT_AAD_BYTES];
    size_t aad_len = 0;
    int rc = VS_ERR_AUTH_FAILED;

    BancoDeDados empty_banco;
    banco_inicializar(&empty_banco);
    uint8_t *ser_payload = NULL;
    size_t ser_len = 0;

    if (key_wrapping_generate_dek(dek) == 0 &&
        bip39_generate_entropy(rec_ent) == BIP39_OK &&
        bip39_entropy_to_mnemonic(rec_ent, mnemonic_out, mnemonic_out_size) == BIP39_OK &&
        crypto_pwhash(k_pwd, sizeof(k_pwd), master_password, strlen(master_password),
                      v.master_salt, v.kdf_opslimit, (size_t)v.kdf_memlimit,
                      crypto_pwhash_ALG_ARGON2ID13) == 0) {
        randombytes_buf(s0_salt, sizeof(s0_salt));
        randombytes_buf(s1_salt, sizeof(s1_salt));
        if (key_wrapping_derive_kek_slot0(k_pwd, k_hw, sizeof(k_hw), s0_salt, kek0) == 0 &&
            key_wrapping_derive_kek_slot1(rec_ent, s1_salt, kek1) == 0 &&
            vault_v2_compute_slot_aad(&v, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, aad, &aad_len) == 0 &&
            key_wrapping_wrap(dek, kek0, aad, aad_len, s0_nonce, s0_wrap) == 0 &&
            vault_v2_set_slot(&v, 0, VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD, s0_salt, s0_nonce, s0_wrap) == 0 &&
            vault_v2_compute_slot_aad(&v, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, aad, &aad_len) == 0 &&
            key_wrapping_wrap(dek, kek1, aad, aad_len, s1_nonce, s1_wrap) == 0 &&
            vault_v2_set_slot(&v, 1, VAULT_V2_SLOT_TYPE_RECOVERY_KEY, s1_salt, s1_nonce, s1_wrap) == 0 &&
            vault_v2_set_hw_identity(&v, dek, expected_dev_pub) == 0 &&
            record_payload_v2_serialize(&empty_banco, &ser_payload, &ser_len) == RECORD_PAYLOAD_OK &&
            vault_v2_encrypt_payload(&v, ser_payload, ser_len, dek) == 0) {
            int lock_fd = acquire_vault_lock(base_dir);
            if (lock_fd < 0) {
                rc = VS_ERR_VAULT_LOCKED;
            } else {
                rc = atomic_write_and_verify_vault(base_dir, &v, NULL, NULL);
                release_vault_lock(lock_fd);
            }
        }
    }

    if (ser_payload != NULL) {
        sodium_memzero(ser_payload, ser_len);
        free(ser_payload);
    }
    banco_liberar(&empty_banco);
    sodium_memzero(dek, sizeof(dek));
    sodium_memzero(rec_ent, sizeof(rec_ent));
    sodium_memzero(k_pwd, sizeof(k_pwd));
    sodium_memzero(k_hw, sizeof(k_hw));
    sodium_memzero(kek0, sizeof(kek0));
    sodium_memzero(kek1, sizeof(kek1));
    vault_v2_free(&v);
    if (rc != VS_OK) {
        sodium_memzero(mnemonic_out, mnemonic_out_size);
    }
    return rc;
}

int vault_service_v2_reprovision_commit(VaultServiceV2Session *s) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    if (s->state != VS_STATE_REPROVISION_PENDING) return VS_ERR_INVALID_STATE;

    char vault_path[1100];
    snprintf(vault_path, sizeof(vault_path), "%s/vault.dat", s->base_dir);

    int lock_fd = acquire_vault_lock(s->base_dir);
    if (lock_fd < 0) return VS_ERR_VAULT_LOCKED;

    s->state = VS_STATE_TRANSACTION_IN_PROGRESS;
    int rc = recovery_v2_commit_reprovision(&s->recovery_session, vault_path);
    release_vault_lock(lock_fd);

    if (rc != RECOVERY_V2_OK) {
        s->state = VS_STATE_REPROVISION_PENDING;
        return VS_ERR_IO;
    }

    cleanup_finalized_migration_journal(s->base_dir);
    clear_unlocked_data(s);
    s->state = VS_STATE_LOCKED;
    return VS_OK;
}

int vault_service_v2_migrate_begin(VaultServiceV2Session *s,
                                   const char *base_dir,
                                   const char *v1_port,
                                   const char *v2_port,
                                   const char *master_password,
                                   char *mnemonic_out,
                                   size_t mnemonic_out_size) {
    if (s == NULL || base_dir == NULL || v1_port == NULL || v2_port == NULL ||
        master_password == NULL || mnemonic_out == NULL || mnemonic_out_size < BIP39_MAX_MNEMONIC_LEN) {
        return VS_ERR_NULL_PARAM;
    }
    if (s->state != VS_STATE_LOCKED) return VS_ERR_INVALID_STATE;

    int hw_ver = 0;
    int pr_rc = hardware_v2_probe_version(v2_port, HW_PROBE_TIMEOUT_MS, &hw_ver);
    if (pr_rc != HARDWARE_V2_OK) return map_hw_error(pr_rc);
    if (hw_ver == 1) return VS_ERR_DOWNGRADE_REJECTED;
    if (hw_ver != 2) return VS_ERR_HW_VERSION_MISMATCH;

    MigrationConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.base_dir = base_dir;
    cfg.master_password = master_password;
    cfg.v1_serial_port = v1_port;
    cfg.v2_serial_port = v2_port;
    cfg.recovery_words_out = s->pending_mnemonic;
    cfg.recovery_words_out_size = sizeof(s->pending_mnemonic);

    char saved_port[256] = {0};
    const char *prev_env = getenv("PICO_SERIAL_PORT");
    int had_env = (prev_env != NULL);
    if (had_env) {
        snprintf(saved_port, sizeof(saved_port), "%s", prev_env);
    }

    int mig_rc = migration_execute(&cfg);

    if (had_env) setenv("PICO_SERIAL_PORT", saved_port, 1);
    else unsetenv("PICO_SERIAL_PORT");

    if (mig_rc != MIGRATION_ERR_RECOVERY_CONFIRMATION) {
        sodium_memzero(s->pending_mnemonic, sizeof(s->pending_mnemonic));
        return map_migration_error(mig_rc);
    }

    snprintf(s->base_dir, sizeof(s->base_dir), "%s", base_dir);
    snprintf(s->pending_v1_port, sizeof(s->pending_v1_port), "%s", v1_port);
    snprintf(s->pending_v2_port, sizeof(s->pending_v2_port), "%s", v2_port);
    snprintf(s->pending_password, sizeof(s->pending_password), "%s", master_password);
    snprintf(mnemonic_out, mnemonic_out_size, "%s", s->pending_mnemonic);
    s->state = VS_STATE_MIGRATE_PENDING_CONFIRM;
    return VS_OK;
}

int vault_service_v2_migrate_confirm_recovery(VaultServiceV2Session *s,
                                              const char *confirmation_mnemonic) {
    if (s == NULL || confirmation_mnemonic == NULL) return VS_ERR_NULL_PARAM;
    if (s->state != VS_STATE_MIGRATE_PENDING_CONFIRM) return VS_ERR_INVALID_STATE;

    if (recovery_v2_validate_mnemonic(confirmation_mnemonic) != RECOVERY_V2_OK) {
        return VS_ERR_RECOVERY_CONFIRMATION;
    }

    size_t len_a = strlen(s->pending_mnemonic);
    size_t len_b = strlen(confirmation_mnemonic);
    if (len_a != len_b || sodium_memcmp(s->pending_mnemonic, confirmation_mnemonic, len_a) != 0) {
        return VS_ERR_RECOVERY_CONFIRMATION;
    }

    snprintf(s->confirmed_mnemonic, sizeof(s->confirmed_mnemonic), "%s", confirmation_mnemonic);
    s->state = VS_STATE_MIGRATE_CONFIRMED;
    return VS_OK;
}

int vault_service_v2_migrate_commit(VaultServiceV2Session *s) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    if (s->state != VS_STATE_MIGRATE_CONFIRMED) return VS_ERR_INVALID_STATE;

    MigrationConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.base_dir = s->base_dir;
    cfg.master_password = s->pending_password;
    cfg.v1_serial_port = s->pending_v1_port;
    cfg.v2_serial_port = s->pending_v2_port;
    cfg.recovery_mnemonic = s->pending_mnemonic;
    cfg.recovery_confirmation = s->confirmed_mnemonic;

    char saved_port[256] = {0};
    const char *prev_env = getenv("PICO_SERIAL_PORT");
    int had_env = (prev_env != NULL);
    if (had_env) {
        snprintf(saved_port, sizeof(saved_port), "%s", prev_env);
    }

    s->state = VS_STATE_TRANSACTION_IN_PROGRESS;
    int mig_rc = migration_execute(&cfg);

    if (had_env) setenv("PICO_SERIAL_PORT", saved_port, 1);
    else unsetenv("PICO_SERIAL_PORT");

    clear_unlocked_data(s);
    s->state = VS_STATE_LOCKED;
    return map_migration_error(mig_rc);
}

int vault_service_v2_migrate_abort(VaultServiceV2Session *s) {
    if (s == NULL) return VS_ERR_NULL_PARAM;
    if (s->state != VS_STATE_MIGRATE_PENDING_CONFIRM && s->state != VS_STATE_MIGRATE_CONFIRMED) {
        return VS_ERR_INVALID_STATE;
    }
    clear_unlocked_data(s);
    s->state = VS_STATE_LOCKED;
    return VS_OK;
}
