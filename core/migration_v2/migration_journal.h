#ifndef MIGRATION_JOURNAL_H
#define MIGRATION_JOURNAL_H

#include <stdint.h>
#include <stddef.h>
#include <sodium.h>

#define MIGRATION_JOURNAL_MAGIC "MIGRJRN2"
#define MIGRATION_JOURNAL_MAGIC_LEN 8U
#define MIGRATION_JOURNAL_VERSION 1U

typedef enum {
    MIGRATION_STATE_NONE            = 0,
    MIGRATION_STATE_INIT            = 1, /* Migração iniciada, lock adquirido */
    MIGRATION_STATE_STAGED          = 2, /* vault.dat.new gravado e verificado */
    MIGRATION_STATE_BACKUP_VERIFIED = 3, /* Backup V1 copiado e verificado com SHA-256 */
    MIGRATION_STATE_COMMITTED       = 4, /* PONTO DE NÃO-RETORNO: autorizada publicação */
    MIGRATION_STATE_FINALIZED       = 5  /* vault.dat consolidado e publicado */
} MigrationState;

typedef struct {
    uint8_t  magic[MIGRATION_JOURNAL_MAGIC_LEN];
    uint32_t version;
    uint32_t state;
    uint64_t migration_id;
    uint64_t timestamp_epoch;
    uint8_t  v1_senhas_sha256[crypto_hash_sha256_BYTES];
    uint8_t  v1_salt_sha256[crypto_hash_sha256_BYTES];
    uint8_t  v1_senha_mestra_sha256[crypto_hash_sha256_BYTES];
    uint8_t  v2_vault_sha256[crypto_hash_sha256_BYTES];
    char     backup_dir_name[64];
    uint32_t crc32;
} MigrationJournal;

#define MIGRATION_JOURNAL_ERR_OK            0
#define MIGRATION_JOURNAL_ERR_NULL_PARAM   -1
#define MIGRATION_JOURNAL_ERR_NOT_FOUND    -2
#define MIGRATION_JOURNAL_ERR_CORRUPT      -3
#define MIGRATION_JOURNAL_ERR_IO           -4

/**
 * @brief Grava o journal em disco de forma durável (escrita em .tmp, fsync, rename e fsync do diretório).
 */
int migration_journal_write(const char *journal_path, const MigrationJournal *journal);

/**
 * @brief Lê e valida o journal em disco (verifica magic, version e integridade via CRC32).
 */
int migration_journal_read(const char *journal_path, MigrationJournal *journal_out);

/**
 * @brief Remove o arquivo de journal de forma segura.
 */
int migration_journal_remove(const char *journal_path);

#endif /* MIGRATION_JOURNAL_H */
