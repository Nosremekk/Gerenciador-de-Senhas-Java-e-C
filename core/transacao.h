#ifndef TRANSACAO_H
#define TRANSACAO_H

#include <stdint.h>
#include <stddef.h>
#include <sodium.h>
#include "registro.h"

#define ROTATION_JOURNAL_MAGIC   0x5641554C54524F54ULL /* "VAULTROT" */
#define ROTATION_JOURNAL_VERSION 2

typedef enum {
    TX_STATE_NONE       = 0,
    TX_STATE_PREPARING  = 1, /* Geração B (.new) sendo gerada em disco */
    TX_STATE_STAGED     = 2, /* Geração B completamente escrita, fsync'ed e validada criptograficamente */
    TX_STATE_COMMITTED  = 3, /* PONTO DE NÃO RETORNO: Geração B aprovada para se tornar canônica */
    TX_STATE_FINALIZED  = 4  /* Geração B consolidada como canônica, arquivos .old prontos para descarte */
} TransactionState;

/* Manifesto de integridade de uma geração do cofre */
typedef struct {
    uint8_t salt_sha256[crypto_hash_sha256_BYTES];
    uint8_t hash_sha256[crypto_hash_sha256_BYTES];
    uint8_t banco_sha256[crypto_hash_sha256_BYTES];
    uint32_t tamanho_banco;
} VaultGenerationManifest;

typedef struct {
    uint64_t magic;                     /* "VAULTROT" (8 bytes) */
    uint32_t version;                   /* Versão 2 (4 bytes) */
    uint32_t estado;                    /* TransactionState (4 bytes) */
    uint64_t transaction_id;            /* Identificador único da transação (64 bits) */
    uint64_t timestamp_epoch;           /* Timestamp UNIX de início (64 bits) */
    VaultGenerationManifest gen_antiga; /* Manifesto da Geração A (Original) */
    VaultGenerationManifest gen_nova;   /* Manifesto da Geração B (Nova) */
    uint32_t crc32;                     /* Checksum CRC32 do cabeçalho */
} RotationJournal;

/* Funções principais */
int transacao_rotacionar_senha_mestra(BancoDeDados *banco, const char *senha_antiga, const char *nova_senha);
int transacao_recuperar_se_necessario(void);

/* Funções utilitárias de I/O seguro e hashing */
int transacao_calcular_sha256_arquivo(const char *caminho, uint8_t sha256_out[crypto_hash_sha256_BYTES], uint32_t *tamanho_out);
int transacao_fsync_diretorio_config(void);

#endif /* TRANSACAO_H */
