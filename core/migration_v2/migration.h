#ifndef MIGRATION_H
#define MIGRATION_H

#include <stddef.h>
#include <stdint.h>
#include "migration_journal.h"
#include "registro.h"

#define MIGRATION_OK                            0
#define MIGRATION_ERR_NULL_PARAM               -1
#define MIGRATION_ERR_CONCURRENCY              -2
#define MIGRATION_ERR_ALREADY_MIGRATED         -3
#define MIGRATION_ERR_V1_NOT_FOUND             -4
#define MIGRATION_ERR_AUTH_FAILED              -5
#define MIGRATION_ERR_HW_V1_FAILED             -6
#define MIGRATION_ERR_HW_V2_FAILED             -7
#define MIGRATION_ERR_V1_CORRUPTED             -8
#define MIGRATION_ERR_RECORD_VALIDATION        -9
#define MIGRATION_ERR_RECOVERY_CONFIRMATION    -10
#define MIGRATION_ERR_SMOKE_TEST_FAILED        -11
#define MIGRATION_ERR_BACKUP_FAILED            -12
#define MIGRATION_ERR_IO                       -13
#define MIGRATION_ERR_MEM                      -14
#define MIGRATION_ERR_DOWNGRADE_REJECTED       -15
#define MIGRATION_ERR_JOURNAL_CORRUPT          -16
#define MIGRATION_ERR_V2_CORRUPT               -17

typedef struct {
    const char *base_dir;                /* Diretório base contendo o cofre V1 (ex.: /tmp/teste) */
    const char *master_password;         /* Senha mestra do usuário */
    const char *v1_serial_port;          /* Porta serial/PTY do dispositivo V1 legado */
    const char *v2_serial_port;          /* Porta serial/PTY do dispositivo V2 */
    const uint8_t *v2_k_auth;            /* Chave k_auth opcional para validação no handshake V2 (pode ser NULL) */
    const char *recovery_mnemonic;       /* Mnemônico BIP-39 gerado para o cofre */
    char *recovery_words_out;            /* Buffer de saída (mín. 256 bytes) para receber as 24 palavras */
    size_t recovery_words_out_size;      /* Tamanho do buffer recovery_words_out */
    const char *recovery_confirmation;   /* Frase mnemônica de confirmação fornecida pelo usuário */
    int crash_point;                     /* Ponto de injeção de falha (0 = normal, 1..8 = SIGKILL) */
} MigrationConfig;

/**
 * @brief Executa a migração transacional completa de um cofre V1 para V2.
 *
 * Garante que:
 * 1. O cofre V1 original permanece intacto até o ponto de não-retorno.
 * 2. Um backup completo e criptografado do V1 é salvo em diretório seguro 0700.
 * 3. A Recovery Key BIP-39 é confirmada pelo usuário antes da escrita do cofre V2.
 * 4. O cofre V2 é validado criptograficamente (smoke test) antes da substituição atômica.
 * 5. Se o processo for interrompido antes do commit, o cofre V1 é mantido 100% ativo.
 * 6. Se o processo for interrompido pós-commit, a inicialização conclui a publicação do V2.
 */
int migration_execute(const MigrationConfig *config);

/**
 * @brief Executa a rotina de recuperação determinística caso uma migração anterior tenha sido interrompida.
 *
 * @param base_dir Diretório base do cofre.
 * @return MIGRATION_OK em caso de recuperação bem-sucedida ou cofre já consolidado, código de erro caso contrário.
 */
int migration_recover_if_needed(const char *base_dir);

/**
 * @brief Verifica o status do cofre no diretório especificado.
 *
 * @param base_dir Diretório base.
 * @param out_version Recebe 1 se cofre legado V1 estiver ativo, 2 se cofre V2 estiver ativo, 0 se não inicializado.
 * @return MIGRATION_OK ou código de erro.
 */
int migration_check_status(const char *base_dir, int *out_version);

#endif /* MIGRATION_H */
