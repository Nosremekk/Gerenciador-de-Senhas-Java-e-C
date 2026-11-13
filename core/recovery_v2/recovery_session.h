#ifndef RECOVERY_SESSION_H
#define RECOVERY_SESSION_H

#include "recovery.h"

typedef enum {
    RECOVERY_STATE_IDLE                = 0,
    RECOVERY_STATE_VALIDATING          = 1,
    RECOVERY_STATE_UNLOCKED            = 2,
    RECOVERY_STATE_REPROVISION_PENDING = 3,
    RECOVERY_STATE_COMMITTED           = 4,
    RECOVERY_STATE_ABORTED             = 5
} RecoveryState;

typedef struct {
    uint32_t session_id;
    RecoveryState state;
    uint64_t session_start_epoch;

    VaultV2Container vault;
    uint8_t has_vault;

    uint8_t dek[KEY_WRAPPING_DEK_BYTES];
    uint8_t has_dek;

    VaultV2Container staged_vault;
    uint8_t has_staged_vault;
} RecoverySession;

/**
 * @brief Inicializa a estrutura de sessão no estado RECOVERY_STATE_IDLE.
 *
 * @param session Ponteiro para a sessão.
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_session_init(RecoverySession *session);

/**
 * @brief Inicia uma sessão de recuperação emergencial.
 *
 * Valida o mnemônico, desencapsula a DEK do Slot 1, valida a autenticidade do payload,
 * bloqueia a DEK na memória física via sodium_mlock, clona o contêiner em memória
 * e transiciona a máquina de estados para RECOVERY_STATE_UNLOCKED.
 *
 * @param session Estrutura de sessão inicializada.
 * @param vault Contêiner V2 do cofre.
 * @param mnemonic Mnemônico BIP-39 de 24 palavras.
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_begin_session(RecoverySession *session,
                              const VaultV2Container *vault,
                              const char *mnemonic);

/**
 * @brief Obtém os dados decifrados do payload em uma sessão desbloqueada.
 *
 * O chamador é estritamente responsável por limpar com sodium_memzero e liberar com free()
 * o buffer *plaintext_out retornado.
 *
 * @param session Sessão desbloqueada.
 * @param plaintext_out Ponteiro para receber o buffer alocado de plaintext.
 * @param plaintext_len_out Ponteiro para receber o comprimento do plaintext.
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_session_get_payload(RecoverySession *session,
                                    uint8_t **plaintext_out,
                                    size_t *plaintext_len_out);

/**
 * @brief Encerra de forma segura e atômica a sessão de recuperação.
 *
 * Limpa e destrava a DEK na memória (sodium_memzero + sodium_munlock),
 * libera os contêineres e buffers em memória, invalida o session_id
 * e transiciona o estado para RECOVERY_STATE_ABORTED.
 *
 * @param session Ponteiro para a sessão.
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_end_session(RecoverySession *session);

/**
 * @brief Verifica se a sessão está ativa e autorizada.
 *
 * @param session Ponteiro para a sessão.
 * @return 1 se a sessão estiver ativa (UNLOCKED ou REPROVISION_PENDING), ou 0 caso contrário.
 */
int recovery_v2_session_is_active(const RecoverySession *session);

#endif /* RECOVERY_SESSION_H */
