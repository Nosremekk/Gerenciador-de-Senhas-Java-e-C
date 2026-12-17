#ifndef REPROVISION_H
#define REPROVISION_H

#include "recovery_session.h"
#include "../hardware_v2/hardware_v2.h"

/* Enum para pontos de injeção de falhas durante testes de transação */
typedef enum {
    REPROVISION_FAULT_NONE                = 0,
    REPROVISION_FAULT_BEFORE_TEMP_CREATE  = 1,
    REPROVISION_FAULT_AFTER_TEMP_CREATE   = 2,
    REPROVISION_FAULT_DURING_WRITE        = 3,
    REPROVISION_FAULT_AFTER_WRITE         = 4,
    REPROVISION_FAULT_AFTER_FSYNC         = 5,
    REPROVISION_FAULT_BEFORE_RENAME       = 6,
    REPROVISION_FAULT_AFTER_RENAME        = 7,
    REPROVISION_FAULT_DURING_VERIFY       = 8
} ReprovisionFaultPoint;

/**
 * @brief Prepara a substituição do hardware:
 * 1. Valida a confirmação da nova senha mestra (master_password == confirm_password).
 * 2. Valida e impõe os parâmetros Argon2id persistidos no cofre (rejeita divergências).
 * 3. Estabelece handshake com novo Pico W (ou simulação) e obtém o novo Khw.
 * 4. Deriva a chave de senha K_pwd via Argon2id (com master_salt e parâmetros do cofre).
 * 5. Deriva a nova KEK0 com salt de slot fresco e o novo Khw.
 * 6. Re-encapsula a DEK existente no Slot 0 (preservando o Slot 1 e o payload inalterados!).
 * 7. Valida em memória se o novo Slot 0 é capaz de desencapsular a DEK original.
 * 8. Transiciona a sessão para RECOVERY_STATE_REPROVISION_PENDING.
 *
 * @param session Sessão ativa em estado RECOVERY_STATE_UNLOCKED.
 * @param serial_port Porta serial do novo dispositivo (ou NULL se simulated_hw_factor for fornecido).
 * @param simulated_hw_factor Fator de hardware pré-definido de 32 bytes (opcional para testes unitários).
 * @param master_password Senha mestra do usuário.
 * @param master_password_len Tamanho da senha mestra.
 * @param confirm_password Confirmação da senha mestra (deve ser idêntica a master_password).
 * @param confirm_password_len Tamanho da confirmação de senha.
 * @param kdf_opslimit Limite de operações para Argon2id (ou 0 para herdar do cofre; se não-zero, deve conferir com o cofre).
 * @param kdf_memlimit Limite de memória para Argon2id (ou 0 para herdar do cofre; se não-zero, deve conferir com o cofre).
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_prepare_reprovision(RecoverySession *session,
                                    const char *serial_port,
                                    const uint8_t *simulated_hw_factor,
                                    const char *master_password,
                                    size_t master_password_len,
                                    const char *confirm_password,
                                    size_t confirm_password_len,
                                    uint32_t kdf_opslimit,
                                    uint64_t kdf_memlimit);

/**
 * @brief Prepara a substituição de hardware via Slot 1 para um dispositivo candidato PICOV02M:01,
 * vinculando P_dev no Slot 2 (0x0003) e bloqueando downgrade futuro para PICOV02.
 */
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
                                           uint64_t kdf_memlimit);

/**
 * @brief Executa o commit transacional e atômico da substituição do hardware em disco,
 * com suporte a injeção determinística de falhas para testes.
 *
 * Fluxo de durabilidade:
 * 1. Serializa o cofre preparado.
 * 2. Cria arquivo temporário no mesmo diretório com permissões 0600.
 * 3. Grava o conteúdo serializado com tratamento de EINTR e escritas parciais.
 * 4. Executa fsync(fd) e fecha o descritor.
 * 5. Re-lê o arquivo temporário do disco e verifica estrutura, slots e payload.
 * 6. Executa rename() atômico do temporário sobre o arquivo canônico do cofre.
 * 7. Executa fsync no diretório pai para persistência dos metadados no sistema de arquivos.
 * 8. Consolida a nova versão na sessão e define o estado como RECOVERY_STATE_COMMITTED.
 *
 * @param session Sessão em estado RECOVERY_STATE_REPROVISION_PENDING.
 * @param vault_file_path Caminho do arquivo canônico do cofre.
 * @param fault_point Ponto de injeção forçada de falha (REPROVISION_FAULT_NONE para execução normal).
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_commit_reprovision_with_fault(RecoverySession *session,
                                              const char *vault_file_path,
                                              ReprovisionFaultPoint fault_point);

/**
 * @brief Wrapper canônico para commit transacional de reprovisionamento sem injeção de falhas.
 *
 * @param session Sessão em estado RECOVERY_STATE_REPROVISION_PENDING.
 * @param vault_file_path Caminho do arquivo canônico do cofre.
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_commit_reprovision(RecoverySession *session,
                                   const char *vault_file_path);

/**
 * @brief Cancela um reprovisionamento pendente, liberando o cofre preparado e retornando a sessão
 * para RECOVERY_STATE_UNLOCKED.
 *
 * @param session Sessão em estado RECOVERY_STATE_REPROVISION_PENDING.
 * @return RECOVERY_V2_OK em caso de sucesso, ou código de erro negativo.
 */
int recovery_v2_abort_reprovision(RecoverySession *session);

#endif /* REPROVISION_H */
