#ifndef VAULT_SERVICE_V2_H
#define VAULT_SERVICE_V2_H

#include <stddef.h>
#include <stdint.h>
#include <sodium.h>
#include "registro.h"
#include "auditoria.h"
#include "crypto_v2/vault_v2.h"
#include "crypto_v2/recovery_key.h"
#include "hardware_v2/hardware_v2.h"
#include "recovery_v2/recovery_session.h"

#define VS_OK                           0
#define VS_ERR_NULL_PARAM              -1
#define VS_ERR_INVALID_STATE           -2
#define VS_ERR_AUTH_FAILED             -3
#define VS_ERR_VAULT_NOT_FOUND         -4
#define VS_ERR_VAULT_CORRUPT           -5
#define VS_ERR_VAULT_LOCKED            -6
#define VS_ERR_HW_NOT_CONNECTED        -7
#define VS_ERR_HW_VERSION_MISMATCH     -8
#define VS_ERR_HW_FAILED               -9
#define VS_ERR_HW_TIMEOUT              -10
#define VS_ERR_INVALID_INPUT           -11
#define VS_ERR_NOT_FOUND               -12
#define VS_ERR_CAPACITY_EXCEEDED       -13
#define VS_ERR_IO                      -14
#define VS_ERR_MEM                     -15
#define VS_ERR_MIGRATION_FAILED        -16
#define VS_ERR_RECOVERY_CONFIRMATION   -17
#define VS_ERR_DOWNGRADE_REJECTED      -18
#define VS_ERR_ALREADY_MIGRATED        -19
#define VS_ERR_READ_ONLY               -20
#define VS_ERR_CONFLICT                -21
#define VS_ERR_HW_PHYS_TIMEOUT         -22
#define VS_ERR_HW_PHYS_HELD            -23
#define VS_ERR_HW_PIN_MISMATCH         -24
#define VS_ERR_HW_UNAUTH_HOST          -25
#define VS_ERR_HW_POP_REQUIRED         -26
#define VS_ERR_HW_NOT_PROVISIONED      -27
#define VS_ERR_HW_TEST_FW_REJECTED     -28
#define VS_ERR_HW_CRITICAL_FAIL        -29

typedef enum {
    VS_STATE_LOCKED                 = 0,
    VS_STATE_UNLOCKED_HW            = 1,
    VS_STATE_UNLOCKED_RECOVERY      = 2,
    VS_STATE_REPROVISION_PENDING    = 3,
    VS_STATE_MIGRATE_PENDING_CONFIRM= 4,
    VS_STATE_MIGRATE_CONFIRMED      = 5,
    VS_STATE_TRANSACTION_IN_PROGRESS= 6
} VaultSessionState;

typedef struct {
    VaultSessionState state;

    /* Diretório base e caminho de porta serial */
    char base_dir[1024];
    char serial_port[256];
    char hw_identity_dir[1024];
    char hw_host_name[64];
    hardware_v2_phys_cb_t phys_cb;
    void *phys_user;

    /* Sessão V2 normal (Slot 0) */
    VaultV2Container vault;
    uint8_t has_vault;
    uint8_t loaded_vault_sha256[crypto_hash_sha256_BYTES];
    uint8_t *dek_locked; /* Alocado via sodium_malloc (32 bytes) ou NULL */
    BancoDeDados banco;
    uint8_t has_banco;

    /* Sessão de recuperação / reprovisionamento (Slot 1) */
    RecoverySession recovery_session;

    /* Estado de migração zero-disk em RAM */
    char pending_password[128];
    char pending_v1_port[256];
    char pending_v2_port[256];
    char pending_mnemonic[BIP39_MAX_MNEMONIC_LEN];
    char confirmed_mnemonic[BIP39_MAX_MNEMONIC_LEN];
} VaultServiceV2Session;

/**
 * @brief Resolve o diretório padrão do cofre ($HOME/.gerenciador_senhas).
 */
int vault_service_v2_resolve_base_dir(char *out, size_t out_size);

/**
 * @brief Resolve a porta serial padrão (PICO_SERIAL_PORT ou /dev/ttyACM0).
 */
int vault_service_v2_resolve_serial_port(char *out, size_t out_size);

/**
 * @brief Verifica recuperação de migração pendente e retorna a versão do cofre (0=vazio, 1=V1, 2=V2).
 */
int vault_service_v2_status(const char *base_dir, int *out_version);

/**
 * @brief Sonda o dispositivo conectado na porta serial (0=ausente, 1=V1, 2=V2).
 */
int vault_service_v2_probe_hw(const char *port, int timeout_ms, int *out_version);

/**
 * @brief Inicializa a sessão V2 em estado VS_STATE_LOCKED.
 */
int vault_service_v2_session_init(VaultServiceV2Session *s);

/**
 * @brief Configura diretório de identidades e nome do host para hardware PICOV02M.
 */
int vault_service_v2_set_hw_client_config(VaultServiceV2Session *s,
                                          const char *identity_dir,
                                          const char *host_name);

/**
 * @brief Registra callback opcional para eventos de presença física (BOOTSEL).
 */
int vault_service_v2_set_phys_callback(VaultServiceV2Session *s,
                                       hardware_v2_phys_cb_t cb,
                                       void *user);

/**
 * @brief Encerra e zera integralmente todos os segredos, locks e buffers da sessão.
 */
void vault_service_v2_session_cleanup(VaultServiceV2Session *s);

/**
 * @brief Bloqueia uma sessão desbloqueada retornando para VS_STATE_LOCKED sem encerrar o processo.
 */
int vault_service_v2_lock(VaultServiceV2Session *s);

/**
 * @brief Desbloqueia o cofre V2 pelo Slot 0 (Senha Mestra + Hardware V2).
 */
int vault_service_v2_auth_hw(VaultServiceV2Session *s,
                             const char *base_dir,
                             const char *port,
                             const char *password);

/**
 * @brief Executa auditoria de senhas nos registros carregados na sessão ativa.
 */
int vault_service_v2_audit(const VaultServiceV2Session *s,
                           int *total_out,
                           int *fracas_out,
                           int *medias_out,
                           int *fortes_out,
                           int *muito_fortes_out,
                           int *repetidas_out);

/**
 * @brief Adiciona um novo registro no cofre V2 e persiste de forma atômica e criptografada.
 */
int vault_service_v2_add(VaultServiceV2Session *s,
                         const char *servico,
                         const char *usuario,
                         const char *senha,
                         int *out_id);

/**
 * @brief Atualiza um registro existente preservando o ID e persiste de forma atômica.
 */
int vault_service_v2_update(VaultServiceV2Session *s,
                            int id,
                            const char *servico,
                            const char *usuario,
                            const char *senha);

/**
 * @brief Marca um registro como inativo preservando os demais IDs e persiste de forma atômica.
 */
int vault_service_v2_delete(VaultServiceV2Session *s, int id);

/**
 * @brief Altera a senha mestra no Slot 0 preservando DEK e Slot 1.
 */
int vault_service_v2_change_master(VaultServiceV2Session *s,
                                   const char *current_password,
                                   const char *new_password);

/**
 * @brief Inicia e desbloqueia sessão de recuperação emergencial pelo Slot 1 (sem hardware).
 */
int vault_service_v2_recovery_unlock(VaultServiceV2Session *s,
                                     const char *base_dir,
                                     const char *mnemonic);

/**
 * @brief Aborta a sessão de recuperação/reprovisionamento retornando para VS_STATE_LOCKED.
 */
int vault_service_v2_recovery_abort(VaultServiceV2Session *s);

/**
 * @brief Prepara o reprovisionamento de um novo hardware V2 na sessão de recuperação.
 */
int vault_service_v2_reprovision_prepare(VaultServiceV2Session *s,
                                         const char *port,
                                         const char *master_password,
                                         const char *confirm_password);

/**
 * @brief Prepara o reprovisionamento via Slot 1 para um Pico candidato PICOV02M:01,
 * vinculando P_dev no Slot 2 (0x0003) e impedindo downgrade para PICOV02.
 */
int vault_service_v2_reprovision_prepare_strict(VaultServiceV2Session *s,
                                                const char *port,
                                                const uint8_t expected_dev_pub[32],
                                                const char *master_password,
                                                const char *confirm_password);

/**
 * @brief Migra um cofre V2 legado (PICOV02) para vínculo estrito PICOV02M:01 (Slot 2),
 * preservando DEK, Slot 1 e payload, e bloqueando downgrade após commit atômico.
 */
int vault_service_v2_upgrade_hw_strict(VaultServiceV2Session *s,
                                       const char *new_port,
                                       const uint8_t expected_dev_pub[32],
                                       const char *master_password,
                                       const char *confirm_password);

/**
 * @brief Cria um novo cofre V2 estrito (PICOV02M:01) do zero com Slot 0, Slot 1 (BIP-39) e Slot 2 (P_dev).
 */
int vault_service_v2_create_strict(VaultServiceV2Session *s,
                                   const char *base_dir,
                                   const char *port,
                                   const uint8_t expected_dev_pub[32],
                                   const char *master_password,
                                   const char *confirm_password,
                                   char *mnemonic_out,
                                   size_t mnemonic_out_size);

/**
 * @brief Confirma e persiste atomicamente o reprovisionamento do Slot 0 em disco.
 */
int vault_service_v2_reprovision_commit(VaultServiceV2Session *s);

/**
 * @brief Inicia migração V1->V2 gerando a Recovery Key em RAM (zero-disk) para confirmação.
 */
int vault_service_v2_migrate_begin(VaultServiceV2Session *s,
                                   const char *base_dir,
                                   const char *v1_port,
                                   const char *v2_port,
                                   const char *master_password,
                                   char *mnemonic_out,
                                   size_t mnemonic_out_size);

/**
 * @brief Valida a confirmação da Recovery Key digitada pelo usuário.
 */
int vault_service_v2_migrate_confirm_recovery(VaultServiceV2Session *s,
                                              const char *confirmation_mnemonic);

/**
 * @brief Executa o commit transacional da migração V1->V2.
 */
int vault_service_v2_migrate_commit(VaultServiceV2Session *s);

/**
 * @brief Aborta o fluxo de migração pendente limpando segredos em RAM.
 */
int vault_service_v2_migrate_abort(VaultServiceV2Session *s);

/**
 * @brief Valida se uma string é UTF-8 bem-formada e não contém caracteres de controle proibidos.
 */
int vault_service_v2_is_valid_utf8(const char *str);

#endif /* VAULT_SERVICE_V2_H */
