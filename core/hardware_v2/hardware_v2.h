#ifndef HARDWARE_V2_H
#define HARDWARE_V2_H

#include <stddef.h>
#include <stdint.h>
#include "protocol_v2.h"
#include "serial_transport_v2.h"

#define HARDWARE_V2_OK                      0
#define HARDWARE_V2_ERR_NULL_PARAM         -1
#define HARDWARE_V2_ERR_OPEN_FAILED        -2
#define HARDWARE_V2_ERR_TIMEOUT            -3
#define HARDWARE_V2_ERR_DISCONNECTED       -4
#define HARDWARE_V2_ERR_PROTOCOL           -5
#define HARDWARE_V2_ERR_AUTH_FAILED        -6
#define HARDWARE_V2_ERR_DEVICE_ERROR       -7
#define HARDWARE_V2_ERR_DOWNGRADE_REJECTED -8
#define HARDWARE_V2_ERR_BUSY               -9
#define HARDWARE_V2_ERR_PERMISSION         -10
#define HARDWARE_V2_ERR_TEST_FW_REJECTED   -11
#define HARDWARE_V2_ERR_PIN_MISMATCH       -12
#define HARDWARE_V2_ERR_UNAUTH_HOST        -13
#define HARDWARE_V2_ERR_POP_REQUIRED       -14
#define HARDWARE_V2_ERR_PHYS_TIMEOUT       -15
#define HARDWARE_V2_ERR_PHYS_HELD          -16
#define HARDWARE_V2_ERR_NOT_PROVISIONED    -17
#define HARDWARE_V2_ERR_CRITICAL_FAIL      -18
#define HARDWARE_V2_ERR_CRYPTO             -19
#define HARDWARE_V2_ERR_STORAGE            -20

typedef enum {
    HW_V2_POLICY_LEGACY_PICOV02 = 1,
    HW_V2_POLICY_PICOV02M_STRICT = 2,
    HW_V2_POLICY_PICOV02M_TEST_ALLOW = 3
} hardware_v2_proto_policy_t;

typedef enum {
    HW_V2_PROTO_UNKNOWN = 0,
    HW_V2_PROTO_V1_LEGACY = 1,
    HW_V2_PROTO_PICOV02_LEGACY = 2,
    HW_V2_PROTO_PICOV02M = 3,
    HW_V2_PROTO_PICOV02M_TEST = 4
} hardware_v2_detected_proto_t;

typedef enum {
    HW_V2_PHYS_WAIT_START = 1,
    HW_V2_PHYS_DONE = 2,
    HW_V2_PHYS_TIMEOUT = 3,
    HW_V2_PHYS_HELD = 4,
    HW_V2_PHYS_DISCONNECTED = 5,
    HW_V2_PHYS_CANCELLED = 6
} hardware_v2_phys_event_t;

typedef void (*hardware_v2_phys_cb_t)(void *user,
                                      hardware_v2_phys_event_t evt,
                                      const char *operation,
                                      uint32_t timeout_ms);

typedef struct {
    hardware_v2_proto_policy_t expected_policy;
    const char *port;
    const char *identity_dir;
    const char *host_name;
    uint8_t expected_dev_pub[HARDWARE_V2_KEY_BYTES];
    uint8_t vault_uuid[HARDWARE_V2_UUID_BYTES];
    uint8_t vault_salt[HARDWARE_V2_SALT_BYTES];
    uint32_t timeout_ms;
    hardware_v2_phys_cb_t phys_cb;
    void *phys_user;
} hardware_v2_cand_req_t;

typedef struct {
    uint64_t open_us;
    uint64_t handshake_us;
    uint64_t encrypt_us;
    uint64_t decrypt_us;
    uint64_t op_total_us;
    uint64_t adapter_total_us;
} hardware_v2_cand_metrics_t;

const char *hardware_v2_err_str(int err);

int hardware_v2_probe_protocol(const char *port,
                               uint32_t timeout_ms,
                               hardware_v2_detected_proto_t *out_proto);

int hardware_v2_candidate_get_khw(const hardware_v2_cand_req_t *req,
                                  uint8_t out_khw[HARDWARE_V2_KEY_BYTES],
                                  hardware_v2_cand_metrics_t *out_metrics);

/**
 * @brief Identifica a versão do protocolo suportada pelo dispositivo na porta serial especificada.
 *
 * @param port Caminho do dispositivo serial (ex.: "/dev/ttyACM0" ou PTY).
 * @param timeout_ms Timeout máximo para resposta da sondagem.
 * @param out_version Recebe 1 para dispositivo legado V1, 2 para protocolo V2, ou 0 se inalcançável.
 * @return HARDWARE_V2_OK em caso de sucesso na identificação, ou código de erro.
 */
int hardware_v2_probe_version(const char *port, int timeout_ms, int *out_version);

/**
 * @brief Executa uma sessão completa e atômica de liveness e derivação V2 com o hardware.
 *
 * NOTA DE AUDITORIA CRIPTOGRÁFICA (FASE 3.7.1):
 * - Quando k_auth for NULL (modo padrão de preservação de segredo do token), o host não
 *   verifica a Auth_Tag no momento do handshake serial, pois o host não deve armazenar o segredo
 *   raiz do microcontrolador (evitando que o roubo do computador anule o segundo fator).
 * - A validação de autenticidade do dispositivo é DIFERIDA e confirmada criptograficamente
 *   pela decifração autenticada (Poly1305 AEAD) do Slot 0 do cofre V2.
 * - Caso um dispositivo V1 legado seja detectado nesta chamada V2, a operação é sumariamente
 *   abortada com HARDWARE_V2_ERR_DOWNGRADE_REJECTED para impedir downgrade silencioso.
 *
 * @param port Caminho da porta serial ou PTY.
 * @param k_auth Chave simétrica opcional para verificação direta no handshake (ou NULL).
 * @param vault_salt Salt de 32 bytes do cofre.
 * @param vault_uuid UUID de 16 bytes do cofre.
 * @param timeout_ms Timeout máximo por etapa de I/O em milissegundos (ex.: 2000 ms).
 * @param out_hw_factor Buffer de 32 bytes para armazenar o fator derivado Khw.
 * @return HARDWARE_V2_OK em caso de sucesso, ou código de erro negativo específico.
 */
int hardware_v2_perform_session(const char *port,
                               const uint8_t *k_auth,
                               const uint8_t vault_salt[HARDWARE_V2_SALT_BYTES],
                               const uint8_t vault_uuid[HARDWARE_V2_UUID_BYTES],
                               int timeout_ms,
                               uint8_t out_hw_factor[HARDWARE_V2_KEY_BYTES]);

#endif /* HARDWARE_V2_H */
