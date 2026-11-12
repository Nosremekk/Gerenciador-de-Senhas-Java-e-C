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
