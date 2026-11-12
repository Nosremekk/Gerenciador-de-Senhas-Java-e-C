#ifndef PROTOCOL_V2_H
#define PROTOCOL_V2_H

#include <stddef.h>
#include <stdint.h>

#define HARDWARE_V2_MAGIC "PICOV02"
#define HARDWARE_V2_MAX_FRAME_LEN 256U

#define HARDWARE_V2_CMD_HELLO    "HELLO"
#define HARDWARE_V2_CMD_LIVENESS "LIVENESS"
#define HARDWARE_V2_CMD_DERIVE   "DERIVE"
#define HARDWARE_V2_CMD_KEY      "KEY"
#define HARDWARE_V2_CMD_ERROR    "ERROR"

#define HARDWARE_V2_NONCE_BYTES 32U
#define HARDWARE_V2_TAG_BYTES   32U
#define HARDWARE_V2_KEY_BYTES   32U
#define HARDWARE_V2_SALT_BYTES  32U
#define HARDWARE_V2_UUID_BYTES  16U

/* Códigos de Erro da Camada de Protocolo */
#define PROTOCOL_V2_OK                  0
#define PROTOCOL_V2_ERR_NULL_PARAM     -1
#define PROTOCOL_V2_ERR_BUFFER_OVERFLOW -2
#define PROTOCOL_V2_ERR_BAD_MAGIC      -3
#define PROTOCOL_V2_ERR_BAD_CRC        -4
#define PROTOCOL_V2_ERR_MALFORMED      -5
#define PROTOCOL_V2_ERR_DEVICE_ERROR   -6

/**
 * @brief Calcula o CRC16-CCITT (Polinômio 0x1021, Init 0xFFFF).
 */
uint16_t protocol_v2_crc16(const uint8_t *data, size_t len);

/**
 * @brief Formata o frame V2_HELLO.
 */
int protocol_v2_format_hello(uint16_t seq,
                             const uint8_t n_host[HARDWARE_V2_NONCE_BYTES],
                             uint64_t timestamp,
                             char *out_frame, size_t max_out_len);

/**
 * @brief Analisa o frame V2_LIVENESS.
 */
int protocol_v2_parse_liveness(const char *frame,
                               uint16_t expected_seq,
                               uint8_t n_token_out[HARDWARE_V2_NONCE_BYTES],
                               uint8_t auth_tag_out[HARDWARE_V2_TAG_BYTES]);

/**
 * @brief Formata o frame V2_DERIVE.
 */
int protocol_v2_format_derive(uint16_t seq,
                              const uint8_t vault_salt[HARDWARE_V2_SALT_BYTES],
                              const uint8_t vault_uuid[HARDWARE_V2_UUID_BYTES],
                              const uint8_t transcript_hash[32],
                              char *out_frame, size_t max_out_len);

/**
 * @brief Analisa o frame V2_KEY.
 */
int protocol_v2_parse_key(const char *frame,
                          uint16_t expected_seq,
                          uint8_t k_hw_out[HARDWARE_V2_KEY_BYTES],
                          uint8_t key_tag_out[HARDWARE_V2_TAG_BYTES]);

/**
 * @brief Analisa se o frame é uma resposta de erro do dispositivo.
 */
int protocol_v2_parse_error(const char *frame, char *err_code_out, size_t max_code_len);

#endif /* PROTOCOL_V2_H */
