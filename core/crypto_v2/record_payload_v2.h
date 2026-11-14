#ifndef RECORD_PAYLOAD_V2_H
#define RECORD_PAYLOAD_V2_H

#include <stddef.h>
#include <stdint.h>
#include "registro.h"

#define RECORD_PAYLOAD_V2_MAGIC "REGSV001"
#define RECORD_PAYLOAD_V2_MAGIC_LEN 8U
#define RECORD_PAYLOAD_V2_SCHEMA_VERSION 1U

#define RECORD_PAYLOAD_V2_MAX_SERVICO 49U
#define RECORD_PAYLOAD_V2_MAX_USER    49U
#define RECORD_PAYLOAD_V2_MAX_SENHA   511U

/* Códigos de Erro */
#define RECORD_PAYLOAD_OK                     0
#define RECORD_PAYLOAD_ERR_NULL_PARAM        -1
#define RECORD_PAYLOAD_ERR_BAD_MAGIC         -2
#define RECORD_PAYLOAD_ERR_UNSUPPORTED_SCHEMA -3
#define RECORD_PAYLOAD_ERR_COUNT_OVERFLOW    -4
#define RECORD_PAYLOAD_ERR_TRUNCATED         -5
#define RECORD_PAYLOAD_ERR_STRING_TOO_LONG   -6
#define RECORD_PAYLOAD_ERR_MEM               -7
#define RECORD_PAYLOAD_ERR_MISMATCH          -8
#define RECORD_PAYLOAD_ERR_INVALID_ID        -9

/**
 * @brief Valida a consistência de um banco de registros em memória antes da serialização.
 */
int record_payload_v2_validate(const BancoDeDados *banco);

/**
 * @brief Serializa um BancoDeDados no formato canônico V2 independente de arquitetura/ABI.
 *
 * Formato do Stream:
 * - Magic (8B): "REGSV001"
 * - Schema Version (4B uint32_le): 1
 * - Total Registros Ativos (4B uint32_le): N
 * - Para cada registro ativo:
 *     - id (4B int32_le)
 *     - ativo (1B uint8)
 *     - servico_len (2B uint16_le) + servico (servico_len bytes)
 *     - user_len (2B uint16_le) + user (user_len bytes)
 *     - senha_len (2B uint16_le) + senha (senha_len bytes)
 *
 * @param banco Estrutura em memória.
 * @param buf_out Ponteiro para o buffer alocado via malloc (deve ser liberado pelo chamador).
 * @param buf_len_out Tamanho total do buffer gerado.
 * @return RECORD_PAYLOAD_OK em caso de sucesso ou código negativo em caso de erro.
 */
int record_payload_v2_serialize(const BancoDeDados *banco,
                                uint8_t **buf_out,
                                size_t *buf_len_out);

/**
 * @brief Desserializa um buffer canônico V2 para uma estrutura BancoDeDados em memória.
 *
 * @param buf Buffer de bytes serializado.
 * @param buf_len Comprimento do buffer.
 * @param banco_out Estrutura a ser preenchida (deve ser inicializada antes).
 * @return RECORD_PAYLOAD_OK em caso de sucesso ou código negativo em caso de erro.
 */
int record_payload_v2_deserialize(const uint8_t *buf,
                                  size_t buf_len,
                                  BancoDeDados *banco_out);

/**
 * @brief Compara dois bancos de dados registro a registro (contagem, id, ativo, servico, user, senha).
 *
 * @param orig Banco original (ex.: V1).
 * @param dest Banco destino (ex.: decifrado do V2).
 * @return RECORD_PAYLOAD_OK se forem exatamente idênticos, RECORD_PAYLOAD_ERR_MISMATCH se houver divergência.
 */
int record_payload_v2_compare(const BancoDeDados *orig, const BancoDeDados *dest);

#endif /* RECORD_PAYLOAD_V2_H */
