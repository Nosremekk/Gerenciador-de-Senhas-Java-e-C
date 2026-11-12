#ifndef RECOVERY_KEY_H
#define RECOVERY_KEY_H

#include <stddef.h>
#include <stdint.h>

#define BIP39_ENTROPY_BYTES 32U
#define BIP39_WORD_COUNT 24U
#define BIP39_MAX_MNEMONIC_LEN 256U

/* Códigos de Erro Padronizados para BIP-39 / Recovery Key */
#define BIP39_OK                            0
#define BIP39_ERR_NULL_PARAM               -1
#define BIP39_ERR_INVALID_WORD_COUNT       -2
#define BIP39_ERR_WORD_NOT_FOUND           -3
#define BIP39_ERR_CHECKSUM_INVALID         -4
#define BIP39_ERR_BUFFER_TOO_SMALL         -5

/* Aliases compatíveis com recovery_key_* */
#define RECOVERY_KEY_OK                    BIP39_OK
#define RECOVERY_KEY_ERR_NULL_PARAM        BIP39_ERR_NULL_PARAM
#define RECOVERY_KEY_ERR_INVALID_WORD_COUNT BIP39_ERR_INVALID_WORD_COUNT
#define RECOVERY_KEY_ERR_WORD_NOT_FOUND    BIP39_ERR_WORD_NOT_FOUND
#define RECOVERY_KEY_ERR_CHECKSUM_INVALID  BIP39_ERR_CHECKSUM_INVALID
#define RECOVERY_KEY_ERR_BUFFER_TOO_SMALL  BIP39_ERR_BUFFER_TOO_SMALL

#define recovery_key_entropy_to_mnemonic   bip39_entropy_to_mnemonic
#define recovery_key_mnemonic_to_entropy   bip39_mnemonic_to_entropy
#define recovery_key_validate_mnemonic     bip39_validate_mnemonic
#define recovery_key_generate_entropy      bip39_generate_entropy

/**
 * @brief Busca uma palavra na lista oficial BIP-39 em inglês.
 * @return Índice 0..2047 se encontrada, ou -1 se inválida.
 */
int bip39_word_to_index(const char *word);

/**
 * @brief Obtém a palavra correspondente ao índice 0..2047.
 * @return Ponteiro constante para a string da palavra ou NULL se índice fora dos limites.
 */
const char *bip39_index_to_word(uint16_t index);

/**
 * @brief Gera 256 bits de entropia criptográfica via CSPRNG da libsodium.
 */
int bip39_generate_entropy(uint8_t entropy[BIP39_ENTROPY_BYTES]);

/**
 * @brief Converte 256 bits de entropia em um mnemônico BIP-39 de 24 palavras em inglês.
 */
int bip39_entropy_to_mnemonic(const uint8_t entropy[BIP39_ENTROPY_BYTES],
                              char *mnemonic_out, size_t max_out_len);

/**
 * @brief Converte um mnemônico de 24 palavras de volta para os 256 bits de entropia,
 * validando o checksum oficial de 8 bits.
 */
int bip39_mnemonic_to_entropy(const char *mnemonic,
                              uint8_t entropy_out[BIP39_ENTROPY_BYTES]);

/**
 * @brief Valida se um mnemônico de 24 palavras possui palavras válidas e checksum correto.
 * @return 1 se válido, 0 se inválido.
 */
int bip39_validate_mnemonic(const char *mnemonic);

#endif /* RECOVERY_KEY_H */
