#ifndef KEY_WRAPPING_H
#define KEY_WRAPPING_H

#include <stddef.h>
#include <stdint.h>

#define KEY_WRAPPING_DEK_BYTES     32U
#define KEY_WRAPPING_KEK_BYTES     32U
#define KEY_WRAPPING_NONCE_BYTES   24U
#define KEY_WRAPPING_TAG_BYTES     16U
#define KEY_WRAPPING_WRAPPED_BYTES (KEY_WRAPPING_DEK_BYTES + KEY_WRAPPING_TAG_BYTES) /* 48U */
#define KEY_WRAPPING_SALT_BYTES    32U

/**
 * @brief Gera uma DEK (Data Encryption Key) de 256 bits via CSPRNG de alta entropia.
 *
 * @param dek Buffer de 32 bytes para armazenar a chave gerada.
 * @return 0 em caso de sucesso, -1 se dek for nulo.
 */
int key_wrapping_generate_dek(uint8_t dek[KEY_WRAPPING_DEK_BYTES]);

/**
 * @brief Deriva a KEK para o Slot 0 (Senha Mestra + Hardware Token opcional)
 * utilizando HKDF-SHA256 (RFC 5869).
 *
 * @param k_pwd Chave derivada de senha (Argon2id, 32 bytes).
 * @param k_hw Fator adicional do hardware token (opcional, pode ser NULL se k_hw_len == 0).
 * @param k_hw_len Comprimento de k_hw (ex.: 32 bytes).
 * @param slot_salt Salt de 32 bytes exclusivo do Slot 0.
 * @param kek Buffer de 32 bytes para receber a KEK gerada.
 * @return 0 em caso de sucesso, -1 em erro de parâmetros.
 */
int key_wrapping_derive_kek_slot0(const uint8_t k_pwd[KEY_WRAPPING_KEK_BYTES],
                                 const uint8_t *k_hw, size_t k_hw_len,
                                 const uint8_t slot_salt[KEY_WRAPPING_SALT_BYTES],
                                 uint8_t kek[KEY_WRAPPING_KEK_BYTES]);

/**
 * @brief Deriva a KEK para o Slot 1 (Recovery Key BIP-39 de 256 bits de entropia)
 * utilizando HKDF-SHA256 (RFC 5869).
 *
 * @param recovery_entropy Entropia bruta de 256 bits (32 bytes) extraída da Recovery Key.
 * @param slot_salt Salt de 32 bytes exclusivo do Slot 1.
 * @param kek Buffer de 32 bytes para receber a KEK gerada.
 * @return 0 em caso de sucesso, -1 em erro de parâmetros.
 */
int key_wrapping_derive_kek_slot1(const uint8_t recovery_entropy[32],
                                 const uint8_t slot_salt[KEY_WRAPPING_SALT_BYTES],
                                 uint8_t kek[KEY_WRAPPING_KEK_BYTES]);

/**
 * @brief Encapsula a DEK usando a KEK especificada via AEAD XChaCha20-Poly1305.
 *
 * @param dek Chave DEK de 32 bytes a encapsular.
 * @param kek Chave KEK de 32 bytes.
 * @param aad Dados associados autenticados para o slot (opcional, pode ser NULL com aad_len = 0).
 * @param aad_len Comprimento dos dados associados autenticados.
 * @param nonce Buffer de 24 bytes para receber o nonce aleatório gerado.
 * @param wrapped Buffer de 48 bytes (32 bytes de texto cifrado + 16 bytes de Poly1305 MAC).
 * @return 0 em caso de sucesso, -1 em erro.
 */
int key_wrapping_wrap(const uint8_t dek[KEY_WRAPPING_DEK_BYTES],
                      const uint8_t kek[KEY_WRAPPING_KEK_BYTES],
                      const uint8_t *aad, size_t aad_len,
                      uint8_t nonce[KEY_WRAPPING_NONCE_BYTES],
                      uint8_t wrapped[KEY_WRAPPING_WRAPPED_BYTES]);

/**
 * @brief Desencapsula a DEK usando a KEK especificada via AEAD XChaCha20-Poly1305.
 *
 * @param wrapped Buffer de 48 bytes com a DEK encapsulada e tag.
 * @param kek Chave KEK de 32 bytes.
 * @param nonce Nonce de 24 bytes utilizado no encapsulamento.
 * @param aad Dados associados autenticados que foram utilizados no encapsulamento.
 * @param aad_len Comprimento dos dados associados autenticados.
 * @param dek Buffer de 32 bytes para receber a DEK desencapsulada.
 *            Se a autenticação falhar, este buffer é zerado com sodium_memzero.
 * @return 0 em caso de sucesso na decifração e verificação de integridade, -1 em caso de MAC inválido/erro.
 */
int key_wrapping_unwrap(const uint8_t wrapped[KEY_WRAPPING_WRAPPED_BYTES],
                        const uint8_t kek[KEY_WRAPPING_KEK_BYTES],
                        const uint8_t nonce[KEY_WRAPPING_NONCE_BYTES],
                        const uint8_t *aad, size_t aad_len,
                        uint8_t dek[KEY_WRAPPING_DEK_BYTES]);

#endif /* KEY_WRAPPING_H */
