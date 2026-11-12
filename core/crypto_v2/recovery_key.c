#include "recovery_key.h"
#include "bip39_wordlist.h"
#include <sodium.h>
#include <string.h>
#include <ctype.h>

int bip39_word_to_index(const char *word)
{
    if (word == NULL || word[0] == '\0')
    {
        return -1;
    }

    char clean_word[64];
    size_t len = 0;
    while (*word && isspace((unsigned char)*word)) word++;
    while (*word && !isspace((unsigned char)*word) && len < sizeof(clean_word) - 1)
    {
        clean_word[len++] = (char)tolower((unsigned char)*word);
        word++;
    }
    clean_word[len] = '\0';

    if (len == 0)
    {
        return -1;
    }

    int low = 0;
    int high = BIP39_WORDLIST_SIZE - 1;

    while (low <= high)
    {
        int mid = low + (high - low) / 2;
        int cmp = strcmp(clean_word, BIP39_WORDLIST_EN[mid]);
        if (cmp == 0)
        {
            sodium_memzero(clean_word, sizeof(clean_word));
            return mid;
        }
        if (cmp < 0)
        {
            high = mid - 1;
        }
        else
        {
            low = mid + 1;
        }
    }

    sodium_memzero(clean_word, sizeof(clean_word));
    return -1;
}

const char *bip39_index_to_word(uint16_t index)
{
    if (index >= BIP39_WORDLIST_SIZE)
    {
        return NULL;
    }
    return BIP39_WORDLIST_EN[index];
}

int bip39_generate_entropy(uint8_t entropy[BIP39_ENTROPY_BYTES])
{
    if (entropy == NULL)
    {
        return -1;
    }
    randombytes_buf(entropy, BIP39_ENTROPY_BYTES);
    return 0;
}

int bip39_entropy_to_mnemonic(const uint8_t entropy[BIP39_ENTROPY_BYTES],
                              char *mnemonic_out, size_t max_out_len)
{
    if (entropy == NULL || mnemonic_out == NULL || max_out_len == 0)
    {
        return -1;
    }

    uint8_t hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash, entropy, BIP39_ENTROPY_BYTES);

    uint8_t buf[33];
    memcpy(buf, entropy, 32);
    buf[32] = hash[0]; /* Checksum de 8 bits */
    sodium_memzero(hash, sizeof(hash));

    mnemonic_out[0] = '\0';
    size_t out_pos = 0;

    for (int i = 0; i < (int)BIP39_WORD_COUNT; i++)
    {
        int start = i * 11;
        int byte_idx = start / 8;
        int bit_offset = start % 8;

        uint32_t val = ((uint32_t)buf[byte_idx] << 16) |
                       ((uint32_t)buf[byte_idx + 1] << 8) |
                       (byte_idx + 2 < 33 ? (uint32_t)buf[byte_idx + 2] : 0);

        uint16_t index = (val >> (24 - 11 - bit_offset)) & 0x7FF;

        const char *w = bip39_index_to_word(index);
        if (w == NULL)
        {
            sodium_memzero(buf, sizeof(buf));
            mnemonic_out[0] = '\0';
            return -1;
        }

        size_t w_len = strlen(w);
        size_t space_needed = w_len + (i > 0 ? 1 : 0) + 1;

        if (out_pos + space_needed > max_out_len)
        {
            sodium_memzero(buf, sizeof(buf));
            mnemonic_out[0] = '\0';
            return -1;
        }

        if (i > 0)
        {
            mnemonic_out[out_pos++] = ' ';
        }
        memcpy(mnemonic_out + out_pos, w, w_len);
        out_pos += w_len;
        mnemonic_out[out_pos] = '\0';
    }

    sodium_memzero(buf, sizeof(buf));
    return 0;
}

int bip39_mnemonic_to_entropy(const char *mnemonic,
                              uint8_t entropy_out[BIP39_ENTROPY_BYTES])
{
    if (mnemonic == NULL || entropy_out == NULL)
    {
        return BIP39_ERR_NULL_PARAM;
    }

    char copia[BIP39_MAX_MNEMONIC_LEN + 128];
    strncpy(copia, mnemonic, sizeof(copia) - 1);
    copia[sizeof(copia) - 1] = '\0';

    uint16_t indices[BIP39_WORD_COUNT];
    int count = 0;

    char *saveptr = NULL;
    char *token = strtok_r(copia, " \t\r\n", &saveptr);

    while (token != NULL)
    {
        if (count >= (int)BIP39_WORD_COUNT)
        {
            sodium_memzero(copia, sizeof(copia));
            sodium_memzero(indices, sizeof(indices));
            return BIP39_ERR_INVALID_WORD_COUNT; /* Excesso de palavras */
        }

        int idx = bip39_word_to_index(token);
        if (idx < 0)
        {
            sodium_memzero(copia, sizeof(copia));
            sodium_memzero(indices, sizeof(indices));
            return BIP39_ERR_WORD_NOT_FOUND; /* Palavra não existe na lista oficial */
        }

        indices[count++] = (uint16_t)idx;
        token = strtok_r(NULL, " \t\r\n", &saveptr);
    }

    sodium_memzero(copia, sizeof(copia));

    if (count != (int)BIP39_WORD_COUNT)
    {
        sodium_memzero(indices, sizeof(indices));
        return BIP39_ERR_INVALID_WORD_COUNT; /* Quantidade incorreta de palavras */
    }

    uint8_t buf[33] = {0};

    for (int i = 0; i < (int)BIP39_WORD_COUNT; i++)
    {
        int start = i * 11;
        uint16_t idx = indices[i];

        for (int b = 0; b < 11; b++)
        {
            int bit_val = (idx >> (10 - b)) & 1;
            int pos = start + b;
            buf[pos / 8] |= (uint8_t)(bit_val << (7 - (pos % 8)));
        }
    }

    sodium_memzero(indices, sizeof(indices));

    uint8_t hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash, buf, 32);

    if (hash[0] != buf[32])
    {
        sodium_memzero(buf, sizeof(buf));
        sodium_memzero(hash, sizeof(hash));
        return BIP39_ERR_CHECKSUM_INVALID; /* Checksum BIP-39 inválido */
    }

    memcpy(entropy_out, buf, 32);
    sodium_memzero(buf, sizeof(buf));
    sodium_memzero(hash, sizeof(hash));
    return BIP39_OK;
}

int bip39_validate_mnemonic(const char *mnemonic)
{
    uint8_t temp[BIP39_ENTROPY_BYTES];
    int res = bip39_mnemonic_to_entropy(mnemonic, temp);
    sodium_memzero(temp, sizeof(temp));
    return (res == 0) ? 1 : 0;
}
