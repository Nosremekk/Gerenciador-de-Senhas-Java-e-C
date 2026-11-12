#include "protocol_v2.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sodium.h>

uint16_t protocol_v2_crc16(const uint8_t *data, size_t len) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)(data[i] << 8);
        for (int b = 0; b < 8; b++) {
            if (crc & 0x8000) {
                crc = (uint16_t)((crc << 1) ^ 0x1021);
            } else {
                crc = (uint16_t)(crc << 1);
            }
        }
    }
    return crc;
}

static void bytes_to_hex(const uint8_t *src, size_t len, char *dest) {
    for (size_t i = 0; i < len; i++) {
        sprintf(dest + (i * 2), "%02x", src[i]);
    }
    dest[len * 2] = '\0';
}

static int hex_to_bytes(const char *src, size_t hex_len, uint8_t *dest, size_t dest_len) {
    if (hex_len != dest_len * 2) {
        return -1;
    }
    for (size_t i = 0; i < dest_len; i++) {
        unsigned int val;
        if (sscanf(src + (i * 2), "%02x", &val) != 1) {
            return -1;
        }
        dest[i] = (uint8_t)val;
    }
    return 0;
}

static int validate_and_extract_frame(const char *frame,
                                     uint16_t *seq_out,
                                     char *cmd_out, size_t max_cmd_len,
                                     char *payload_out, size_t max_payload_len) {
    if (frame == NULL) {
        return PROTOCOL_V2_ERR_NULL_PARAM;
    }

    size_t len = strlen(frame);
    if (len < 16 || len > HARDWARE_V2_MAX_FRAME_LEN) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }

    /* Remover trailing \r e \n */
    char clean[HARDWARE_V2_MAX_FRAME_LEN + 1];
    size_t clean_len = 0;
    while (clean_len < len && frame[clean_len] != '\r' && frame[clean_len] != '\n') {
        clean[clean_len] = frame[clean_len];
        clean_len++;
    }
    clean[clean_len] = '\0';

    /* Localizar último ':' para separar corpo do CRC */
    char *last_colon = strrchr(clean, ':');
    if (last_colon == NULL || *(last_colon + 1) == '\0') {
        return PROTOCOL_V2_ERR_MALFORMED;
    }

    unsigned int crc_recebido;
    if (sscanf(last_colon + 1, "%04x", &crc_recebido) != 1) {
        return PROTOCOL_V2_ERR_BAD_CRC;
    }

    /* O CRC cobre tudo até o último ':' inclusive */
    size_t corpo_len = (size_t)(last_colon - clean + 1);
    uint16_t crc_calculado = protocol_v2_crc16((const uint8_t *)clean, corpo_len);
    if (crc_calculado != (uint16_t)crc_recebido) {
        return PROTOCOL_V2_ERR_BAD_CRC;
    }

    /* Separar campos: MAGIC:SEQ:CMD:PAYLOAD: */
    char temp[HARDWARE_V2_MAX_FRAME_LEN + 1];
    memcpy(temp, clean, corpo_len);
    temp[corpo_len] = '\0';

    char *saveptr = NULL;
    char *tok_magic = strtok_r(temp, ":", &saveptr);
    char *tok_seq = strtok_r(NULL, ":", &saveptr);
    char *tok_cmd = strtok_r(NULL, ":", &saveptr);
    char *tok_payload = strtok_r(NULL, ":", &saveptr);

    if (tok_magic == NULL || tok_seq == NULL || tok_cmd == NULL || tok_payload == NULL) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }

    if (strcmp(tok_magic, HARDWARE_V2_MAGIC) != 0) {
        return PROTOCOL_V2_ERR_BAD_MAGIC;
    }

    unsigned int parsed_seq;
    if (sscanf(tok_seq, "%04x", &parsed_seq) != 1) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }
    if (seq_out != NULL) {
        *seq_out = (uint16_t)parsed_seq;
    }

    if (cmd_out != NULL) {
        strncpy(cmd_out, tok_cmd, max_cmd_len - 1);
        cmd_out[max_cmd_len - 1] = '\0';
    }

    if (payload_out != NULL) {
        strncpy(payload_out, tok_payload, max_payload_len - 1);
        payload_out[max_payload_len - 1] = '\0';
    }

    return PROTOCOL_V2_OK;
}

int protocol_v2_format_hello(uint16_t seq,
                             const uint8_t n_host[HARDWARE_V2_NONCE_BYTES],
                             uint64_t timestamp,
                             char *out_frame, size_t max_out_len) {
    if (n_host == NULL || out_frame == NULL || max_out_len < 120) {
        return PROTOCOL_V2_ERR_NULL_PARAM;
    }

    char n_host_hex[HARDWARE_V2_NONCE_BYTES * 2 + 1];
    bytes_to_hex(n_host, HARDWARE_V2_NONCE_BYTES, n_host_hex);

    char corpo[HARDWARE_V2_MAX_FRAME_LEN];
    int n = snprintf(corpo, sizeof(corpo), "%s:%04X:%s:%s;%016llX:",
                     HARDWARE_V2_MAGIC, (unsigned int)seq,
                     HARDWARE_V2_CMD_HELLO, n_host_hex, (unsigned long long)timestamp);

    if (n < 0 || (size_t)n >= sizeof(corpo)) {
        return PROTOCOL_V2_ERR_BUFFER_OVERFLOW;
    }

    uint16_t crc = protocol_v2_crc16((const uint8_t *)corpo, (size_t)n);
    int final_len = snprintf(out_frame, max_out_len, "%s%04X\n", corpo, crc);
    if (final_len < 0 || (size_t)final_len >= max_out_len) {
        return PROTOCOL_V2_ERR_BUFFER_OVERFLOW;
    }

    return PROTOCOL_V2_OK;
}

int protocol_v2_parse_liveness(const char *frame,
                               uint16_t expected_seq,
                               uint8_t n_token_out[HARDWARE_V2_NONCE_BYTES],
                               uint8_t auth_tag_out[HARDWARE_V2_TAG_BYTES]) {
    if (frame == NULL || n_token_out == NULL || auth_tag_out == NULL) {
        return PROTOCOL_V2_ERR_NULL_PARAM;
    }

    uint16_t seq = 0;
    char cmd[32];
    char payload[HARDWARE_V2_MAX_FRAME_LEN];

    int ret = validate_and_extract_frame(frame, &seq, cmd, sizeof(cmd), payload, sizeof(payload));
    if (ret != PROTOCOL_V2_OK) {
        return ret;
    }

    if (strcmp(cmd, HARDWARE_V2_CMD_ERROR) == 0) {
        return PROTOCOL_V2_ERR_DEVICE_ERROR;
    }

    if (strcmp(cmd, HARDWARE_V2_CMD_LIVENESS) != 0 || seq != expected_seq) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }

    char *semicolon = strchr(payload, ';');
    if (semicolon == NULL) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }
    *semicolon = '\0';

    char *n_token_hex = payload;
    char *auth_tag_hex = semicolon + 1;

    if (hex_to_bytes(n_token_hex, strlen(n_token_hex), n_token_out, HARDWARE_V2_NONCE_BYTES) != 0) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }
    if (hex_to_bytes(auth_tag_hex, strlen(auth_tag_hex), auth_tag_out, HARDWARE_V2_TAG_BYTES) != 0) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }

    return PROTOCOL_V2_OK;
}

int protocol_v2_format_derive(uint16_t seq,
                              const uint8_t vault_salt[HARDWARE_V2_SALT_BYTES],
                              const uint8_t vault_uuid[HARDWARE_V2_UUID_BYTES],
                              const uint8_t transcript_hash[32],
                              char *out_frame, size_t max_out_len) {
    if (vault_salt == NULL || vault_uuid == NULL || transcript_hash == NULL || out_frame == NULL) {
        return PROTOCOL_V2_ERR_NULL_PARAM;
    }

    char salt_hex[HARDWARE_V2_SALT_BYTES * 2 + 1];
    char uuid_hex[HARDWARE_V2_UUID_BYTES * 2 + 1];
    char thash_hex[32 * 2 + 1];

    bytes_to_hex(vault_salt, HARDWARE_V2_SALT_BYTES, salt_hex);
    bytes_to_hex(vault_uuid, HARDWARE_V2_UUID_BYTES, uuid_hex);
    bytes_to_hex(transcript_hash, 32, thash_hex);

    char corpo[HARDWARE_V2_MAX_FRAME_LEN];
    int n = snprintf(corpo, sizeof(corpo), "%s:%04X:%s:%s;%s;%s:",
                     HARDWARE_V2_MAGIC, (unsigned int)seq,
                     HARDWARE_V2_CMD_DERIVE, salt_hex, uuid_hex, thash_hex);

    if (n < 0 || (size_t)n >= sizeof(corpo)) {
        return PROTOCOL_V2_ERR_BUFFER_OVERFLOW;
    }

    uint16_t crc = protocol_v2_crc16((const uint8_t *)corpo, (size_t)n);
    int final_len = snprintf(out_frame, max_out_len, "%s%04X\n", corpo, crc);
    if (final_len < 0 || (size_t)final_len >= max_out_len) {
        return PROTOCOL_V2_ERR_BUFFER_OVERFLOW;
    }

    return PROTOCOL_V2_OK;
}

int protocol_v2_parse_key(const char *frame,
                          uint16_t expected_seq,
                          uint8_t k_hw_out[HARDWARE_V2_KEY_BYTES],
                          uint8_t key_tag_out[HARDWARE_V2_TAG_BYTES]) {
    if (frame == NULL || k_hw_out == NULL || key_tag_out == NULL) {
        return PROTOCOL_V2_ERR_NULL_PARAM;
    }

    uint16_t seq = 0;
    char cmd[32];
    char payload[HARDWARE_V2_MAX_FRAME_LEN];

    int ret = validate_and_extract_frame(frame, &seq, cmd, sizeof(cmd), payload, sizeof(payload));
    if (ret != PROTOCOL_V2_OK) {
        return ret;
    }

    if (strcmp(cmd, HARDWARE_V2_CMD_ERROR) == 0) {
        return PROTOCOL_V2_ERR_DEVICE_ERROR;
    }

    if (strcmp(cmd, HARDWARE_V2_CMD_KEY) != 0 || seq != expected_seq) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }

    char *semicolon = strchr(payload, ';');
    if (semicolon == NULL) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }
    *semicolon = '\0';

    char *k_hw_hex = payload;
    char *key_tag_hex = semicolon + 1;

    if (hex_to_bytes(k_hw_hex, strlen(k_hw_hex), k_hw_out, HARDWARE_V2_KEY_BYTES) != 0) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }
    if (hex_to_bytes(key_tag_hex, strlen(key_tag_hex), key_tag_out, HARDWARE_V2_TAG_BYTES) != 0) {
        return PROTOCOL_V2_ERR_MALFORMED;
    }

    return PROTOCOL_V2_OK;
}

int protocol_v2_parse_error(const char *frame, char *err_code_out, size_t max_code_len) {
    if (frame == NULL || err_code_out == NULL || max_code_len == 0) {
        return -1;
    }

    uint16_t seq = 0;
    char cmd[32];
    char payload[HARDWARE_V2_MAX_FRAME_LEN];

    int ret = validate_and_extract_frame(frame, &seq, cmd, sizeof(cmd), payload, sizeof(payload));
    if (ret != PROTOCOL_V2_OK) {
        return -1;
    }

    if (strcmp(cmd, HARDWARE_V2_CMD_ERROR) == 0) {
        strncpy(err_code_out, payload, max_code_len - 1);
        err_code_out[max_code_len - 1] = '\0';
        return 0;
    }

    return -1;
}
