#include "pico_c_framing.h"
#include "pico_c_mem.h"
#include <stdio.h>
#include <string.h>

static bool is_valid_type_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

pico_c_err_t pico_c_frame_format(char *out_line, size_t out_cap,
                                 const char *type,
                                 const uint8_t *payload, size_t payload_len) {
    if (!out_line || !type || (payload_len > 0u && !payload) || payload_len > PICO_C_MAX_PAYLOAD) {
        return PICO_C_ERR_BAD_PARAM;
    }
    size_t tlen = strlen(type);
    if (tlen == 0u || tlen >= 16u) return PICO_C_ERR_BAD_PARAM;
    for (size_t i = 0; i < tlen; i++) {
        if (!is_valid_type_char(type[i])) return PICO_C_ERR_BAD_PARAM;
    }
    int hdr = snprintf(out_line, out_cap, "%s:%s:%s:%04zx:",
                       PICO_C_PROTO_MAGIC, PICO_C_PROTO_VER, type, payload_len);
    if (hdr < 0 || (size_t)hdr + (payload_len * 2u) + 2u > out_cap) {
        return PICO_C_ERR_FRAMING;
    }
    pico_c_hex_encode(payload, payload_len, out_line + hdr);
    size_t total = (size_t)hdr + (payload_len * 2u);
    out_line[total] = '\n';
    out_line[total + 1u] = '\0';
    return PICO_C_OK;
}

pico_c_err_t pico_c_frame_parse(const char *line,
                                char type_out[16],
                                uint8_t *payload_out, size_t cap,
                                size_t *len_out) {
    if (!line || !type_out || !payload_out || !len_out) return PICO_C_ERR_BAD_PARAM;

    size_t slen = strlen(line);
    while (slen > 0u && (line[slen - 1u] == '\n' || line[slen - 1u] == '\r')) {
        slen--;
    }
    if (slen < 17u || slen > PICO_C_MAX_LINE) return PICO_C_ERR_FRAMING;

    /* Rejeita explicitamente downgrade para PICOV02 / PICOV02N / V1 */
    if (strncmp(line, "PICOV02:", 8u) == 0 || strncmp(line, "PICOV02N:", 9u) == 0) {
        return PICO_C_ERR_DOWNGRADE;
    }
    if (strncmp(line, PICO_C_PROTO_MAGIC ":", 9u) != 0) {
        return PICO_C_ERR_FRAMING;
    }
    if (strncmp(line + 9u, PICO_C_PROTO_VER ":", 3u) != 0) {
        return PICO_C_ERR_DOWNGRADE;
    }

    const char *p = line + 12u;
    const char *end = line + slen;
    const char *colon = memchr(p, ':', (size_t)(end - p));
    if (!colon || colon == p || (size_t)(colon - p) >= 16u) return PICO_C_ERR_FRAMING;

    size_t tlen = (size_t)(colon - p);
    for (size_t i = 0; i < tlen; i++) {
        if (!is_valid_type_char(p[i])) return PICO_C_ERR_FRAMING;
    }
    memcpy(type_out, p, tlen);
    type_out[tlen] = '\0';

    const char *len_str = colon + 1;
    if ((size_t)(end - len_str) < 5u || len_str[4] != ':') return PICO_C_ERR_FRAMING;

    uint8_t len_bytes[2];
    char len_hex[5];
    memcpy(len_hex, len_str, 4u);
    len_hex[4] = '\0';
    if (pico_c_hex_decode(len_hex, len_bytes, 2u) != 0) return PICO_C_ERR_FRAMING;
    size_t expected_len = ((size_t)len_bytes[0] << 8) | (size_t)len_bytes[1];
    if (expected_len > PICO_C_MAX_PAYLOAD || expected_len > cap) return PICO_C_ERR_FRAMING;

    const char *hex_str = len_str + 5;
    size_t rem_chars = (size_t)(end - hex_str);
    if (rem_chars != expected_len * 2u) return PICO_C_ERR_FRAMING;

    /* Cópia temporária sem \r\n para decodificação exata */
    char hex_buf[PICO_C_MAX_PAYLOAD * 2u + 1u];
    memcpy(hex_buf, hex_str, rem_chars);
    hex_buf[rem_chars] = '\0';
    int rc = pico_c_hex_decode(hex_buf, payload_out, expected_len);
    pico_c_memzero(hex_buf, sizeof(hex_buf));
    if (rc != 0) return PICO_C_ERR_FRAMING;

    *len_out = expected_len;
    return PICO_C_OK;
}
