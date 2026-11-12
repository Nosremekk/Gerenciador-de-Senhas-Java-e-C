#include "hardware_v2.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <sodium.h>

static const char CTX_LIVENESS_TAG[] = "password-manager/v2/hardware/liveness";

int hardware_v2_probe_version(const char *port, int timeout_ms, int *out_version) {
    if (port == NULL || out_version == NULL) {
        return HARDWARE_V2_ERR_NULL_PARAM;
    }
    *out_version = 0;

    int fd = -1;
    if (serial_transport_open(port, &fd) != SERIAL_TRANSPORT_OK) {
        return HARDWARE_V2_ERR_OPEN_FAILED;
    }

    /* Envia uma sondagem HELLO V2 com nonce temporário */
    uint8_t dummy_nonce[HARDWARE_V2_NONCE_BYTES];
    randombytes_buf(dummy_nonce, sizeof(dummy_nonce));

    char frame_hello[HARDWARE_V2_MAX_FRAME_LEN];
    protocol_v2_format_hello(0x0001, dummy_nonce, (uint64_t)time(NULL), frame_hello, sizeof(frame_hello));

    if (serial_transport_write(fd, frame_hello, strlen(frame_hello), timeout_ms) != SERIAL_TRANSPORT_OK) {
        serial_transport_close(fd);
        return HARDWARE_V2_ERR_TIMEOUT;
    }

    char frame_resp[HARDWARE_V2_MAX_FRAME_LEN];
    int ret_read = serial_transport_read_line(fd, frame_resp, sizeof(frame_resp), timeout_ms);
    serial_transport_close(fd);

    if (ret_read != SERIAL_TRANSPORT_OK) {
        return HARDWARE_V2_ERR_TIMEOUT;
    }

    /* Se a resposta iniciar com o magic do V2, é V2 */
    if (strncmp(frame_resp, HARDWARE_V2_MAGIC, strlen(HARDWARE_V2_MAGIC)) == 0) {
        *out_version = 2;
        return HARDWARE_V2_OK;
    }

    /* Se responder ERRO ou digest hex (V1), reconhece V1 */
    if (strncmp(frame_resp, "ERRO", 4) == 0 || strlen(frame_resp) >= 64) {
        *out_version = 1;
        return HARDWARE_V2_OK;
    }

    return HARDWARE_V2_ERR_PROTOCOL;
}

int hardware_v2_perform_session(const char *port,
                               const uint8_t *k_auth,
                               const uint8_t vault_salt[HARDWARE_V2_SALT_BYTES],
                               const uint8_t vault_uuid[HARDWARE_V2_UUID_BYTES],
                               int timeout_ms,
                               uint8_t out_hw_factor[HARDWARE_V2_KEY_BYTES]) {
    if (port == NULL || vault_salt == NULL || vault_uuid == NULL || out_hw_factor == NULL) {
        return HARDWARE_V2_ERR_NULL_PARAM;
    }

    int fd = -1;
    if (serial_transport_open(port, &fd) != SERIAL_TRANSPORT_OK) {
        return HARDWARE_V2_ERR_OPEN_FAILED;
    }

    uint16_t seq = (uint16_t)(randombytes_random() & 0xFFFF);
    if (seq == 0) seq = 1;

    /* 1. Geração de N_host via CSPRNG da libsodium */
    uint8_t n_host[HARDWARE_V2_NONCE_BYTES];
    randombytes_buf(n_host, sizeof(n_host));
    uint64_t now_ts = (uint64_t)time(NULL);

    char frame_hello[HARDWARE_V2_MAX_FRAME_LEN];
    int ret = protocol_v2_format_hello(seq, n_host, now_ts, frame_hello, sizeof(frame_hello));
    if (ret != PROTOCOL_V2_OK) {
        serial_transport_close(fd);
        sodium_memzero(n_host, sizeof(n_host));
        return HARDWARE_V2_ERR_PROTOCOL;
    }

    /* 2. Envio de HELLO */
    if (serial_transport_write(fd, frame_hello, strlen(frame_hello), timeout_ms) != SERIAL_TRANSPORT_OK) {
        serial_transport_close(fd);
        sodium_memzero(n_host, sizeof(n_host));
        return HARDWARE_V2_ERR_TIMEOUT;
    }

    /* 3. Recepção de LIVENESS */
    char frame_liveness[HARDWARE_V2_MAX_FRAME_LEN];
    int read_status = serial_transport_read_line(fd, frame_liveness, sizeof(frame_liveness), timeout_ms);
    if (read_status != SERIAL_TRANSPORT_OK) {
        serial_transport_close(fd);
        sodium_memzero(n_host, sizeof(n_host));
        if (read_status == SERIAL_TRANSPORT_ERR_TIMEOUT) return HARDWARE_V2_ERR_TIMEOUT;
        if (read_status == SERIAL_TRANSPORT_ERR_DISCONNECT) return HARDWARE_V2_ERR_DISCONNECTED;
        return HARDWARE_V2_ERR_PROTOCOL;
    }

    /* Prevenção Estrita de Downgrade Silencioso:
     * Se a resposta for proveniente de um firmware legado V1 (sem magic PICOV02),
     * rejeita explicitamente com HARDWARE_V2_ERR_DOWNGRADE_REJECTED. */
    if (strncmp(frame_liveness, HARDWARE_V2_MAGIC, strlen(HARDWARE_V2_MAGIC)) != 0) {
        serial_transport_close(fd);
        sodium_memzero(n_host, sizeof(n_host));
        return HARDWARE_V2_ERR_DOWNGRADE_REJECTED;
    }

    uint8_t n_token[HARDWARE_V2_NONCE_BYTES];
    uint8_t auth_tag[HARDWARE_V2_TAG_BYTES];
    ret = protocol_v2_parse_liveness(frame_liveness, seq, n_token, auth_tag);
    if (ret != PROTOCOL_V2_OK) {
        serial_transport_close(fd);
        sodium_memzero(n_host, sizeof(n_host));
        return HARDWARE_V2_ERR_PROTOCOL;
    }

    /* 4. Construção do Transcript Canônico */
    /* transcript = n_host(32) || n_token(32) || CTX_LIVENESS_TAG */
    size_t ctx_tag_len = strlen(CTX_LIVENESS_TAG);
    size_t transcript_len = sizeof(n_host) + sizeof(n_token) + ctx_tag_len;
    uint8_t transcript[transcript_len];

    memcpy(transcript, n_host, sizeof(n_host));
    memcpy(transcript + sizeof(n_host), n_token, sizeof(n_token));
    memcpy(transcript + sizeof(n_host) + sizeof(n_token), CTX_LIVENESS_TAG, ctx_tag_len);

    uint8_t transcript_hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(transcript_hash, transcript, transcript_len);

    /* 5. Verificação da Auth_Tag se k_auth for fornecido */
    if (k_auth != NULL) {
        if (crypto_auth_hmacsha256_verify(auth_tag, transcript, transcript_len, k_auth) != 0) {
            serial_transport_close(fd);
            sodium_memzero(n_host, sizeof(n_host));
            sodium_memzero(n_token, sizeof(n_token));
            sodium_memzero(transcript, sizeof(transcript));
            sodium_memzero(transcript_hash, sizeof(transcript_hash));
            return HARDWARE_V2_ERR_AUTH_FAILED;
        }
    }

    /* 6. Envio de DERIVE */
    char frame_derive[HARDWARE_V2_MAX_FRAME_LEN];
    ret = protocol_v2_format_derive(seq, vault_salt, vault_uuid, transcript_hash, frame_derive, sizeof(frame_derive));
    if (ret != PROTOCOL_V2_OK) {
        serial_transport_close(fd);
        sodium_memzero(n_host, sizeof(n_host));
        sodium_memzero(n_token, sizeof(n_token));
        sodium_memzero(transcript, sizeof(transcript));
        sodium_memzero(transcript_hash, sizeof(transcript_hash));
        return HARDWARE_V2_ERR_PROTOCOL;
    }

    if (serial_transport_write(fd, frame_derive, strlen(frame_derive), timeout_ms) != SERIAL_TRANSPORT_OK) {
        serial_transport_close(fd);
        sodium_memzero(n_host, sizeof(n_host));
        sodium_memzero(n_token, sizeof(n_token));
        sodium_memzero(transcript, sizeof(transcript));
        sodium_memzero(transcript_hash, sizeof(transcript_hash));
        return HARDWARE_V2_ERR_TIMEOUT;
    }

    /* 7. Recepção de KEY */
    char frame_key[HARDWARE_V2_MAX_FRAME_LEN];
    read_status = serial_transport_read_line(fd, frame_key, sizeof(frame_key), timeout_ms);
    serial_transport_close(fd);

    if (read_status != SERIAL_TRANSPORT_OK) {
        sodium_memzero(n_host, sizeof(n_host));
        sodium_memzero(n_token, sizeof(n_token));
        sodium_memzero(transcript, sizeof(transcript));
        sodium_memzero(transcript_hash, sizeof(transcript_hash));
        if (read_status == SERIAL_TRANSPORT_ERR_TIMEOUT) return HARDWARE_V2_ERR_TIMEOUT;
        if (read_status == SERIAL_TRANSPORT_ERR_DISCONNECT) return HARDWARE_V2_ERR_DISCONNECTED;
        return HARDWARE_V2_ERR_PROTOCOL;
    }

    uint8_t k_hw[HARDWARE_V2_KEY_BYTES];
    uint8_t key_tag[HARDWARE_V2_TAG_BYTES];
    ret = protocol_v2_parse_key(frame_key, seq, k_hw, key_tag);
    if (ret != PROTOCOL_V2_OK) {
        sodium_memzero(n_host, sizeof(n_host));
        sodium_memzero(n_token, sizeof(n_token));
        sodium_memzero(transcript, sizeof(transcript));
        sodium_memzero(transcript_hash, sizeof(transcript_hash));
        return HARDWARE_V2_ERR_PROTOCOL;
    }

    /* 8. Verificação de Key_Tag se k_auth fornecido */
    if (k_auth != NULL) {
        uint8_t key_material_to_verify[sizeof(k_hw) + sizeof(transcript_hash)];
        memcpy(key_material_to_verify, k_hw, sizeof(k_hw));
        memcpy(key_material_to_verify + sizeof(k_hw), transcript_hash, sizeof(transcript_hash));

        if (crypto_auth_hmacsha256_verify(key_tag, key_material_to_verify, sizeof(key_material_to_verify), k_auth) != 0) {
            sodium_memzero(k_hw, sizeof(k_hw));
            sodium_memzero(n_host, sizeof(n_host));
            sodium_memzero(n_token, sizeof(n_token));
            sodium_memzero(transcript, sizeof(transcript));
            sodium_memzero(transcript_hash, sizeof(transcript_hash));
            sodium_memzero(key_material_to_verify, sizeof(key_material_to_verify));
            return HARDWARE_V2_ERR_AUTH_FAILED;
        }
        sodium_memzero(key_material_to_verify, sizeof(key_material_to_verify));
    }

    /* 9. Copia saída e limpa variáveis sensíveis */
    memcpy(out_hw_factor, k_hw, sizeof(k_hw));

    sodium_memzero(k_hw, sizeof(k_hw));
    sodium_memzero(n_host, sizeof(n_host));
    sodium_memzero(n_token, sizeof(n_token));
    sodium_memzero(transcript, sizeof(transcript));
    sodium_memzero(transcript_hash, sizeof(transcript_hash));

    return HARDWARE_V2_OK;
}
