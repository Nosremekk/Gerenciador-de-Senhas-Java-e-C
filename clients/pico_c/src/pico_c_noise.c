#include "pico_c_noise.h"
#include "pico_c_mem.h"
#include <string.h>

pico_c_err_t pico_c_noise_global_init(void) {
    return (noise_init() == NOISE_ERROR_NONE) ? PICO_C_OK : PICO_C_ERR_CRYPTO;
}

void pico_c_noise_session_init(pico_c_noise_session_t *s) {
    if (!s) return;
    memset(s, 0, sizeof(*s));
}

void pico_c_noise_session_wipe(pico_c_noise_session_t *s) {
    if (!s) return;
    if (s->hs) {
        noise_handshakestate_free(s->hs);
        s->hs = NULL;
    }
    if (s->send_c) {
        noise_cipherstate_free(s->send_c);
        s->send_c = NULL;
    }
    if (s->recv_c) {
        noise_cipherstate_free(s->recv_c);
        s->recv_c = NULL;
    }
    s->handshake_done = false;
    s->failed = true;
}

pico_c_err_t pico_c_noise_start_ik(pico_c_noise_session_t *s,
                                   const uint8_t host_priv[PICO_C_KEY_BYTES],
                                   const uint8_t dev_pub[PICO_C_KEY_BYTES],
                                   uint8_t *msg1_out, size_t msg1_cap, size_t *msg1_len) {
    if (!s || !host_priv || !dev_pub || !msg1_out || !msg1_len || s->failed) {
        return PICO_C_ERR_BAD_PARAM;
    }
    pico_c_noise_session_init(s);

    if (noise_handshakestate_new_by_name(&s->hs, "Noise_IK_25519_ChaChaPoly_SHA256",
                                         NOISE_ROLE_INITIATOR) != NOISE_ERROR_NONE) {
        pico_c_noise_session_wipe(s);
        return PICO_C_ERR_CRYPTO;
    }
    if (noise_handshakestate_set_prologue(s->hs, PICO_C_PROTO_PROLOGUE,
                                          strlen(PICO_C_PROTO_PROLOGUE)) != NOISE_ERROR_NONE ||
        noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(s->hs),
                                          host_priv, PICO_C_KEY_BYTES) != NOISE_ERROR_NONE ||
        noise_dhstate_set_public_key(noise_handshakestate_get_remote_public_key_dh(s->hs),
                                     dev_pub, PICO_C_KEY_BYTES) != NOISE_ERROR_NONE ||
        noise_handshakestate_start(s->hs) != NOISE_ERROR_NONE) {
        pico_c_noise_session_wipe(s);
        return PICO_C_ERR_CRYPTO;
    }

    NoiseBuffer mbuf;
    noise_buffer_set_output(mbuf, msg1_out, msg1_cap);
    if (noise_handshakestate_write_message(s->hs, &mbuf, NULL) != NOISE_ERROR_NONE) {
        pico_c_noise_session_wipe(s);
        return PICO_C_ERR_CRYPTO;
    }
    *msg1_len = mbuf.size;
    return PICO_C_OK;
}

pico_c_err_t pico_c_noise_finish_ik(pico_c_noise_session_t *s,
                                    const uint8_t *msg2, size_t msg2_len) {
    if (!s || !s->hs || !msg2 || s->failed || s->handshake_done) return PICO_C_ERR_STATE;

    if (msg2_len > PICO_C_MAX_PAYLOAD) return PICO_C_ERR_BAD_PARAM;
    uint8_t m2[PICO_C_MAX_PAYLOAD];
    memcpy(m2, msg2, msg2_len);
    uint8_t pay[64];
    NoiseBuffer mbuf, pbuf;
    noise_buffer_set_input(mbuf, m2, msg2_len);
    noise_buffer_set_output(pbuf, pay, sizeof(pay));
    if (noise_handshakestate_read_message(s->hs, &mbuf, &pbuf) != NOISE_ERROR_NONE) {
        pico_c_memzero(m2, sizeof(m2));
        pico_c_memzero(pay, sizeof(pay));
        pico_c_noise_session_wipe(s);
        return PICO_C_ERR_CRYPTO;
    }
    pico_c_memzero(m2, sizeof(m2));
    pico_c_memzero(pay, sizeof(pay));

    if (noise_handshakestate_split(s->hs, &s->send_c, &s->recv_c) != NOISE_ERROR_NONE) {
        pico_c_noise_session_wipe(s);
        return PICO_C_ERR_CRYPTO;
    }
    noise_handshakestate_free(s->hs);
    s->hs = NULL;
    s->handshake_done = true;
    return PICO_C_OK;
}

pico_c_err_t pico_c_noise_encrypt(pico_c_noise_session_t *s,
                                  const uint8_t *plain, size_t plain_len,
                                  uint8_t *ct_out, size_t ct_cap, size_t *ct_len) {
    if (!s || !s->handshake_done || s->failed || !s->send_c || !plain || !ct_out || !ct_len) {
        return PICO_C_ERR_STATE;
    }
    if (plain_len + 16u > ct_cap) return PICO_C_ERR_BAD_PARAM;
    memcpy(ct_out, plain, plain_len);
    NoiseBuffer mbuf;
    noise_buffer_set_inout(mbuf, ct_out, plain_len, ct_cap);
    if (noise_cipherstate_encrypt(s->send_c, &mbuf) != NOISE_ERROR_NONE) {
        pico_c_memzero(ct_out, ct_cap);
        pico_c_noise_session_wipe(s);
        return PICO_C_ERR_CRYPTO;
    }
    *ct_len = mbuf.size;
    return PICO_C_OK;
}

pico_c_err_t pico_c_noise_decrypt(pico_c_noise_session_t *s,
                                  const uint8_t *ct, size_t ct_len,
                                  uint8_t *plain_out, size_t plain_cap, size_t *plain_len) {
    if (!s || !s->handshake_done || s->failed || !s->recv_c || !ct || !plain_out || !plain_len) {
        return PICO_C_ERR_STATE;
    }
    if (ct_len > plain_cap) return PICO_C_ERR_BAD_PARAM;
    memcpy(plain_out, ct, ct_len);
    NoiseBuffer mbuf;
    noise_buffer_set_inout(mbuf, plain_out, ct_len, plain_cap);
    if (noise_cipherstate_decrypt(s->recv_c, &mbuf) != NOISE_ERROR_NONE) {
        pico_c_memzero(plain_out, plain_cap);
        pico_c_noise_session_wipe(s);
        return PICO_C_ERR_CRYPTO;
    }
    *plain_len = mbuf.size;
    return PICO_C_OK;
}
