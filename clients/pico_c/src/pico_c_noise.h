#ifndef PICO_C_NOISE_H
#define PICO_C_NOISE_H

#include "pico_c_client.h"
#include <noise/protocol.h>

typedef struct {
    NoiseHandshakeState *hs;
    NoiseCipherState *send_c;
    NoiseCipherState *recv_c;
    bool handshake_done;
    bool failed;
} pico_c_noise_session_t;

pico_c_err_t pico_c_noise_global_init(void);
void pico_c_noise_session_init(pico_c_noise_session_t *s);
void pico_c_noise_session_wipe(pico_c_noise_session_t *s);

pico_c_err_t pico_c_noise_start_ik(pico_c_noise_session_t *s,
                                   const uint8_t host_priv[PICO_C_KEY_BYTES],
                                   const uint8_t dev_pub[PICO_C_KEY_BYTES],
                                   uint8_t *msg1_out, size_t msg1_cap, size_t *msg1_len);

pico_c_err_t pico_c_noise_finish_ik(pico_c_noise_session_t *s,
                                    const uint8_t *msg2, size_t msg2_len);

pico_c_err_t pico_c_noise_encrypt(pico_c_noise_session_t *s,
                                  const uint8_t *plain, size_t plain_len,
                                  uint8_t *ct_out, size_t ct_cap, size_t *ct_len);

pico_c_err_t pico_c_noise_decrypt(pico_c_noise_session_t *s,
                                  const uint8_t *ct, size_t ct_len,
                                  uint8_t *plain_out, size_t plain_cap, size_t *plain_len);

#endif
