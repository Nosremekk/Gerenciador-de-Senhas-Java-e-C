#ifndef PICO_C_IDENTITY_H
#define PICO_C_IDENTITY_H

#include "pico_c_client.h"

pico_c_err_t pico_c_id_load_keypair(const char *dir_path, const char *name,
                                    uint8_t out_priv[PICO_C_KEY_BYTES],
                                    uint8_t out_pub[PICO_C_KEY_BYTES]);

#endif
