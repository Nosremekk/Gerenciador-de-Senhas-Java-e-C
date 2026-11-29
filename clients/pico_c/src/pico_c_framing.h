#ifndef PICO_C_FRAMING_H
#define PICO_C_FRAMING_H

#include "pico_c_client.h"

pico_c_err_t pico_c_frame_format(char *out_line, size_t out_cap,
                                 const char *type,
                                 const uint8_t *payload, size_t payload_len);

pico_c_err_t pico_c_frame_parse(const char *line,
                                char type_out[16],
                                uint8_t *payload_out, size_t cap,
                                size_t *len_out);

#endif
