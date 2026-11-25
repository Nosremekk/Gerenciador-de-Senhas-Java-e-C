#ifndef PICO_ROSC_H
#define PICO_ROSC_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Coleta complementar de ROSC_RANDOMBIT + jitter de timer no RP2040.
 * Não constitui fonte certificada nem substitui seed inicial de CSPRNG.
 */
bool pico_rosc_collect_conditioned(uint8_t out32[32]);

#endif
