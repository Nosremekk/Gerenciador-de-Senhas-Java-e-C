#ifndef PICO_LED_H
#define PICO_LED_H

#include <stdbool.h>

typedef enum {
    LED_ST_INIT = 0,
    LED_ST_UNPROVISIONED,
    LED_ST_READY,
    LED_ST_WAIT_CONFIRM,
    LED_ST_OP_OK,
    LED_ST_ERROR,
    LED_ST_CRITICAL_FAIL
} pico_led_state_t;

bool pico_led_init(void);
bool pico_led_is_available(void);
void pico_led_set_raw(bool on);
void pico_led_signal(pico_led_state_t st);
void pico_led_tick(pico_led_state_t idle_state);

#endif
