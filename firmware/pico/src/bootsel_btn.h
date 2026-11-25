#ifndef BOOTSEL_BTN_H
#define BOOTSEL_BTN_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    BOOTSEL_OK = 0,
    BOOTSEL_ERR_HELD_ON_START = 1,
    BOOTSEL_ERR_TIMEOUT = 2,
    BOOTSEL_ERR_USB_DISCONNECTED = 3
} bootsel_result_t;

bool bootsel_read_raw(void);
bool bootsel_is_pressed_debounced(void);
bootsel_result_t bootsel_wait_physical_confirmation(uint32_t timeout_ms);
bootsel_result_t bootsel_wait_reinforced_reset(uint32_t timeout_ms);

#endif
