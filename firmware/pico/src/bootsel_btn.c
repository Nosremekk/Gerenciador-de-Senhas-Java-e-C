#include "bootsel_btn.h"
#include "pico_led.h"
#include "pico/stdlib.h"
#include "pico/stdio_usb.h"
#include "hardware/sync.h"
#include "hardware/structs/io_qspi.h"
#include "hardware/regs/io_qspi.h"

#define BOOTSEL_DEBOUNCE_MS 40u
#define BOOTSEL_POLL_MS     10u

bool __no_inline_not_in_flash_func(bootsel_read_raw)(void) {
    const uint32_t cs_pin_idx = 1; /* GPIO_QSPI_SS */
    uint32_t flags = save_and_disable_interrupts();

    hw_write_masked(
        &io_qspi_hw->io[cs_pin_idx].ctrl,
        IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_VALUE_DISABLE << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
        IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS
    );

    for (volatile int i = 0; i < 1000; i++) {
        __asm volatile ("nop");
    }

    bool pressed = !(io_qspi_hw->io[cs_pin_idx].status & IO_QSPI_GPIO_QSPI_SS_STATUS_INFROMPAD_BITS);

    hw_write_masked(
        &io_qspi_hw->io[cs_pin_idx].ctrl,
        IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_VALUE_NORMAL << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
        IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS
    );

    restore_interrupts(flags);
    return pressed;
}

bool bootsel_is_pressed_debounced(void) {
    if (!bootsel_read_raw()) return false;
    sleep_ms(BOOTSEL_DEBOUNCE_MS);
    return bootsel_read_raw();
}

static bootsel_result_t wait_single_cycle_until(absolute_time_t deadline) {
    if (bootsel_read_raw()) return BOOTSEL_ERR_HELD_ON_START;

    bool pressed_confirmed = false;
    uint32_t stable_ms = 0;
    uint32_t blink_acc = 0;
    bool led_on = true;
    pico_led_set_raw(true);

    while (absolute_time_diff_us(get_absolute_time(), deadline) > 0) {
        if (!stdio_usb_connected()) {
            pico_led_set_raw(false);
            return BOOTSEL_ERR_USB_DISCONNECTED;
        }
        if (bootsel_read_raw()) {
            stable_ms += BOOTSEL_POLL_MS;
            if (stable_ms >= BOOTSEL_DEBOUNCE_MS) {
                pressed_confirmed = true;
                break;
            }
        } else {
            stable_ms = 0;
        }
        sleep_ms(BOOTSEL_POLL_MS);
        blink_acc += BOOTSEL_POLL_MS;
        if (blink_acc >= 100u) {
            blink_acc = 0;
            led_on = !led_on;
            pico_led_set_raw(led_on);
        }
    }

    if (!pressed_confirmed) {
        pico_led_set_raw(false);
        return BOOTSEL_ERR_TIMEOUT;
    }

    stable_ms = 0;
    while (absolute_time_diff_us(get_absolute_time(), deadline) > 0) {
        if (!stdio_usb_connected()) {
            pico_led_set_raw(false);
            return BOOTSEL_ERR_USB_DISCONNECTED;
        }
        if (!bootsel_read_raw()) {
            stable_ms += BOOTSEL_POLL_MS;
            if (stable_ms >= BOOTSEL_DEBOUNCE_MS) {
                pico_led_set_raw(false);
                return BOOTSEL_OK;
            }
        } else {
            stable_ms = 0;
        }
        sleep_ms(BOOTSEL_POLL_MS);
    }

    pico_led_set_raw(false);
    return BOOTSEL_ERR_TIMEOUT;
}

bootsel_result_t bootsel_wait_physical_confirmation(uint32_t timeout_ms) {
    return wait_single_cycle_until(make_timeout_time_ms(timeout_ms));
}

/*
 * Confirmação física reforçada para Factory Reset:
 * exige 2 ciclos distintos de pressionamento + soltura dentro da janela total.
 */
bootsel_result_t bootsel_wait_reinforced_reset(uint32_t timeout_ms) {
    absolute_time_t deadline = make_timeout_time_ms(timeout_ms);
    bootsel_result_t r1 = wait_single_cycle_until(deadline);
    if (r1 != BOOTSEL_OK) return r1;

    /* Sinaliza transição para a 2ª confirmação com 3 piscadas rápidas */
    for (int i = 0; i < 3; i++) {
        pico_led_set_raw(true);
        sleep_ms(50);
        pico_led_set_raw(false);
        sleep_ms(50);
    }

    return wait_single_cycle_until(deadline);
}
