#include "pico_led.h"
#include "pico/stdlib.h"
#include "hardware/gpio.h"

#ifdef PICO_DEFAULT_LED_PIN
#define LED_BACKEND_GPIO 1
#elif defined(CYW43_WL_GPIO_LED_PIN)
#define LED_BACKEND_CYW43 1
#include "pico/cyw43_arch.h"
#endif

static bool g_led_ready = false;

bool pico_led_init(void) {
#if defined(LED_BACKEND_GPIO)
    gpio_init(PICO_DEFAULT_LED_PIN);
    gpio_set_dir(PICO_DEFAULT_LED_PIN, GPIO_OUT);
    gpio_put(PICO_DEFAULT_LED_PIN, 1);
    sleep_ms(80);
    gpio_put(PICO_DEFAULT_LED_PIN, 0);
    g_led_ready = true;
    return true;
#elif defined(LED_BACKEND_CYW43)
    if (cyw43_arch_init() != 0) {
        g_led_ready = false;
        return false;
    }
    if (cyw43_gpio_set(&cyw43_state, CYW43_WL_GPIO_LED_PIN, 1) != 0) {
        cyw43_arch_deinit();
        g_led_ready = false;
        return false;
    }
    sleep_ms(80);
    cyw43_gpio_set(&cyw43_state, CYW43_WL_GPIO_LED_PIN, 0);
    g_led_ready = true;
    return true;
#else
    g_led_ready = false;
    return false;
#endif
}

bool pico_led_is_available(void) {
    return g_led_ready;
}

void pico_led_set_raw(bool on) {
    if (!g_led_ready) return;
#if defined(LED_BACKEND_GPIO)
    gpio_put(PICO_DEFAULT_LED_PIN, on ? 1 : 0);
#elif defined(LED_BACKEND_CYW43)
    cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, on ? 1 : 0);
#endif
}

void pico_led_signal(pico_led_state_t st) {
    if (!g_led_ready) return;
    switch (st) {
        case LED_ST_INIT:
        case LED_ST_WAIT_CONFIRM:
            pico_led_set_raw(true);
            break;
        case LED_ST_UNPROVISIONED:
        case LED_ST_READY:
            pico_led_set_raw(false);
            break;
        case LED_ST_OP_OK:
            for (int i = 0; i < 2; i++) {
                pico_led_set_raw(true);
                sleep_ms(120);
                pico_led_set_raw(false);
                sleep_ms(100);
            }
            break;
        case LED_ST_ERROR:
            for (int i = 0; i < 4; i++) {
                pico_led_set_raw(true);
                sleep_ms(60);
                pico_led_set_raw(false);
                sleep_ms(60);
            }
            break;
        case LED_ST_CRITICAL_FAIL:
            for (int i = 0; i < 6; i++) {
                pico_led_set_raw(true);
                sleep_ms(40);
                pico_led_set_raw(false);
                sleep_ms(40);
            }
            break;
    }
}

void pico_led_tick(pico_led_state_t idle_state) {
    if (!g_led_ready) return;
    uint32_t ms = to_ms_since_boot(get_absolute_time());
    if (idle_state == LED_ST_UNPROVISIONED) {
        /* 1 Hz lento (500ms ON / 500ms OFF) */
        pico_led_set_raw((ms % 1000u) < 500u);
    } else if (idle_state == LED_ST_CRITICAL_FAIL) {
        /* 10 Hz rápido contínuo */
        pico_led_set_raw((ms % 100u) < 50u);
    } else {
        /* Pronto: pulso curto de 40ms a cada 2s */
        pico_led_set_raw((ms % 2000u) < 40u);
    }
}
