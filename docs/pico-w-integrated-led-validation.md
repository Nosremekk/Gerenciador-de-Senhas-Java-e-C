# Validação do LED Integrado (`CYW43439` / Pico W vs Pico Normal)

**Data:** 24 de novembro de 2026

---

## 1. Implementação no `pico-sdk 2.1.0`

- **Módulo**: [pico_led.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/pico_led.h) e [pico_led.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/pico_led.c).
- **Dependência de compilação**: `pico_cyw43_arch_none` (`CYW43_LWIP=0`, `PICO_CYW43_ARCH_THREADSAFE_BACKGROUND=1`), utilizando exclusivamente `cyw43_arch_init()`, `cyw43_gpio_set(&cyw43_state, CYW43_WL_GPIO_LED_PIN, ...)` e `cyw43_arch_gpio_put()`.
- **Isolamento de rádio**: Nenhum serviço Wi-Fi, Bluetooth ou lwIP foi habilitado (`CYW43_LWIP=0`; `cyw43_arch_enable_sta_mode()` e `cyw43_arch_enable_ap_mode()` não são chamados).
- **Estados visuais definidos**: `LED_ST_INIT`, `LED_ST_READY` (pulso periódico de 40ms a cada 2s), `LED_ST_WAIT_CONFIRM` (piscada rápida 5 Hz), `LED_ST_OP_OK` (2 pulsos após `TR_RESP`) e `LED_ST_ERROR` (4 pulsos rápidos).

## 2. Resultado Observado em Hardware Real

- O dispositivo físico conectado pelo proprietário foi identificado como um **Raspberry Pi Pico normal** (sem chip wireless `CYW43439`).
- Na primeira tentativa (antes da verificação de `cyw43_gpio_set()`), o driver emitiu `[CYW43] Failed to start CYW43` na saída USB CDC.
- Após a correção em [pico_led.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/pico_led.c), `pico_led_init()` detectou a falha de `cyw43_gpio_set()`, executou `cyw43_arch_deinit()`, desabilitou o LED CYW43 (`LED=0` no comando `INFO`) e preservou 100% da estabilidade do canal USB CDC.
- **Limitação arquitetural**: Um único LED monocromático **não** fornece descrição confiável nem completa da operação solicitada pelo host ou da identidade do host (ausência de display confiável).
- **Nota**: O controle visual do LED integrado via `CYW43439` permanece não validado fisicamente em um Pico W real nesta fase (apenas compilado e tratado com fail-safe quando ausente).
