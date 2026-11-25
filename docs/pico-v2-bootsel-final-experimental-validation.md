# Validação Experimental Final do Botão `BOOTSEL` (RP2040)

**Data:** 24 de novembro de 2026

---

## 1. Auditoria e Política

- [bootsel_btn.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/bootsel_btn.c) reside em SRAM (`__no_inline_not_in_flash_func` em `0x200000e8`), desabilita interrupções durante `OEOVER=DISABLE`, aplica debounce de `40 ms`, timeout de `10 s` e verifica `stdio_usb_connected()`.
- Exclusão mútua com `hardware_flash`: firmware single-core; operações de flash (`erase`/`program`) também rodam em SRAM com interrupções desabilitadas e nunca ocorrem em paralelo com a leitura do `BOOTSEL`.

## 2. Evidências Reais Observadas no Pico

- **Provisionamento físico (`PROVISION` + `BOOTSEL`)**: Confirmado e liberado apenas após pressionamento/soltura real.
- **Confirmação física em operação `Noise_IK` (`auth-ok`)**: Validada tanto em R5.1 (`1217,58 ms`) quanto em R5.2 com `EXPERIMENTAL_DRBG` (`1420,11 ms`).
- **Timeout sem pressionamento (`test-timeout`)**: Rejeitado com `ERR PHYS_TIMEOUT` em ambos os perfis.
- **Botão pressionado antes/na entrada da janela**: Rejeitado imediatamente (< 1s) sem liberar autorização.
- **Estabilidade USB após leituras repetidas do `BOOTSEL`**: Confirmada por múltiplos comandos `info`, `selftest`, `check-nonrepeat` e `auth-ok` sem travamento ou corrupção CDC.
- **Cenários ainda não executados fisicamente nesta fase**: desconexão abrupta do cabo USB no exato meio da janela de espera do `BOOTSEL` e execução contínua prolongada (> 100 ciclos).
- **Status do Gate I**: **`APROVADO NO ESCOPO EXPERIMENTAL`** (pendente apenas testes adicionais de desconexão durante janela na FASE 3.10.4.1.2).
