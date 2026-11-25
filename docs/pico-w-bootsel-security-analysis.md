# Análise Técnica e de Segurança do Botão `BOOTSEL` no RP2040

**Data:** 24 de novembro de 2026

---

## 1. Arquitetura de Hardware e Consequências para XIP

- No RP2040 (Pico e Pico W), o botão **BOOTSEL** é conectado entre o sinal `QSPI_SS` (`CS#` da flash QSPI externa) e `GND` através de um resistor de 1 kΩ. Ele **não** é um GPIO convencional.
- Para lê-lo em tempo de execução, é necessário sobrepor `OEOVER = DISABLE` em `ioqspi_hw->io[1].ctrl` (`GPIO_QSPI_SS`), aguardar breve estabilização, ler `IO_QSPI_GPIO_QSPI_SS_STATUS_INFROMPAD_BITS` e restaurar `OEOVER = NORMAL`.
- **Consequências críticas**:
  1. Enquanto `QSPI_SS` estiver desabilitado, **qualquer acesso XIP à flash externa falha**.
  2. A função de leitura (`bootsel_read_raw` em [bootsel_btn.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/bootsel_btn.c)) **deve** residir integralmente em SRAM (`__no_inline_not_in_flash_func`), sem chamar funções em flash (como `sleep_us()`).
  3. Interrupções devem ser desabilitadas (`save_and_disable_interrupts()` / `restore_interrupts()`) durante a janela crítica (~5–10 µs).
  4. O firmware experimental opera em núcleo único (Core 1 não é iniciado) e não executa DMA contra a flash durante a leitura.

## 2. Validação Física Observada no RP2040 Real

- **Módulo implementado**: [bootsel_btn.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/bootsel_btn.h) e [bootsel_btn.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/bootsel_btn.c), com debounce de `40 ms`, detecção de pressionamento e soltura, rejeição de botão preso no início (`BOOTSEL_ERR_HELD_ON_START`), detecção de desconexão USB e timeout explícito de `10 s`.
- **Resultados reais em `/dev/ttyACM0`**:
  - **Timeout sem pressionamento (`test-timeout`)**: Rejeitado com `ERR PHYS_TIMEOUT`, sem liberar `SYNTH_KHW`.
  - **Pressionamento e soltura físicos reais (`auth-ok --host 1`)**: `[OK] K_hw sintético recebido e verificado! handshake=474.18 ms, espera+op=1217.58 ms`.
  - **Estabilidade pós-operação**: Canal USB CDC permaneceu estável (`INFO` e `SELFTEST` executados normalmente após a leitura do `BOOTSEL`).

## 3. Limitações de Segurança e Status do Gate I

- O `BOOTSEL` mostrou-se tecnicamente viável como entrada de confirmação física pontual em firmware single-core com leitura em SRAM.
- **Limitações remanescentes**:
  - Não foi testado simultaneamente com Core 1 ativo ou com o chip `CYW43439` de um Pico W real.
  - Em caso de reset/queda durante pressionamento contínuo no boot, o RP2040 entra em modo bootloader USB (`RPI-RP2`), expondo a flash (que já não possui proteção física contra leitura externa).
- **Gate I**: Validado **no escopo experimental em RP2040** para pressionamento/soltura/timeout; pendente de validação completa de casos extremos adicionais (botão mantido pressionado na entrada da janela, desconexão durante confirmação e operação em Pico W real com CYW43439 ativo).
