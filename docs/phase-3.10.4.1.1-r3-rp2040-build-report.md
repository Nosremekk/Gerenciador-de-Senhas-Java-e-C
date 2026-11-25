# FASE 3.10.4.1.1-R3 — Relatório de Toolchain, Pico SDK e Compatibilidade RP2040

**Data:** 17 de novembro de 2026  
**Sistema:** Fedora release 44 (Forty Four)

---

## 1. Verificação Real da Toolchain no Host

Verificado via `command -v` e `rpm -q` em 2026-11-17:
- **Presentes**: `cmake 4.3.0`, `python3 3.14.10`, `git 2.56.0`, `gcc 16.2.1`, `make 4.4.1`.
- **Ausentes no host (bloqueio observado)**: `arm-none-eabi-gcc`, `arm-none-eabi-g++`, `arm-none-eabi-objcopy`, `arm-none-eabi-size`, `ninja-build` e `arm-none-eabi-newlib` (`rpm -qa | grep -iE "arm-none|newlib|ninja|pico"` retornou vazio).

## 2. Pico SDK

- **Repositório clonado**: `https://github.com/raspberrypi/pico-sdk.git`
- **Versão / Commit**: Tag `2.1.0` (`95ea6acad131124694cda1c162c52cd30e0aece0`)
- **Submódulo inicializado**: `lib/tinyusb` (`5217cee5de4cd555018da90f9f1bcc87fb1c1d3a`)
- **Localização**: `~/.cache/pico-noise-nk-deps/pico-sdk`

## 3. Auditoria de Compatibilidade do `Noise-C` no Cortex-M0+

Inspecionados `src/protocol/*.c` e `src/backend/ref/` em `~/.cache/pico-noise-nk-deps/noise-c`:
- **Sem threads POSIX nem sistema de arquivos**: `protocol/` e `ref/` não utilizam `pthread`, `fopen` ou sockets.
- **Heap dinâmica**: `handshakestate.c`, `cipherstate.c`, `dhstate.c` usam `malloc`/`free` (suportados via `newlib` no RP2040, exigindo atenção a fragmentação/limites de RAM).
- **Dependência de SO isolada**: Apenas `rand_os.c` usa `/dev/urandom`/`getrandom`; no RP2040 bare-metal deve ser substituído por implementação própria de `noise_rand_bytes()` alimentada por DRBG seguro.
- **Backend criptográfico**: `src/backend/ref/` (`dh-curve25519.c`, `cipher-chachapoly.c`, `hash-sha256.c`) é C portátil sem dependência de `libsodium` ou OpenSSL.

## 4. Resultado da Compilação RP2040 e Métricas

- **Compilação cruzada RP2040**: **NÃO EXECUTADA (`BLOQUEADA`)** devido à ausência real de `arm-none-eabi-gcc`, `arm-none-eabi-newlib` e `ninja-build` no host Fedora 44.
- **Métricas (ELF, UF2, flash, RAM estática, stack)**: **Indisponíveis** sem compilador cruzado instalado (nenhuma medição foi inventada). **Gate E permanece `BLOQUEADO`**.
