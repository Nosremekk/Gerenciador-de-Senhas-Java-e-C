# FASE 3.10.4.1.1-R4 — Relatório de Compilação RP2040

**Data:** 19 de novembro de 2026

---

## 1. Configuração Verificada

- **Compilador C ARM**: `/usr/bin/arm-none-eabi-gcc` (`15.2.0`, `arm-none-eabi-gcc-cs-15.2.0-4.fc44.x86_64`)
- **Newlib**: `arm-none-eabi-newlib-4.5.0.20241231-5.fc44.noarch`
- **CMake / Ninja**: `cmake 4.3.0`, `/usr/bin/ninja 1.13.2`
- **Pico SDK**: `~/.cache/pico-noise-nk-deps/pico-sdk` — Tag `2.1.0` (`95ea6acad131124694cda1c162c52cd30e0aece0`), submódulo `lib/tinyusb` (`5217cee5de4cd555018da90f9f1bcc87fb1c1d3a`).
- **Firmware experimental**: [experiments/pico-noise-nk/rp2040_fw/](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/CMakeLists.txt) (`main.c`, `noise_rand_exp.c`, `CMakeLists.txt`, `build_rp2040.sh`), usando `Noise-C` backend `ref` + `EXP_ALLOW_SYNTH_TEST_RNG` isolado.

## 2. Resultado da Compilação Cruzada

- Executado `/usr/bin/cmake -S .../rp2040_fw -B /tmp/pico_noise_ik_build -G Ninja -DPICO_SDK_FETCH_FROM_GIT=OFF`:
  - **Falhou na etapa de detecção do compilador pelo `pico-sdk 2.1.0`**:
    `CMake Error at .../pico-sdk/cmake/preload/toolchains/util/find_compiler.cmake:29: Compiler 'arm-none-eabi-g++' not found`
  - Mesmo com `project(pico_noise_ik_exp C ASM)`, o `pico_arm_gcc_common.cmake:26` procura obrigatoriamente por `arm-none-eabi-g++`, que no Fedora 44 pertence ao pacote `arm-none-eabi-gcc-cs-c++` (`1:15.2.0-4.fc44`, disponível no repo `fedora`, ainda não instalado).
- **Métricas (`.elf`, `.uf2`, `.text`, `.data`, `.bss`, flash/RAM)**: **Indisponíveis** até instalação de `arm-none-eabi-gcc-cs-c++`. **Gate E permanece `BLOQUEADO`**.
- **Script reproduzível entregue**: [build_rp2040.sh](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/build_rp2040.sh) (não exige `sudo`; compila exclusivamente em `experiments/pico-noise-nk/rp2040_fw/build/` após `sudo dnf install arm-none-eabi-gcc-cs-c++`).
