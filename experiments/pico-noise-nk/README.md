# Experimento Isolado: `Noise_NK_25519_ChaChaPoly_SHA256` (`experiments/pico-noise-nk/`)

> [!IMPORTANT]
> **Estado Final — FASE 3.10.4.1.1 ENCERRADA (2026-11-24):**
> - Plataforma principal: `PICO_BOARD=pico` (LED `GPIO 25`, `BOOTSEL` em SRAM, USB CDC).
> - Perfis em `rp2040_fw/`: `EXPERIMENTAL_TEST_ONLY`, `EXPERIMENTAL_DRBG` (`HMAC-DRBG` + persistência A/B com `verify_slot_erased` + ratchet + `ROSC`) e `SECURE_CANDIDATE` (fail-safe).
> - **Host (`ASan/UBSan/LSan`) + RP2040 real (`/dev/ttyACM0`, `da721884...uf2`)**: `test_drbg_and_persist.c` (Cenários A–F + 2 vetores SP 800-90A), regressões Noise NK/IK/KK, `GEN=4`, `SELFTEST` (9/9), `check-nonrepeat` e `auth-ok` com `BOOTSEL` **APROVADOS**. **`GATE F — APROVADO PARA CONSOLIDAÇÃO DO PROTOCOLO NO MODELO DE AMEAÇAS DEFINIDO`**.

## 1. Dependências Ausentes no Host (Fedora 44)

Verificado no host em 2026-11-17:
- **Presentes**: `gcc 16.2.1`, `cmake 4.3.0`, `make 4.4.1`, `python3 3.14.10`, `libsodium` (`/usr/include/sodium.h`), `Cryptodome` (Python).
- **Ausentes**: `arm-none-eabi-gcc`, `arm-none-eabi-newlib`, `ninja-build`, `pico-sdk`, `Noise-C` e biblioteca Noise independente em Python (`dissononce` / `noiseprotocol`).

## 2. Comandos Reproduzíveis de Instalação (Aguardando Autorização)

```bash
# 1. Toolchain ARM e utilitários de build (Fedora 44)
sudo dnf install arm-none-eabi-gcc-cs arm-none-eabi-newlib ninja-build

# 2. Pico SDK (oficial Raspberry Pi)
git clone --branch 2.1.0 --depth 1 https://github.com/raspberrypi/pico-sdk.git ~/pico-sdk
git -C ~/pico-sdk submodule update --init

# 3. Biblioteca Noise-C (MIT) para host e avaliação ARM Cortex-M0+
git clone --depth 1 https://github.com/rweather/noise-c.git experiments/pico-noise-nk/third_party/noise-c

# 4. Implementação independente para validação cruzada no host
python3 -m pip install --user dissononce
```

## 3. Arquivos do Experimento

- `host_primitives_bench.c` / `Makefile`: verifica as primitivas `libsodium` necessárias (`X25519`, `ChaCha20-Poly1305` RFC 8439, `HKDF-SHA256`, `SHA-256`) no host sem simular Noise NK informal.
- `CMakeLists.txt`: esqueleto CMake para compilação cruzada com `pico-sdk` após instalação autorizada.
