# FASE 3.10.4.1.1-R5 — Relatório Final Consolidado (Compilação RP2040 e Preparação Física)

**Data:** 24 de novembro de 2026

---

## 1. Resumo Executivo

- **Compilação cruzada RP2040 desbloqueada (`Gate E: APROVADO`)**: Executada no host Fedora 44 via `flatpak-spawn --host` com `arm-none-eabi-gcc 15.2.0`, `arm-none-eabi-g++` (`arm-none-eabi-gcc-cs-c++-15.2.0-4.fc44.x86_64`), `arm-none-eabi-newlib 4.5.0` e `ninja 1.13.2`.
- **Ajustes mínimos de portabilidade bare-metal**:
  - Adicionado [compat_inc/endian.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/compat_inc/endian.h) mapeando `<endian.h>` para `<machine/endian.h>` (`newlib`, exigido por `noise-c/src/crypto/ghash/ghash.c`).
  - Adicionado `crypto_stream_chacha20.c` à lista `NOISE_SOURCES` em [CMakeLists.txt](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/CMakeLists.txt).
  - Corrigida a extensão do mapa de símbolos em [build_rp2040.sh](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/build_rp2040.sh) (`$TARGET.elf.map`).
- **Ambos os perfis compilados e ligados sem erros**: `EXPERIMENTAL_TEST_ONLY` (com `Noise_IK` + USB CDC + GPIO) e `SECURE_CANDIDATE` (fail-safe via `panic()` enquanto Gate F estiver bloqueado).
- **Testes de host preservados**: `test_noise_ik_r4.py`, `test_noise_nk_suite.py` e `test_auth_and_physical_confirm.py` executados e aprovados integralmente após os ajustes.
- **Hardware físico (`Gates G / I`)**: Nenhum Pico W conectado via USB no momento (`NO_PICO_USB`, `NO_TTYACM`); permanecem **`PENDENTE`** para gravação do `.uf2` e validação elétrica/botão GPIO 15 + LED GPIO 14.

---

## 2. Métricas Reais de Compilação RP2040 (`pico-sdk 2.1.0`, placa `pico_w`)

### 2.1 Perfil `EXPERIMENTAL_TEST_ONLY` (`pico_noise_ik_exp_TEST_ONLY`)

- **Tamanhos de saída**:
  - `.bin`: `160K` (`sha256: c8f0bb78790de8c54ffc2366dffa629dbfb6b52d958114609182514bad0986b1`)
  - `.uf2`: `319K` (`sha256: d5ec890bfeda7d9b64fc26eb8055ee52e18b3035046fcdf459f042f9c58e8c8e`)
  - `.elf`: `1,5M` (`sha256: 6f9491027ca0778f6c8fdcaf3eac6121ebd01aff85223433df66601c327b08b0`)
- **`arm-none-eabi-size`**:
  - `text = 162848`, `data = 0`, `bss = 5196`, `dec = 168044`
  - Seções principais (`-A`): `.boot2 = 256`, `.text = 113176`, `.rodata = 38880`, `.binary_info = 32`, `.ram_vector_table = 192`, `.data = 10504`, `.bss = 5004`, `.heap = 2048`, `.stack_dummy = 2048`.

### 2.2 Perfil `SECURE_CANDIDATE` (`pico_noise_ik_secure_candidate`)

- **Tamanhos de saída**:
  - `.bin`: `19K` (`sha256: f0eb22dfbee75211b52f1f1cedb47a5b6014c031d510ff166788c72964e0f786`)
  - `.uf2`: `37K` (`sha256: f7f194c0611f42170c0afb54b0e0269616522b6fcc4ec279a668ce96e387b9d1`)
  - `.elf`: `472K` (`sha256: dc1c7fa915c90c08baffc200e00d9616d1c6e5771468bd2fb581c947cb37fa83`)
- **`arm-none-eabi-size`**:
  - `text = 18784`, `data = 0`, `bss = 4812`, `dec = 23596`

---

## 3. Quadro Atualizado dos Gates (A–J)

| Gate | Escopo | Estado | Evidência / Motivo |
| :---: | :--- | :---: | :--- |
| **A** | Biblioteca Noise (`Noise-C`) | **APROVADO** | `Noise-C` (`cfe2541`) compilada no host (`libsodium`) e no RP2040 (`ref`) |
| **B (NK)** | Conformidade `Noise_NK` | **APROVADO** | `cacophony.txt` (`Noise_NK_25519_ChaChaPoly_SHA256`) |
| **B (IK)** | Conformidade `Noise_IK` | **APROVADO** | `cacophony.txt` em `Noise-C` e `dissononce` (`test_noise_ik_r4.py`) |
| **C (NK)** | Interoperabilidade `Noise_NK` | **APROVADO** | Bidirecional `Noise-C ↔ dissononce` (`test_noise_nk_suite.py`) |
| **C (IK)** | Interoperabilidade `Noise_IK` | **APROVADO** | Bidirecional `Noise-C ↔ dissononce` + allowlist |
| **D** | Testes adversariais | **APROVADO** | `SUCESSO_TOTAL_NOISE_NK_SUITE` + `SUCESSO_TOTAL_IK_KK_PHYSICAL` + `SUCESSO_NOISE_IK_R4` |
| **E** | Compilação RP2040 | **APROVADO** | `.elf`, `.uf2`, `.bin` gerados para `EXPERIMENTAL_TEST_ONLY` e `SECURE_CANDIDATE` |
| **F** | Aleatoriedade RP2040 | **BLOQUEADO** | [pico-v2-entropy-analysis.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-entropy-analysis.md) — `pico_rand` usa `xoroshiro128**`; sem CSPRNG/TRNG validado |
| **G** | Hardware físico | **PENDENTE** | Sem Pico W conectado via USB (`NO_PICO_USB`); pronto para gravação do `.uf2` |
| **H** | Autorização de hosts | **BLOQUEADO** | Implementada em protótipo; aguarda decisão sobre risco residual em host comprometido |
| **I** | Confirmação física GPIO | **PENDENTE** | [pico-v2-gpio-confirmation-spec.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-gpio-confirmation-spec.md) — aguarda teste elétrico no Pico W |
| **J** | Política de proteção de `K_hw` | **BLOQUEADO** | [pico-v2-khw-release-security-review.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-khw-release-security-review.md) — `K_hw` estático capturável em RAM se host autorizado for comprometido |
