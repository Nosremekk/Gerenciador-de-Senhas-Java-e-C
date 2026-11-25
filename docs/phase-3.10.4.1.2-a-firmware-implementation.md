# FASE 3.10.4.1.2-A — Consolidação do Firmware Definitivo Candidato (`firmware/pico/`)

**Data:** 25 de novembro de 2026  
**Checkpoint Base:** `9833526931f4d7d4b58fb207afad86f808e30905`

---

## 1. Arquitetura e Preservação do Legado

- O firmware legado MicroPython em [firmware/pico-w/](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico-w/README.md) foi **integralmente preservado**.
- O novo firmware C/C++ candidato reside em [firmware/pico/](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/CMakeLists.txt), visando exclusivamente `PICO_BOARD=pico` (single-core, sem `CYW43439`, LED integrado em `GPIO 25`, botão `BOOTSEL` em SRAM, USB CDC).

## 2. Módulos Consolidados

- `pico_drbg.h` / `pico_drbg.c`: NIST SP 800-90A Rev. 1 `HMAC-DRBG(SHA-256)` (`PICO_DRBG_MAX_REQ_BYTES=1024`, `PICO_DRBG_RESEED_INTERVAL=10000`, `pico_secure_wipe`).
- `pico_persist.h` / `pico_persist.c`: Persistência transacional A/B (setores `0x1FE000` e `0x1FF000`) com **magic distinto `"PKC2"` (`0x504B4332`)** (rejeita registros `"DRB2"` do protótipo), commit em 2 páginas (`COMT`) e `verify_slot_erased()` (**F-01**).
- `pico_rosc.h` / `pico_rosc.c`: Coleta complementar `ROSC_RANDOMBIT` + jitter de timer condicionada via `HMAC-SHA256` como `additional_input`.
- `pico_rng_bridge.c`: Ponte fail-closed `noise_rand_bytes()` conectada ao `Noise-C`, sem fallback determinístico nem `pico_rand`.
- `pico_led.h` / `pico_led.c`: Controle do LED integrado `PICO_DEFAULT_LED_PIN` (`GPIO 25`).
- `bootsel_btn.h` / `bootsel_btn.c`: Leitura `QSPI_SS` em SRAM (`0x200000e8`) com interrupções desabilitadas, debounce `40 ms`, timeout `10 s` e detecção `PHYS_HELD` (**F-03**).
- `pico_protocol.h` / `pico_protocol.c`: Máquina de estados formal e engine de framing `PICOV02M:01` (`Noise_IK_25519_ChaChaPoly_SHA256`, sem downgrade, autorização de uso único vinculada à sessão/operação).
- `crypto_selftest.h` / `crypto_selftest.c`: Autotestes on-device e benchmarks.

## 3. Máquina de Estados Formal (`pico_fw_state_t`)

```text
FW_ST_INIT ──▶ FW_ST_UNPROVISIONED / FW_ST_CRITICAL_FAIL / FW_ST_READY
FW_ST_READY ──(MSG1)──▶ FW_ST_HANDSHAKE ──(IK + allowlist OK)──▶ FW_ST_SESSION_AUTH
FW_ST_SESSION_AUTH ──(TR_REQ GET_KHW)──▶ FW_ST_WAIT_PHYS_CONFIRM ──(BOOTSEL_OK)──▶ FW_ST_OP_AUTHORIZED
FW_ST_OP_AUTHORIZED ──(TR_RESP + wipe)──▶ FW_ST_SESSION_CLOSING ──▶ FW_ST_READY
(Qualquer erro recuperável) ──▶ FW_ST_ERROR ──▶ FW_ST_READY / FW_ST_UNPROVISIONED
(Falha crítica) ──▶ FW_ST_CRITICAL_FAIL (terminal até reboot/reset)
```

Transições validadas por `pico_proto_can_transition()`. `FW_ST_OP_AUTHORIZED` só pode ser alcançado via `FW_ST_WAIT_PHYS_CONFIRM` (nenhum comando USB contorna o `BOOTSEL`).

## 4. Layout de Memória e Perfis de Build

- **Flash (2 MiB)**: Firmware `< 180 KiB` (`__flash_binary_end < 0x10030000`); Slot A em `0x1FE000` (4 KiB), Slot B em `0x1FF000` (4 KiB), com guarda estática/runtime.
- **`CANDIDATE` (`pico_candidate_fw`)**: Fail-closed (`ops_get_khw` retorna `-1`; sem chaves sintéticas nem RNG determinístico).
- **`CANDIDATE_TEST_SYNTH` (`pico_candidate_test_synth`)**: Perfil de teste separado usando `SYNTH_KHW` e comandos experimentais de `PROVISION`/`RESET_EXP` com `BOOTSEL`.

## 5. Resultados dos Testes

- **`test_candidate_host.c`** (`gcc -Wall -Wextra -Werror -fsanitize=address,undefined,leak`): `SUCESSO_CANDIDATE_HOST_SUITE` (DRBG, `"PKC2"` vs `"DRB2"`, Cenário D, transições proibidas da máquina de estados, framing/anti-downgrade, sessões completas `Noise_IK` com `UNPROVISIONED`, `UNAUTH_HOST`, `OK` e `PHYS_HELD`).
- **Compilação cruzada RP2040** (`-Wall -Wextra -Werror`): `CANDIDATE` e `CANDIDATE_TEST_SYNTH` compilados sem warnings/erros; `arm-none-eabi-nm` confirmou ausência de `cyw43`, `test_state` e `SYNTH_KHW` em `pico_candidate_fw.elf`.
- **Regressões no host**: `host_primitives_bench`, `test_noise_ik_r4.py`, `test_noise_nk_suite.py`, `test_auth_and_physical_confirm.py` aprovados.

## 6. Requisitos Pendentes para a FASE 3.10.4.1.2-B

- Provisionamento definitivo autenticado da identidade do dispositivo (`S_dev`) e de `K_hw` associado.
- Allowlist multi-host persistente em flash (cadastro, consulta, revogação e reset com `BOOTSEL`).
- Política de recuperação e versionamento definitivo antes da integração ao cliente C (`3.10.4.1.2-C`).
