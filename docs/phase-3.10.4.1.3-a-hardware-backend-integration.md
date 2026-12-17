# Relatório de Integração — FASE 3.10.4.1.3-A (Backend de Hardware V2)

**Data:** 2026-12-17  
**Checkpoint Fase D:** `d90d0571fda6775b4a5ac0daf9cde1ca2c935f77` (`main`)

---

## 1. Resumo Executivo

A etapa **3.10.4.1.3-A** integrou a biblioteca estática do cliente C candidato (`clients/pico_c/libpico_c.a`) ao backend de hardware em `core/hardware_v2/` e ao sistema de build `core/Makefile`, habilitando de forma controlada a operação `GET_KHW` no perfil `CANDIDATE` (`CANDIDATE_V2`) e validando o adaptador em testes unitários, PTY, sanitizers (`ASan`/`UBSan`/`LSan`) e em hardware físico Raspberry Pi Pico.

## 2. Alterações Implementadas

- **Build e dependências (`clients/pico_c/Makefile`, `clients/pico_c/build_noise_c_pic.sh`, `core/Makefile`):**
  - Adicionado alvo `libpico_c.a` compilado com `-fPIE` e script reproduzível `build_noise_c_pic.sh` para compilar `Noise-C` (commit `cfe25410979a87391bb9ac8d4d4bef64e9f268c6`, licença MIT) com `-fPIC`, mantendo `-fPIE -pie` no `core/Makefile`.
- **Cliente C (`clients/pico_c/include/pico_c_client.h`, `clients/pico_c/src/pico_c_client.c`):**
  - Adicionada API operacional `pico_c_get_khw()` com recebimento explícito de `expected_dev_pub[32]`, rejeição de `CANDIDATE_TEST_SYNTH` (`PICO_C_ERR_TEST_FW_REJECTED`) e de downgrade (`PICO_C_ERR_DOWNGRADE`), executando apenas 1 handshake `Noise_IK` por operação.
- **Adaptador do backend (`core/hardware_v2/hardware_v2.h`, `core/hardware_v2/hardware_v2_candidate.c`):**
  - Preservada a API legada (`hardware_v2_probe_version`, `hardware_v2_perform_session`).
  - Adicionados `hardware_v2_probe_protocol()`, `hardware_v2_candidate_get_khw()`, `hardware_v2_err_str()`, política explícita (`HW_V2_POLICY_PICOV02M_STRICT` vs `HW_V2_POLICY_LEGACY_PICOV02`), callback `hardware_v2_phys_cb_t` desacoplado de IPC/JavaFX e limpeza garantida de `out_khw` via `sodium_memzero()`.
- **Firmware candidato (`firmware/pico/src/main.c`):**
  - Habilitada a derivação `pico_khw_derive_vault_factor()` no perfil `CANDIDATE` sob todos os requisitos de sessão `Noise_IK`, host `ACTIVE` e confirmação física `BOOTSEL`.

## 3. Testes Automatizados e Regressões

- `make -C clients/pico_c clean all test`: aprovado (`test_pico_c_client` com ASan/UBSan/LSan).
- `make -C core test_hw_v2_candidate_sanitize`: aprovado (`tests/test_hardware_v2_candidate.c` com ASan/UBSan/LSan, cobrindo política estrita, rejeição de `CANDIDATE_TEST_SYNTH`, rejeição de `PICOV02`, `PIN_MISMATCH`, `UNAUTH_HOST`, `PHYS_HELD`, desconexão e PTY fragmentado).
- `make -C core test_hw_v2`, `test_v2`, `test_recovery_v2`, `all`: todos aprovados.
- `test_candidate_host` (ASan/UBSan/LSan), `test_drbg_and_persist`, `host_primitives_bench`, `test_noise_ik_r4.py`, `test_noise_nk_suite.py`, `test_auth_and_physical_confirm.py` e `mvn -q -f desktop/pom.xml test`: todos aprovados.

## 4. Validação Física no Raspberry Pi Pico

- **Artefato gravado (`CANDIDATE`):** `pico_candidate_fw.uf2` (`c96be27f4d1117ec788da5855874838d1920e76c8d0d237b737e94cf857cafc5`).
- **Rejeição de perfil de teste pelo backend:** contra `CANDIDATE_TEST_SYNTH`, `hardware_v2_probe_protocol()` retornou `proto=4` e `hardware_v2_candidate_get_khw()` rejeitou com `rc=-11 (TEST_FIRMWARE_REJECTED)`.
- **Operação pelo backend integrado (`tests/pico_backend_phys_harness.c`):**
  - `probe`: `rc=0 (OK) proto=3` (`HW_V2_PROTO_PICOV02M`).
  - `reset` (2x `BOOTSEL`) + `provision` (1x `BOOTSEL`): `dev_pub=c81ced2448ca5e35f3af850b7cc3f75bc82395079c9484b27f9aafaa3b34801c`, `STATE=READY`, `RNG_GEN=2`, `CFG_GEN=1`.
  - Negativos: `get-khw-badpin` -> `rc=-12 (PIN_MISMATCH)`; `get-khw-unk` -> `rc=-13 (UNAUTH_HOST)`; timeout sem `BOOTSEL` -> `rc=-15 (PHYS_TIMEOUT)`.
  - Derivação por cofre: Contexto A `sha256_prefix=4251f290b923581c` (`open_us=407`, `hs_us=477030`, `enc_us=2`, `dec_us=6`); Contexto B (UUID diferente) `sha256_prefix=7a4aaab455f57e41`.
  - Pós-reboot físico: `RNG_GEN=3` (`RATCHET_US=27084`), Contexto A manteve `sha256_prefix=4251f290b923581c` (`open_us=1253`, `hs_us=477028`, `enc_us=3`, `dec_us=6`).
