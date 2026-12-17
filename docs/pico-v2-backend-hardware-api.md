# API do Backend de Hardware V2 Integrado (`core/hardware_v2/`)

**Fase:** 3.10.4.1.3-A

---

## 1. Visão Geral

O módulo `core/hardware_v2/` integra a biblioteca estática `clients/pico_c/libpico_c.a` (sem duplicar transporte, framing, Noise IK, armazenamento ou limpeza de memória), preservando integralmente a API legada `hardware_v2_probe_version()` e `hardware_v2_perform_session()`.

## 2. Seleção Explícita de Protocolo e Anti-Downgrade

- `hardware_v2_proto_policy_t`:
  - `HW_V2_POLICY_LEGACY_PICOV02`: fluxo legado explícito (não aceito por `hardware_v2_candidate_get_khw()`).
  - `HW_V2_POLICY_PICOV02M_STRICT`: política operacional candidata; exige `CANDIDATE_V2`, rejeita `CANDIDATE_TEST_SYNTH` (`HARDWARE_V2_ERR_TEST_FW_REJECTED`) e rejeita `PICOV02`/`V1` (`HARDWARE_V2_ERR_DOWNGRADE_REJECTED`).
  - `HW_V2_POLICY_PICOV02M_TEST_ALLOW`: permitido **apenas** quando compilado com `-DHW_V2_ENABLE_TEST_PROFILE=1`; em builds operacionais retorna `HARDWARE_V2_ERR_TEST_FW_REJECTED`.
- `hardware_v2_probe_protocol(port, timeout_ms, &out_proto)`: descoberta preliminar (`PICOV02M`, `PICOV02M_TEST`, `PICOV02_LEGACY`, `V1_LEGACY`); nunca usada como prova de identidade.

## 3. Operação Autenticada Única (`hardware_v2_candidate_get_khw`)

- Recebe `hardware_v2_cand_req_t` com:
  - `expected_policy`, `port`, `identity_dir`, `host_name`
  - `expected_dev_pub[32]` explícito (sem depender de `.pin` isolado)
  - `vault_uuid[16]`, `vault_salt[32]`
  - `timeout_ms`, `phys_cb`, `phys_user`
- Executa `INFO` (0 handshakes) + **1 único** handshake `Noise_IK_25519_ChaChaPoly_SHA256` + `GET_KHW:<uuid>:<salt>` + `BOOTSEL`.
- Zera `out_khw[32]` via `sodium_memzero()` na entrada e em **qualquer** caminho de erro.

## 4. Callback de Presença Física e Erros

- `hardware_v2_phys_cb_t(user, evt, operation, timeout_ms)` desacoplado de IPC/JavaFX (`WAIT_START`, `DONE`, `TIMEOUT`, `HELD`, `DISCONNECTED`, `CANCELLED`).
- Mapeamento explícito via `hardware_v2_err_str()` para `PORT_BUSY`, `PERMISSION_DENIED`, `TEST_FIRMWARE_REJECTED`, `PIN_MISMATCH`, `UNAUTH_HOST`, `POP_REQUIRED`, `PHYS_TIMEOUT`, `PHYS_HELD`, `NOT_PROVISIONED`, `CRITICAL_FAIL`, `CRYPTO_ERROR`, `STORAGE_ERROR` e `DOWNGRADE_REJECTED`.

## 5. Dependências e Compilação Reproduzível

- **Noise-C**: commit `cfe25410979a87391bb9ac8d4d4bef64e9f268c6` (Licença MIT), compilado com `-fPIC` via [build_noise_c_pic.sh](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/build_noise_c_pic.sh) para compatibilidade com `-fPIE -pie` de `core/Makefile`.
- **libsodium**: biblioteca do sistema via `pkg-config --cflags --libs libsodium` (validada em `1.0.22`).
- Compilação: `make -C core all` e `make -C core test_hw_v2_candidate_sanitize`.
