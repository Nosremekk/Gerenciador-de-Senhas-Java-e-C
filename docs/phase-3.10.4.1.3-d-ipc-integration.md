# FASE 3.10.4.1.3-D — Integração IPC (`core/ipc_v2.c` e `core/vault_service_v2.c`)

**Data:** 2026-12-17  
**Checkpoint anterior (Fase C):** `107ddca14b6a6937f811ad5a04d0615dcc324bd0` (`feat(recovery): add strict PICOV02M upgrade and Slot 1 reprovisioning`)  
**Estado:** Implementada e validada (aguardando revisão e autorização de checkpoint local antes da Fase 3.10.4.1.3-E).

---

## 1. Objetivo

Expor no protocolo de sessão `--session` do `core/ipc_v2.c` os estados de presença física (`BOOTSEL`), detecção de protocolo, política de vinculação `P_dev` do cofre, atualização assistida e gerenciamento da allowlist multi-host do Raspberry Pi Pico, sem jamais trafegar `S_dev`, `host_priv`, `khw_root` ou `K_hw` pelo IPC.

---

## 2. Alterações Implementadas

- **Códigos de erro granulares e callback físico em `core/vault_service_v2.h` e `core/vault_service_v2.c`:**
  - Adicionados `VS_ERR_HW_PHYS_TIMEOUT` (`-22`), `VS_ERR_HW_PHYS_HELD` (`-23`), `VS_ERR_HW_PIN_MISMATCH` (`-24`), `VS_ERR_HW_UNAUTH_HOST` (`-25`), `VS_ERR_HW_POP_REQUIRED` (`-26`), `VS_ERR_HW_NOT_PROVISIONED` (`-27`), `VS_ERR_HW_TEST_FW_REJECTED` (`-28`) e `VS_ERR_HW_CRITICAL_FAIL` (`-29`).
  - Atualizada `map_hw_error()` e adicionada `vault_service_v2_set_phys_callback()`, encaminhando `phys_cb` e `phys_user` para `hardware_v2_candidate_get_khw()`.
- **Eventos e comandos IPC em `core/ipc_v2.c`:**
  - **Eventos assíncronos de presença física (`ipc_phys_cb`, `ipc_pico_phys_cb`):**
    - `EVENT|WAIT_BOOTSEL|<op>|<timeout_ms>`
    - `EVENT|PHYS_DONE|<op>`
    - `EVENT|PHYS_TIMEOUT|<op>`
    - `EVENT|PHYS_HELD|<op>`
    - `EVENT|PHYS_DISCONNECTED|<op>`
    - `EVENT|PHYS_CANCELLED|<op>`
  - **Novos comandos `--session`:**
    - `VAULT_HW_POLICY` → `OK|STRICT|<p_dev_hex>`, `OK|LEGACY_UPGRADE_REQUIRED` ou `OK|NONE`.
    - `PROBE_PROTO[|<port_b64>]` → `OK|PICOV02M`, `OK|PICOV02M_TEST`, `OK|PICOV02_LEGACY`, `OK|V1_LEGACY` ou `OK|UNKNOWN`.
    - `HW_CLIENT_CONFIG|<identity_dir_b64>|<host_name_b64>` → `OK`.
    - `HW_UPGRADE_STRICT|<pw_b64>|<confirm_b64>|<p_dev_hex_b64>[|<port_b64>]` → `OK` (com eventos `BOOTSEL`).
    - `REPROVISION_PREPARE_STRICT|<pw_b64>|<confirm_b64>|<p_dev_hex_b64>[|<port_b64>]` → `OK`.
    - `PICO_INFO[|<port_b64>]` → `OK|<profile>|<fw_state>|<rng_gen>|<cfg_gen>|<hosts>|<p_dev_hex>`.
    - `PICO_PROVISION[|<port_b64>]` → `OK|<p_dev_hex>|<host_pub_hex>` (chave privada do host permanece apenas no armazenamento local `0600`).
    - `PICO_HOST_LIST[|<port_b64>]` → `OK` + linhas `HOST|<id>|<ADMIN|USER>|<ACTIVE|PENDING_POP|REVOKED>|<pub_prefix_hex>` + `END`.
    - `PICO_HOST_ADD|<pub_hex_b64>|<ADMIN|USER_b64>[|<port_b64>]` → `OK|<new_id>`.
    - `PICO_HOST_REVOKE|<host_id_b64>[|<port_b64>]` → `OK`.
    - `PICO_CONFIRM_POP[|<port_b64>]` → `OK`.

---

## 3. Regressões Executadas

Todos os comandos abaixo executaram após a última edição e encerraram com código `0`:

| Comando / Suíte | Escopo Validado | Resultado |
|---|---|---|
| `make -C core test_vault_binding_v2_sanitize` | `Slot 2`, anti-downgrade, upgrade, reprovisionamento estrito e `VS_ERR_HW_PIN_MISMATCH` sob `ASan`/`UBSan`/`LSan` | Aprovado |
| `make -C core test_v2` | Criptografia V2 | Aprovado |
| `make -C core test_hw_v2` | Hardware V2 legado | Aprovado |
| `make -C core test_hw_v2_candidate_sanitize` | Wrapper candidato `hardware_v2_candidate` | Aprovado |
| `make -C core test_recovery_v2` | Recuperação `Slot 1` e injeção de falhas | Aprovado |
| `make -C core test_migration_v2` | Migração V1 → V2 | Aprovado |
| `make -C core clean all` | Compilação limpa do binário `core/gerenciador_senhas` sem warnings | Aprovado |
| `make -C clients/pico_c test` | Cliente C (`Noise IK`, storage, PTY) | Aprovado |
| `make -C core test_ipc_v2` | Suíte IPC V2 completa + `VAULT_HW_POLICY`, `PROBE_PROTO`, `HW_CLIENT_CONFIG` e `PICO_INFO` via PTY | Aprovado |
| `mvn -q -f desktop/pom.xml test` | Suíte JavaFX/Maven | Aprovado |

---

## 4. Próxima Etapa

**FASE 3.10.4.1.3-E — Integração JavaFX (`desktop/`):** adicionar suporte no cliente desktop para os eventos `EVENT|WAIT_BOOTSEL|...` e novos códigos `ERR|*`, diálogo de instrução visual para pressionar `BOOTSEL`, pareamento inicial (`PICO_PROVISION`), atualização assistida (`HW_UPGRADE_STRICT`) e gerenciamento multi-host (`PICO_HOST_*`).
