# Plano de Integração — FASE 3.10.4.1.3 (Backend C, Cofre V2, IPC e JavaFX)

**Pré-requisito:** Aprovação formal do encerramento da Fase 3.10.4.1.2.  
**Estado:** Proposta estruturada para execução incremental após autorização.

---

## 1. Mapeamento entre `core/hardware_v2/` e `clients/pico_c/`

| Componente Atual (`core/hardware_v2/`) | Equivalente Candidato (`clients/pico_c/`) | Adaptação Necessária na Integração |
|---|---|---|
| `hardware_v2_probe_version(port, timeout, &ver)` | `pico_c_get_info(client, &info)` | Reconhecer `PICOV02M:01` como V2.1 (`CANDIDATE_V2`) e rejeitar downgrade silencioso de cofres migrados. |
| `hardware_v2_perform_session(port, k_auth, salt, uuid, timeout, out_khw)` | `pico_c_authenticate_ping` + `pico_c_get_khw(client, id_dir, host, pin, uuid, salt, out_khw)` | Substituir `k_auth=NULL` por pinning explícito de `P_dev` + identidade X25519 local + presença física `BOOTSEL` (`10s`). |
| `serial_transport_v2.c` / `protocol_v2.c` | `pico_c_transport.c` / `pico_c_framing.c` | Manter legado isolado apenas para fluxo explícito de migração V2 -> V2.1. |
| Sem equivalente | `pico_c_provision`, `pico_c_host_add`, `pico_c_confirm_pop`, `pico_c_host_list`, `pico_c_host_revoke`, `pico_c_factory_reset` | Expor operações administrativas no serviço V2 e IPC sob confirmação física. |

---

## 2. Etapas Incrementais Propostas

- **3.10.4.1.3-A — Integração do cliente C ao backend de hardware (CONCLUÍDA em 2026-12-17):**
  - Integrado `clients/pico_c/libpico_c.a` ao `core/Makefile` (linkando `Noise-C` PIC e `libsodium`), habilitado `GET_KHW` no perfil `CANDIDATE`, implementado `core/hardware_v2/hardware_v2_candidate.c` e validado com `test_hardware_v2_candidate` (ASan/UBSan/LSan/PTY) e no Raspberry Pi Pico físico. Ver [phase-3.10.4.1.3-a-hardware-backend-integration.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-a-hardware-backend-integration.md).
- **3.10.4.1.3-B — Integração criptográfica e compatibilidade do cofre V2 (CONCLUÍDA em 2026-12-17):**
  - Vinculado `P_dev` ao `VaultV2Container` via `Slot 2` autenticado com a `DEK` (`VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT = 0x0003`), implementado despacho estrito `HW_V2_POLICY_PICOV02M_STRICT` no `vault_service_v2` (com preservação de cofres legados e `Slot 1` BIP-39) e validado com `test_vault_binding_v2` (`ASan`/`UBSan`/`LSan`/PTY). Ver [phase-3.10.4.1.3-b-vault-binding.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-b-vault-binding.md).
- **3.10.4.1.3-C — Recuperação, reprovisionamento e migração (CONCLUÍDA em 2026-12-17):**
  - Implementado fluxo explícito `Slot 1 (BIP-39)` -> novo `P_dev` / `K_hw` (`recovery_v2_prepare_reprovision_strict`, `vault_service_v2_reprovision_prepare_strict`), migração assistida de cofres V2 legados (`vault_service_v2_upgrade_hw_strict`) com gravação atômica do `Slot 2` e bloqueio definitivo de downgrade em `vault_service_v2_reprovision_prepare`. Ver [phase-3.10.4.1.3-c-recovery-upgrade.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-c-recovery-upgrade.md).
- **3.10.4.1.3-D — Integração IPC (CONCLUÍDA em 2026-12-17):**
  - Expostos em `core/ipc_v2.c` os eventos de presença física (`EVENT|WAIT_BOOTSEL`, `PHYS_DONE`, `PHYS_TIMEOUT`, `PHYS_HELD`), códigos de erro granulares (`PIN_MISMATCH`, `PHYS_TIMEOUT`, `PHYS_HELD`, `UNAUTH_HOST`, `POP_REQUIRED`, `NOT_PROVISIONED`), política do cofre (`VAULT_HW_POLICY`), detecção (`PROBE_PROTO`), upgrade (`HW_UPGRADE_STRICT`), reprovisionamento (`REPROVISION_PREPARE_STRICT`) e administração Pico (`PICO_INFO`, `PICO_PROVISION`, `PICO_HOST_*`, `PICO_CONFIRM_POP`). Ver [phase-3.10.4.1.3-d-ipc-integration.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-d-ipc-integration.md).
- **3.10.4.1.3-E — Integração JavaFX (CONCLUÍDA em 2026-12-17):**
  - Integrados em `desktop/` o listener de eventos `EVENT|WAIT_BOOTSEL` (`VaultV2Client`, `MainApp`), mapeamento dos novos códigos `IpcErrorCode`/`VaultUiErrorMapper` e o diálogo `PicoManagerDialog` no `DashboardView` para provisionamento, upgrade assistido e allowlist multi-host, validados em `VaultV2ClientTest` (`mvn test package`). Ver [phase-3.10.4.1.3-e-javafx-integration.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-e-javafx-integration.md).
- **3.10.4.1.3-F — Testes do sistema integrado (CONCLUÍDA em 2026-12-17):**
  - Executada a suíte completa (`ASan`/`UBSan`/`LSan`, `clients/pico_c`, `test_ipc_v2`, `mvn test package`) e validação não-destrutiva via `ipc_v2 --session` contra o Raspberry Pi Pico físico (`CANDIDATE_V2`). Ver [phase-3.10.4.1.3-f-system-validation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-f-system-validation.md).
