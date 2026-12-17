# Roteiro de Implementação — FASE 3.10.4.1.1 (`Noise_NK_25519_ChaChaPoly_SHA256`)

**Pré-requisito obrigatório:** Aprovação explícita das decisões revisadas em `docs/phase-3.10.4.1.0-design-decisions.md` (especialmente escolha entre firmware nativo C/C++ `pico-sdk` vs módulo nativo C no MicroPython) e validação prévia no hardware RP2040.

---

## 1. Etapas de Implementação

### Etapa 0 — Encerramento da FASE 3.10.4.1.1 e Início da FASE 3.10.4.1.2-A (2026-11-25)
- **Checkpoint local criado**: commit `9833526931f4d7d4b58fb207afad86f808e30905` (`feat(experiments): validate RP2040 Noise IK and persistent DRBG prototype`).
- **FASE 3.10.4.1.2-A concluída e registrada em checkpoint local**: commit `8479d1fda81c98009cb7d96324e5be23944f7e96` (`feat(firmware): consolidate RP2040 Noise IK candidate firmware`). Ver [phase-3.10.4.1.2-a-firmware-implementation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.2-a-firmware-implementation.md).
- **FASE 3.10.4.1.2-B concluída e registrada em checkpoint local**: commit `fc24cc3b403f21dd82d679e801094b3db67f1963` (`feat(firmware): implement provisioning and persistent multi-host authorization`). Ver [phase-3.10.4.1.2-b-provisioning-implementation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.2-b-provisioning-implementation.md).
- **FASE 3.10.4.1.2-C concluída e registrada em checkpoint local**: commit `5a87cfa79584e7cbb70aba7fab5de531becfc4ce` (`feat(client): implement authenticated RP2040 Noise IK C client`). Ver [phase-3.10.4.1.2-c-client-implementation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.2-c-client-implementation.md).
- **FASE 3.10.4.1.2-D concluída e registrada em checkpoint local**: commit `d90d0571fda6775b4a5ac0daf9cde1ca2c935f77` (`feat(security): validate per-vault hardware factor and authenticated Pico lifecycle`). Ver [phase-3.10.4.1.2-d-end-to-end-validation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.2-d-end-to-end-validation.md).
- **FASE 3.10.4.1.3-A concluída (2026-12-17)**: Integração de `clients/pico_c/libpico_c.a` em `core/hardware_v2/` e `core/Makefile`, habilitação controlada de `GET_KHW` no perfil `CANDIDATE`, testes PTY/sanitizers (`test_hardware_v2_candidate`) e validação física completa no Raspberry Pi Pico com `CANDIDATE`. Ver [phase-3.10.4.1.3-a-hardware-backend-integration.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-a-hardware-backend-integration.md).
- **FASE 3.10.4.1.3-B concluída (2026-12-17)**: Vinculação autenticada de `P_dev` no `Slot 2` (`0x0003`) do `VaultV2Container`, despacho anti-downgrade em `vault_service_v2` e validação em `test_vault_binding_v2` (`ASan`/`UBSan`/`LSan`/PTY). Ver [phase-3.10.4.1.3-b-vault-binding.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-b-vault-binding.md).
- **FASE 3.10.4.1.3-C concluída (2026-12-17)**: Migração assistida de cofre V2 legado (`PICOV02` → `PICOV02M:01`) e reprovisionamento estrito via `Slot 1` (BIP-39) com bloqueio de downgrade, validados sob `ASan`/`UBSan`/`LSan` e PTY. Ver [phase-3.10.4.1.3-c-recovery-upgrade.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-c-recovery-upgrade.md).
- **FASE 3.10.4.1.3-D concluída (2026-12-17)**: Integração IPC em `core/ipc_v2.c` com eventos `EVENT|WAIT_BOOTSEL`, códigos de erro granulares, `VAULT_HW_POLICY`, `PROBE_PROTO`, `HW_UPGRADE_STRICT`, `REPROVISION_PREPARE_STRICT` e administração multi-host `PICO_*`. Ver [phase-3.10.4.1.3-d-ipc-integration.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-d-ipc-integration.md).
- **FASE 3.10.4.1.3-E concluída (2026-12-17)**: Integração JavaFX em `desktop/` (`VaultV2Client`, `IpcErrorCode`, `VaultUiErrorMapper`, `MainApp`, `PicoManagerDialog`, `DashboardView`) validada com `mvn test package`. Ver [phase-3.10.4.1.3-e-javafx-integration.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-e-javafx-integration.md).
- **FASE 3.10.4.1.3-F concluída (2026-12-17)**: Validação completa do sistema integrado (`ASan`/`UBSan`/`LSan`, `clients/pico_c`, `test_ipc_v2`, `mvn test package` e verificação física via `ipc_v2 --session`). Ver [phase-3.10.4.1.3-f-system-validation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.3-f-system-validation.md).

### Etapa 1 — Firmware Pico W e Simulador (`firmware/pico-w/`, `tests/pico_w_v2_simulator.py`)
- Implementar identidade independente `(S_dev, P_dev)`, comando `PUBKEY` e handshake estrito `Noise_NK_25519_ChaChaPoly_SHA256` (`NK_MSG1` → `NK_MSG2`).
- Manter compatibilidade `PICOV02` apenas quando habilitada explicitamente para atualização de cofres legados.

### Etapa 2 — Backend C (`core/crypto_v2/`, `core/hardware_v2/`, `core/vault_service_v2.c`, `core/recovery_v2/reprovision.c`)
- Adicionar slot/extensão autenticada para `P_dev` (`0x0003`) vinculado ao AAD do Slot 0, preservando `DEK` e `Slot 1`.
- Implementar handshake `PICOV02E` com `libsodium` (`crypto_scalarmult_curve25519`, `crypto_auth_hmacsha256`, `sodium_memzero`).
- Implementar fluxo de atualização segura de cofres V2 existentes (autentica com `PICOV02` ou `Slot 1` → registra `P_dev` atomicamente via journal → bloqueia downgrade silencioso para `PICOV02`).

### Etapa 3 — IPC e JavaFX (`core/ipc_v2.c`, `desktop/`)
- Manter handshake encapsulado no C; expor no IPC apenas estado de protocolo (`HW_UPGRADE_REQUIRED`, fingerprint de `P_dev` no provisionamento/reprovisionamento para confirmação TOFU).

### Etapa 4 — Suíte Adversarial e Regressão
- **Simulador PTY**: handshake legítimo, identidade incorreta, MITM ativo, replay completo/parcial, captura passiva (`sniff_ephemeral_test`), downgrade, corrupção, desconexão, timeout, cofre incorreto, reprovisionamento, recuperação Slot 1 sem hardware, compatibilidade V1, falhas transacionais (`ASan` + `UBSan` + `mvn test package`).
- **Hardware Físico (quando autorizado)**: benchmark X25519 real, desconexão física USB durante handshake/reprovisionamento, validação de atualização V2 → V2.1.
