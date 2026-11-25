# Roteiro de Implementação — FASE 3.10.4.1.1 (`Noise_NK_25519_ChaChaPoly_SHA256`)

**Pré-requisito obrigatório:** Aprovação explícita das decisões revisadas em `docs/phase-3.10.4.1.0-design-decisions.md` (especialmente escolha entre firmware nativo C/C++ `pico-sdk` vs módulo nativo C no MicroPython) e validação prévia no hardware RP2040.

---

## 1. Etapas de Implementação

### Etapa 0 — Encerramento da FASE 3.10.4.1.1 e Início da FASE 3.10.4.1.2-A (2026-11-25)
- **Checkpoint local criado**: commit `9833526931f4d7d4b58fb207afad86f808e30905` (`feat(experiments): validate RP2040 Noise IK and persistent DRBG prototype`).
- **FASE 3.10.4.1.2-A concluída e registrada em checkpoint local**: commit `8479d1fda81c98009cb7d96324e5be23944f7e96` (`feat(firmware): consolidate RP2040 Noise IK candidate firmware`). Ver [phase-3.10.4.1.2-a-firmware-implementation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.2-a-firmware-implementation.md).
- **FASE 3.10.4.1.2-B concluída (2026-11-25)**: Persistência separada A/B (`PKR2` + `PKC3`), provisionamento com `S_dev` + `khw_root` independentes, allowlist multi-host (até 8 hosts, `ADMIN`/`USER`, PoP `CONFIRM_POP`, `HOST_ADD`, `HOST_REVOKE` com proteção `AL_ERR_LAST_ADMIN`), reset de fábrica reforçado (2 ciclos `BOOTSEL`), testes em host (`ASan`/`UBSan`/`LSan`) e validação física completa no Raspberry Pi Pico. Ver [phase-3.10.4.1.2-b-provisioning-implementation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/phase-3.10.4.1.2-b-provisioning-implementation.md).
- **Próxima etapa (aguardando autorização)**: **FASE 3.10.4.1.2-C** (integração controlada com backend C, cofre V2, IPC e JavaFX).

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
