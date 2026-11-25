# Roteiro de Implementação — FASE 3.10.4.1.1 (`Noise_NK_25519_ChaChaPoly_SHA256`)

**Pré-requisito obrigatório:** Aprovação explícita das decisões revisadas em `docs/phase-3.10.4.1.0-design-decisions.md` (especialmente escolha entre firmware nativo C/C++ `pico-sdk` vs módulo nativo C no MicroPython) e validação prévia no hardware RP2040.

---

## 1. Etapas de Implementação

### Etapa 0 — Encerramento da FASE 3.10.4.1.1 (2026-11-24)
- **Concluído no host e no Raspberry Pi Pico real (`/dev/ttyACM0`, `da721884...uf2`)**: Gates A, B (`NK`/`IK`/`HMAC-DRBG`), C, D, E, G e I (experimental) **APROVADOS**. **`GATE F — APROVADO PARA CONSOLIDAÇÃO DO PROTOCOLO NO MODELO DE AMEAÇAS DEFINIDO`** após validação de `verify_slot_erased()` (`F-01`), guarda `ST_CRITICAL_FAIL` (`F-02`) e `PHYS_HELD` (`F-03`), `GEN=4` pós-gravação e `auth-ok` via `BOOTSEL`. `Gates H` e `J` com arquitetura e modelo de ameaças aprovados (`DEC-OWNER-05` a `DEC-OWNER-09`).
- **Próxima fase (aguardando autorização)**: **FASE 3.10.4.1.2** (3.10.4.1.2-A firmware definitivo `firmware/pico/`, 3.10.4.1.2-B provisionamento/allowlist/revogação, 3.10.4.1.2-C cliente C isolado, 3.10.4.1.2-D validação ponta-a-ponta isolada). Integração ao cofre V2, IPC e JavaFX na **FASE 3.10.4.1.3**.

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
