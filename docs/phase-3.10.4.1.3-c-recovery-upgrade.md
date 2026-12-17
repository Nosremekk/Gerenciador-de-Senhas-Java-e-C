# FASE 3.10.4.1.3-C — Recuperação, Reprovisionamento Estrito e Migração Assistida

**Data:** 2026-12-17  
**Checkpoint anterior (Fase B):** `ba611f39d7c5d596af0154417c1d812775cd8d85` (`feat(crypto): bind strict Pico P_dev identity to VaultV2Container`)  
**Estado:** Implementada e validada (aguardando revisão e autorização de checkpoint local antes da Fase 3.10.4.1.3-D).

---

## 1. Objetivo

Implementar os fluxos transacionais de transição e recuperação do cofre V2 para o protocolo candidato `PICOV02M:01` sem quebrar cofres existentes nem o `Slot 1` (BIP-39 de 24 palavras):

1. **Migração assistida de cofre V2 legado (`PICOV02` → `PICOV02M:01`):** gravação atômica do `Slot 2` (`VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT = 0x0003`) e re-encapsulamento do `Slot 0` preservando `DEK`, `Slot 1` e payload.
2. **Reprovisionamento estrito via `Slot 1` (BIP-39):** substituição controlada de um Pico perdido ou comprometido por um novo dispositivo `PICOV02M:01` (`P_dev` novo), vinculando o novo `P_dev` ao `Slot 2` e bloqueando qualquer downgrade silencioso.

---

## 2. Alterações Implementadas

- **`core/recovery_v2/reprovision.h` e `core/recovery_v2/reprovision.c`:**
  - Extraído o helper compartilhado `prepare_reprovision_with_khw()` e `validate_reprovision_inputs()` para evitar duplicação entre os fluxos legado e estrito.
  - Adicionada `recovery_v2_prepare_reprovision_strict()`, que obtém o `K_hw` via `hardware_v2_candidate_get_khw()` (`HW_V2_POLICY_PICOV02M_STRICT`, Noise IK + allowlist + BOOTSEL), re-encapsula `Slot 0`, vincula `expected_dev_pub` no `Slot 2` via `vault_v2_set_hw_identity()`, e valida em memória o unwrap da `DEK` e `vault_v2_verify_hw_identity()` antes de autorizar o commit.
  - Reforçada `verify_temp_vault_file()` no commit transacional para validar também `vault_v2_verify_hw_identity(&test_vault, expected_dek) == 0` antes do `rename()` atômico.
- **`core/vault_service_v2.h` e `core/vault_service_v2.c`:**
  - Bloqueio anti-downgrade em `vault_service_v2_reprovision_prepare()`: rejeita com `VS_ERR_DOWNGRADE_REJECTED` caso o cofre já possua `Slot 2` (`has_strict_hw == 1`), impedindo retorno silencioso para `PICOV02`.
  - Adicionada `vault_service_v2_reprovision_prepare_strict()` para preparar o reprovisionamento estrito na sessão de recuperação (`VS_STATE_UNLOCKED_RECOVERY` → `VS_STATE_REPROVISION_PENDING`).
  - Adicionada `vault_service_v2_upgrade_hw_strict()` para atualizar um cofre V2 legado (`VS_STATE_UNLOCKED_HW` sem `Slot 2` ou `VS_STATE_UNLOCKED_RECOVERY`) para `PICOV02M:01` com `Slot 2`, utilizando `atomic_write_and_verify_vault()` (com verificação de *lost update* via SHA-256) e encerrando a sessão para `VS_STATE_LOCKED` após o commit.

---

## 3. Regressões e Validação (`ASan` + `UBSan` + `LSan`)

Todos os comandos abaixo executaram após a última edição e encerraram com código `0`:

| Comando / Suíte | Escopo Validado | Resultado |
|---|---|---|
| `make -C core test_vault_binding_v2_sanitize` | `test_slot2_unit`, `test_vault_service_strict_binding`, e `test_upgrade_and_slot1_reprovision_strict` (upgrade legado → Pico #1 `PICOV02M`, rejeição de downgrade em `reprovision_prepare`, reprovisionamento `Slot 1` → Pico #2 `PICOV02M`, rejeição do Pico #1 antigo com `VS_ERR_HW_FAILED`, preservação do `Slot 1`) sob `ASan`/`UBSan`/`LSan` | Aprovado |
| `make -C core test_v2` | Primitivas e contêiner V2 | Aprovado |
| `make -C core test_hw_v2` | Hardware V2 legado | Aprovado |
| `make -C core test_hw_v2_candidate_sanitize` | Wrapper candidato `hardware_v2_candidate` (`ASan`/`UBSan`/`LSan`/PTY) | Aprovado |
| `make -C core test_recovery_v2` | Recuperação `Slot 1` e injeção de falhas de reprovisionamento | Aprovado |
| `make -C core test_migration_v2` | Migração V1 → V2 e crash recovery | Aprovado |
| `make -C core clean all` | Compilação limpa do binário `core/gerenciador_senhas` | Aprovado |
| `make -C clients/pico_c test` | Suíte do cliente C (`Noise IK`, storage, PTY) | Aprovado |
| `make -C core test_ipc_v2` | Integração IPC V2 (`--ipc-v2` e `--session`) | Aprovado |
| `mvn -q -f desktop/pom.xml test` | Suíte JavaFX/Maven | Aprovado |

---

## 4. Próxima Etapa

**FASE 3.10.4.1.3-D — Integração IPC:** expor no `ipc_v2.c` os comandos e estados de presença física (`WAIT_BOOTSEL`, `PHYS_TIMEOUT`, `PHYS_HELD`), fingerprint `P_dev`, upgrade assistido e gerenciamento multi-host sem trafegar `S_dev`, `host_priv` ou `K_hw` pelo IPC.
