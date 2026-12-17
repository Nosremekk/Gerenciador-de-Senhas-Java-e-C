# FASE 3.10.4.1.3-B — Integração Criptográfica e Vinculação de `P_dev` ao Cofre V2

**Data:** 2026-12-17  
**Checkpoint anterior (Fase A):** `b4b822de07d904c8f6e37eb9d1b38ac2031ae8ba` (`feat(hardware): integrate Noise IK C client into core/hardware_v2`)  
**Estado:** Implementada e validada (aguardando revisão e autorização de checkpoint local antes da Fase 3.10.4.1.3-C).

---

## 1. Objetivo e Escopo

Vincular criptograficamente a identidade pública estática do Raspberry Pi Pico (`P_dev`, 32 bytes X25519) e a política estrita de protocolo `PICOV02M:01` (`HW_V2_POLICY_PICOV02M_STRICT`) diretamente ao contêiner `VaultV2Container` sem quebrar a versão de formato (`VAULT_V2_VERSION = 2`), sem comprometer o `Slot 1` (recuperação BIP-39 de 24 palavras sem hardware) e preservando compatibilidade com cofres V2 legados (`PICOV02`) que ainda não possuem o `Slot 2` configurado.

Foram mantidos intactos: `desktop/`, `firmware/pico-w/`, cofres reais e `PORTFOLIO.md`.

---

## 2. Arquitetura da Vinculação Autenticada (`Slot 2`)

Em vez de criar uma nova versão de formato de arquivo ou armazenar metadados em texto puro não autenticados, a vinculação reutiliza a infraestrutura de slots do `VaultV2Container` (`core/crypto_v2/vault_v2.h` e `core/crypto_v2/vault_v2.c`):

- **Constantes adicionadas:**
  - `VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT = 0x0003U`
  - `VAULT_V2_HW_IDENTITY_SLOT_ID = 2U`
- **Layout no Slot 2 (`VaultV2Slot`, 109 bytes serializados):**
  - `slot_status = VAULT_V2_SLOT_STATUS_ACTIVE (0x01)`
  - `slot_type = VAULT_V2_SLOT_TYPE_HW_IDENTITY_STRICT (0x0003)`
  - `slot_salt[32]` = `P_dev` (32 bytes da chave pública X25519 esperada do Pico, permitindo descoberta prévia ao desbloqueio para executar o handshake Noise IK)
  - `nonce[24]` = nonce aleatório XChaCha20-Poly1305
  - `wrapped_dek[48]` = `XChaCha20-Poly1305(key = DEK, nonce, plaintext = P_dev[32], aad = slot_aad[24])`
- **AAD do Slot 2 (`vault_v2_compute_slot_aad`):**
  - `vault_uuid[16] || vault_version[4 LE] || slot_id=2[2 LE] || slot_type=0x0003[2 LE]` (24 bytes), vinculando a entrada estritamente ao cofre específico.
- **Autenticação anti-adulteração em duas etapas:**
  1. Antes do unwrap do `Slot 0`, `vault_v2_get_hw_identity()` lê o `Slot 2` (se ativo com tipo `0x0003`) e extrai `P_dev` para configurar `HW_V2_POLICY_PICOV02M_STRICT` na chamada `hardware_v2_candidate_get_khw()`. Qualquer alteração em `P_dev` quebra o pinning/Noise IK ou impede a derivação da `KEK_0` correta.
  2. Imediatamente após o unwrap bem-sucedido da `DEK` via `Slot 0` em `vault_service_v2_auth_hw()`, `vault_v2_verify_hw_identity(&tmp_vault, dek)` decifra `wrapped_dek` do `Slot 2` usando a `DEK` e valida em tempo constante (`sodium_memcmp`) que o `P_dev` autenticado coincide com `slot2.slot_salt`. Adulteração em `wrapped_dek`, `nonce`, `slot_salt` ou tentativa de injeção/remoção inconsistente falha fechado (`VS_ERR_VAULT_CORRUPT`).

---

## 3. Fluxo no `vault_service_v2` e Compatibilidade

Alterações em `core/vault_service_v2.h` e `core/vault_service_v2.c`:

- **Configuração de cliente:** `vault_service_v2_set_hw_client_config(s, identity_dir, host_name)` permite configurar diretório de identidades e nome do host sem depender de `~/.gerenciador_senhas/pico_hosts` em testes isolados. Quando omitido, usa `$HOME/.gerenciador_senhas/pico_hosts` e `"default"`.
- **Desbloqueio (`vault_service_v2_auth_hw`):**
  - Carrega primeiro o `VaultV2Container` do disco para inspecionar `vault_v2_get_hw_identity()`.
  - Se `has_strict_hw == 1`: **não** chama `hardware_v2_probe_version()` legado; exige diretamente `hardware_v2_candidate_get_khw()` com `expected_policy = HW_V2_POLICY_PICOV02M_STRICT`, `expected_dev_pub = P_dev`, `vault_uuid = vault->uuid` e `vault_salt = vault->master_salt`. Responders legados (`PICOV02`), portas V1 ou dispositivos com `P_dev` divergente são rejeitados sem fallback silencioso (`VS_ERR_DOWNGRADE_REJECTED`, `VS_ERR_HW_PIN_MISMATCH`, `VS_ERR_HW_UNAUTH_HOST`, `VS_ERR_HW_PHYS_TIMEOUT`, `VS_ERR_HW_PHYS_HELD`, etc., mapeados via `map_hw_error()`).
  - Se `has_strict_hw == 0` (cofre V2 legado): mantém o fluxo anterior (`hardware_v2_probe_version` + `hardware_v2_perform_session`).
- **Troca de senha mestra (`vault_service_v2_change_master`):**
  - Reutiliza `derive_slot0_kek_for_vault()` para autenticar a senha atual e o hardware esperado (estrito se `Slot 2` presente, legado caso contrário), preservando intactos `DEK`, `Slot 1` e `Slot 2`.
- **Recuperação (`Slot 1` BIP-39):**
  - `Slot 1` continua usando exclusivamente `key_wrapping_derive_kek_slot1(recovery_entropy, slot1.slot_salt)` e permanece 100% independente de `P_dev` e do hardware físico.

---

## 4. Testes e Regressões Executados

Todos os comandos abaixo foram executados após a última edição e encerraram com código `0`:

| Suíte / Comando | Escopo Validado | Resultado |
|---|---|---|
| `make -C core test_vault_binding_v2_sanitize` | `ASan` + `UBSan` + `LSan`: criação/verificação `Slot 2`, detecção de adulteração (`wrapped_dek` e `slot_salt`), PTY responder `CANDIDATE_V2`, desbloqueio `vault_service_v2_auth_hw`, rejeição de downgrade contra responder `PICOV02` legado, preservação da `DEK` via `Slot 1` | Aprovado |
| `make -C core test_v2` | Criptografia V2 (`hkdf`, `key_wrapping`, `recovery_key`, `vault_v2`) | Aprovado |
| `make -C core test_hw_v2` | Hardware V2 legado (`hardware_v2`) | Aprovado |
| `make -C core test_hw_v2_candidate_sanitize` | `ASan` + `UBSan` + `LSan` no wrapper `hardware_v2_candidate` (PTY + testes negativos) | Aprovado |
| `make -C core test_recovery_v2` | Recuperação `Slot 1` e reprovisionamento | Aprovado |
| `make -C core test_migration_v2` | Migração V1 → V2 e crash recovery | Aprovado |
| `make -C core clean all` | Compilação limpa do binário `core/gerenciador_senhas` sem warnings | Aprovado |
| `make -C clients/pico_c test` | Suíte unitária, storage, crypto e PTY do cliente C | Aprovado |
| `make -C core test_ipc_v2` | Testes de integração IPC V2 (`--ipc-v2` e `--session`) | Aprovado |
| `mvn -q -f desktop/pom.xml test` | Suíte de testes JavaFX/Maven do cliente desktop | Aprovado |

---

## 5. Arquivos Criados e Modificados

- **Modificados:**
  - `core/crypto_v2/vault_v2.h`, `core/crypto_v2/vault_v2.c`
  - `core/vault_service_v2.h`, `core/vault_service_v2.c`
  - `core/Makefile`
  - `docs/phase-3.10.4.1.3-integration-roadmap.md`, `docs/phase-3.10.4.1.1-implementation-roadmap.md`
- **Criados:**
  - `tests/test_vault_binding_v2.c`
  - `docs/phase-3.10.4.1.3-b-vault-binding.md`

---

## 6. Próxima Etapa

**FASE 3.10.4.1.3-C — Recuperação, Reprovisionamento e Migração:** implementar a atualização assistida de cofres V2 legados (`PICOV02` → `PICOV02M:01`) gravando o `Slot 2` atomicamente via journal e o fluxo de reprovisionamento via `Slot 1` (BIP-39) para um novo `P_dev`/`K_hw` com bloqueio definitivo de downgrade.
