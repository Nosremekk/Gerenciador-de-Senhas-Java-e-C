# Proposta de Vinculação de `P_dev` ao Cofre V2 (Preparação para Fase 3.10.4.1.3-B)

**Estado:** Proposta documental (sem alteração do formato persistente do cofre nesta fase).

---

## 1. Inspeção do Formato Atual (`VaultV2Container` / `Slot 0` / `Slot 1`)

- `Slot 0` (`VAULT_V2_SLOT_TYPE_PRIMARY_PASSWORD = 0x0001`):
  - `KEK_0 = HKDF-SHA256(salt=slot0.slot_salt, ikm=K_pwd XOR K_hw, info="password-manager/v2/key-wrapping")`.
  - `wrapped_dek` cifrado com `XChaCha20-Poly1305` usando `AAD = uuid(16) || version(4) || slot_id(2) || slot_type(2)` (`24 B`).
- `Slot 1` (`VAULT_V2_SLOT_TYPE_RECOVERY_KEY = 0x0002`):
  - Independe de `K_hw`, `P_dev`, `khw_root`, identidade do host e allowlist.
- `master_salt` (32 B): usado tanto no Argon2id de `K_pwd` quanto como `Salt` na derivação de `K_hw`.

## 2. Vinculação Autenticada de `P_dev` e Política de Protocolo

Para localizar `P_dev` **antes** do desbloqueio sem confiar em metadados não autenticados:
1. **Extensão autenticada / Slot de metadados (`0x0003` ou extensão de cabeçalho V2.1)**:
   - Armazenar `P_dev[32]` + `hw_policy` (`PICOV02M_STRICT` vs `LEGACY_PICOV02`) em região legível antes do unlock para alimentar `hardware_v2_candidate_get_khw()`.
2. **Autenticação pós-desbloqueio (anti-substituição silenciosa)**:
   - Incluir `P_dev || hw_policy` no `AAD` do `Slot 0` (ou em envelope autenticado sob `DEK` / `KEK_0`), garantindo que qualquer adulteração em `P_dev` ou tentativa de downgrade em disco falhe na verificação Poly1305 antes de aceitar o cofre.
   - Além disso, o próprio `Noise_IK` + derivação de `K_hw` com `khw_root` vincula criptograficamente o `Slot 0` ao dispositivo correto.
3. **Preservação do `Slot 1`**:
   - O `Slot 1` (BIP-39 24 palavras) mantém exatamente o `AAD` e `HKDF` atuais, permitindo recuperar a `DEK` mesmo com perda total do Pico, do host ou da allowlist.

## 3. Rotação de Senha Mestra e `master_salt`

- Se `master_salt` for rotacionado durante troca/rotação de senha mestra, o `K_hw` derivado pelo Pico **também muda** (`Salt = master_salt`).
- **Estratégia recomendada para a Fase B/C**:
  - Na troca de senha com hardware presente: gerar novo `master_salt` (ou manter `master_salt` se política exigir), solicitar novo `K_hw(vault_uuid, new_master_salt)` ao Pico com `BOOTSEL`, re-encapsular `Slot 0` atomicamente via journal transacional sem alterar `DEK` ou `Slot 1`.

## 4. Decisões para Aprovação do Proprietário (Antes da Fase B)

1. Confirmar se cofres novos usarão **exclusivamente** `HW_V2_POLICY_PICOV02M_STRICT` (sem fallback legado).
2. Confirmar se a vinculação de `P_dev` será feita via incremento de versão do contêiner (`VAULT_V2_VERSION = 3` ou extensão autenticada V2.1) mantendo leitura de cofres V2 legados para migração explícita.
