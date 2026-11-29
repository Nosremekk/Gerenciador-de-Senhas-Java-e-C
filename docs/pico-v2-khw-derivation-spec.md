# Especificação de Derivação de `K_hw` por Cofre — Pico V2 (`PICOV02M`)

**Fase:** 3.10.4.1.2-D  
**Estado:** Consolidado para integração (perfil `CANDIDATE` mantém liberação bloqueada até Fase 3.10.4.1.3; `CANDIDATE_TEST_SYNTH` executa a derivação com raiz sintética descartável).

---

## 1. Semântica e Separação de Elementos

| Elemento | Tamanho | Origem / Armazenamento | Exportável? | Papel |
|---|---|---|---|---|
| `khw_root` | 32 B | Gerado no Pico via `HMAC-DRBG` no `PROVISION`; persistido em `"PKC3"` (`0x1FC000`/`0x1FD000`) | **Nunca** | Segredo raiz persistente do dispositivo |
| `(S_dev, P_dev)` | 32 B / 32 B | Par X25519 gerado no Pico no `PROVISION` | Apenas `P_dev` | Identidade estática `Noise_IK` do dispositivo |
| Estado RNG | 32 B | Persistido em `"PKR2"` (`0x1FE000`/`0x1FF000`) | **Nunca** | Semente monotônica de uso único do `HMAC-DRBG` |
| `vault_uuid` | 16 B | Cabeçalho do cofre V2 (`VaultV2Container.uuid`) | Público/Contexto | Identificador único do cofre |
| `vault_salt` | 32 B | Cabeçalho do cofre V2 (`VaultV2Container.master_salt`) | Público/Contexto | Salt global do cofre |
| `K_hw` | 32 B | Derivado sob demanda em RAM no Pico | Sim (em sessão `Noise_IK` autenticada + `BOOTSEL`) | Contribuição criptográfica vinculada ao cofre |
| `K_pwd` | 32 B | Argon2id no host (`vault_service_v2.c`) | Nunca | Contribuição da senha mestra |
| `KEK_0` / `DEK` | 32 B / 32 B | `HKDF(slot0_salt, K_pwd XOR K_hw, "password-manager/v2/key-wrapping")` | Nunca | Desbloqueio do Slot 0 e payload V2 |

---

## 2. Algoritmo e Formato Binário (`HKDF-SHA256`, RFC 5869)

Implementado em `pico_khw_derive_vault_factor()` ([pico_drbg.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_drbg.c)):

- **Extração (`HKDF-Extract`)**:
  `PRK = HMAC-SHA256(key = vault_salt[32], data = khw_root[32])`
- **Expansão (`HKDF-Expand`, 1 bloco = 32 bytes)**:
  - `context_label` = `"PICOV02M/v1/khw-vault-factor"` (28 bytes ASCII exatos, sem terminador nulo)
  - `uuid_len` = `0x10` (1 byte, valor `16`)
  - `info` = `context_label (28 B) || 0x10 (1 B) || vault_uuid (16 B)` (45 bytes totais, concatenação inequívoca)
  - `K_hw = HMAC-SHA256(key = PRK, data = info || 0x01)` (32 bytes)

### Validação de Entradas (Fail-Closed)

- Rejeita ponteiros nulos, `khw_root == 0`, `vault_uuid == 0` ou `vault_salt == 0` (`PICO_DRBG_ERR_BAD_PARAM`), zerando `out_khw`.
- Limpa `PRK` e `info` com `pico_secure_wipe()` imediatamente após a derivação.

---

## 3. Contrato do Comando `GET_KHW`

- **Requisição cifrada (`TR_REQ`)**: `GET_KHW:<32hex_vault_uuid>:<64hex_vault_salt>` (105 bytes ASCII).
- **Pré-condições**:
  1. Sessão `Noise_IK_25519_ChaChaPoly_SHA256` estabelecida com host `ACTIVE` (`ADMIN` ou `USER`).
  2. Parâmetros `vault_uuid` e `vault_salt` decodificados, não nulos e vinculados em pilha **antes** da espera por `BOOTSEL`.
  3. Confirmação física `BOOTSEL` bem-sucedida (`PROTO_PHYS_OK`).
- **Resposta cifrada (`TR_RESP`)**: 32 bytes de `K_hw` (ou `ERR:KHW_DISABLED_PHASE_B` no perfil `CANDIDATE`).

---

## 4. Vetores de Referência Reproduzíveis

Com `khw_root = a0a1...bf` (32 B), `vault_uuid = 000102030405060708090a0b0c0d0e0f` (16 B) e `vault_salt = 1011...2f` (32 B), `pico_khw_derive_vault_factor()` e `libsodium` (`crypto_auth_hmacsha256`) produzem saída idêntica byte-a-byte em host e RP2040, validada em [test_candidate_host.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/tests/test_candidate_host.c).

---

## 5. Compatibilidade com Cofres Existentes e Limitações

- **Compatibilidade**: preserva integralmente `key_wrapping_derive_kek_slot0()`, `Slot 0`, `Slot 1` (BIP-39) e `VaultV2Container` sem alterar o formato do cofre.
- **Cofres V2 legados (`PICOV02`)**: utilizavam `HKDF(vault_salt, k_kdf, vault_uuid || "password-manager/v2/hardware-factor")` com `k_kdf` legado; portanto, cofres V2 legados **não** podem ser abertos automaticamente pelo novo firmware sem fluxo explícito de migração/reprovisionamento via `Slot 1` ou `PICOV02` legado.
- **Limitação de hardware**: o RP2040 sem Secure Element externo não impede leitura física direta da flash caso o atacante possua acesso físico invasivo ao chip.
