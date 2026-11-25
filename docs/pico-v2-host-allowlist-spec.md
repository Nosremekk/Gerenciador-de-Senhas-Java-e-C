# Especificação de Allowlist de Hosts e Autorização — Pico V2 (Fase 3.10.4.1.2-B)

## 1. Estrutura de Dados

- Capacidade máxima: `PICO_MAX_HOSTS = 8` entradas persistidas no registro `"PKC3"`.
- Cada entrada (`pico_host_entry_t`) contém:
  - `host_id` (`uint32_t`, monotônico a partir de `1`, controlado por `next_host_id`).
  - `role` (`uint8_t`): `HOST_ROLE_ADMIN (1)` ou `HOST_ROLE_USER (2)`.
  - `status` (`uint8_t`): `HOST_ST_EMPTY (0)`, `HOST_ST_PENDING_POP (1)`, `HOST_ST_ACTIVE (2)`, `HOST_ST_REVOKED (3)`.
  - `pub[32]`: chave pública X25519 do host.

## 2. Regras de Invariantes (`pico_allowlist.c`)

- Rejeita chave pública zerada (`AL_ERR_BAD_PARAM`), papel inválido (`!= 1` e `!= 2`) e chave pública já presente na tabela (`AL_ERR_DUPLICATE`).
- Rejeita adição quando `host_count >= PICO_MAX_HOSTS` (`AL_ERR_FULL`).
- **Prova de Posse (PoP)**:
  - Todo host adicionado via `HOST_ADD` entra inicialmente como `HOST_ST_PENDING_POP`.
  - Um host `PENDING_POP` pode autenticar via `Noise_IK`, mas **somente** tem permissão para executar `CONFIRM_POP` (qualquer outro comando retorna `ERR:POP_REQUIRED`).
  - Ao executar `CONFIRM_POP`, o firmware valida que o host provou posse da chave privada correspondente no handshake `Noise_IK` e promove o status para `HOST_ST_ACTIVE` com commit atômico em flash.
- **Proteção contra Lockout (`AL_ERR_LAST_ADMIN`)**:
  - `pico_al_revoke()` conta quantos hosts possuem `role == HOST_ROLE_ADMIN` e `status == HOST_ST_ACTIVE`.
  - Hosts `PENDING_POP` **não** contam como administradores ativos.
  - Tentativa de revogar o último `ADMIN` ativo é bloqueada com `ERR:LAST_ADMIN`.

## 3. Matriz de Autorização (`pico_protocol.c`)

| Estado / Papel do Host | `CONFIRM_POP` | `HOST_LIST` | `GET_KHW` | `HOST_ADD` / `HOST_REVOKE` |
|---|---|---|---|---|
| Desconhecido / `REVOKED` | Rejeitado (`UNAUTH_HOST`) | Rejeitado (`UNAUTH_HOST`) | Rejeitado (`UNAUTH_HOST`) | Rejeitado (`UNAUTH_HOST`) |
| `PENDING_POP` | Permitido -> `ACTIVE` | `ERR:POP_REQUIRED` | `ERR:POP_REQUIRED` | `ERR:POP_REQUIRED` |
| `ACTIVE` + `USER` | `ERR:INVALID_OP` | Próprio registro | Exige `BOOTSEL` | `ERR:FORBIDDEN` (sem `BOOTSEL`) |
| `ACTIVE` + `ADMIN` | `ERR:INVALID_OP` | Todos os registros | Exige `BOOTSEL` | Exige `BOOTSEL` |

- Nota de perfil (`GET_KHW`): no perfil `CANDIDATE`, após autenticação + `BOOTSEL`, retorna `ERR:KHW_DISABLED_PHASE_B` (fail-closed até Fase C); no perfil `CANDIDATE_TEST_SYNTH`, retorna os 32 bytes de `khw_root` cifrados via `TR_RESP`.
