# Especificação do Protocolo IPC V2 (`--ipc-v2` e `--ipc-v2 --session`)

## 1. Visão Geral

O binário nativo `gerenciador_senhas` expõe duas modalidades de comunicação máquina-a-máquina via `stdin`/`stdout` (pipes anônimos), sem passagem de segredos por `argv` ou variáveis de ambiente:

1. **Modo *One-Shot* (`gerenciador_senhas --ipc-v2`):**
   - Preserva integralmente os comandos V1 utilizados pelo cliente JavaFX atual (`AUTH`, `LIST`, `ADD`, `EDIT`, `DELETE`, `AUDIT`, `EXPORT_CSV`, `BACKUP`, `CHANGE_MASTER`).
   - Adiciona consultas de diagnóstico sem estado (`VAULT_STATUS`, `PROBE_HW`).
2. **Modo Sessão Persistente (`gerenciador_senhas --ipc-v2 --session`):**
   - Mantém uma instância `VaultServiceV2Session` em memória nativa isolada (`sodium_malloc` para DEK / `sodium_mlock` em `RecoverySession`).
   - Impede a exposição de DEK, KEKs ou `K_hw` para a JVM.
   - Executa limpeza determinística (`sodium_memzero`, `sodium_free`, encerramento de sessões e liberação de `flock`) ao receber `QUIT` ou `EOF` no `stdin`.

---

## 2. Regras de Transporte e Segurança

- **Codificação:** UTF-8 com delimitador de campo `|` (`0x7C`). Campos textuais/sensíveis são transportados em Base64 padrão (`sodium_base64_VARIANT_ORIGINAL`), que não contém `|`, `\r` nem `\n`. Base64 é apenas codificação de transporte, não mecanismo de segurança.
- **Limite de mensagem:** Máximo de `4095` bytes por linha (`IPC_V2_MAX_LINE_LEN = 4096`). Linhas excedentes são drenadas até `\n`/`EOF` e rejeitadas com `ERR|MSG_TOO_LARGE|...`. Bytes `\0` brutos ou embutidos em payloads Base64 são rejeitados.
- **Sincronização de `stdout`:** Toda resposta termina com `\n` seguido de `fflush(stdout)`.
- **Ausência de segredos em `stderr`:** O modo `--session` não grava segredos ou estados internos sensíveis em `stderr`.
- **Rejeição de `argv` com parâmetros extras:** `gerenciador_senhas --ipc-v2` rejeita argumentos adicionais além de `--session`.

---

## 3. Contrato do Modo *One-Shot* (`--ipc-v2`)

### 3.1 Comandos V1 Preservados (Multi-linha)
Formato: primeira linha = nome do comando; linhas seguintes = argumentos em Base64 (exceto `id` numérico em `EDIT` e `DELETE`).
- `AUTH` → `<b64_senha>` → `OK` | `ERR|AUTH_FAILED|...`
- `LIST` → `<b64_senha>` → `OK` + `ITEM|<id>|<b64_servico>|<b64_user>|<b64_senha>`... + `END`
- `ADD` → `<b64_senha>` + `<b64_servico>` + `<b64_user>` + `<b64_cred_senha>` → `OK`
- `EDIT` → `<b64_senha>` + `<id>` + `<b64_servico>` + `<b64_user>` + `<b64_cred_senha>` → `OK`
- `DELETE` → `<b64_senha>` + `<id>` → `OK`
- `AUDIT` → `<b64_senha>` → `OK` + `AUDIT|<total>|<fracas>|<medias>|<fortes>|<muito_fortes>|<repetidas>`
- `EXPORT_CSV` → `<b64_senha>` + `<b64_caminho>` → `OK`
- `BACKUP` → `<b64_senha>` + `<b64_pasta>` → `OK`
- `CHANGE_MASTER` → `<b64_atual>` + `<b64_nova>` → `OK`

### 3.2 Consultas V2 em Modo *One-Shot* (Linha Única)
- `VAULT_STATUS` → `OK|EMPTY` | `OK|V1` | `OK|V2`
- `PROBE_HW` → `OK|NONE` | `OK|V1` | `OK|V2`

---

## 4. Contrato do Modo Sessão Persistente (`--ipc-v2 --session`)

Formato de requisição: linha única `<COMANDO>[|<campo1>|<campo2>...]`.

### 4.1 Máquina de Estados da Sessão (`VaultSessionState`)
- `VS_STATE_LOCKED`: estado inicial e pós-`LOCK_V2` / pós-commit / pós-aborto.
- `VS_STATE_UNLOCKED_HW`: desbloqueado via Slot 0 (Senha Mestra + Hardware V2). Permite leitura e escrita (`LIST_V2`, `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `AUDIT_V2`, `CHANGE_MASTER_V2`, `LOCK_V2`).
- `VS_STATE_UNLOCKED_RECOVERY`: desbloqueado via Slot 1 (24 palavras BIP-39, sem hardware). **Somente leitura** para registros (`LIST_V2`, `AUDIT_V2` permitidos; `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `CHANGE_MASTER_V2` rejeitados com `ERR|READ_ONLY|...`). Permite `REPROVISION_PREPARE` e `RECOVERY_ABORT`.
- `VS_STATE_REPROVISION_PENDING`: novo Slot 0 preparado em memória; aguarda `REPROVISION_COMMIT` ou `RECOVERY_ABORT`.
- `VS_STATE_MIGRATE_PENDING_CONFIRM`: Recovery Key gerada em RAM (`MIGRATE_BEGIN`); aguarda `MIGRATE_CONFIRM_RECOVERY` ou `MIGRATE_ABORT`.
- `VS_STATE_MIGRATE_CONFIRMED`: Recovery Key confirmada pelo usuário; aguarda `MIGRATE_COMMIT` ou `MIGRATE_ABORT`.
- `VS_STATE_TRANSACTION_IN_PROGRESS`: estado interno exclusivo durante persistência atômica em disco.

Comandos incompatíveis com o estado atual retornam `ERR|INVALID_STATE|...`.

### 4.2 Tabela de Comandos (`--session`)

| Comando | Parâmetros | Estados Permitidos | Resposta de Sucesso |
| :--- | :--- | :--- | :--- |
| `PING` | nenhum | Qualquer | `OK\|PROTO_V2` |
| `QUIT` | nenhum | Qualquer | `OK` (encerra processo limpando RAM) |
| `VAULT_STATUS` | nenhum | Qualquer | `OK\|EMPTY` \| `OK\|V1` \| `OK\|V2` |
| `PROBE_HW` | `[<b64_port>]` (opcional) | Qualquer | `OK\|NONE` \| `OK\|V1` \| `OK\|V2` |
| `AUTH_V2` | `<b64_senha>` | `LOCKED` | `OK` (transita para `UNLOCKED_HW`) |
| `LOCK_V2` | nenhum | Qualquer exceto transacional | `OK` (zera segredos e volta a `LOCKED`) |
| `LIST_V2` | nenhum | `UNLOCKED_HW`, `UNLOCKED_RECOVERY` | `OK` + linhas `ITEM\|<id>\|<b64_srv>\|<b64_usr>\|<b64_pwd>` + `END` |
| `ADD_V2` | `<b64_srv>\|<b64_usr>\|<b64_pwd>` | `UNLOCKED_HW` | `OK\|<id>` |
| `UPDATE_V2` | `<id>\|<b64_srv>\|<b64_usr>\|<b64_pwd>` | `UNLOCKED_HW` | `OK` |
| `DELETE_V2` | `<id>` | `UNLOCKED_HW` | `OK` |
| `AUDIT_V2` | nenhum | `UNLOCKED_HW`, `UNLOCKED_RECOVERY` | `OK` + `AUDIT\|<tot>\|<fr>\|<med>\|<for>\|<mfor>\|<rep>` |
| `CHANGE_MASTER_V2` | `<b64_atual>\|<b64_nova>` | `UNLOCKED_HW` | `OK` |
| `RECOVERY_BEGIN` / `RECOVERY_UNLOCK` | `<b64_mnemonic>` | `LOCKED` | `OK` (transita para `UNLOCKED_RECOVERY`) |
| `RECOVERY_ABORT` | nenhum | `UNLOCKED_RECOVERY`, `REPROVISION_PENDING` | `OK` (volta a `LOCKED`) |
| `REPROVISION_PREPARE` | `<b64_pw>\|<b64_confirm>[\|<b64_port>]` | `UNLOCKED_RECOVERY` | `OK` (transita para `REPROVISION_PENDING`) |
| `REPROVISION_COMMIT` | nenhum | `REPROVISION_PENDING` | `OK` (persiste Slot 0 e volta a `LOCKED`) |
| `MIGRATE_BEGIN` | `<b64_pw>[\|<b64_v1_port>\|<b64_v2_port>]` | `LOCKED` | `OK\|<b64_24_palavras>` (`MIGRATE_PENDING_CONFIRM`) |
| `MIGRATE_CONFIRM_RECOVERY` | `<b64_24_palavras>` | `MIGRATE_PENDING_CONFIRM` | `OK` (`MIGRATE_CONFIRMED`) |
| `MIGRATE_COMMIT` | nenhum | `MIGRATE_CONFIRMED` | `OK` (executa migração transacional e volta a `LOCKED`) |
| `MIGRATE_ABORT` | nenhum | `MIGRATE_PENDING_CONFIRM`, `MIGRATE_CONFIRMED` | `OK` (zera mnemônico/senha e volta a `LOCKED`) |

### 4.3 Códigos de Erro Padronizados (`ERR|<CODIGO>|<detalhe>`)
- `PROTO_ERROR`, `MSG_TOO_LARGE`, `UNKNOWN_COMMAND`
- `INVALID_STATE`, `READ_ONLY`, `INVALID_INPUT`
- `AUTH_FAILED`, `RECOVERY_CONFIRMATION`, `DOWNGRADE_REJECTED`, `ALREADY_MIGRATED`
- `VAULT_NOT_FOUND`, `VAULT_CORRUPT`, `VAULT_LOCKED`, `VAULT_CONFLICT`
- `HW_NOT_CONNECTED`, `HW_VERSION_MISMATCH`, `HW_FAILED`, `HW_TIMEOUT`
- `NOT_FOUND`, `CAPACITY_EXCEEDED`, `IO_ERROR`, `MEM_ERROR`, `MIGRATION_FAILED`, `INTERNAL_ERROR`
