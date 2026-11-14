# FASE 3.10.1.1 — Auditoria de Segurança e Estabilização do Backend IPC V2

## 1. Matriz Completa da Máquina de Estados (`VaultSessionState`)

| Estado Atual | Operações Permitidas | Transição Resultante | Operações Proibidas (Rejeitadas no Backend C) |
| :--- | :--- | :--- | :--- |
| `VS_STATE_LOCKED` | `PING`, `QUIT`, `VAULT_STATUS`, `PROBE_HW`, `LOCK_V2`, `AUTH_V2`, `RECOVERY_BEGIN` / `RECOVERY_UNLOCK`, `MIGRATE_BEGIN` | `AUTH_V2` → `UNLOCKED_HW`<br>`RECOVERY_*` → `UNLOCKED_RECOVERY`<br>`MIGRATE_BEGIN` → `MIGRATE_PENDING_CONFIRM` | `LIST_V2`, `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `AUDIT_V2`, `CHANGE_MASTER_V2`, `RECOVERY_ABORT`, `REPROVISION_*`, `MIGRATE_CONFIRM_RECOVERY`, `MIGRATE_COMMIT`, `MIGRATE_ABORT` (`ERR\|INVALID_STATE`) |
| `VS_STATE_UNLOCKED_HW` | `PING`, `QUIT`, `VAULT_STATUS`, `PROBE_HW`, `LOCK_V2`, `LIST_V2`, `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `AUDIT_V2`, `CHANGE_MASTER_V2` | `LOCK_V2` → `LOCKED` | `AUTH_V2`, `RECOVERY_*`, `REPROVISION_*`, `MIGRATE_*` (`ERR\|INVALID_STATE`) |
| `VS_STATE_UNLOCKED_RECOVERY` | `PING`, `QUIT`, `VAULT_STATUS`, `PROBE_HW`, `LOCK_V2`, `LIST_V2`, `AUDIT_V2`, `RECOVERY_ABORT`, `REPROVISION_PREPARE` | `LOCK_V2` / `RECOVERY_ABORT` → `LOCKED`<br>`REPROVISION_PREPARE` → `REPROVISION_PENDING` | `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `CHANGE_MASTER_V2` (`ERR\|READ_ONLY`)<br>`AUTH_V2`, `RECOVERY_BEGIN`, `REPROVISION_COMMIT`, `MIGRATE_*` (`ERR\|INVALID_STATE`) |
| `VS_STATE_REPROVISION_PENDING` | `PING`, `QUIT`, `VAULT_STATUS`, `PROBE_HW`, `LOCK_V2`, `RECOVERY_ABORT`, `REPROVISION_COMMIT` | `LOCK_V2` / `RECOVERY_ABORT` / `REPROVISION_COMMIT` → `LOCKED` | `LIST_V2`, `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `AUDIT_V2`, `CHANGE_MASTER_V2`, `AUTH_V2`, `RECOVERY_BEGIN`, `REPROVISION_PREPARE`, `MIGRATE_*` (`ERR\|INVALID_STATE`) |
| `VS_STATE_MIGRATE_PENDING_CONFIRM` | `PING`, `QUIT`, `VAULT_STATUS`, `PROBE_HW`, `LOCK_V2`, `MIGRATE_CONFIRM_RECOVERY`, `MIGRATE_ABORT` | `MIGRATE_CONFIRM_RECOVERY` → `MIGRATE_CONFIRMED`<br>`LOCK_V2` / `MIGRATE_ABORT` → `LOCKED` | `AUTH_V2`, `LIST_V2`, `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `AUDIT_V2`, `CHANGE_MASTER_V2`, `RECOVERY_*`, `REPROVISION_*`, `MIGRATE_BEGIN`, `MIGRATE_COMMIT` (`ERR\|INVALID_STATE`) |
| `VS_STATE_MIGRATE_CONFIRMED` | `PING`, `QUIT`, `VAULT_STATUS`, `PROBE_HW`, `LOCK_V2`, `MIGRATE_COMMIT`, `MIGRATE_ABORT` | `MIGRATE_COMMIT` / `LOCK_V2` / `MIGRATE_ABORT` → `LOCKED` | Todas as demais (`ERR\|INVALID_STATE`) |
| `VS_STATE_TRANSACTION_IN_PROGRESS` | Estado interno durante persistência atômica | Retorna ao estado anterior ou `LOCKED` ao concluir | `LOCK_V2` e quaisquer mutações concorrentes (`ERR\|INVALID_STATE`) |

---

## 2. Problemas Encontrados e Corrigidos na Auditoria

1. **Contrabando de comando por byte `\0` em linha excedente (`core/ipc_v2.c`):**
   - *Problema:* `fgets()` seguido de `strlen()` parava no primeiro byte `\0`. Uma linha acima de `4095` bytes contendo `\0` antes do limite não era detectada como truncada, deixando o restante no `stdin` para ser executado como um comando subsequente.
   - *Correção:* Substituído por `read_ipc_line()` usando leitura byte a byte (`fgetc`) até `\n`/`EOF`, rastreando `too_large` e `has_nul` independentemente e drenando o restante da linha excedente.
2. **Truncamento silencioso por `\0` embutido em Base64 (`core/ipc_v2.c`):**
   - *Problema:* `sodium_base642bin` aceitava payload Base64 contendo `\0` decodificado (ex.: `"abc\0def"`), que era silenciosamente truncado ao usar funções de string C.
   - *Correção:* `decode_b64_field()` agora verifica `memchr(out, '\0', bin_len) != NULL`, zera o buffer e rejeita a entrada.
3. **Vulnerabilidade a *Lost Update* no CRUD V2 e `CHANGE_MASTER_V2` (`core/vault_service_v2.c`, `core/vault_service_v2.h`):**
   - *Problema:* Se o Processo A e o Processo B desbloqueassem o mesmo cofre V2 e A persistisse uma alteração, B sobrescrevia `vault.dat` com sua cópia desatualizada em RAM, apagando silenciosamente a alteração de A.
   - *Correção:* `VaultServiceV2Session` agora armazena `loaded_vault_sha256` ao abrir/persistir o cofre. Sob `flock` exclusivo em `.vault.lock`, `atomic_write_and_verify_vault()` relê o `vault.dat` em disco e compara seu SHA-256 com `loaded_vault_sha256` via `sodium_memcmp`; em caso de divergência, aborta sem sobrescrever e retorna `VS_ERR_CONFLICT` (`ERR|VAULT_CONFLICT|...`), revertendo o estado em memória da sessão obsoleta.

4. **Vazamento de memória pós-`REPROVISION_COMMIT` (`core/vault_service_v2.c`):**
   - *Problema (detectado pelo LeakSanitizer durante `test_ipc_v2_sanitize`):* Após `recovery_v2_commit_reprovision()`, `recovery_session.state` transiciona para `RECOVERY_STATE_COMMITTED`, estado em que `recovery_v2_session_is_active()` retorna `0`. Por isso `clear_unlocked_data()` deixava de chamar `recovery_v2_end_session()`, vazando `payload_data` (67 bytes) e mantendo o estado residual.
   - *Correção:* `clear_unlocked_data()` agora chama `recovery_v2_end_session()` sempre que `has_vault`, `has_staged_vault`, `has_dek` ou `recovery_v2_session_is_active()` estiverem ativos.

---

## 3. Análise de Concorrência e Persistência

- **Lock exclusivo:** Todas as leituras de abertura e escritas de persistência (`AUTH_V2`, `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `CHANGE_MASTER_V2`, `RECOVERY_BEGIN`, `REPROVISION_COMMIT`) adquirem `flock(LOCK_EX | LOCK_NB)` em `<base_dir>/.vault.lock` com espera limitada (~5 s).
- **Sequência crítica sob lock:** Leitura do hash atual em disco → validação de ausência de conflito → serialização → escrita em `vault.dat.tmp` (`0600`) → `fsync(fd)` → reabertura e validação via `vault_v2_deserialize` → `rename` atômico → `fsync` do diretório pai → limpeza de `migration.journal` se `FINALIZED`.
- **Testado no cenário A/B:** Validado em `tests/test_ipc_v2.py` que a alteração do Processo A é preservada e o Processo B recebe `ERR|VAULT_CONFLICT|...`.

---

## 4. Resultados dos Testes Adversariais e Regressão V1

- **`make -C core test_ipc_v2` (`tests/test_ipc_v2.py`):** **PASSOU** após todas as correções:
  - Compatibilidade IPC V1 (`AUTH`, `ADD`, `LIST`) + `VAULT_STATUS` / `PROBE_HW`.
  - Ataque de enquadramento com `\0` bruto em linha `>4095` bytes (`ERR|MSG_TOO_LARGE|...` + `PING` seguinte íntegro).
  - Rejeição de Base64 com `\0` embutido (`ERR|INVALID_INPUT|...`).
  - Limites exatos `REGSV001` (`49`/`49`/`511` bytes aprovados; `512` rejeitado).
  - Rejeições de máquina de estados (`REPROVISION_COMMIT` sem preparo, `MIGRATE_COMMIT` sem confirmação, `MIGRATE_BEGIN` em cofre já V2, CRUD após `LOCK_V2`, `ADD_V2` em recuperação somente leitura).
  - Proteção contra *lost update* entre Processo A e Processo B (`ERR|VAULT_CONFLICT|...`).
  - `EOF` inesperado, concorrência de `.vault.lock` (`ERR|VAULT_LOCKED|...`) e ausência de segredos em `stderr`.
- **`tests/test_firmware_compatibility.py`:** **6/6 testes aprovados**.
- **`tests/test_transactional_rotation.py`:** **13/13 testes aprovados** (regressão V1).
- **Build de produção (`make -C core all`):** compilado sem warnings (`-Wall -Wextra -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -Wl,-z,relro,-z,now`).

---

## 5. Resultados Reais dos Sanitizers

- Após instalação de `libasan-16.2.1-3.fc44.x86_64` e `libubsan-16.2.1-3.fc44.x86_64` no host Fedora 44 (GCC 16.2.1):
  - `make -C core test_v2_sanitize`: **107/107 asserções aprovadas** (ASan + UBSan).
  - `make -C core test_hw_v2_sanitize`: **14/14 asserções aprovadas** (ASan + UBSan).
  - `make -C core test_recovery_v2_sanitize`: **aprovado** (ASan + UBSan).
  - `make -C core test_migration_v2_sanitize`: **67/67 asserções aprovadas** (ASan + UBSan).
  - `make -C core test_ipc_v2_sanitize`: **aprovado** após correção do vazamento pós-`REPROVISION_COMMIT` (ASan + LSan + UBSan zerados).

---

## 6. Limitações Restantes

1. **Fronteira Java ↔ C (JVM):** Quando a GUI JavaFX for integrada na FASE 3.10.2, `PasswordField` na JVM manipula `String`/`CharSequence` antes do envio via `stdin`; embora o backend C isole DEK/KEKs em `sodium_malloc`/`sodium_mlock` e zere todos os buffers, a redução de exposição na heap Java dependerá do uso de `char[]`/`byte[]` zeráveis na camada desktop.

---

## 7. Estado do Git
- Branch `main`, sem commits criados e sem `git push`:
  - Modificados: `core/Makefile`, `core/main.c`
  - Não rastreados: `core/ipc_v2.c`, `core/ipc_v2.h`, `core/vault_service_v2.c`, `core/vault_service_v2.h`, `tests/test_ipc_v2.py`, `docs/ipc-v2-protocol-spec.md`, `docs/java-native-security-boundary.md`, `docs/phase-3.10-integration-test-plan.md`, `docs/phase-3.10-javafx-architecture.md`, `docs/phase-3.10.1-backend-integration-report.md`, `docs/phase-3.10.1.1-security-audit.md`
