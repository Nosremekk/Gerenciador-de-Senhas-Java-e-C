# Ciclo de Vida da Sessão Java V2 (`VaultSessionState`)

## 1. Máquina de Estados

O `VaultV2Client` mantém `VaultSessionState` sincronizado com as respostas autoritativas do subprocesso C (`--ipc-v2 --session`):

```text
DISCONNECTED
  └─ connect() [PING -> OK|PROTO_V2] ──▶ LOCKED
  └─ connect() [resposta inválida]   ──▶ ERROR (forceTerminate)

LOCKED
  ├─ getVaultStatus() / probeHardware() ──▶ LOCKED
  ├─ authV2()                           ──▶ UNLOCKED_HARDWARE
  ├─ unlockWithRecoveryKey()            ──▶ UNLOCKED_RECOVERY
  └─ beginMigration()                   ──▶ MIGRATION_PENDING

UNLOCKED_HARDWARE
  ├─ listRecords() / addRecord() / updateRecord() / deleteRecord() / audit() ──▶ UNLOCKED_HARDWARE
  ├─ changeMasterPassword()             ──▶ UNLOCKED_HARDWARE (ou LOCKED/ERROR em falha crítica)
  └─ lock()                             ──▶ LOCKED

UNLOCKED_RECOVERY (somente leitura, sem hardware)
  ├─ listRecords() / audit()            ──▶ UNLOCKED_RECOVERY
  ├─ add/update/delete/changeMaster     ──▶ rejeitado (INVALID_STATE / READ_ONLY)
  ├─ prepareReprovision()               ──▶ REPROVISION_PENDING
  └─ abortRecovery()                    ──▶ LOCKED

MIGRATION_PENDING
  ├─ confirmMigrationRecovery()         ──▶ MIGRATION_PENDING
  ├─ commitMigration()                  ──▶ TRANSACTION_IN_PROGRESS ──▶ LOCKED
  └─ abortMigration()                   ──▶ LOCKED

REPROVISION_PENDING
  └─ commitReprovision()                ──▶ TRANSACTION_IN_PROGRESS ──▶ LOCKED

Qualquer estado:
  ├─ UNEXPECTED_EOF / PROCESS_TERMINATED ──▶ DISCONNECTED
  └─ TIMEOUT / MALFORMED_RESPONSE        ──▶ ERROR

Operações transacionais (`MIGRATE_COMMIT`, `REPROVISION_COMMIT`, `CHANGE_MASTER_V2`):
  └─ falha de comunicação (TIMEOUT/EOF/PROCESS_TERMINATED/MALFORMED_RESPONSE)
       ──▶ INDETERMINATE_TRANSACTION + VaultV2Exception(outcomeIndeterminate = true)
```

## 2. Resultados Transacionais Indeterminados

- Em `MIGRATE_COMMIT`, `REPROVISION_COMMIT` e `CHANGE_MASTER_V2`, se ocorrer `TIMEOUT`, `UNEXPECTED_EOF`, `PROCESS_TERMINATED` ou `MALFORMED_RESPONSE`, o `VaultV2Client` **não realiza retentativa automática**.
- O estado da sessão passa explicitamente para `INDETERMINATE_TRANSACTION` e a exceção lançada retorna `isOutcomeIndeterminate() == true`.
- Nenhuma nova mutação é aceita nessa sessão; a camada chamadora deve consultar o estado persistido (`VAULT_STATUS` / nova sessão) e contar com a recuperação transacional por journal do backend C.

## 3. Concorrência e Timeouts

- Todas as chamadas no `VaultV2Client` são serializadas por `ReentrantLock(true)`.
- O `AsyncVaultService` utiliza um único worker daemon (`vault-v2-async-worker`), evitando contenção na porta serial ou nos pipes `stdin`/`stdout`.
- Timeouts padrão:
  - Operações rápidas (`PING`, `VAULT_STATUS`, `PROBE_HW`, `LIST_V2`, `ADD_V2`, `UPDATE_V2`, `DELETE_V2`, `LOCK`): `5000 ms`.
  - Autenticação / preparação (`AUTH_V2`, `MIGRATE_BEGIN`, `REPROVISION_PREPARE`): `20000 ms`.
  - Commit transacional (`MIGRATE_COMMIT`, `REPROVISION_COMMIT`): `45000 ms`.

## 4. Encerramento Seguro

- `VaultV2Client.close()` aguarda uma transação ativa (`TRANSACTION_IN_PROGRESS`) por até `DEFAULT_TX_TIMEOUT_MS + 2000 ms` antes de forçar término; para operações não-transacionais travadas, utiliza `tryLock(500 ms)` e aplica `forceTerminate()` caso o canal esteja bloqueado, evitando travamento indefinido da UI.
- `AsyncVaultService.close()` executa `worker.shutdown()` e `awaitTermination` limitado quando há `TRANSACTION_IN_PROGRESS`, evitando interromper uma escrita atômica crítica no backend C ao fechar a interface.
- `SubprocessIpcTransport.close()` realiza `destroy()`, aguarda brevemente e aplica `destroyForcibly()` caso o processo nativo não termine, garantindo ausência de processos órfãos e interrompendo `stderrDrainer`.
- `HardwareMonitor.setPaused(true)` deve ser usado pela camada de UI ao iniciar operações seriais ativas para evitar disputas por `/dev/ttyACM0` durante autenticação, migração ou reprovisionamento.
