# Relatório de Testes — FASE 3.10.2 (Integração Java ↔ Backend C V2)

## 1. Ambiente de Execução

- **Sistema Operacional**: Fedora Linux (host via `flatpak-spawn --host`)
- **JDK**: OpenJDK `25.0.5` (target Java 21)
- **Maven**: Apache Maven `3.9.11`
- **Simulador de Hardware**: `tests/pico_w_v2_simulator.py` (PTY virtual, modos `v1_emulation` e `normal`)
- **Isolamento**: diretórios temporários `@TempDir` em `HOME` e portas PTY simuladas em `PICO_SERIAL_PORT` (sem acesso a `~/.gerenciador_senhas/` ou Pico W físico)

## 2. Comando Executado

```bash
mvn -f desktop/pom.xml test package
```

## 3. Resultados

- **Total de testes executados (Java/JUnit)**: `14`
- **Aprovados**: `14`
- **Falhas**: `0`
- **Erros**: `0`
- **Ignorados**: `0`
- **Empacotamento**: `gerenciador-gui-1.0-SNAPSHOT.jar` gerado com `BUILD SUCCESS`

## 4. Cobertura Verificada

### Testes Unitários ([VaultV2ClientTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/service/v2/VaultV2ClientTest.java) — 13 casos)
1. `SecretBuffer`: criação, codificação Base64 UTF-8, `toString()` sem vazamento e limpeza completa via `close()`/`wipe()`.
2. Handshake `PING -> OK|PROTO_V2` e rejeição de handshake inválido com `forceTerminate()`.
3. Ciclo completo `AUTH_V2` -> `LIST_V2` (UTF-8 e emojis) -> `ADD_V2` -> `UPDATE_V2` -> `DELETE_V2` -> `AUDIT_V2` -> `LOCK`.
4. `AUTH_FAILED`: preservação de `LOCKED` e ausência de segredo na mensagem da exceção.
5. Modo de recuperação (`UNLOCK_RECOVERY`): leitura permitida, escrita bloqueada (`INVALID_STATE`) e retorno a `LOCKED` via `RECOVERY_ABORT`.
6. Transições de estado de migração (`MIGRATE_BEGIN`, `MIGRATE_CONFIRM_RECOVERY`, `MIGRATE_COMMIT`) e reprovisionamento (`REPROVISION_PREPARE`, `REPROVISION_COMMIT`).
7. Rejeição de frames acima de `4095` bytes (`INVALID_INPUT`), tratamento de `TIMEOUT` (`ERROR`) e `UNEXPECTED_EOF` (`DISCONNECTED`).
8. Mapeamento de `ERR|VAULT_CONFLICT` preservando estado da sessão.
9. `AsyncVaultService`: execução assíncrona e cancelamento cooperativo.
10. `HardwareMonitor.mapearResultadoSondagem`: mapeamento de `V2`, `V1`, `NONE` e `null`.
11. Resultados transacionais indeterminados (`MIGRATE_COMMIT`, `REPROVISION_COMMIT`, `CHANGE_MASTER_V2` sob `TIMEOUT`/`UNEXPECTED_EOF`): transição para `INDETERMINATE_TRANSACTION`, `isOutcomeIndeterminate() == true` e ausência de retry automático.
12. Ciclo de vida do subprocesso: falha ao iniciar executável ausente (`PROCESS_TERMINATED`) e envio de `QUIT` no `close()`.
13. Proteção de transação crítica em `AsyncVaultService`: `cancelCooperatively` retorna `false` durante `TRANSACTION_IN_PROGRESS`.

### Teste de Integração Real Java ↔ C ([VaultV2IntegrationTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/service/v2/VaultV2IntegrationTest.java) — 1 caso ponta-a-ponta)
1. Sonda de estado inicial `EMPTY` e `PROBE_HW` contra simulador V2, simulador V1 e porta inexistente (`NONE`).
2. Regressão V1 real via `--ipc-v2` one-shot (`ADD` e `LIST`) contra cofre V1 sintético e simulador V1.
3. Migração transacional V1 → V2 via `VaultV2Client` (`beginMigration`, `confirmMigrationRecovery`, `commitMigration`).
4. Sessão V2 autenticada (`AUTH_V2`), preservação do registro migrado, CRUD completo com UTF-8/emojis, `AUDIT_V2` e `LOCK`.
5. Detecção real de conflito concorrente (`VAULT_CONFLICT`) entre duas sessões simultâneas A e B.
6. Desbloqueio emergencial Slot 1 sem hardware disponível (`PICO_SERIAL_PORT=/dev/nonexistent_ttyACM99`), leitura permitida, escrita bloqueada e `RECOVERY_ABORT`.
7. Reprovisionamento com troca de senha mestra (`prepareReprovision` + `commitReprovision`) e autenticação subsequente com a nova senha.
8. Encerramento abrupto (`forceTerminate()`) sem travamento nem processos órfãos.
