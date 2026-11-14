# FASE 3.10.2 — Integração Java com Backend C V2 (`--ipc-v2 --session`)

## 1. Visão Geral

Esta fase implementou a camada de comunicação Java com o backend nativo C V2 utilizando o protocolo de sessão persistente `--ipc-v2 --session` consolidado no commit `9b01b887c822f89d9d6084bd514118855ca1c8a7`, preservando integralmente a compatibilidade com o fluxo V1 da interface JavaFX existente.

Nenhuma nova tela de recuperação, migração ou reprovisionamento foi adicionada nesta etapa, e nenhum arquivo C, algoritmo criptográfico, formato de cofre V2 ou firmware foi alterado.

## 2. Componentes Implementados

| Componente | Caminho | Responsabilidade |
| :--- | :--- | :--- |
| `SecretBuffer` | [SecretBuffer.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/security/SecretBuffer.java) | Buffer mutável em `char[]` com limpeza explícita (`Arrays.fill(..., '\0')`), codificação Base64 em `byte[]` e `toString()` seguro sem vazamento de segredo. |
| `IpcErrorCode` | [IpcErrorCode.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/IpcErrorCode.java) | Mapeamento tipado de todos os códigos `ERR\|<CODE>` do backend C V2 e falhas de transporte (`TIMEOUT`, `PROCESS_TERMINATED`, `UNEXPECTED_EOF`, `MALFORMED_RESPONSE`). |
| `VaultV2Exception` | [VaultV2Exception.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/VaultV2Exception.java) | Exceção verificada com `IpcErrorCode` e distinção de falhas de comunicação (`isCommunicationFailure()`). |
| `IpcTransport` | [IpcTransport.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/IpcTransport.java) | Interface de transporte linha-a-linha para desacoplar o protocolo do processo nativo em testes unitários. |
| `SubprocessIpcTransport` | [SubprocessIpcTransport.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/SubprocessIpcTransport.java) | Transporte real via `gerenciador_senhas --ipc-v2 --session` com drenagem assíncrona limitada de `stderr` (`4096` bytes), leitura limitada de `stdout` (`16384` bytes, rejeitando `\0`), timeouts por operação e encerramento determinístico sem órfãos. |
| `VaultV2Client` | [VaultV2Client.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/VaultV2Client.java) | Cliente tipado com `ReentrantLock`, validação de limites de frame (`4095` bytes), máquina de estados autoritativa e cobertura completa dos comandos V2. |
| `AsyncVaultService` | [AsyncVaultService.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/AsyncVaultService.java) | Executor assíncrono em thread daemon única (`CompletableFuture`) com cancelamento cooperativo em operações não-transacionais e entrega opcional via `Platform.runLater`. |
| `VaultSessionState` | [VaultSessionState.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/VaultSessionState.java) | Estados `DISCONNECTED`, `LOCKED`, `UNLOCKED_HARDWARE`, `UNLOCKED_RECOVERY`, `MIGRATION_PENDING`, `REPROVISION_PENDING`, `TRANSACTION_IN_PROGRESS`, `ERROR`. |
| `VaultStatus` | [VaultStatus.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/VaultStatus.java) | Estados `EMPTY`, `V1`, `V2` retornados por `VAULT_STATUS`. |
| `HardwareProbeResult` | [HardwareProbeResult.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/HardwareProbeResult.java) | Resultados `NONE`, `V1`, `V2` retornados por `PROBE_HW`. |
| `V2Record` | [V2Record.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/V2Record.java) | Registro decodificado com `id`, `servico`, `usuario` e `SecretBuffer senha` (`AutoCloseable`). |
| `BackendService` | [BackendService.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/BackendService.java) | Preservado integralmente para V1; adicionados `sondarHardware(String)` (`PROBE_HW`) e `consultarEstadoCofre()` (`VAULT_STATUS`) com drenagem segura de `stderr`. |
| `HardwareMonitor` | [HardwareMonitor.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/HardwareMonitor.java) | Atualizado com `HardwareState` (`ABSENT`, `PRESENT_UNVERIFIED`, `V1_LEGACY`, `V2_READY`, `COMMUNICATION_ERROR`), `setPaused(boolean)` contra contenção serial e `PROBE_HW` informativo sem bloquear recuperação Slot 1. |

## 3. Fronteira de Segurança Java ↔ C e Riscos Residuais

- **Nenhum segredo em `argv` ou variáveis de ambiente**: senhas mestras, senhas de registros e Recovery Keys trafegam exclusivamente via `stdin`/`stdout` em Base64 por frame, com arrays intermediários zerados imediatamente em blocos `finally` (`SecretBuffer`, `WipeableByteArrayOutputStream` em `VaultV2Client` e `SubprocessIpcTransport`).
- **Nenhum segredo em exceções ou logs**: `VaultV2Exception` e `SecretBuffer.toString()` nunca incluem conteúdo sensível.
- **Limites de protocolo**: frames de requisição excedendo `4095` bytes são rejeitados antes do envio (`INVALID_INPUT`); respostas acima de `16384` bytes ou contendo bytes nulos são rejeitadas pelo transporte.
- **Limitação residual da JVM**: respostas de protocolo lidas por `IpcTransport.readLine()` e campos de texto em controles JavaFX (como `PasswordField`) passam por instâncias imutáveis de `String` na heap da JVM, que não podem ser sobrescritas deterministicamente antes da coleta de lixo (GC) e compactação de memória. O código Java minimiza o tempo de vida dessas cópias e zera todos os buffers mutáveis sob seu controle direto.
