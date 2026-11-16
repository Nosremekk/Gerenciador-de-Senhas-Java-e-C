# Fluxos de Usuário na Interface JavaFX V2

## 1. Inicialização (`MainApp`)

1. Ao abrir a aplicação, `VaultStartupService` consulta `VAULT_STATUS` em thread em segundo plano.
2. Conforme o resultado:
   - **`EMPTY`**: exibe orientação sem sobrescrever arquivos; login permanece desabilitado.
   - **`V1`**: habilita login legado V1 (`BackendService.autenticar`) e exibe o botão `⬆️ Migrar Cofre V1 → V2`.
   - **`V2`**: habilita login V2 (`VaultV2Client.authV2`), exibe indicador de 5 estados do Pico W e mantém sempre ativo o botão `🆘 Recuperação Emergencial (24 palavras)` (mesmo sem Pico W).
   - **`CORRUPT_OR_INVALID`**: exibe alerta de integridade sem criar novo cofre sobre os arquivos existentes.
   - **`BACKEND_UNAVAILABLE`**: exibe erro de comunicação e botão `🔁 Tentar Identificar Novamente`.

## 2. Dashboard V1 / V2 (`DashboardView`)

- **V2 Hardware (`UNLOCKED_HARDWARE`)**: listagem, busca, adição, edição, exclusão, auditoria e alteração de senha mestra via `VaultDashboardAdapter`. Se o backend retornar `VAULT_CONFLICT`, um diálogo solicita confirmação explícita antes de descartar alterações locais e recarregar os dados.
- **V2 Recuperação (`UNLOCKED_RECOVERY`)**: abre sem Pico W em modo somente leitura; botões de edição/adição/exclusão e troca de senha ficam desabilitados, e um banner superior oferece acesso direto a `🔄 Reprovisionar Pico W`.
- **Bloqueio / Fechamento**: `🔒 Bloquear` ou fechar a janela executa `LOCK` / `RECOVERY_ABORT`, limpa a lista em memória e encerra o subprocesso de forma segura.

## 3. Assistente de Recuperação Emergencial (`RecoveryWizardDialog`)

1. Acessível na tela de login V2 mesmo com Pico W ausente.
2. Valida localmente 24 palavras BIP-39 (`Bip39InputValidator`), converte para `SecretBuffer` e limpa o campo imediatamente.
3. Executa `RECOVERY_BEGIN` em `AsyncVaultService` e abre o `DashboardView` em modo somente leitura.

## 4. Assistente de Migração V1 → V2 (`MigrationWizardDialog`)

1. **Etapa 1 — Apresentação**: explica diferenças V1/V2, exigência de Pico W V2, Recovery Key, preservação de backups V1 e irreversibilidade prática.
2. **Etapa 2 — Pré-verificações**: verifica `VAULT_STATUS == V1`, `PROBE_HW == V2` e solicita a senha mestra V1.
3. **Etapa 3 — Preparação**: executa `MIGRATE_BEGIN` em thread daemon.
4. **Etapa 4 — Recovery Key**: exibe as 24 palavras para anotação offline (sem salvar, copiar automaticamente ou logar).
5. **Etapa 5 — Confirmação**: exige digitação das 24 palavras para verificação real via `MIGRATE_CONFIRM_RECOVERY`.
6. **Etapa 6 — Migração**: solicita confirmação final e executa `MIGRATE_COMMIT` com indicador indeterminado real e proteção contra interrupção arbitrária.
7. **Etapa 7 — Resultado**: verifica `VAULT_STATUS == V2`, confirma preservação dos backups V1 ou aciona `IndeterminateTransactionDialog` em falha de comunicação.

## 5. Reprovisionamento (`ReprovisionWizardDialog`) e Transações Indeterminadas (`IndeterminateTransactionDialog`)

- O reprovisionamento reconfigura o Slot 0 (`REPROVISION_PREPARE` + `REPROVISION_COMMIT`) preservando DEK e Slot 1, exibindo aviso explícito de que backups históricos anteriores continuam acessíveis ao dispositivo antigo.
- Em `TIMEOUT`, `UNEXPECTED_EOF` ou `PROCESS_TERMINATED` durante `MIGRATE_COMMIT`, `REPROVISION_COMMIT` ou `CHANGE_MASTER_V2`, o `IndeterminateTransactionDialog` bloqueia retentativas automáticas e permite consultar `VAULT_STATUS` para reconciliação segura.
