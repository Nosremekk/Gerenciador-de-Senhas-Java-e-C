# FASE 3.10.3 — Relatório de Integração Visual JavaFX (V1 + V2)

## 1. Arquitetura e Organização

A interface gráfica existente foi evoluída preservando o tema (`ThemeManager`, `dark-theme.css`, `light-theme.css`), o layout e todo o fluxo legado V1, separando responsabilidades entre:

- **Detecção inicial**: [VaultStartupService.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/v2/VaultStartupService.java) consulta `VAULT_STATUS` de forma assíncrona e classifica o cofre em `EMPTY`, `V1`, `V2`, `CORRUPT_OR_INVALID` ou `BACKEND_UNAVAILABLE`, sem auto-migrar nem sobrescrever arquivos existentes.
- **Abstração de Dashboard**: [VaultDashboardAdapter.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/service/VaultDashboardAdapter.java) isola [DashboardView.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/DashboardView.java) das diferenças entre V1 (`BackendService`) e V2 (`AsyncVaultService` / `VaultV2Client`).
- **Apresentação e Validação**:
  - [HardwareStatusFormatter.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/ui/v2/HardwareStatusFormatter.java): formata os 5 estados de hardware (`ABSENT`, `PRESENT_UNVERIFIED`, `V1_LEGACY`, `V2_READY`, `COMMUNICATION_ERROR`).
  - [Bip39InputValidator.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/ui/v2/Bip39InputValidator.java): valida localmente a estrutura das 24 palavras antes do envio, sem logs.
  - [VaultUiErrorMapper.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/ui/v2/VaultUiErrorMapper.java): traduz `IpcErrorCode` e resultados indeterminados em mensagens seguras.
- **Telas e Assistentes**:
  - [MainApp.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/MainApp.java): identificação automática na inicialização, login V1 preservado, login V2 via `VaultV2Client` fora da JavaFX Application Thread, acesso à recuperação sem hardware, migração e reprovisionamento.
  - [DashboardView.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/DashboardView.java): CRUD V1/V2, auditoria, troca de senha mestra, tratamento de `VAULT_CONFLICT`, modo somente leitura (`UNLOCKED_RECOVERY`) com banner de reprovisionamento e bloqueio de funcionalidades exclusivas do V1 (`Exportar CSV` / `Backup V1`) quando em V2.
  - [RecoveryWizardDialog.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/ui/v2/RecoveryWizardDialog.java): recuperação emergencial Slot 1 sem Pico W.
  - [MigrationWizardDialog.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/ui/v2/MigrationWizardDialog.java): assistente guiado de 7 etapas V1 → V2.
  - [ReprovisionWizardDialog.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/ui/v2/ReprovisionWizardDialog.java): reprovisionamento do Slot 0 preservando DEK e Slot 1.
  - [IndeterminateTransactionDialog.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/main/java/com/cofre/ui/v2/IndeterminateTransactionDialog.java): reconciliação explícita de `INDETERMINATE_TRANSACTION`.

## 2. Segurança e Limitações Conhecidas

- Formulários limpam `PasswordField` / `TextField` / `TextArea` imediatamente após leitura para `SecretBuffer` ou cancelamento; nenhum segredo é gravado em logs, tooltips ou preferências.
- `HardwareMonitor.setPaused(true)` pausa a sondagem `PROBE_HW` durante autenticação, migração, reprovisionamento, CRUD e auditoria, evitando contenção na porta serial.
- **Limitação da plataforma JVM/JavaFX**: controles `TextInputControl` (`PasswordField`, `TextField`, `TextArea`) e `Credencial` (propriedades JavaFX) operam sobre `String`s imutáveis na heap da JVM, não sendo possível sobrescrevê-las deterministicamente antes do GC.
- **Diferenças V1 vs V2**: os comandos `Exportar para CSV` e `Criar Backup Criptografado` existem apenas no protocolo V1 e permanecem desabilitados quando o cofre está em modo V2.
