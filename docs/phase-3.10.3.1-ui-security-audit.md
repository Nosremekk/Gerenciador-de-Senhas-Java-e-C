# FASE 3.10.3.1 — Auditoria Visual, Funcional e de Segurança da Interface JavaFX V2

## 1. Defeitos Identificados e Corrigidos

1. **Modais filhos órfãos após bloqueio automático/manual (`DashboardView.java`)**:
   - *Problema*: Ao acionar `bloquearCofre()` (por desconexão do Pico W, inatividade ou clique em `🔒 Bloquear`), eventuais modais filhos abertos (`abrirModalFormulario`, `abrirModalAlterarSenha`) podiam permanecer abertos sobre a nova tela de login e sem limpeza garantida ao fechar via `X`.
   - *Correção*: Rastreamento de modais filhos em `childModals`, fechamento de todos eles em `bloquearCofre()` com guarda contra reentrância (`bloqueando`), e limpeza explícita dos campos de senha no evento `setOnHidden`.
2. **Subprocesso de autenticação em andamento ao fechar a janela de login (`MainApp.java`)**:
   - *Problema*: Fechar a janela `MainApp` durante uma tentativa de `AUTH_V2` não encerrava o `AsyncVaultService` ativo.
   - *Correção*: Rastreamento em `activeAuthService` e encerramento explícito + limpeza dos campos de senha no `setOnCloseRequest` de `MainApp`.
3. **`LOCK` / `RECOVERY_ABORT` assíncrono não aguardado antes de fechar o transporte (`VaultDashboardAdapter.java`)**:
   - *Problema*: `lockAndClose()` submetia `LOCK`/`RECOVERY_ABORT` e chamava `v2Service.close()` imediatamente, podendo interromper o envio de `LOCK` antes do `QUIT`.
   - *Correção*: Aguarda até `2` segundos pelo `CompletableFuture` de `lock()` / `abortRecovery()` antes de fechar o `AsyncVaultService`.
4. **Navegação "Voltar" e verificação pós-commit no assistente de migração (`MigrationWizardDialog.java`)**:
   - *Problema*: Faltava botão `Voltar` nas etapas reversíveis (`Etapa 2 → 1` e `Etapa 5 → 4` antes da confirmação) e a Etapa 7 abria um segundo subprocesso para consultar `VAULT_STATUS`.
   - *Correção*: Adicionado `btnVoltar` nas etapas reversíveis (reexibindo a Recovery Key a partir de `SecretBuffer` somente enquanto não confirmada e zerando o `char[]` temporário) e verificação direta de `getVaultStatus()` na sessão aberta após `commitMigration()`.
5. **Limpeza garantida no fechamento de `RecoveryWizardDialog`**:
   - Adicionado `setOnHidden` garantindo limpeza da `TextArea` mesmo quando fechada pelo sistema de janelas.

## 2. Testes Executados e Resultados

### Java / Maven (`mvn -f desktop/pom.xml test package`)
- **Total**: `24` testes executados (`0` falhas, `0` erros, `0` ignorados).
  - [VaultV2ClientTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/service/v2/VaultV2ClientTest.java): `13` aprovados.
  - [VaultV2IntegrationTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/service/v2/VaultV2IntegrationTest.java): `2` aprovados (cofres temporários `@TempDir` + simulador PTY `tests/pico_w_v2_simulator.py`).
  - [Phase3103UiFlowTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/ui/v2/Phase3103UiFlowTest.java): `6` aprovados.
  - [JavaFxGuiInteractionTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/ui/v2/JavaFxGuiInteractionTest.java): `3` testes reais de interação JavaFX executados em `DISPLAY=:0` / `WAYLAND_DISPLAY=wayland-0` (inicialização de `MainApp`, `DashboardView` em modo recuperação somente leitura com busca e `🔒 Bloquear`, e `RecoveryWizardDialog` com validação de entrada e limpeza no cancelamento).
- **Empacotamento**: `desktop/target/gerenciador-gui-1.0-SNAPSHOT.jar` gerado com `BUILD SUCCESS`.

## 3. Cenários Não Verificados Interativamente e Riscos Residuais

- **Cenários visuais não clicados manualmente**: navegação completa passo a passo por teclado nos modais de 7 etapas do `MigrationWizardDialog`, `ReprovisionWizardDialog` e `IndeterminateTransactionDialog` com usuário humano (cobertos funcionalmente via `Phase3103UiFlowTest` e `VaultV2IntegrationTest`).
- **Riscos residuais da plataforma JVM/JavaFX**: `PasswordField`, `TextField`, `TextArea` e `Credencial` manipulam `String`s imutáveis na heap da JVM, que permanecem até a coleta de lixo (GC). Todos os buffers mutáveis (`SecretBuffer`, `char[]`, `byte[]`) sob controle da camada de serviço são zerados explicitamente após uso.
