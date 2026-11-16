# Relatório de Testes e Validação — FASE 3.10.3

## 1. Testes Automatizados Executados

Comando executado no host Fedora Linux (OpenJDK `25.0.5`, Apache Maven `3.9.11`):

```bash
mvn -f desktop/pom.xml test package
```

### Resultados

- **Total de testes executados**: `21`
- **Aprovados**: `21`
- **Falhas**: `0`
- **Erros**: `0`
- **Ignorados**: `0`
- **Empacotamento**: `desktop/target/gerenciador-gui-1.0-SNAPSHOT.jar` gerado com `BUILD SUCCESS`

### Cobertura por Suíte

1. [VaultV2ClientTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/service/v2/VaultV2ClientTest.java) (`13` testes): `SecretBuffer`, handshake, CRUD UTF-8, `AUTH_FAILED`, `UNLOCK_RECOVERY`, migração, reprovisionamento, limites de frame/timeout/EOF, `VAULT_CONFLICT`, transações indeterminadas sem auto-retry, ciclo de vida do subprocesso e proteção de transação crítica em `AsyncVaultService`.
2. [VaultV2IntegrationTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/service/v2/VaultV2IntegrationTest.java) (`2` testes ponta-a-ponta reais Java ↔ C com `@TempDir` e `tests/pico_w_v2_simulator.py`):
   - Ciclo completo: `EMPTY`, regressão V1 (`ADD`/`LIST`), migração V1 → V2, `AUTH_V2`, CRUD V2 com UTF-8/emojis, `VAULT_CONFLICT` concorrente entre duas sessões, recuperação Slot 1 sem hardware, reprovisionamento e encerramento abrupto.
   - Migração cancelada com Recovery Key incorreta (`RECOVERY_CONFIRMATION` + `MIGRATE_ABORT` preservando V1) e detecção de cofre corrompido sem sobrescrita do arquivo existente.
3. [Phase3103UiFlowTest.java](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/desktop/src/test/java/com/cofre/ui/v2/Phase3103UiFlowTest.java) (`6` testes): detecção inicial (`EMPTY`, `V1`, `V2`, `CORRUPT_OR_INVALID`, `BACKEND_UNAVAILABLE`), formatação dos 5 estados de hardware, validador BIP-39 de 24 palavras, mapeamento seguro de erros e operações do `VaultDashboardAdapter` (CRUD V2, `VAULT_CONFLICT`, modo somente leitura em recuperação e logout).

## 2. Validação Visual

- **Smoke test gráfico executado**: `HOME="$TMPH" timeout 4s java -jar desktop/target/gerenciador-gui-1.0-SNAPSHOT.jar` em sessão gráfica (`DISPLAY=:0`, `WAYLAND_DISPLAY=wayland-0`) iniciou a aplicação JavaFX e renderizou a janela inicial sem exceções ou erros de CSS (`EXIT=124` por encerramento via `timeout`).
- **Pendência de validação manual interativa**: inspeção visual passo a passo de navegação por teclado e modais (Login V1/V2, Dashboard, Recuperação, Migração em 7 etapas, Reprovisionamento, estados de erro e temas claro/escuro) deve ser confirmada interativamente pelo operador.

### Roteiro de Validação Manual Recomendado

1. Iniciar com `HOME` temporário vazio e confirmar banner de `EMPTY` com login desabilitado.
2. Iniciar com cofre V1 sintético + simulador PTY V1: validar login V1, CRUD e abertura do assistente de migração V1 → V2.
3. Concluir migração com simulador PTY V2: conferir anotação das 24 palavras, confirmação real e verificação final V2.
4. Desconectar simulador V2: validar que login V2 fica desabilitado, mas `Recuperação Emergencial (24 palavras)` permanece habilitada e abre o Dashboard em modo somente leitura.
5. Reconectar simulador V2 e concluir `Reprovisionar Pico W`, validando autenticação subsequente com a nova senha mestra.
