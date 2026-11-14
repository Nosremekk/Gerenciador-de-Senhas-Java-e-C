# FASE 3.10.0 — Arquitetura da Integração JavaFX com Backend C V2

## 1. Visão Geral e Diagnóstico do Estado Atual

### 1.1 Estrutura do Módulo Desktop (`desktop/`)
O cliente desktop é uma aplicação Java 21 / JavaFX 21.0.2 empacotada via Maven (`maven-shade-plugin` 3.5.1, classe principal `com.cofre.Launcher`). Atualmente não há dependências JNI/JNA nem suíte JUnit configurada em `desktop/pom.xml`.

Os arquivos existentes em `desktop/src/main/java/com/cofre/` são:
- `Launcher.java` — ponto de entrada que delega para `MainApp`.
- `MainApp.java` — tela de autenticação/login; vincula `botaoEntrar.disableProperty()` a `HardwareMonitor.conectadoProperty().not()`, executa `BackendService.autenticar(senha)` em `new Thread(...)` crua e instancia `DashboardView(senha)`.
- `DashboardView.java` — painel principal (CRUD de credenciais, busca, geração de senha, auditoria, exportação CSV, backup, alteração de senha mestra, timer de inatividade de 120 s e limpeza de clipboard em 30 s). Armazena `senhaMestra` como `String` imutável.
- `ThemeManager.java` — alternância de tema (`DARK`/`LIGHT`) persistida via `java.util.prefs.Preferences.userNodeForPackage(ThemeManager.class)`.
- `model/Credencial.java` e `model/ResultadoAuditoria.java` — modelos de dados para a UI.
- `service/BackendService.java` — cliente IPC síncrono/bloqueante que executa `gerenciador_senhas --ipc-v2` via `ProcessBuilder`, envia comandos e argumentos em Base64 pelo `stdin` e lê linhas pelo `stdout` (`stderr` é descartado via `ProcessBuilder.Redirect.DISCARD`).
- `service/HardwareMonitor.java` — polling a cada 500 ms em `ScheduledExecutorService` verificando apenas `File.exists()` em `/dev/ttyACM0` (ou `PICO_SERIAL_PORT`).

### 1.2 Diagnóstico das Lacunas Críticas para V2
1. **Desconexão entre `gerenciador_senhas` e os módulos V2:** O binário principal em `core/Makefile` compila apenas os objetos V1 (`main.o`, `registro.o`, `arquivo.o`, `autenticacao.o`, `operacoes.o`, `util.o`, `auditoria.o`, `hardware.o`, `transacao.o`), sem vincular `crypto_v2`, `hardware_v2`, `recovery_v2` ou `migration_v2`.
2. **Ausência de comandos V2 no modo `--ipc-v2`:** `executar_ipc_v2()` em `core/main.c` suporta apenas comandos V1 (`AUTH`, `LIST`, `ADD`, `EDIT`, `DELETE`, `AUDIT`, `EXPORT_CSV`, `BACKUP`, `CHANGE_MASTER`), todos dependentes de `autenticar_com_senha()` (V1) e do formato de banco V1.
3. **Ausência de motor CRUD V2 unificado:** Já existem as primitivas de contêiner (`vault_v2.h`), protocolo de hardware (`hardware_v2.h`), recuperação (`recovery.h`, `recovery_session.h`, `reprovision.h`) e migração (`migration.h`), mas ainda não há uma camada C que execute operações de leitura/escrita de registros (`ADD`/`EDIT`/`DELETE`/`LIST`/`AUDIT`) sobre o payload canônico de `VaultV2Container` mantendo compatibilidade com V1.
4. **Incompatibilidade do `HardwareMonitor` com V2 e Recuperação:**
   - Exige presença de `/dev/ttyACM0` para habilitar o botão de entrada e bloqueia todas as chamadas em `BackendService` quando `isConectado()` é falso — o que impediria o **Desbloqueio Emergencial (Slot 1)** sem o Pico W.
   - Não distingue firmware V1 de firmware V2 (`hardware_v2_probe_version()` já existe em C, mas não está exposto ao Java).
5. **Modelo de processo *one-shot* vs. fluxos com estado (Recuperação e Migração):**
   - `RecoverySession` (`recovery_v2_begin_session` → leitura de registros → `recovery_v2_prepare_reprovision` → `recovery_v2_commit_reprovision` / `recovery_v2_abort_reprovision`) mantém estado sensível (DEK e payload descriptografado) apenas em RAM.
   - A migração V1 → V2 exige exibição da Recovery Key BIP-39 de 24 palavras *zero-disk* e confirmação explícita do usuário antes do commit transacional.
   - Invocações *one-shot* separadas não preservam `RecoverySession` nem a Recovery Key sem gravar estado sensível em disco ou re-derivar chaves repetidamente.
6. **Concorrência, cancelamento e fechamento inseguro da janela:**
   - `MainApp` e `DashboardView` usam `new Thread(...)` sem `javafx.concurrent.Task`/`Service` e sem cancelamento coordenado.
   - `BackendService` usa um `LOCK` estático global e `p.destroyForcibly()` em timeout, o que pode interromper abruptamente operações se não houver proteção para transações críticas (migração/reprovisionamento).

---

## 2. Mapeamento das APIs C V2 vs. Necessidades da GUI

| Operação Necessária na GUI | API C Existente | Lacuna / Adaptação Necessária |
| :--- | :--- | :--- |
| Detectar versão do cofre (`V1`, `V2`, ausente, recuperação pendente) | `migration_check_status(base_dir, &version)` (`core/migration_v2/migration.h`) | Expor comando IPC `VAULT_STATUS` (sem exigir senha nem hardware) e executar `migration_recover_if_needed()` antes da consulta. |
| Sonda de versão do hardware Pico W (V1 vs V2 vs ausente) | `hardware_v2_probe_version(port, timeout_ms, &version)` (`core/hardware_v2/hardware_v2.h`) | Expor comando IPC `PROBE_HW` que retorna `NONE`, `V1` ou `V2`. |
| Desbloqueio V1 (legado) | `executar_ipc_v2()` (`AUTH`, `LIST`, etc. em `core/main.c`) | Manter integralmente preservado para cofres V1 quando `VAULT_STATUS` indicar V1. |
| Desbloqueio V2 (Slot 0: Senha Mestra + Pico W V2) | `vault_v2_deserialize()`, `hardware_v2_perform_session()`, `vault_v2_decrypt_payload()` | Implementar fachada C V2 (`vault_ops_v2`) para derivação Argon2id/HKDF, desbloqueio do Slot 0 e comandos IPC `AUTH_V2`, `LIST_V2`, `ADD_V2`, `EDIT_V2`, `DELETE_V2`, `AUDIT_V2`, `CHANGE_MASTER_V2`. |
| Validar formato BIP-39 no cliente/backend | `recovery_v2_validate_mnemonic(mnemonic)` (`core/recovery_v2/recovery.h`) | Expor comando IPC `VALIDATE_MNEMONIC` para feedback imediato antes de tentar descriptografar. |
| Desbloqueio emergencial (Slot 1: 24 palavras, sem Pico W) | `recovery_v2_session_init()`, `recovery_v2_begin_session()`, `recovery_v2_session_get_payload()`, `recovery_v2_end_session()` (`core/recovery_v2/recovery_session.h`) | Expor sessão IPC persistente por pipe (`--ipc-session` ou modo interativo em `--ipc-v2`) mantendo `RecoverySession` exclusivamente em RAM até `RECOVERY_END` ou EOF do `stdin`. |
| Reprovisionamento de hardware pós-emergência | `recovery_v2_prepare_reprovision()`, `recovery_v2_commit_reprovision()`, `recovery_v2_abort_reprovision()` (`core/recovery_v2/reprovision.h`) | Integrar à mesma sessão IPC de recuperação (`REPROVISION_COMMIT` / `REPROVISION_ABORT`), exigindo novo Pico W V2 conectado + confirmação de senha mestra. |
| Migração transacional V1 → V2 com confirmação *zero-disk* da Recovery Key | `migration_execute(&config)` (`core/migration_v2/migration.h`) | Adaptar fluxo de confirmação BIP-39 em duas etapas via sessão IPC (`MIGRATE_PREPARE` gera mnemônico em RAM e envia à UI; usuário confirma palavras; `MIGRATE_COMMIT` executa `migration_execute` e zera memória). |

---

## 3. Arquitetura Proposta de Camadas (JavaFX + Backend C)

```text
+-------------------------------------------------------------------+
| Camada de Apresentação (JavaFX Views & Controllers)               |
|  - LoginView / MainApp                                            |
|  - DashboardView (V1 / V2 unificado)                              |
|  - EmergencyRecoveryWizard (Slot 1 + Reprovisionamento)           |
|  - MigrationWizard (V1 -> V2 + Confirmação BIP-39 zero-disk)      |
+-------------------------------------------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
| Camada de ViewModel / Estado Reativo (JavaFX Properties & Tasks)  |
|  - VaultSessionModel (versão do cofre, estado de bloqueio,        |
|    operação transacional em curso, tipo de sessão: V1/V2/Recovery)|
|  - HardwareStateService (monitoramento + probe V1/V2)             |
|  - VaultTaskRunner (javafx.concurrent.Service / Task)             |
+-------------------------------------------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
| Fronteira de Segurança IPC (Java)                                 |
|  - NativeIpcClient (processo one-shot para ops normais)           |
|  - NativeSessionClient (processo interativo para Recovery/Migrate)|
|  - SecretBuffer (char[]/byte[] com limpeza imediata pós-envio)    |
+-------------------------------------------------------------------+
                                | stdin / stdout (Base64 + EOF)
                                v
+-------------------------------------------------------------------+
| Backend Nativo C (`gerenciador_senhas --ipc-v2`)                  |
|  - Dispatcher V1 (preservado) + Dispatcher V2 + Modo Sessão RAM   |
|  - core/crypto_v2 + hardware_v2 + recovery_v2 + migration_v2      |
+-------------------------------------------------------------------+
```

### 3.1 Decisão sobre Sessão IPC para Fluxos Multi-Etapa
Para preservar o princípio *zero-disk* da Recovery Key (24 palavras) e da DEK em `RecoverySession`:
- **Operações unitárias** (`VAULT_STATUS`, `PROBE_HW`, `AUTH_V2`, `LIST_V2`, `ADD_V2`, `EDIT_V2`, `DELETE_V2`, `AUDIT_V2`, `CHANGE_MASTER_V2`) continuam usando processo *one-shot* via `ProcessBuilder` com `stdin` fechado após o envio do comando.
- **Fluxos multi-etapa** (Recuperação Emergencial + Reprovisionamento; Migração V1 → V2 com confirmação da Recovery Key) usam um processo filho dedicado em modo de sessão (`--ipc-v2 --session`) com `stdin`/`stdout` abertos em memória durante o assistente. Se a GUI fechar ou perder conexão (`EOF` no `stdin`), o backend C executa automaticamente `recovery_v2_abort_reprovision()`, `recovery_v2_end_session()` e `sodium_memzero()`, encerrando de forma limpa.

---

## 4. Fluxos de Interface do Usuário (UI Flows)

### 4.1 Inicialização e Detecção Automática (V1 vs. V2)
1. Ao abrir o app, `VaultTaskRunner` consulta `VAULT_STATUS` (executa `migration_recover_if_needed()` no backend e retorna `EMPTY`, `V1` ou `V2`).
2. `HardwareStateService` verifica a porta serial e consulta `PROBE_HW` (`NONE`, `V1`, `V2`).
3. **Regras de habilitação na tela de login:**
   - Se cofre = `V1`: exige hardware `V1` (comportamento atual preservado); exibe banner discreto oferecendo o assistente de migração para V2 após o login ou via botão dedicado.
   - Se cofre = `V2`: desbloqueio normal exige hardware `V2` + senha mestra (Slot 0). Porém, o link **"Recuperação Emergencial (sem hardware)"** permanece sempre habilitado para abrir o fluxo do Slot 1.

### 4.2 Desbloqueio Normal (V1 e V2)
- O campo de senha alimenta `char[]` (nunca `String` literal persistida no `DashboardView`).
- Durante Argon2id + desafio serial no Pico W, a UI exibe indicador de progresso indeterminado e botão **Cancelar** (desabilita o formulário durante a operação).
- Em caso de falha:
  - `ERR|AUTH_FAILED` → mensagem genérica sem vazar qual fator falhou (em V2, senha errada e `K_hw` errado são indistinguíveis pelo AEAD do Slot 0).
  - `ERR|HW_NOT_CONNECTED` / `ERR|HW_VERSION_MISMATCH` → orienta conectar o Pico W compatível.
  - `ERR|VAULT_LOCKED` → informa que outro processo detém o `flock`.

### 4.3 Recuperação Emergencial (Slot 1) e Reprovisionamento
1. Usuário clica em **"Recuperação Emergencial"** na tela de login (não exige Pico W).
2. `NativeSessionClient` inicia `--ipc-v2 --session`.
3. Usuário insere as 24 palavras BIP-39 (validação sintática prévia via `VALIDATE_MNEMONIC`).
4. Backend executa `recovery_v2_begin_session()` (Slot 1) e mantém `RecoverySession` apenas em RAM.
5. UI abre o **Modo Somente Leitura de Emergência**, exibindo as credenciais descriptografadas (`RECOVERY_LIST`) para consulta/cópia emergencial.
6. Na mesma janela, usuário pode acionar **"Reprovisionar Novo Hardware"**:
   - Solicita conexão de um Pico W V2 (`PROBE_HW` == `V2`).
   - Solicita confirmação da senha mestra (para reencapsular o Slot 0).
   - Backend executa `recovery_v2_prepare_reprovision()` + `recovery_v2_commit_reprovision()` (com `flock`, gravação atômica, `fsync` e troca de arquivo).
   - Durante `REPROVISION_COMMIT`, o fechamento da janela é bloqueado até a conclusão do commit.
7. Ao sair ou expirar o timer de inatividade, `NativeSessionClient` envia `RECOVERY_END` e fecha o processo filho, zerando a RAM.

### 4.4 Assistente de Migração Transacional (V1 → V2)
1. Acessível pelo Dashboard V1 ou tela de login quando `VAULT_STATUS` == `V1`.
2. **Pré-requisitos verificados antes de iniciar:** Pico W V2 conectado (`PROBE_HW` == `V2`) e senha mestra atual válida.
3. **Etapa 1 (Preparação *zero-disk*):** Backend gera nova DEK, `master_salt` e mnemônico BIP-39 de 24 palavras em RAM (`MIGRATE_PREPARE`), retornando as palavras apenas pelo pipe autenticado em memória.
4. **Etapa 2 (Confirmação obrigatória):** A UI exibe as 24 palavras com alerta de que não há backup automático da Recovery Key em disco; o botão de avançar exige que o usuário confirme palavras selecionadas aleatoriamente (desafio de verificação de leitura).
5. **Etapa 3 (Commit transacional protegido):** UI entra em estado não-cancelável (`transactionalInProgress = true`), bloqueando fechamento da janela (`setOnCloseRequest(Event::consume)`). Backend executa `migration_execute()` (conversão canônica de registros, criação de Slot 0 e Slot 1, `fsync`, reabertura e verificação do contêiner V2, journal de commit e limpeza segura).
6. Ao concluir com sucesso, a UI zera as variáveis temporárias da Recovery Key, atualiza `VaultSessionModel` para `V2` e redireciona para o login V2 (ou abre sessão V2 limpa).

---

## 5. Concorrência, Responsividade e Segurança da UI

- **Substituição de `new Thread(...)` por `javafx.concurrent.Task`/`Service`:** Todas as chamadas ao backend rodam em um executor dedicado (`ExecutorService` de thread única ou pool limitado alinhado ao protocolo serial), garantindo que atualizações de UI ocorram exclusivamente via `onSucceeded` / `onFailed` / `onCancelled` na JavaFX Application Thread.
- **Timeouts diferenciados por operação:**
  - `PROBE_HW` / `VAULT_STATUS`: 3–5 s (cancelável).
  - `AUTH_V2` / operações Argon2id + serial: 15–20 s (cancelável antes do write final).
  - `CHANGE_MASTER_V2` / `REPROVISION_COMMIT` / `MIGRATE_COMMIT`: timeout estendido (30–60 s) e **não-canceláveis** após o envio do comando de commit para evitar `destroyForcibly()` durante escrita atômica em disco.
- **Proteção contra fechamento acidental (`Stage.setOnCloseRequest`):**
  - Se `transactionalInProgress` for `true`, o fechamento é interceptado e o usuário é informado de que a operação atômica em disco está finalizando.
  - Em fechamento normal, a aplicação envia comando de encerramento limpo à sessão ativa, limpa clipboard se contiver senha copiada, zera `SecretBuffer` e encerra `HardwareStateService`.
- **Compatibilidade com Fedora Linux:**
  - Manter empacotamento via Fat JAR (`gerenciador-gui.jar`) e wrapper `~/.local/bin/gerenciador-gui` (`desktop/build_and_install.sh`), preservando a resolução de binário em `~/.local/bin/gerenciador_senhas`, `/usr/local/bin/gerenciador_senhas`, `/usr/bin/gerenciador_senhas` e caminhos relativos de desenvolvimento (`core/gerenciador_senhas`, `../core/gerenciador_senhas`).
  - Considerar permissões de grupo `dialout` no Fedora para acesso a `/dev/ttyACM0`, reportando erro explícito se a porta existir mas falhar por permissão (`EACCES`).

---

## 6. Plano Faseado de Implementação (Subfases da 3.10)

1. **FASE 3.10.1 — Backend C V2 Unificado e Extensões `--ipc-v2`**
   - Criar módulo de operações V2 sobre `VaultV2Container` (serialização canônica de registros, CRUD, auditoria, exportação, alteração de senha mestra).
   - Integrar `crypto_v2`, `hardware_v2`, `recovery_v2` e `migration_v2` ao `core/Makefile` e ao binário `gerenciador_senhas`.
   - Adicionar comandos V2 e modo `--ipc-v2 --session` em `core/main.c` mantendo 100% de regressão V1.
2. **FASE 3.10.2 — Fronteira Segura Java, `NativeIpcClient` e `HardwareStateService`**
   - Substituir `String senha` por `SecretBuffer` (`char[]`/`byte[]` zeráveis) em `BackendService`, `MainApp` e `DashboardView`.
   - Implementar `NativeIpcClient` (one-shot), `NativeSessionClient` (sessão interativa), `VaultTaskRunner` e detecção V1/V2 no `HardwareStateService`.
   - Adicionar JUnit 5 ao `desktop/pom.xml` e testes unitários de protocolo IPC com processos simulados.
3. **FASE 3.10.3 — Fluxos de UI V2: Desbloqueio, Recuperação Emergencial e Reprovisionamento**
   - Atualizar `MainApp` para seleção automática V1/V2 e acesso à Recuperação Emergencial sem hardware.
   - Implementar `EmergencyRecoveryWizard` (Slot 1 somente leitura + reprovisionamento de novo Pico W V2).
   - Adicionar proteção de fechamento de janela e timers de inatividade na sessão de recuperação.
4. **FASE 3.10.4 — Assistente de Migração V1 → V2 e Verificação Final no Fedora**
   - Implementar `MigrationWizard` com exibição *zero-disk* e desafio de confirmação da Recovery Key BIP-39.
   - Executar bateria completa de testes de integração (PTY mockado, falhas IPC, regressão V1 e validação no Fedora).
