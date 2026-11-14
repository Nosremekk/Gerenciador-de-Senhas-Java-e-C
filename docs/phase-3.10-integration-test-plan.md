# FASE 3.10 — Plano de Testes de Integração (JavaFX + Backend C V2)

## 1. Estratégia Geral

O objetivo deste plano é validar toda a integração entre a interface JavaFX (`desktop/`), a fronteira IPC (`--ipc-v2` / `--session`) e o backend C V2 (`crypto_v2`, `hardware_v2`, `recovery_v2`, `migration_v2`) **sem utilizar cofres reais (`~/.gerenciador_senhas/`) nem hardware físico Pico W**.

Todos os testes de backend e integração Java devem operar exclusivamente em diretórios temporários isolados (`HOME` / `VAULT_DIR` temporário) e utilizar hardware simulado via pseudo-terminal (PTY) ou dublês IPC.

---

## 2. Ferramental e Organização de Testes

- **Módulo `desktop/`:** Adicionar JUnit 5 (`junit-jupiter`) e, para testes de modelo/serviço sem depender de display X11/Wayland em CI *headless*, isolar a lógica de ViewModel e `NativeIpcClient` das classes `Stage`/`Scene` do JavaFX (ou usar `TestFX` / inicialização *headless* apenas quando `DISPLAY`/`WAYLAND_DISPLAY` estiver disponível).
- **Módulo `core/`:** Manter e expandir os alvos `Makefile` com sanitizers (`-fsanitize=address,undefined`) para cobrir os novos comandos `--ipc-v2` V2 e o modo `--session`.

---

## 3. Matriz de Casos de Teste

### 3.1 ViewModels e Estado Reativo (Java Unit Tests)
1. **Detecção de estado inicial (`VaultSessionModel`):**
   - `VAULT_STATUS` = `V1` + `PROBE_HW` = `V1` → habilita login V1 e opção de migração (após desbloqueio ou aviso).
   - `VAULT_STATUS` = `V2` + `PROBE_HW` = `NONE` → desabilita desbloqueio normal (Slot 0), mas **mantém habilitado** o acesso à Recuperação Emergencial (Slot 1).
   - `VAULT_STATUS` = `V2` + `PROBE_HW` = `V1` → exibe incompatibilidade de firmware (V1 detectado para cofre V2) sem permitir tentativa enganosa de Slot 0.
2. **Limpeza de `SecretBuffer`:**
   - Verificar que após `close()` ou envio de comando IPC, o array interno `char[]`/`byte[]` é integralmente preenchido com `\0`.
3. **Bloqueio de fechamento durante transação (`transactionalInProgress`):**
   - Simular evento de fechamento de janela enquanto `MIGRATE_COMMIT` ou `REPROVISION_COMMIT` está ativo e confirmar que o fechamento é consumido/adiado até o término da operação.

### 3.2 Serviços de Integração IPC (`NativeIpcClient` & `NativeSessionClient`)
1. **Codificação Base64 e parsing de respostas:**
   - Testar caracteres especiais, acentuação UTF-8, delimitadores `|` e senhas longas em `ADD_V2`, `EDIT_V2` e `LIST_V2`.
2. **Tratamento de falhas de comunicação:**
   - Binário ausente ou sem permissão de execução → erro tratado sem `NullPointerException`.
   - Processo filho encerrado prematuramente (`EOF` inesperado antes de `OK`/`ERR`) → exceção/resultado tipado de erro IPC.
   - Timeout em operação cancelável (`AUTH_V2` travado) → cancelamento encerra o processo filho e restaura estado da UI.
   - Timeout em operação crítica (`MIGRATE_COMMIT`) → não dispara `destroyForcibly()` prematuro dentro da janela segura.
3. **Encerramento limpo de sessão (`--session`):**
   - Fechar o stream `stdin` do processo filho `--session` sem enviar `RECOVERY_END` e verificar que o backend C encerra com limpeza de memória e libera locks (`flock`).

### 3.3 Fluxo de Autenticação V1 e V2 (Integração End-to-End com PTY Mockado)
1. **Regressão V1 integral:**
   - Criar cofre V1 sintético em diretório temporário + simulador PTY respondendo ao protocolo V1.
   - Executar `AUTH`, `LIST`, `ADD`, `EDIT`, `DELETE`, `AUDIT`, `EXPORT_CSV`, `BACKUP` e `CHANGE_MASTER` pelo cliente Java; confirmar compatibilidade 100% com o comportamento anterior.
2. **Desbloqueio V2 (Slot 0):**
   - Criar cofre V2 sintético + simulador PTY respondendo ao protocolo V2 (`hardware_v2`).
   - Validar `AUTH_V2` com senha correta + hardware V2 válido → sucesso e `LIST_V2` retorna registros esperados.
   - Validar `AUTH_V2` com senha errada → `ERR|AUTH_FAILED`.
   - Validar `AUTH_V2` com hardware V2 adulterado/errado → `ERR|AUTH_FAILED` (mesma resposta opaca ao usuário).

### 3.4 Fluxo de Recuperação Emergencial e Reprovisionamento
1. **Recuperação sem hardware (`Slot 1`):**
   - Com `PICO_SERIAL_PORT` apontando para caminho inexistente, iniciar sessão de recuperação com as 24 palavras BIP-39 corretas → `RECOVERY_LIST` retorna todas as credenciais em modo somente leitura.
   - Tentar com palavra inválida (`VALIDATE_MNEMONIC`) → falha imediata antes da derivação.
   - Tentar com mnemônico válido sintaticamente, porém errado → `ERR|AUTH_FAILED`.
2. **Reprovisionamento de novo hardware:**
   - Na sessão ativa de recuperação, conectar PTY simulando novo Pico W V2, informar senha mestra e acionar `REPROVISION_COMMIT`.
   - Encerrar sessão de recuperação e validar que o **novo** Pico W V2 + senha mestra desbloqueiam o cofre via Slot 0 (`AUTH_V2`), enquanto o hardware V2 anterior não desbloqueia mais.
3. **Aborto de reprovisionamento:**
   - Iniciar preparação e acionar `REPROVISION_ABORT` (ou fechar pipe) → cofre permanece íntegro e inalterado.

### 3.5 Fluxo de Migração Transacional (V1 → V2)
1. **Migração completa com confirmação *zero-disk*:**
   - Partir de cofre V1 sintético populado com múltiplos registros (incluindo registros inativos e caracteres UTF-8) + PTY V2.
   - Executar `MIGRATE_PREPARE`, validar recebimento das 24 palavras pela UI sem gravação de arquivo de backup de mnemônico em disco, executar desafio de confirmação e disparar `MIGRATE_COMMIT`.
   - Verificar que `VAULT_STATUS` passa a `V2`, o cofre abre com `AUTH_V2` e **todos** os registros ativos do V1 estão intactos.
   - Verificar que as 24 palavras exibidas na etapa de preparação desbloqueiam o cofre via Recuperação Emergencial (Slot 1).
2. **Recuperação automática após falha simulada:**
   - Simular estado pendente (`COMMITTED` / `vault.dat.new` presente no diretório temporário) antes de abrir a UI e validar que `VAULT_STATUS` dispara `migration_recover_if_needed()` deixando o cofre consistente.

### 3.6 Cancelamento e Concorrência na UI
1. **Cancelamento durante autenticação lenta:**
   - Simular atraso no PTY durante `AUTH_V2` e acionar **Cancelar**; verificar que a UI retorna imediatamente ao estado interativo sem travar a JavaFX Application Thread e sem aplicar resultado tardio.
2. **Serialização de chamadas concorrentes:**
   - Disparar leitura de status/hardware e operação de escrita próximas e verificar ausência de disputa de porta serial ou corrupção de `flock`.

---

## 4. Critérios de Aceitação e Execução no Fedora Linux

Para aprovar a integração na FASE 3.10:
1. **Backend C:** `make test_v2_sanitize`, `make test_hw_v2_sanitize`, testes de regressão V1 e nova suíte de testes `--ipc-v2` V2 passando com ASan/UBSan zerados.
2. **Frontend / Integração Java:** `mvn test` passando integralmente em ambiente Linux/Fedora (JDK 21).
3. **Empacotamento Fedora:** `mvn clean package` gerando `desktop/target/gerenciador-gui-1.0-SNAPSHOT.jar` sem erros e verificação manual controlada do fluxo de inicialização com diretório `HOME` temporário isolado e PTY simulado (sem tocar em `~/.gerenciador_senhas/`).
4. **Higiene de Segurança:** Confirmar via inspeção de código e testes que nenhum segredo é gravado em disco em texto claro, passado por argumentos de linha de comando ou mantido em `String`s globais após bloqueio/logout.
