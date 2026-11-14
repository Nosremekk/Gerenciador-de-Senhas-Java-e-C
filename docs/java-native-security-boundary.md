# Fronteira de Segurança Java ↔ Nativo (C V2)

## 1. Contexto e Requisitos de Segurança

A integração entre a interface gráfica JavaFX (JVM) e o backend criptográfico em C (`libsodium`, Argon2id, XChaCha20-Poly1305, HKDF-SHA256, `RecoverySession` e protocolo serial USB V2) exige definir uma fronteira clara que minimize:
1. Permanência de segredos em memória gerenciada (heap da JVM / *String pool* / GC).
2. Risco de corrupção ou queda total da UI por falhas nativas (`SIGSEGV`, vazamentos, *double free*).
3. Superfície de exposição entre processos ou bibliotecas carregadas no mesmo espaço de endereçamento.
4. Complexidade de build e portabilidade (Fedora Linux hoje; eventual suporte futuro a Windows).

---

## 2. Análise Comparativa das Opções de Integração

| Critério | JNI (*Java Native Interface*) | JNA (*Java Native Access*) | Subprocesso IPC Restrito (`--ipc-v2` via `stdin`/`stdout`) |
| :--- | :--- | :--- | :--- |
| **Isolamento de falhas nativas** | **Baixo.** Um `SIGSEGV`, *abort* ou corrupção de heap em C derruba imediatamente toda a JVM e a GUI JavaFX. | **Baixo.** Mesmo processo da JVM; falhas de ponteiro ou ABI em structs C derrubam a aplicação inteira. | **Alto.** O processo C roda em espaço de endereçamento isolado; uma falha no backend encerra apenas o processo filho sem derrubar a UI. |
| **Exposição de segredos em memória** | Permite passar `byte[]`/`ByteBuffer` direto sem criar `String`, mas a JVM continua compartilhando o mesmo espaço de endereçamento que o código nativo e bibliotecas gráficas (GTK/Prism/OpenGL). | Exige marshaling de structs/ponteiros via `Memory`/`Pointer`; buffers intermediários na heap Java podem persistir até coleta de lixo se não gerenciados manualmente. | O processo C mantém DEK, `RecoverySession` e chaves derivadas **exclusivamente em memória nativa isolada** (zerada com `sodium_memzero` ao sair). A JVM nunca toca na DEK, em `K_hw` ou nas KEKs. |
| **Limpeza de segredos (`zeroing`)** | `ByteBuffer.allocateDirect` pode ser zerado manualmente, mas `String` vinda de `TextInputControl.getText()` ainda requer cuidado idêntico. | Igual ao JNI, com custo adicional de cópias de marshaling do JNA. | Em Java, `char[]`/`byte[]` são enviados ao `stdin` do processo filho e zerados imediatamente com `Arrays.fill()`. No C, `sodium_memzero()` limpa todos os buffers antes do `exit`. |
| **Superfície de ataque / acoplamento** | Requer cabeçalhos `jni.h`, wrappers C específicos para JVM e gerenciamento manual de referências globais/locais. | Requer espelhar manualmente todas as structs C (`VaultV2Container`, `RecoverySession`, `MigrationConfig`) em classes Java `Structure`, altamente sensível a padding/alinhamento. | Contrato explícito baseado em linhas Base64 via pipe anônimo (`stdin`/`stdout`), sem exposição de ponteiros, structs ou símbolos internos. |
| **Tratamento de erros e timeouts** | Exceções JNI precisam ser mapeadas manualmente; cancelamento de `ioctl`/serial bloqueado dentro de chamada JNI é difícil de interromper. | Mesmo problema de bloqueio em chamadas síncronas nativas; difícil abortar I/O serial travado sem matar threads de forma insegura. | Erros estruturados (`ERR|CODIGO|MENSAGEM`), código de saída do processo e timeouts controlados via `Process.waitFor()`. |
| **Compatibilidade Linux (Fedora) e portabilidade Windows** | Exige compilar `.so` (Linux) e `.dll` (Windows) com toolchains JNI e distribuir bibliotecas nativas compatíveis com a arquitetura da JVM. | Exige `.so`/`.dll` e dependência externa JNA (`net.java.dev.jna`), além de riscos de ABI entre compiladores. | **Alta.** Já funciona nativamente no Fedora com `ProcessBuilder` e `desktop/build_and_install.sh`. Para Windows futuro, basta compilar `gerenciador_senhas.exe` e adaptar a detecção de porta serial (`COMx`), mantendo o mesmo protocolo IPC. |
| **Aderência ao código existente** | Exigiria reescrever a arquitetura atual de `BackendService` e criar camada JNI do zero. | Exigiria introduzir dependência JNA em `desktop/pom.xml` e wrappers de todas as structs V2. | **Total.** `BackendService.java` e `core/main.c` (`executar_ipc_v2`) já adotam este modelo em produção para V1. |

---

## 3. Análise Detalhada da Exposição de Memória na JVM

Mesmo escolhendo Subprocesso IPC, existe uma fragilidade importante no código Java atual que precisa ser tratada na fronteira:

### 3.1 Problema Atual (`String` imutável)
Em `MainApp.java`, `DashboardView.java` e `BackendService.java`:
- `senhaMestra` é armazenada como campo `private String senhaMestra` em `DashboardView` e passada por construtor entre telas.
- `BackendService.b64(String valor)` converte `String` com `valor.getBytes(StandardCharsets.UTF_8)` e cria novas `String`s Base64.
- Em Java, `java.lang.String` é imutável, não pode ser sobrescrita após o uso e permanece na heap até ser coletada pelo Garbage Collector (podendo inclusive sobreviver a compactações de heap ou ir para swap).

### 3.2 Mitigação Recomendada na Fronteira Java
1. **Nunca armazenar `senhaMestra` em `DashboardView` para V2 (e reduzir retenção em V1):**
   - Idealmente, em sessões V2, manter a sessão autenticada no processo filho `--ipc-v2 --session` ou usar `SecretBuffer` encapsulando `char[]`/`byte[]` com `AutoCloseable` que executa `Arrays.fill(buf, '\0')` no `close()`.
   - Observação realista sobre JavaFX: `PasswordField.getText()` retorna `String` internamente na API padrão do JavaFX (`TextInputControl`), portanto a `String` original da digitação já existe temporariamente na JVM. Ainda assim, evitar copiar/reter essa `String` em campos de instância, concatená-la ou passá-la para logs reduz drasticamente a janela de exposição.
   - Para envio via IPC, ler os caracteres do campo (`getCharacters()` via `CharSequence`), copiar diretamente para `char[]`/`byte[]`, codificar em Base64 para `byte[]`, escrever no `OutputStream` (`stdin` do processo C) e zerar imediatamente os arrays (`Arrays.fill`).
2. **Isolamento absoluto da DEK e da Recovery Key:**
   - A DEK e os segredos derivados (`K_hw`, `KEK0`, `KEK1`) **nunca atravessam a fronteira IPC para a JVM**.
   - As 24 palavras da Recovery Key trafegam pelo pipe apenas no momento da digitação (Slot 1) ou da exibição *zero-disk* na migração, sendo zeradas nos buffers Java assim que o assistente é fechado ou confirmado.

---

## 4. Endurecimento Necessário do Modelo de Subprocesso IPC (`--ipc-v2`)

Para que o modelo de subprocesso atenda aos requisitos de segurança da V2 sem regressões:

1. **Pipes anônimos exclusivamente (`stdin`/`stdout`), nunca CLI args nem arquivos temporários:**
   - Segredos nunca devem ser passados via argumentos de linha de comando (visíveis em `/proc/<pid>/cmdline` e `ps`) nem variáveis de ambiente.
   - O padrão atual de `BackendService` (enviar via `stdin` e ler via `stdout`) deve ser mantido e estendido a todos os novos comandos V2.
2. **Tratamento explícito de `stderr`:**
   - Hoje `BackendService` usa `ProcessBuilder.Redirect.DISCARD`. Para diagnóstico seguro sem vazar segredos, o backend C deve garantir que **nenhum segredo seja impresso em `stderr`**, permitindo capturar diagnósticos estruturados ou códigos de erro apenas quando necessário em testes/logs sanitizados.
3. **Separação entre comandos *one-shot* e `--ipc-v2 --session`:**
   - Operações com estado em RAM (`RecoverySession`, reprovisionamento, migração com confirmação BIP-39) rodam em um subprocesso dedicado por sessão de assistente.
   - Se o processo Java encerrar abruptamente, o fechamento do pipe gera `EOF` no `stdin` do processo C, que deve obrigatoriamente abortar qualquer reprovisionamento pendente, chamar `recovery_v2_end_session()`, zerar memória com `sodium_memzero()` e sair.
4. **Proteção contra `destroyForcibly()` durante commit transacional:**
   - `BackendService` não pode enviar `SIGKILL` (`destroyForcibly()`) enquanto `MIGRATE_COMMIT`, `REPROVISION_COMMIT` ou `CHANGE_MASTER_V2` estiver em execução. O backend usa escrita atômica + `flock`, mas interromper o pai prematuramente impediria a UI de receber a confirmação ou recuperação correta do estado.
5. **Localização segura do binário nativo:**
   - Manter a resolução explícita de caminhos confiáveis em `BackendService.obterCaminhoBinario()` (sem depender de `$PATH` genérico quando instalado no sistema), evitando sequestro de binário por diretório atual não confiável em produção.

---

## 5. Recomendação Técnica Final

**Adotar o Subprocesso IPC Restrito (`gerenciador_senhas --ipc-v2` + modo `--session` via `stdin`/`stdout`)** e **descartar JNI e JNA**.

**Justificativa objetiva:**
- Preserva o isolamento completo de memória nativa (`libsodium`, `sodium_memzero`, DEK, KEKs) fora da heap gerenciada da JVM.
- Impede que um erro ou falha em C derrube a interface JavaFX.
- Reutiliza diretamente a infraestrutura já implementada e testada em `BackendService.java` e `core/main.c`.
- Evita o custo de manutenção de bindings ABI/structs (`VaultV2Container`, `RecoverySession`, `MigrationConfig`) e facilita futura portabilidade para Windows sem reescrever a camada de fronteira.
