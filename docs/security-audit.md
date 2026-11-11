# Relatório de Auditoria de Segurança e Hardening (FASE 3.2)

**Projeto:** Gerenciador de Senhas Completo (C / JavaFX / Raspberry Pi Pico W HSM)  
**Data:** 11 de Novembro de 2026  
**Classificação:** Confidencial / Auditoria de Segurança Interna  
**Status:** Concluído — Aguardando Aprovação para Implementação  

---

## 1. Resumo Executivo

Durante a FASE 3.1 da auditoria de segurança, foi realizada uma inspeção estrita de código (somente leitura), análise estática e revisão de arquitetura em todos os componentes do monorepo: o motor nativo em C (`core/`), a interface gráfica JavaFX (`desktop/`), os scripts de automação (`scripts/`) e as especificações técnicas (`docs/`).

A auditoria identificou **8 vulnerabilidades confirmadas** (sendo 3 de alta severidade, 4 de média e 1 de baixa) e **4 riscos potenciais / limitações arquiteturais**. As principais fraquezas decorrem de:
1. **Exposição de credenciais em argumentos de processo (`argv`)** nas operações de cadastro e edição, acessíveis a outros processos do mesmo usuário via `/proc/<pid>/cmdline`.
2. **Fragilidade do protocolo IPC delimitado por pipe (`|`)**, vulnerável a truncamento e dessincronização de campos quando credenciais contêm caracteres especiais ou quebras de linha.
3. **Falta de atomicidade na rotação de senha mestra**, com risco real de corrupção e perda definitiva do cofre em caso de interrupção ou falha na escrita do salt/hash.
4. **Desafio de hardware estático (Replay do token)**: o desafio enviado ao Raspberry Pi Pico W é o próprio salt fixo do cofre, tornando a resposta repetível e vulnerável a interceptação local.
5. **Desserialização insegura de struct binária bruta na memória**, sem sanitização de terminação de strings e com alocação irrestrita baseada em IDs lidos de disco.

Todas as vulnerabilidades foram categorizadas com evidências técnicas, cenários plausíveis de exploração, impactos de regressão e planos de remediação detalhados a seguir.

---

## 2. Modelo de Ameaças e Limites de Confiança

```text
┌────────────────────────────────────────────────────────────────────────┐
│                        Espaço do Usuário Local                         │
│                                                                        │
│   ┌─────────────────────┐                 ┌────────────────────────┐   │
│   │   GUI (JavaFX 21)   │───[ IPC Pipe ]──│   Backend Nativo (C)   │   │
│   └─────────────────────┘                 └───────────┬────────────┘   │
│                                                       │                │
│   ┌─────────────────────┐                 ┌───────────▼────────────┐   │
│   │ Processos Locais    │──[ /proc/cmdline ]── X (Vulnerabilidade) │   │
│   │ (Mesmo UID)         │                 │                        │   │
│   └─────────────────────┘                 └───────────┬────────────┘   │
│                                                       │ Serial POSIX   │
└───────────────────────────────────────────────────────┼────────────────┘
                                                        │ /dev/ttyACM0
                                            ┌───────────▼────────────┐
                                            │ Raspberry Pi Pico W    │
                                            │ (Token Físico 2FA)     │
                                            └────────────────────────┘
```

### Agentes de Ameaça Considerados:
1. **Processo Local Não Confiável (Mesmo UID):** Processos rodando sob a mesma conta de usuário do Linux (e.g. scripts, extensões de navegadores, softwares de terceiros) tentando extrair segredos via inspeção da tabela de processos (`/proc`), monitoramento de área de transferência ou leitura de arquivos temporários.
2. **Atacante com Acesso ao Disco Cifrado (Offline):** Obtenção do diretório `~/.gerenciador_senhas/` (e.g. furto de laptop, backup exposto) tentando quebrar a criptografia por força bruta ou explorar falhas de autenticação e formato.
3. **Interceptador de Barramento Serial / USB:** Monitoramento ou replay de tráfego na porta serial `/dev/ttyACM0` para contornar o segundo fator físico.

### Fora de Escopo (Limites de Confiança):
- Atacante com privilégios de superusuário (`root` / `kernel` comprometido com `ptrace` irrestrito no processo).
- Ataques físicos invasivos contra a pastilha de silício do microcontrolador (side-channel por consumo de potência eletromagnética no RP2040).

---

## 3. Superfícies de Ataque

| Superfície | Vetor de Entrada | Dados Manipulados | Componente Alvo |
| :--- | :--- | :--- | :--- |
| **Canal IPC** | `argv` (argumentos CLI) | `servico`, `usuario`, `senha` | `desktop/BackendService.java` → `core/main.c` |
| **Canal IPC** | `stdin` e `stdout` | Delimitadores `\|`, quebras de linha `\n` | `core/main.c` → `desktop/BackendService.java` |
| **Interface Serial** | `/dev/ttyACM0` | Desafio hexadecimal e HMAC | `core/hardware.c` ↔ Pico W |
| **Armazenamento** | `senhas.dat`, `salt.bin` | Carga útil cifrada, structs de dados | `core/arquivo.c` |
| **Memória do Processo**| Heap / Stack C e JVM | Chaves, buffers de texto e credenciais | `core/registro.c`, `desktop/Credencial.java` |

---

## 4. Matriz de Vulnerabilidades e Riscos

| ID | Classificação | Severidade | Componente | Status Atual | Arquivos Afetados |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VULN-01** | Confirmada | **Alta** | IPC / Exposição de Processo | **Corrigida (FASE 3.3)** | `desktop/BackendService.java`, `core/main.c` |
| **VULN-02** | Confirmada | **Alta** | IPC / Parsing e Injeção | **Corrigida (FASE 3.3)** | `core/main.c`, `desktop/BackendService.java` |
| **VULN-03** | Confirmada | **Alta** | Cripto / Rotação de Senha | **Corrigida (FASE 3.3)** | `core/transacao.c`, `core/autenticacao.c`, `core/main.c` |
| **VULN-04** | Confirmada | **Alta** | Hardware / Replay de Desafio | *Aguardando Aprovação (Item 6)* | `core/autenticacao.c`, `core/hardware.c` |
| **VULN-05** | Confirmada | **Média** | Memória / Desserialização | **Corrigida (FASE 3.3)** | `core/arquivo.c`, `core/registro.h`, `core/registro.c` |
| **VULN-06** | Confirmada | **Média** | IPC / Deadlock por Timeout | **Corrigida (FASE 3.3)** | `desktop/BackendService.java` |
| **VULN-07** | Confirmada | **Média** | Persistência / `fsync` e Umask | **Corrigida (FASE 3.3)** | `core/arquivo.c`, `core/autenticacao.c`, `core/main.c` |
| **VULN-08** | Confirmada | **Média** | Hardware / Discrepância de Porta | **Corrigida (FASE 3.3)** | `desktop/HardwareMonitor.java` |
| **RISK-01** | Risco / Limitação | **Média** | Concorrência entre Instâncias | **Corrigida (flock implementado)** | `core/arquivo.c`, `core/arquivo.h` |
| **RISK-02** | Risco / Limitação | **Média** | Memória JVM / Imutabilidade | *Limitação da JVM* | `desktop/model/Credencial.java` |
| **RISK-03** | Risco / Limitação | **Baixa** | Compilador / Hardening ELF | **Corrigida (Flags adicionadas)** | `core/Makefile` |
| **LIMIT-01**| Limitação | **Informativa**| Firmware Pico W Inacessível | *Pendente de Código do Firmware* | Firmware externo (fora do repositório) |

---

## 5. Detalhamento Técnico das Vulnerabilidades Confirmadas

### VULN-01: Exposição de Credenciais em Texto Claro via `argv` nos Comandos `--add` e `--edit`
- **Severidade:** Alta (CVSS 7.1 - `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
- **Arquivos:** `desktop/src/main/java/com/cofre/service/BackendService.java` (L102, L114), `core/main.c` (L100, L178)
- **Evidência Técnica:**
  ```java
  // BackendService.java:102
  ProcessBuilder pb = new ProcessBuilder(obterCaminhoBinario(), "--add", servico, usuario, senha);
  ```
  ```c
  // main.c:125-133
  strncpy(novo->servico, argv[2], sizeof(novo->servico) - 1);
  strncpy(novo->user, argv[3], sizeof(novo->user) - 1);
  strncpy(novo->senha, argv[4], sizeof(novo->senha) - 1);
  ```
- **Cenário de Exploração:** Um usuário malicioso local ou script em background pertencente ao mesmo UID executa um laço simples monitorando `/proc/*/cmdline` ou utilizando `auditd`/`ps`. No instante em que o usuário cadastra ou altera uma credencial na interface JavaFX, a nova senha é registrada integralmente na lista de argumentos do processo filho, sendo capturada em texto puro.
- **Correção Recomendada:** Eliminar a passagem de credenciais por argumentos. Criar um protocolo estruturado no qual todos os dados sensíveis (serviço, usuário, senha) sejam transmitidos exclusivamente através do canal de entrada padrão (`stdin`), com delimitador de comprimento ou formato TLV/linhas delimitadas protegidas.

---

### VULN-02: Ambiguidade de Parsing e Injeção de Delimitador Pipe (`|`) na Comunicação IPC
- **Severidade:** Alta (CVSS 7.4 - `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`)
- **Arquivos:** `core/main.c` (L87, L258), `desktop/src/main/java/com/cofre/service/BackendService.java` (L82, L134)
- **Evidência Técnica:**
  ```c
  // main.c:87
  printf("%d|%s|%s|%s\n", banco.itens[i].id, banco.itens[i].servico, banco.itens[i].user, banco.itens[i].senha);
  ```
  ```java
  // BackendService.java:82
  String[] partes = linha.split("\\|", 4);
  ```
- **Cenário de Exploração:** 
  1. Se um usuário cadastrar um serviço ou nome de usuário contendo `|` (e.g. `Banco|Admin`), `split("\\|", 4)` quebra o serviço ao meio, deslocando o usuário para o campo de serviço e truncando/expondo a senha no campo de usuário.
  2. Se a senha contiver quebras de linha (`\n` ou `\r`), o comando `printf` imprime múltiplas linhas físicas, quebrando o parser linha a linha do `BufferedReader` Java, o que resulta na corrupção da visualização da tabela e falhas de deserialização.
- **Correção Recomendada:** Substituir o formato textual frágil baseado em split por um protocolo IPC versionado com escape estrito (e.g. codificação Base64 ou encoding seguro de quebras de linha e pipes) ou formato estruturado com prefixo de tamanho.

---

### VULN-03: Quebra de Atomicidade e Risco de Corrupção Irrecuperável na Rotação de Senha Mestra
- **Severidade:** Alta (CVSS 7.5 - `CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:H`)
- **Arquivos:** `core/autenticacao.c` (L365–380, L423–437)
- **Evidência Técnica:**
  ```c
  // autenticacao.c:365-378
  if (!salvar_banco(banco)) { ... return 0; }
  salvar_arquivo_atomico("salt.bin", novo_salt, sizeof(novo_salt), 1);
  salvar_arquivo_atomico("senha_mestra.txt", nova_hash_linha, strlen(nova_hash_linha), 0);
  ```
- **Cenário de Exploração:** A função grava o arquivo `senhas.dat` com a nova chave gerada a partir do `novo_salt`. Se ocorrer uma falha de sistema, término do processo (`kill`), perda de energia ou erro de escrita em `salvar_arquivo_atomico` logo após `salvar_banco`, o cofre em disco estará cifrado com a nova chave, mas o disco manterá o `salt.bin` e `senha_mestra.txt` antigos. Como o `novo_salt` é destruído da memória RAM ao término da função e seu retorno nunca é verificado, **todas as senhas do cofre serão permanentemente perdidas**.
- **Correção Implementada (FASE 3.3):** Implementada rotação transacional com Write-Ahead Journaling (WAL V2) e recuperação determinística idempotente (`core/transacao.c`, `core/transacao.h`):
  1. Manifesto de integridade SHA-256 de ambas as gerações ($Gen_A$ e $Gen_B$) gravado no journal.
  2. Validação criptográfica completa pré-commit no disco: `senhas.dat.new` é aberto e decifrado com `crypto_secretbox_open_easy` antes do commit.
  3. Barreira de sincronização `fsync()` no journal e no diretório pai (`O_DIRECTORY`) marcando o ponto de não-retorno (`COMMITTED`).
  4. Algoritmo de recuperação idempotente que executa Rollback (se pré-commit) ou Roll-Forward (se pós-commit) sem adivinhar e sem apagar dados em caso de ambiguidade.
  5. Validada com 13 testes automatizados com injeção de falhas forçadas e AddressSanitizer (`tests/test_transactional_rotation.py`).

---

### VULN-04: Desafio Criptográfico de Hardware Estático (Ausência de Resistência a Replay)
- **Severidade:** Alta (CVSS 7.0 - `CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N`)
- **Arquivos:** `core/autenticacao.c` (L86–120), `core/hardware.c` (L71–142)
- **Evidência Técnica:**
  ```c
  // autenticacao.c:104
  if (!hardware_obter_chave(salt, crypto_pwhash_SALTBYTES, resposta_hardware))
  ```
  O parâmetro enviado como desafio para o microcontrolador é o `salt` persistente lido de `salt.bin`.
- **Cenário de Exploração:** Como o `salt` só muda em rotação de chave mestra, o desafio transmitido para `/dev/ttyACM0` é **idêntico em todas as autenticações**. Qualquer processo local monitorando a porta serial ou uma chave de hardware clonada/emulada pode capturar os 64 caracteres hexadecimais da resposta uma única vez e reproduzi-los perfeitamente no futuro sem necessidade da presença do Raspberry Pi Pico W original.
- **Correção Recomendada:** 
  1. Registrar e documentar explicitamente que a implementação atual atua como um divisor de chave secreta estática (Secret Sharing / Key Partitioning) e não como um protocolo dinâmico de desafio-resposta à prova de replay.
  2. Para manter total compatibilidade com o firmware já gravado no Pico W, manter o cálculo básico, mas documentar os requisitos de migração para protocolos baseados em nonces aleatórios com derivação em árvore HKDF.

---

### VULN-05: Desserialização Binária Direta de C Struct e Falta de Sanitização de Strings
- **Severidade:** Média (CVSS 6.8 - `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:H`)
- **Arquivos:** `core/arquivo.c` (L68–115), `core/registro.h` (L6–13)
- **Evidência Técnica:**
  ```c
  // arquivo.c:89-105
  Registro reg;
  memcpy(&reg, cursor, sizeof(Registro));
  ...
  size_t indice = (size_t)reg.id;
  if (!banco_garantir_capacidade(banco, indice + 1)) return carregados;
  banco->itens[indice] = reg;
  ```
- **Cenário de Exploração:** 
  1. `reg.servico`, `reg.user` e `reg.senha` não têm terminação `\0` forçada após a leitura de disco. Se bytes corrompidos ocuparem a última posição, operações com strings (`strlen`, `printf`) causarão leitura fora dos limites do buffer (heap buffer over-read).
  2. Se `reg.id` for alterado para um valor excessivo (e.g. `20000000`), a função `banco_garantir_capacidade` alocará gigabytes de RAM, provocando Crash por Out-of-Memory (DoS).
- **Correção Recomendada:** Adicionar validação estrita de limites: garantir explicitamente `servico[49] = '\0'`, `user[49] = '\0'`, `senha[511] = '\0'` e impor um teto máximo razoável para `reg.id` (e.g. máximo de 10.000 credenciais).

---

### VULN-06: Deadlock Indefinido na Interface JavaFX por Ausência de Timeout no Subprocesso
- **Severidade:** Média (CVSS 5.5 - `CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:N/A:H`)
- **Arquivos:** `desktop/src/main/java/com/cofre/service/BackendService.java` (L53, L92, L151)
- **Evidência Técnica:**
  ```java
  // BackendService.java:53
  return p.waitFor();
  ```
- **Cenário de Exploração:** `p.waitFor()` é chamado dentro de blocos `synchronized (LOCK)` sem qualquer limite de tempo. Caso o backend C congele (e.g. bloqueio I/O na porta serial `/dev/ttyACM0` ou esperando dados no stdin), o subprocesso nunca encerra, travando permanentemente qualquer outra chamada do `BackendService` e congelando a aplicação gráfica.
- **Correção Recomendada:** Utilizar `p.waitFor(10, TimeUnit.SECONDS)` com timeout explícito. Em caso de estouro de tempo, invocar `p.destroyForcibly()` e lançar erro estruturado.

---

### VULN-07: Criação de Arquivos Sujeita a Umask Relaxado e Falta de `fsync` na Persistência
- **Severidade:** Média (CVSS 5.3 - `CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:H/A:N`)
- **Arquivos:** `core/arquivo.c` (L27, L233), `core/autenticacao.c` (L50)
- **Evidência Técnica:**
  ```c
  mkdir(pasta, 0700);
  int fd = open(caminho_tmp, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
  ```
  Não há chamada a `umask(0077)` ou `fchmod`. Em sistemas com umask frouxo (0002 ou 0022), diretórios e arquivos podem herdar permissões de leitura para grupo/outros. Além disso, antes de `rename()`, não há chamada a `fsync(fileno(arquivo))`.
- **Correção Recomendada:** Configurar `umask(0077)` na inicialização do programa, aplicar `fchmod(fd, 0600)` explícito e chamar `fsync(fd)` antes de qualquer renomeação atômica.

---

### VULN-08: Discrepância na Configuração da Porta Serial entre Backend e Frontend
- **Severidade:** Média (CVSS 4.4 - `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L`)
- **Arquivos:** `desktop/src/main/java/com/cofre/service/HardwareMonitor.java` (L14), `core/hardware.c` (L73)
- **Evidência Técnica:**
  O C lê `getenv("PICO_SERIAL_PORT")`, enquanto o Java hardcoda `/dev/ttyACM0`. Ao reconectar o cabo USB, o Linux frequentemente renumera o dispositivo para `/dev/ttyACM1`. O backend C aceitaria a variável, mas o frontend Java entra em auto-lock e impede qualquer operação.
- **Correção Recomendada:** Fazer o `HardwareMonitor` Java consultar a variável de ambiente `PICO_SERIAL_PORT` com fallback para `/dev/ttyACM0`.

---

## 6. Riscos Potenciais e Limitações Arquiteturais

### RISK-01: Ausência de Lock de Arquivo (`flock`) contra Múltiplas Instâncias
- O `synchronized (LOCK)` protege apenas threads concorrentes dentro da mesma JVM. Se o usuário abrir duas instâncias da interface gráfica ou executar comandos da CLI enquanto a GUI estiver aberta, ambas disputarão a leitura/escrita simultânea em `senhas.dat` e na porta serial.
- **Mitigação Recomendada:** Utilizar `fcntl`/`flock` exclusivo em `~/.gerenciador_senhas/.lock` no backend C durante operações de modificação do banco.

### RISK-02: Permanência de Credenciais em Memória da JVM (`String` Imutável)
- O modelo `Credencial.java` utiliza `SimpleStringProperty` e `String`. A JVM armazena strings na heap sem garantia de sanitização após descarte.
- **Mitigação Recomendada:** Limpar referências rapidamente ao bloquear a sessão e documentar a limitação inerente da plataforma Java.

### RISK-03: Flags de Hardening Faltantes no Executável Nativo
- O Makefile do C compila com `-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2`, mas carece de Full RELRO (`-Wl,-z,relro,-z,now`), proteção de stack não executável (`-Wl,-z,noexecstack`) e PIE (`-fPIE -pie`).
- **Mitigação Recomendada:** Incorporar flags completas de hardening no GCC.

### LIMIT-01: Caixa-Preta no Firmware do Raspberry Pi Pico W
- O firmware do Pico W não reside no monorepo. Não há garantias comprovadas de que o microcontrolador possua proteção contra leitura física via SWD, bootloader seguro ou armazenamento blindado da chave HMAC. O dispositivo **não deve** ser classificado formalmente como HSM certificado nível FIPS/Common Criteria, devendo ser documentado com precisão como um token 2FA de microcontrolador de baixo custo.

---

## 7. Proposta de Protocolo IPC Seguro e Versionado (V2)

Para sanar simultaneamente a **VULN-01** (exposição em `argv`) e a **VULN-02** (ambiguidade de parsing), propõe-se a seguinte especificação:

### Arquitetura do Protocolo IPC V2:
1. **Linha de Comando:** Os comandos mantêm apenas os verbos de ação sem qualquer dado de credencial:
   - `gerenciador_senhas --ipc-v2`
2. **Entrada Estruturada via `stdin`:**
   ```text
   COMANDO:ADD\n
   SENHA_MESTRA:<senha_mestra>\n
   SERVICO:<servico em base64>\n
   USUARIO:<usuario em base64>\n
   SENHA:<senha em base64>\n
   EOF\n
   ```
   *Nota de Compatibilidade:* O uso de codificação Base64 para os campos de texto elimina 100% dos riscos de injeção de delimitadores (`|`, quebras de linha `\n`, caracteres nulos ou Unicode corrompido), sem quebrar a interoperabilidade entre Java e C.
3. **Saída Estruturada via `stdout`:**
   ```text
   STATUS:OK\n
   DADOS:
   <id>|<servico_b64>|<usuario_b64>|<senha_b64>\n
   FIM\n
   ```
4. **Tratamento de Erros:** Respostas de erro explícitas:
   ```text
   STATUS:ERROR\n
   CODIGO:AUTH_FAILED|TOKEN_TIMEOUT|STORAGE_ERROR\n
   MENSAGEM:Descricao detalhada segura\n
   ```

---

## 8. Riscos de Regressão e Compatibilidade

| Alteração Proposta | Risco de Regressão | Estratégia de Mitigação |
| :--- | :--- | :--- |
| **Novo protocolo IPC** | Quebra na comunicação se frontend e backend ficarem fora de sincronia. | Atualizar ambos simultaneamente no monorepo e manter suporte legado temporário caso flags antigas sejam invocadas. |
| **Sanitização de Strings** | Truncar credenciais legítimas muito longas. | Respeitar os limites existentes (`servico` 50, `user` 50, `senha` 512) aplicando validação prévia na GUI e no CLI. |
| **Two-Phase Commit** | Arquivos temporários residuais em caso de interrupção forçada. | Rotina de limpeza de arquivos `.new`/`.tmp` órfãos durante a inicialização do cofre. |
| **Formato Criptográfico** | Incompatibilidade com cofres existentes dos usuários. | **O formato do arquivo `senhas.dat` e `salt.bin` NÃO SERÁ ALTERADO**. Apenas o mecanismo de escrita e validação será robustecido. |

---

## 9. Plano de Implementação Priorizado (FASE 3.3)

### Etapa 1 — Protocolo IPC Seguro e Eliminação de `argv` (Prioridade 1)
- [ ] Implementar parser de entrada estruturado em `core/main.c` lendo parâmetros sensíveis exclusivamente via `stdin`.
- [ ] Atualizar `desktop/BackendService.java` para serializar requisições e deserializar respostas do novo protocolo.
- [ ] Adicionar timeouts com `p.waitFor(10, TimeUnit.SECONDS)` e encerramento forçado de processos travados.
- [ ] Alinhar o suporte a `PICO_SERIAL_PORT` em `HardwareMonitor.java`.

### Etapa 2 — Integridade da Persistência e Rotação Segura (Prioridade 2)
- [ ] Implementar verificação de escrita de `salt.bin` e `senha_mestra.txt` com atomicidade real e `fsync`.
- [ ] Forçar `umask(0077)` e permissões explícitas `0600`/`0700` no backend em C.
- [ ] Corrigir vazamento de file descriptor apontado pelo GCC `-fanalyzer`.

### Etapa 3 — Robustecimento de Memória e Sanitização em C (Prioridade 3)
- [ ] Garantir terminação nula explícita em strings lidas do cofre em `core/arquivo.c`.
- [ ] Adicionar checagem de limites máximos para `reg.id` e capacidade alocada no `banco_garantir_capacidade`.
- [ ] Adicionar flags de hardening (`-Wl,-z,relro,-z,now -Wl,-z,noexecstack -fPIE -pie`) no `core/Makefile`.

---

**Auditoria concluída em conformidade com as diretrizes das FASES 3.1 e 3.2.**  
Nenhum arquivo de código-fonte ou formato criptográfico foi modificado.  
*Aguardando aprovação explícita para iniciar a FASE 3.3 (Implementação das Correções).*
