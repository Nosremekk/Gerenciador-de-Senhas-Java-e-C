# Especificação de Integração IPC e Análise de Segurança

Este documento especifica a interface de comunicação entre o frontend JavaFX (`desktop/`) e o backend em C (`core/`), bem como os protocolos de dados e pendências de segurança identificadas.

---

## 1. Modelo de Comunicação

A integração não depende de pontes JNI/JNA, operando exclusivamente por **Comunicação Inter-Processos (IPC)** nativa baseada em:
- Execução de subprocessos via `java.lang.ProcessBuilder`.
- Argumentos de linha de comando (`argv`).
- Envio de dados confidenciais através do stream de entrada padrão (`stdin`).
- Recepção de respostas via stream de saída padrão (`stdout`), com formatação textual delimitada.

---

## 2. Protocolo de Comandos Headless (CLI)

O backend C aceita os seguintes parâmetros de execução em modo headless:

| Comando | Descrição | Entrada (`stdin`) | Saída (`stdout`) | Exit Code |
| :--- | :--- | :--- | :--- | :--- |
| `gerenciador_senhas --auth` | Validação de credencial mestra e presença do token físico | Linha 1: Senha mestra | Vazio | `0` (sucesso) / `1` (falha) |
| `gerenciador_senhas --list` | Listagem de todos os registros ativos | Linha 1: Senha mestra | Linhas no formato `id\|servico\|usuario\|senha` | `0` (sucesso) / `1` (falha) |
| `gerenciador_senhas --add <servico> <usuario> <senha>` | Cadastro de nova credencial | Linha 1: Senha mestra | Vazio | `0` (sucesso) / `1` (falha) |
| `gerenciador_senhas --edit <id> <servico> <usuario> <senha>` | Atualização de registro existente | Linha 1: Senha mestra | Vazio | `0` (sucesso) / `1` (falha) |
| `gerenciador_senhas --delete <id>` | Remoção lógica e sanitização de memória de um registro | Linha 1: Senha mestra | Vazio | `0` (sucesso) / `1` (falha) |
| `gerenciador_senhas --audit` | Cálculo de métricas de saúde do cofre | Linha 1: Senha mestra | `AUDIT\|total\|fracas\|medias\|fortes\|reutilizadas\|vulneraveis` | `0` (sucesso) / `1` (falha) |
| `gerenciador_senhas --export-csv <caminho>` | Exportação do cofre descriptografado | Linha 1: Senha mestra | Vazio | `0` (sucesso) / `1` (falha) |
| `gerenciador_senhas --backup <pasta>` | Cópia segura de arquivos criptografados | Linha 1: Senha mestra | Vazio | `0` (sucesso) / `1` (falha) |
| `gerenciador_senhas --change-master` | Redefinição de senha mestra e re-derivação | Linha 1: Senha atual<br>Linha 2: Nova senha | Vazio | `0` (sucesso) / `1` (falha) |

---

## 3. Sincronização e Concorrência

Como o Raspberry Pi Pico W opera via interface serial única (`/dev/ttyACM0` a 115200 baud), acessos simultâneos causariam corrupção de mensagens ou colisão de leitura na porta serial.

O `BackendService` em Java garante a exclusão mútua através de sincronização estática:

```java
private static final Object LOCK = new Object();

public static List<Credencial> carregarCredenciais(String senhaMestra) {
    synchronized (LOCK) {
        // Inicializacao do processo e I/O com a chave serial
    }
}
```

---

## 4. Auditoria de Segurança — Pendências e Recomendações

Durante a consolidação do monorepo, foi realizada uma auditoria no tráfego de dados entre o Java e o C. Conforme estabelecido nas restrições de migração, o protocolo atual foi estritamente preservado. Registra-se, contudo, a seguinte pendência de segurança para evolução futura:

### ⚠️ Pendência Registrada: Exposição de Credenciais em `argv` nas Operações `--add` e `--edit`

- **Localização:**
  - `desktop/src/main/java/com/cofre/service/BackendService.java` (métodos `adicionarCredencial` e `editarCredencial`)
  - `core/main.c` (tratamento dos comandos `--add` e `--edit`)
- **Vulnerabilidade Teórica:**
  Nas operações de adição e edição, o serviço, usuário e a senha da credencial são passados como argumentos de linha de comando:
  ```java
  ProcessBuilder pb = new ProcessBuilder(obterCaminhoBinario(), "--add", servico, usuario, senha);
  ```
  No ecossistema Linux/POSIX, argumentos passados via `argv` ficam visíveis temporariamente no sistema de arquivos virtual `/proc/<PID>/cmdline` e podem ser inspecionados por outros processos pertencentes ao mesmo usuário (via comandos como `ps aux` ou monitoramento de processos).
- **Contraste Positivo:**
  A **senha mestra** já adota a abordagem correta e segura, sendo transmitida exclusivamente via stream de entrada `stdin`.
- **Recomendação para Versão Futura (Pós-Migração):**
  Refatorar as operações `--add` e `--edit` para que tanto os dados da credencial (`servico`, `usuario`, `senha`) quanto a senha mestra sejam fornecidos de forma estruturada via `stdin` (exemplo: protocolo delimitado por quebras de linha ou JSON via stream), eliminando qualquer dado sensível do `argv`.
