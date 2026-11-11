# Especificação Técnica: Rotação Transacional da Senha Mestra com Journaling (WAL)

## 1. Visão Geral e Invariantes de Segurança

O gerenciador de senhas utiliza 3 arquivos interdependentes para persistir o cofre do usuário:
1. `senha_mestra.txt`: Hash de verificação de autenticação (Argon2id).
2. `salt.bin`: Salt de 32 bytes utilizado tanto no KDF de software quanto na derivação do token de hardware.
3. `senhas.dat`: Banco de dados de credenciais cifrado com XSalsa20-Poly1305.

### Invariantes Criptográficos e de Integridade
- **Invariante 1 (Consistência Atômica do Conjunto):** Em nenhum momento o cofre pode estar em um estado híbrido onde um ou dois arquivos pertencem à versão antiga ($V_A$) e outros à nova ($V_B$).
- **Invariante 2 (Zero Data-Loss em Falha de Energia):** Quedas abruptas de energia, terminação forçada (`SIGKILL`) ou falhas de sistema operacional em qualquer instrução de máquina não podem causar corrupção ou perda de credenciais.
- **Invariante 3 (Validação Pré-Commit Criptográfica):** O arquivo `senhas.dat.new` gravado no disco deve ser lido e decifrado com `crypto_secretbox_open_easy` em memória antes de a transação ser declarada `COMMITTED`.
- **Invariante 4 (Write-Ahead Journal com Barreira de Fsync):** Nenhum arquivo canônico pode ser renomeado ou sobrescrito antes que o registro de transação esteja confirmado e fisicamente sincronizado com `fsync()`.
- **Invariante 5 (Idempotência da Recuperação):** A rotina de recuperação ao iniciar deve ser infinitamente idempotente. Múltiplos crashes consecutivos durante a recuperação não devem gerar inconsistências.
- **Invariante 6 (Exclusividade de Concorrência):** Rotação e recuperação exigem posse exclusiva de `flock(fd_lock, LOCK_EX)`.

---

## 2. Estrutura Binária do Journal (`rotation.journal`)

O arquivo `rotation.journal` é alocado exclusivamente no diretório de configuração (`~/.gerenciador_senhas/rotation.journal` com permissões `0600`).

```c
#define ROTATION_JOURNAL_MAGIC   0x5641554C54524F54ULL /* "VAULTROT" */
#define ROTATION_JOURNAL_VERSION 1

typedef enum {
    TX_STATE_NONE       = 0,
    TX_STATE_PREPARING  = 1, /* Arquivos .new estão sendo criados */
    TX_STATE_STAGED     = 2, /* Arquivos .new gravados, fsync'ed e validados criptograficamente */
    TX_STATE_COMMITTED  = 3, /* PONTO DE NÃO RETORNO: Nova versão formalmente commitada */
    TX_STATE_FINALIZED  = 4  /* Arquivos canônicos consolidados, pendente remoção do journal */
} TransactionState;

typedef struct {
    uint64_t magic;                    /* "VAULTROT" (8 bytes) */
    uint32_t version;                  /* Versão do formato do journal (4 bytes) */
    uint32_t estado;                   /* TransactionState (4 bytes) */
    uint64_t transaction_id;           /* ID de 64 bits único para a transação */
    uint64_t timestamp_epoch;          /* Timestamp UNIX da transação */
    uint32_t tamanho_novo_banco;       /* Tamanho exato em bytes de senhas.dat.new */
    uint8_t  novo_salt[32];            /* Novo salt gerado */
    uint8_t  hash_sha256_novo_banco[32]; /* SHA-256 do arquivo senhas.dat.new gerado */
    uint32_t crc32;                    /* CRC32 de integridade da estrutura */
} RotationJournal;
```

---

## 3. Máquina de Estados da Transação

```mermaid
flowchart TD
    A[Início: IDLE] --> B[Adquirir flock LOCK_EX]
    B --> C{Verificar statvfs<br/>Espaço em disco >= 3x banco?}
    C -- Não --> D[Erro ENOSPC: Abortar sem tocar em disco]
    C -- Sim --> E[Criar rotation.journal<br/>Estado: TX_STATE_PREPARING<br/>fsync arquivo + diretório]
    
    E --> F[Gerar novo_salt, derivar nova_chave, derivar nova_hash]
    F --> G[Gravar salt.bin.new<br/>Gravar senha_mestra.txt.new<br/>Gravar senhas.dat.new<br/>fsync em cada arquivo]
    
    G --> H[VALIDAÇÃO CRIPTOGRÁFICA:<br/>Abrir senhas.dat.new do disco e decifrar com nova_chave]
    H -- Falha --> I[ROLLBACK IMEDIATO:<br/>Apagar arquivos .new e journal]
    H -- Sucesso --> J[Atualizar journal:<br/>TX_STATE_STAGED<br/>fsync arquivo]
    
    J --> K[PONTO DE NÃO RETORNO:<br/>Atualizar journal: TX_STATE_COMMITTED<br/>fsync journal + fsync diretório]
    
    K --> L[Mover canônicos para .old:<br/>salt.bin -> salt.bin.old<br/>senha_mestra.txt -> senha_mestra.txt.old<br/>senhas.dat -> senhas.dat.old]
    L --> M[Mover novos para canônicos:<br/>salt.bin.new -> salt.bin<br/>senha_mestra.txt.new -> senha_mestra.txt<br/>senhas.dat.new -> senhas.dat<br/>fsync diretório]
    
    M --> N[Remover arquivos .old residuais<br/>fsync diretório]
    N --> O[Atualizar journal: TX_STATE_FINALIZED<br/>ou unlink journal + fsync diretório]
    O --> P[Liberar flock e retornar Sucesso]
```

---

## 4. Algoritmo de Recuperação Idempotente (`recuperar_transacoes_pendentes`)

Toda inicialização do backend C (`main()` antes de qualquer operação ou IPC):
1. Adquire `flock(LOCK_EX)`.
2. Verifica se `rotation.journal` existe. Se não existir, sai imediatamente.
3. Se existir:
   - Lê a estrutura `RotationJournal` e valida `magic == ROTATION_JOURNAL_MAGIC` e `crc32`.
   - Se a estrutura estiver corrompida:
     - Se os 3 arquivos canônicos existirem intactos: remove `.new` órfãos e remove o journal corrompido (Rollback seguro).
     - Se faltar algum canônico: emite erro crítico no stderr e bloqueia login para evitar perda de dados.
   - Se o journal for válido:
     - **Estado `TX_STATE_PREPARING` ou `TX_STATE_STAGED` (Pré-Commit):**
       - A transação foi interrompida antes da decisão final de commit.
       - Os arquivos originais estão inalterados.
       - Ação: **ROLLBACK**.
       - Remove `salt.bin.new`, `senha_mestra.txt.new`, `senhas.dat.new`.
       - `fsync(dir_fd)`.
       - Remove `rotation.journal`.
       - `fsync(dir_fd)`.
     - **Estado `TX_STATE_COMMITTED` (Pós-Commit):**
       - A transação atingiu o ponto de não-retorno. Os arquivos `.new` foram validados antes da interrupção.
       - Ação: **ROLL-FORWARD**.
       - Para cada um dos três arquivos (`salt.bin`, `senha_mestra.txt`, `senhas.dat`):
         - Se o arquivo `.new` existir: `rename(arquivo.new, arquivo)`.
         - Se existir `.old`: remove `arquivo.old`.
       - `fsync(dir_fd)`.
       - Remove `rotation.journal`.
       - `fsync(dir_fd)`.
     - **Estado `TX_STATE_FINALIZED`:**
       - Transação já consolidada, limpeza final interrompida.
       - Remove `*.old`, remove `rotation.journal`, `fsync(dir_fd)`.

---

## 5. Tratamento de Recursos do Sistema Operacional

1. **Uso de `fsync` em Diretórios:**
   - Em sistemas de arquivos POSIX modernos (ext4, XFS, Btrfs), chamadas `rename()` e `unlink()` garantem durabilidade de metadados somente após `fsync()` no descritor de arquivo aberto do diretório pai (`open(pasta, O_RDONLY | O_DIRECTORY)`).
2. **Espaço em Disco (`statvfs`):**
   - O cálculo de espaço exige:
     $$\text{Espaço Livre} \ge (3 \times \text{tamanho de } senhas.dat) + 4\text{MB}$$
3. **Controle de Concorrência:**
   - Toda operação de transação e recuperação é serializada sob o arquivo de lock `.vault.lock`.
