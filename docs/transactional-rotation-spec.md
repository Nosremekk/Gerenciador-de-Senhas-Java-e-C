# Especificação Técnica: Rotação Transacional da Senha Mestra com Journaling (WAL)

## 1. Comparação de Alternativas Arquiteturais e Decisão

Para solucionar o problema de rotação não-atômica de múltiplos arquivos (`senha_mestra.txt`, `salt.bin`, `senhas.dat`), avaliamos duas alternativas de engenharia:

### Alternativa A: Journal com Arquivos Versionados e Recuperação por Roll-Forward / Rollback
- **Estrutura:** Mantém os arquivos canônicos no caminho padrão (`~/.gerenciador_senhas/`). Cria um journal de transação com manifesto criptográfico contendo hashes SHA-256 de todos os arquivos da geração anterior ($Gen_A$) e da nova geração ($Gen_B$).
- **Transição:** Gravação e validação criptográfica prévia dos arquivos `.new` $\rightarrow$ gravação do journal com estado `COMMITTED` e barreira de `fsync()` $\rightarrow$ migração para arquivos canônicos $\rightarrow$ descarte dos arquivos `.old` $\rightarrow$ finalização do journal.
- **Vantagens:** 
  1. **100% de compatibilidade retroativa:** A localização canônica dos arquivos e o formato de armazenamento de dados permanecem rigorosamente idênticos. Nenhuma ferramenta externa ou script de backup existente é quebrado.
  2. **Auditabilidade determinística:** O manifesto de hashes no journal permite identificar com precisão matemática a geração de cada arquivo presente no disco.
  3. **Zero apagamento em ambiguidade:** Caso o journal esteja corrompido ou haja inconsistência irrecuperável, o sistema recusa-se a deletar arquivos e interrompe a execução com erro explícito.

### Alternativa B: Diretórios de Gerações Completas com Seleção Atômica da Geração Ativa
- **Estrutura:** Cada rotação aloca um diretório dedicado (`generations/gen_000001/`, `gen_000002/`). A seleção da geração ativa ocorre por alternância atômica de um link simbólico (`current`) ou ponteiro persistente (`active_generation`).
- **Vantagens:** A transição entre gerações reduz-se a uma única chamada `rename()` no link ou ponteiro.
- **Desvantagens Críticas:**
  1. **Alteração incompatível da localização canônica:** Exige que os arquivos deixem a raiz do cofre para residir em subpastas, quebrando a compatibilidade com ferramentas legadas e utilitários que esperam `~/.gerenciador_senhas/senhas.dat`.
  2. **Complexidade de symlinks:** Links simbólicos introduzem potenciais vulnerabilidades em ambientes multiusuário, problemas de resolução com caminhos relativos e falhas em determinados sistemas de arquivos montados sem suporte a symlinks.

### Decisão Arquitetural
**Adota-se a Alternativa A (Journal com Manifesto Criptográfico de Gerações).**
Esta solução resolve a indivisibilidade da rotação mantendo total conformidade com a exigência de **não alterar o formato nem a localização canônica dos arquivos**, além de suportar cofres legados de forma transparente.

---

## 2. Invariantes de Segurança e Diretrizes de Não-Ambiguidade

1. **Nunca excluir automaticamente um journal corrompido:** Se `rotation.journal` apresentar número mágico incorreto, tamanho truncado ou CRC32 inválido, o arquivo **não deve ser apagado**. O sistema entra em modo de parada de emergência (`FAIL-SAFE`) e emite erro crítico.
2. **Não presumir gerações por presença de arquivos:** A existência concomitante de `senha_mestra.txt`, `salt.bin` e `senhas.dat` não garante que pertençam à mesma geração. A confirmação de coerência é feita confrontando seus hashes SHA-256 com os manifestos $Gen_A$ e $Gen_B$ do journal, ou validando a decifragem criptográfica do conjunto completo.
3. **Preservação de Dados em Caso de Ambiguidade:** Se o estado dos arquivos em disco não corresponder nem a um rollback limpo de $Gen_A$ nem a um roll-forward limpo de $Gen_B$, o sistema **não tenta "adivinhar" e não apaga nenhum arquivo** (`.new`, `.old`, canônico ou `.journal`). A operação é bloqueada com código de erro amigável e seguro: `ERR_VAULT_AMBIGUOUS_RECOVERY`.
4. **Validação Criptográfica Completa Pré-Commit:** Antes de gravar o estado `TX_STATE_COMMITTED`, o software deve:
   - Ler `senha_mestra.txt.new` do disco e validar contra `nova_senha` via `crypto_pwhash_str_verify()`.
   - Ler `salt.bin.new` do disco e validar tamanho exato de 16 bytes.
   - Ler `senhas.dat.new` do disco, abrir com `crypto_secretbox_open_easy()` usando a chave mestra nova em memória e desserializar todas as credenciais, garantindo que o número de registros bate perfeitamente com a memória.
5. **Idempotência Estrita sob Interrupções Consecutivas:** Qualquer passo de recuperação que seja interrompido por desligamento ou `SIGKILL` pode ser reexecutado de forma idêntica na inicialização subsequente sem causar perda de dados.
6. **Controle de Concorrência e Barreira de Fsync:** Rotação e recuperação são estritamente serializadas com `flock(fd_lock, LOCK_EX)`. Operações de I/O em disco são seguidas de `fsync()` no arquivo e `fsync()` no descritor de diretório aberto com `O_DIRECTORY`.

---

## 3. Especificação do Journal (`rotation.journal`)

O journal de rotação é um arquivo binário estruturado alocado em `~/.gerenciador_senhas/rotation.journal` com permissões `0600`.

```c
#define ROTATION_JOURNAL_MAGIC   0x5641554C54524F54ULL /* "VAULTROT" */
#define ROTATION_JOURNAL_VERSION 2

typedef enum {
    TX_STATE_NONE       = 0,
    TX_STATE_PREPARING  = 1, /* Geração B (.new) sendo gerada em disco */
    TX_STATE_STAGED     = 2, /* Geração B completamente escrita, fsync'ed e validada criptograficamente */
    TX_STATE_COMMITTED  = 3, /* PONTO DE NÃO RETORNO: Geração B aprovada para se tornar canônica */
    TX_STATE_FINALIZED  = 4  /* Geração B consolidada como canônica, arquivos .old prontos para descarte */
} TransactionState;

/* Manifesto SHA-256 de uma geração do cofre */
typedef struct {
    uint8_t salt_sha256[32];
    uint8_t hash_sha256[32];
    uint8_t banco_sha256[32];
    uint32_t tamanho_banco;
} VaultGenerationManifest;

typedef struct {
    uint64_t magic;                    /* "VAULTROT" (8 bytes) */
    uint32_t version;                  /* Versão 2 (4 bytes) */
    uint32_t estado;                   /* TransactionState (4 bytes) */
    uint64_t transaction_id;           /* Identificador único da transação (64 bits) */
    uint64_t timestamp_epoch;          /* Timestamp UNIX de início (64 bits) */
    
    VaultGenerationManifest gen_antiga; /* Manifesto da Geração A (Original) */
    VaultGenerationManifest gen_nova;   /* Manifesto da Geração B (Nova) */

    uint32_t crc32;                    /* Checksum CRC32 do cabeçalho */
} RotationJournal;
```

---

## 4. Máquina de Estados da Transação

```mermaid
flowchart TD
    A[IDLE: Cofre Estável em Gen A] --> B[Adquirir flock LOCK_EX]
    B --> C{Verificar statvfs<br/>Espaço livre >= 3x banco + 4MB?}
    C -- Não --> D[Erro ENOSPC: Cancelar sem alterar disco]
    C -- Sim --> E[Calcular Manifesto SHA-256 da Gen A canônica]
    
    E --> F[Gerar novo salt, derivar nova chave, computar nova hash]
    F --> G[Criar rotation.journal com Gen A e Gen B pendente<br/>Estado: TX_STATE_PREPARING<br/>fsync arquivo + diretório]
    
    G --> H[Gravar salt.bin.new, senha_mestra.txt.new, senhas.dat.new<br/>fsync em cada arquivo .new]
    H --> I[Calcular Manifesto SHA-256 da Gen B em disco]
    
    I --> J{VALIDAÇÃO CRIPTOGRÁFICA:<br/>1. senha_mestra.txt.new confere com nova senha?<br/>2. senhas.dat.new decifra perfeitamente com nova chave?<br/>3. Registros desserializados batem com memória?}
    J -- Falha --> K[ROLLBACK IMEDIATO:<br/>Remover *.new e journal<br/>Manter Gen A 100% canônica]
    J -- Sucesso --> L[Atualizar journal: TX_STATE_STAGED + Manifesto Gen B<br/>fsync journal]
    
    L --> M[PONTO DE NÃO RETORNO:<br/>Atualizar journal: TX_STATE_COMMITTED<br/>fsync journal + fsync diretório]
    
    M --> N[Mover canônicos para .old:<br/>salt.bin -> salt.bin.old<br/>senha_mestra.txt -> senha_mestra.txt.old<br/>senhas.dat -> senhas.dat.old<br/>fsync diretório]
    
    N --> O[Mover novos para canônicos:<br/>salt.bin.new -> salt.bin<br/>senha_mestra.txt.new -> senha_mestra.txt<br/>senhas.dat.new -> senhas.dat<br/>fsync diretório]
    
    O --> P[Atualizar journal: TX_STATE_FINALIZED<br/>fsync journal + fsync diretório]
    P --> Q[Remover arquivos .old residuais<br/>Remover rotation.journal<br/>fsync diretório]
    Q --> R[Liberar flock e Retornar Sucesso]
```

---

## 5. Algoritmo de Recuperação Determinística e Sem Ambiguidade (`recuperar_transacoes_pendentes`)

Toda inicialização do backend em C (`main()`) antes de qualquer operação ou IPC executa a seguinte lógica:

1. **Adquirir Lock Exclusivo:** `flock(fd_lock, LOCK_EX)`.
2. **Verificar Existência de `rotation.journal`:**
   - Se **não existir** `rotation.journal`: o sistema está em estado normal (`IDLE`).
     - Remove eventuais arquivos órfãos parciais residuais com sufixo `.tmp` (criados por interrupção antes de renomeação).
     - Retorna sucesso e prossegue a execução normal.
3. **Se `rotation.journal` existir:**
   - Lê o conteúdo do journal e valida:
     - `magic == ROTATION_JOURNAL_MAGIC`
     - `version == ROTATION_JOURNAL_VERSION`
     - `crc32` corresponde aos dados do cabeçalho.
   - **Caso de Corrupção do Journal:**
     - Se `magic`, `version` ou `crc32` forem inválidos:
       - **REGRA DE OURO: NÃO APAGAR O JOURNAL.**
       - O sistema calcula o hash dos arquivos presentes no diretório.
       - Se houver arquivos `.new` ou `.old` e os canônicos estiverem ausentes ou inconsistentes: **ABORTA IMEDIATAMENTE** com erro `ERR_VAULT_CORRUPTED_JOURNAL` e recusa acesso.
       - Nenhum dado recuperável é excluído.
   - **Se o Journal for Válido:**
     - Lê o campo `estado`:
     - **Estado `TX_STATE_PREPARING` ou `TX_STATE_STAGED` (Pré-Commit):**
       - A transação foi interrompida antes do ponto de não-retorno.
       - A geração canônica $Gen_A$ deve ser a ativa.
       - Calcula o hash SHA-256 dos 3 arquivos canônicos atuais e compara com `manifesto_gen_antiga`.
       - Se conferir:
         - Ação: **ROLLBACK SEGURO**.
         - Remove com segurança `salt.bin.new`, `senha_mestra.txt.new`, `senhas.dat.new`.
         - `fsync()` no diretório pai.
         - Remove `rotation.journal` e `fsync()` no diretório pai.
         - Log de auditoria: Rollback de transação incompleta executado; cofre original intacto.
       - Se não conferir (inconsistência inesperada em $Gen_A$): **NÃO APAGA NADA** e aborta com erro fatal `ERR_VAULT_AMBIGUOUS_RECOVERY`.
     - **Estado `TX_STATE_COMMITTED` (Pós-Commit):**
       - O ponto de não-retorno foi formalmente atingido e $Gen_B$ foi previamente validada criptograficamente.
       - Ação: **ROLL-FORWARD SEGURO**.
       - Para cada um dos 3 arquivos:
         - Se existir arquivo `.new`: move `arquivo.new` $\rightarrow$ `arquivo` canônico.
         - Se existir arquivo `.old`: remove `arquivo.old`.
       - `fsync()` no diretório pai.
       - Atualiza journal para `TX_STATE_FINALIZED` ou remove `rotation.journal`.
       - `fsync()` no diretório pai.
       - Log de auditoria: Roll-forward de transação confirmada executado; novo cofre consolidado.
     - **Estado `TX_STATE_FINALIZED`:**
       - Transação já consolidada.
       - Remove arquivos `.old` remanescentes, remove `rotation.journal`, `fsync()` no diretório pai.

---

## 6. Tratamento de Casos Extremos

1. **Disco Cheio (`ENOSPC`):**
   - Checagem via `statvfs()` exigindo margem tripla do banco + 4MB.
   - Caso `fwrite()` ou `fflush()` retorne erro por disco cheio: aborta imediatamente com erro claro antes de qualquer commit, realizando rollback em memória e limpando apenas os arquivos `.new` recém-iniciados.
2. **Falhas de Permissão (`EACCES`, `EPERM`):**
   - Se os arquivos não puderem ser escritos ou o diretório pai não puder ser sincronizado, a transação falha antes do commit.
3. **Interrupções Consecutivas:**
   - Como toda decisão é guiada pelo manifesto imutável no journal gravado com barreira de `fsync()`, o algoritmo pode ser interrompido $N$ vezes consecutivas em qualquer ponto de sua execução; o estado resultante na retomada será sempre idêntico e consistente.
