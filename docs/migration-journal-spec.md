# Especificação do Journal Transacional de Migração V1 → V2

## 1. Visão Geral e Princípios de Durabilidade

A migração de um cofre V1 legado (composto por três arquivos: `senha_mestra.txt`, `salt.bin`, `senhas.dat`) para o contêiner unificado V2 (`vault.dat`) é uma operação crítica que envolve a transformação e reencapsulamento de todas as credenciais do usuário.

Para garantir que falhas abruptas de energia, quedas do processo (`SIGKILL`), falhas de E/S ou interrupções de hardware durante a migração não resultem em corrupção de dados ou perda permanente de senhas, a migração adota um modelo transacional estrito baseado em **Write-Ahead Journaling** e **Ponto de Não Retorno** (*Point of No Return*).

---

## 2. Estrutura Binária do Journal (`migration_journal.dat`)

O journal de migração é mantido em um arquivo binário dedicado (`migration_journal.dat`), persistido com permissões estritas `0600` e sincronizado via `fsync()`.

### 2.1 Campos do Journal (`MigrationJournal`)

| Offset | Tamanho | Tipo | Campo | Descrição |
| :--- | :--- | :--- | :--- | :--- |
| `0x000 - 0x007` | 8 bytes | `char[8]` | `magic` | Identificador de formato ASCII: `"MIGRJRN2"`. |
| `0x008 - 0x00B` | 4 bytes | `uint32_t` | `version` | Versão do esquema do journal (`1`). |
| `0x00C - 0x00F` | 4 bytes | `uint32_t` | `state` | Estado transacional atual (`MigrationState`). |
| `0x010 - 0x017` | 8 bytes | `uint64_t` | `timestamp` | Timestamp POSIX UTC do início da transação. |
| `0x018 - 0x117` | 256 bytes | `char[256]` | `backup_dir` | Caminho absoluto do diretório de backup pré-migração. |
| `0x118 - 0x217` | 256 bytes | `char[256]` | `v1_dir` | Caminho absoluto do diretório do cofre legado V1. |
| `0x218 - 0x317` | 256 bytes | `char[256]` | `v2_path` | Caminho absoluto de destino do cofre V2 (`vault.dat`). |
| `0x318 - 0x377` | 96 bytes | `uint8_t[3][32]` | `v1_sha256` | Hashes SHA-256 dos 3 arquivos V1 originais no backup. |
| `0x378 - 0x397` | 32 bytes | `uint8_t[32]` | `v2_sha256` | Hash SHA-256 do contêiner V2 gerado. |
| `0x398 - 0x39B` | 4 bytes | `uint32_t` | `crc32` | Checksum CRC-32 (IEEE 802.3) calculado sobre todos os bytes anteriores (`0x000` até `0x397`). |

*(Nota: O cálculo do CRC-32 utiliza `offsetof(MigrationJournal, crc32)`, tornando-o estritamente imune a alinhamentos de compilador).*

---

## 3. Máquina de Estados Transacional

A migração segue 5 estados ordenados e atômicos:

```mermaid
stateDiagram-v2
    [*] --> MIGR_STATE_INIT: Inicialização e lock exclusivo
    MIGR_STATE_INIT --> MIGR_STATE_STAGED: Contêiner V2 gerado e verificado (.new)
    MIGR_STATE_STAGED --> MIGR_STATE_BACKUP_VERIFIED: Backup V1 copiado e SHA-256 conferido
    MIGR_STATE_BACKUP_VERIFIED --> MIGR_STATE_COMMITTED: Ponto de Não Retorno atingido
    MIGR_STATE_COMMITTED --> MIGR_STATE_FINALIZED: V1 legado limpo, V2 ativo
    MIGR_STATE_FINALIZED --> [*]: Journal removido com sucesso
```

### 3.1 Detalhamento dos Estados

1. **`MIGR_STATE_INIT` (0):**
   - Criação da transação sob lock exclusivo (`flock(migration.lock, LOCK_EX | LOCK_NB)`).
   - Validação da integridade dos arquivos legados V1.
2. **`MIGR_STATE_STAGED` (1):**
   - O contêiner V2 foi gravado com permissão `0600` em um arquivo temporário `vault.dat.new`.
   - Foi realizado o **smoke test** de descriptografia completa em memória via Slot 0 e Slot 1, conferindo que todos os registros conferem exatamente com o V1 original.
   - Sincronização via `fsync(fd)` de `vault.dat.new`.
3. **`MIGR_STATE_BACKUP_VERIFIED` (2):**
   - Foi criado um diretório de backup pré-migração (`backup_pre_v2_<timestamp>`) com permissão `0700`.
   - Os 3 arquivos V1 foram copiados para o backup com permissão `0600` e sincronizados via `fsync()`.
   - Os hashes SHA-256 dos arquivos de backup foram recalculados e validados contra os originais.
4. **`MIGR_STATE_COMMITTED` (3) — PONTO DE NÃO RETORNO:**
   - O journal é atualizado para `MIGR_STATE_COMMITTED`, gravado em arquivo temporário `.tmp`, sincronizado com `fsync()` e promovido via `rename()`, seguido por `fsync()` do diretório pai.
   - A partir deste milissegundo, a migração é irreversível para o estado V1: o cofre legítimo passa a ser oficialmente o V2.
   - O arquivo `vault.dat.new` é renomeado atomicamente para `vault.dat` via `rename()`, e o diretório pai é sincronizado com `fsync()`.
5. **`MIGR_STATE_FINALIZED` (4):**
   - Os arquivos legados V1 originais (`senha_mestra.txt`, `salt.bin`, `senhas.dat`) são removidos do diretório principal (mantidos em segurança no diretório de backup com timestamp).
   - O journal transacional é atualizado para `FINALIZED` e, em seguida, removido do disco.

---

## 4. Semântica de Recuperação de Falhas (*Crash Recovery*)

Ao iniciar o gerenciador de senhas ou ao invocar explicitamente `migration_recover()`, o sistema detecta se um arquivo `migration_journal.dat` existe no diretório:

1. **Se o journal estiver corrompido (CRC-32 inválido ou magic incorreto):**
   - A transação é abortada com erro `MIGRATION_ERR_JOURNAL_CORRUPT`.
   - O sistema exige intervenção manual de segurança para evitar operações em diretórios inconsistentes.
2. **Recuperação por Rollback (Antes do Ponto de Não Retorno):**
   - Estados: `INIT`, `STAGED`, `BACKUP_VERIFIED`.
   - Ação: O cofre V1 original ainda é a fonte da verdade e permanece intacto.
   - Limpeza: Qualquer arquivo transitório `vault.dat.new` ou `vault.dat` incompleto é removido. O diretório de backup incompleto é removido. O journal é removido.
   - Resultado: O cofre permanece no formato V1 original, íntegro e operacional.
3. **Recuperação por Roll-Forward (Após o Ponto de Não Retorno):**
   - Estados: `COMMITTED`.
   - Ação: O cofre V2 é oficialmente o cofre ativo. Se `vault.dat.new` ainda existir e `vault.dat` não foi renomeado, a operação de `rename()` é completada. O hash SHA-256 do arquivo `vault.dat` é conferido contra o journal.
   - Limpeza: Os arquivos residuais V1 no diretório principal são removidos com segurança (preservando o backup verificado). O journal é removido.
   - Resultado: O cofre V2 está pronto para uso normal.

---

## 5. Garantias de Durabilidade e Concorrência

- **Lock Exclusivo (`migration.lock`):** Nenhuma outra instância ou processo consegue iniciar uma migração ou leitura concorrente durante a execução da transação. Tentativas concorrentes falham com `MIGRATION_ERR_ALREADY_MIGRATED` ou `MIGRATION_ERR_LOCK_FAILED`.
- **Atomicidade POSIX:** Toda atualização em disco de arquivos de estado crítico (`migration_journal.dat`, `vault.dat`) é feita via escrita em `.tmp`, `fsync(fd)`, `rename()` atômico POSIX e `fsync(dir_fd)` no diretório pai.
