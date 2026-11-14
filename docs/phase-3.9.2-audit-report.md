# Relatório de Auditoria Técnica — FASE 3.9.2: Migração Transacional V1 → V2

**Data:** 13 de Novembro de 2026  
**Status da Auditoria:** Concluída e Aprovada com Êxito  
**Branch:** `main`  
**Escopo Auditado:** Compatibilidade binária V1, Validação criptográfica de V2 persistido no disco, Segurança do Journaling transacional, Atomicidade e recuperação pós-falha (`SIGKILL`), e Sanitização de memória.

---

## 1. Esclarecimento da Divergência da Struct `Registro` (620 vs 176 bytes)

### 1.1 Análise Estrutural e Offsets Reais
A definição oficial de `Registro` em [core/registro.h](file:///home/vini/Gerenciador de Senhas Completo/core/registro.h) é:
```c
typedef struct
{
    char servico[50];
    char user[50];
    char senha[512];
    int id;
    int ativo;
} Registro;
```

A inspeção detalhada de memória e alinhamento do compilador (GCC x86_64) comprovou:
- `offsetof(servico)` = `0`, tamanho = `50` bytes
- `offsetof(user)` = `50`, tamanho = `50` bytes
- `offsetof(senha)` = `100`, tamanho = `512` bytes
- `offsetof(id)` = `612`, tamanho = `4` bytes (`int32`)
- `offsetof(ativo)` = `616`, tamanho = `4` bytes (`int32`)
- `sizeof(Registro)` = **`620` bytes**.
- `_Alignof(Registro)` = `4` bytes. Como `620 % 4 == 0`, **não há padding trailing** no final da struct.

### 1.2 Origem do Número 176 Bytes
O valor de 176 bytes relatado em rascunhos da FASE 3.9 decorreu de uma suposição documental hipotética baseada em buffers reduzidos (`char servico[50]`, `user[50]`, `senha[68]`, `id[4]`, `ativo[4]` = 176 bytes). No código-fonte histórico do projeto (`git log -p core/registro.h`), a struct sempre possuiu `senha[512]` e tamanho total de 620 bytes.

### 1.3 Verificação de Compatibilidade Binária
- O migrador lê os registros legados através do layout real de 620 bytes, compatível 100% com `core/arquivo.c` (`serializar_banco` e `deserializar_banco`).
- Foram adicionadas 6 asserções no teste unitário [tests/test_migration_v2.c](file:///home/vini/Gerenciador de Senhas Completo/tests/test_migration_v2.c) validando formalmente o tamanho de 620 bytes, offsets individuais e alinhamento.
- A documentação em [docs/v2-record-payload-schema.md](file:///home/vini/Gerenciador de Senhas Completo/docs/v2-record-payload-schema.md) foi corrigida para refletir os 620 bytes reais.

---

## 2. Evidência da Validação do Arquivo V2 Persistido no Disco

Para garantir que o contêiner gerado não seja testado apenas sobre estruturas mantidas em memória RAM, o motor de migração (`core/migration_v2/migration.c`) implementa um **Smoke Test estrito de 10 passos** que reabre o arquivo gravado:

1. **Gravação e Fechamento:** O contêiner é gravado em `vault.dat.new` com permissões `0600`, sincronizado via `fsync()` e fechado (`close()`).
2. **Reabertura:** O arquivo `vault.dat.new` é reaberto via `fopen()` em modo de leitura binária e recarregado do disco em um novo buffer.
3. **Desserialização:** O buffer recarregado é desserializado via `vault_v2_deserialize()` em uma estrutura `check_vault` independente.
4. **Desencapsulamento Slot 0:** A DEK é desencapsulada do Slot 0 do disco utilizando `kek0` e o AAD recalculado (`key_wrapping_unwrap`).
5. **Desencapsulamento Slot 1:** A mesma DEK é desencapsulada do Slot 1 do disco utilizando `kek1` (derivada da Recovery Key) e o AAD do Slot 1.
6. **Comparação em Tempo Constante:** Confirma que `dek_slot0 == dek_slot1 == dek_original` via `sodium_memcmp()`.
7. **Autenticação e Decifração do Payload:** O payload é autenticado (Poly1305 MAC) e decifrado utilizando a DEK extraída do arquivo persistido (`vault_v2_decrypt_payload`).
8. **Desserialização de Registros:** Os registros canônicos são desserializados via `record_payload_v2_deserialize()`.
9. **Comparação Registro a Registro:** Compara a integridade total contra os dados originais V1 via `record_payload_v2_compare()`.
10. **Sanitização de Memória:** Todos os buffers intermediários (`kek0`, `kek1`, `dek_slot0`, `dek_slot1`, payload plano) são zerados via `sodium_memzero()` antes de prosseguir.

---

## 3. Auditoria de Segurança do Journal (`MIGRJRN2`)

1. **Uso Restrito do CRC-32:**
   - O CRC-32 (IEEE 802.3) é utilizado **exclusivamente** para detectar corrupção física acidental ou truncamento durante a escrita do arquivo de journal.
   - O CRC-32 **não** é tratado como autenticação criptográfica contra atacantes intencionais.
2. **Validações Criptográficas Independentes na Recuperação:**
   - A rotina `migration_recover_if_needed()` valida o estado do sistema independentemente das alegações do journal:
     - **Integridade Criptográfica do Backup V1:** Calcula e compara os hashes SHA-256 de `senha_mestra.txt`, `salt.bin` e `senhas.dat` presentes no diretório `backup_pre_v2_*` contra os hashes registrados.
     - **Integridade Criptográfica do Contêiner V2:** Calcula o hash SHA-256 do arquivo `vault.dat` publicado e compara com o valor canônico do journal.
   - **Regra de Não-Exclusão:** Nenhum arquivo é removido caso o backup não seja matematicamente comprovado ou caso o journal esteja corrompido. Se o journal estiver corrompido, a recuperação bloqueia em modo *fail-safe* retornando `MIGRATION_ERR_JOURNAL_CORRUPT`.

---

## 4. Análise de Atomicidade e Ordem Operacional

A ordem das operações em disco foi minuciosamente revisada:
1. `write(tmp_fd, v2_container)`
2. `fsync(tmp_fd)` e `close(tmp_fd)`
3. *Smoke Test* de descriptografia completa reabrindo `vault.dat.new` do disco
4. Criação do diretório de backup (`0700`) e cópia dos 3 arquivos V1 (`0600`)
5. Verificação de hashes SHA-256 dos arquivos de backup e `fsync` do diretório de backup
6. Escrita do journal atômico (`migration.journal.tmp` → `fsync` → `rename` → `fsync` do diretório) no estado **`MIGRATION_STATE_COMMITTED`** (Ponto de Não Retorno)
7. Publicação atômica do contêiner V2 via `rename("vault.dat.new", "vault.dat")`
8. `fsync` do diretório pai
9. Transição do journal para **`MIGRATION_STATE_FINALIZED`**

### Injeção de Falhas Reais com `SIGKILL`
Testado através de `tests/test_migration_fault_injection.py`:
- **Pontos 1 a 6 (Pré-Commit):** Rollback automático comprovado em 100% dos casos. O cofre V1 original é preservado intacto e sem resíduos.
- **Pontos 7 e 8 (Pós-Commit):** Roll-forward automático comprovado. O contêiner V2 é publicado e validado, com dados 100% íntegros.
- **Idempotência:** A recuperação determinística foi executada sob múltiplas interrupções sucessivas sem corrupção ou perda de dados.

---

## 5. Auditoria de Segurança de Memória e Limites Defensivos

1. **Limites de Payload:**
   - `payload_len` limitado defensivamente a 256 MiB em `vault_v2_deserialize()` e a 64 MiB em `record_payload_v2_deserialize()`.
   - Verificação rigorosa contra overflow: `if (payload_len > SIZE_MAX || payload_len > buf_len - offset) return -1`.
2. **Limites de Registros:**
   - Total de registros limitado a `MAX_REGISTROS_BANCO` (10.000).
   - Comprimento de campos de texto limitado com checagem de truncamento: `servico` (255B), `user` (255B), `senha` (512B).
3. **Conversões e Aritmética:**
   - Todas as leituras utilizam funções estritas em *little-endian* (`read_u16_le`, `read_u32_le`, `read_i32_le`).
   - Todos os cálculos de tamanho de buffer evitam *integer overflow* através de checagens preventivas.
4. **Sanitização de Segredos:**
   - `sodium_memzero()` aplicado sistematicamente sobre `dek`, `kek0`, `kek1`, `k_soft`, `k_hw`, `recovery_entropy` e buffers de senhas.
   - Nenhuma chave secreta, hash intermediário ou credencial é emitida para stdout ou logs.

---

## 6. Resultados dos Testes Automatizados

| Teste / Suíte | Descrição | Sanitizers | Resultado |
| :--- | :--- | :--- | :--- |
| **`test_migration_v2_sanitize`** | 50 asserções de schema, journal, E2E e compatibilidade V1 | ASan + UBSan | **50/50 Aprovadas (0 leaks)** |
| **`test_migration_fault_injection.py`** | 8 pontos de `SIGKILL`, concorrência e idempotência | Processos Reais | **100% Aprovado** |
| **`test_recovery_v2_sanitize`** | 103 asserções de recuperação e reprovisionamento V2 | ASan + UBSan | **103/103 Aprovadas** |
| **`test_v2_sanitize`** | 107 asserções criptográficas RFC 5869 / Trezor / AAD | ASan + UBSan | **107/107 Aprovadas** |
| **`test_hw_v2_sanitize`** | 14 asserções do protocolo serial e CRC16-CCITT | ASan + UBSan | **14/14 Aprovadas** |
| **`test_hardware_v2.py`** | 8 testes de integração serial e mitigação de replay | PTY Virtual | **8/8 Aprovados** |
| **`test_firmware_compatibility.py`** | 6 testes de compatibilidade de firmware Pico W | Python + Host C | **6/6 Aprovados** |
| **`test_transactional_rotation.py`** | 13 testes de rotação transacional V1 | Falhas Reais | **13/13 Aprovados** |
| **`gerenciador_senhas`** | Build de produção do aplicativo em C | `-Wall -Wextra` | **Compilação Limpa** |

---

## 7. Problemas Corrigidos nesta Fase

1. **Asserções e Documentação de `sizeof(Registro)`:**
   - Corrigida a documentação em `docs/v2-record-payload-schema.md` que citava 176 bytes.
   - Adicionadas asserções formais em `tests/test_migration_v2.c` garantindo a conformidade com os 620 bytes da struct real.
2. **Validação do Arquivo V2 Persistido:**
   - O *smoke test* de `migration.c` foi expandido para testar o arquivo persistido no disco de ponta a ponta: desencapsula a DEK pelo Slot 0 persistido, desencapsula pelo Slot 1 persistido, valida a igualdade e descriptografa o payload com a DEK extraída dos slots.
3. **Validação Criptográfica Independente no Journal:**
   - A rotina `migration_recover_if_needed()` passou a validar independentemente os hashes SHA-256 do backup V1 e do arquivo V2 antes de autorizar qualquer finalização de transação, bloqueando em caso de inconsistência com `MIGRATION_ERR_BACKUP_FAILED` ou `MIGRATION_ERR_JOURNAL_CORRUPT`.
4. **Alinhamento do Makefile:**
   - `clean_v2` atualizado para limpar `*.o`, prevenindo conflitos entre objetos compilados com e sem sanitizers.

---

## 8. Limitações Restantes

1. **Frontend JavaFX:** A GUI Desktop ainda não possui a interface gráfica para acionar a migração V1 → V2; o motor atual opera via biblioteca C / backend.
2. **Hardware Serial Físico:** A validação foi realizada com simuladores PTY do Pico W; o teste com microcontrolador RP2040 real conectado à porta USB será executado na fase de integração de hardware.

---

## 9. Estado Final do Repositório Git

```text
On branch main
Changes not staged for commit:
	modified:   .gitignore
	modified:   core/Makefile
	modified:   core/crypto_v2/vault_v2.c
	modified:   core/migration_v2/migration.c
	modified:   core/migration_v2/migration.h
	modified:   docs/v2-record-payload-schema.md
	modified:   docs/vault-v2-format.md
	modified:   tests/test_migration_v2.c

Untracked files:
	core/crypto_v2/record_payload_v2.c
	core/crypto_v2/record_payload_v2.h
	core/migration_v2/migration_journal.c
	core/migration_v2/migration_journal.h
	docs/migration-journal-spec.md
	docs/phase-3.9-migration-test-plan.md
	docs/phase-3.9-pre-migration-audit.md
	docs/phase-3.9.1-implementation-report.md
	docs/phase-3.9.2-audit-report.md
	docs/v1-v2-compatibility-matrix.md
	tests/helper_crash_migration.c
	tests/test_migration_fault_injection.py
```

Nenhum arquivo binário, objeto `.o` ou cofre pessoal está no stage ou pendente de limpeza.
O repositório está pronto para a consolidação do commit mediante autorização.
