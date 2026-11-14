# Relatório Técnico da FASE 3.9.1 — Implementação da Migração Transacional V1 → V2

**Data:** 13 de Novembro de 2026  
**Status:** Implementado e Verificado com Sucesso  
**Branch:** `main`  
**Escopo:** Módulo de Migração Transacional (`core/migration_v2/`), Esquema de Registros Canônico (`core/crypto_v2/record_payload_v2.*`), Journaling com Tolerância a Falhas (`migration_journal.*`), Bateria de Testes Sanitizados (`test_migration_v2.c`) e Injeção de Falhas Reais com `SIGKILL` (`test_migration_fault_injection.py`).

---

## 1. Resumo Executivo

A FASE 3.9.1 implementou o motor de migração transacional responsável por converter cofres legados V1 (formados por `senha_mestra.txt`, `salt.bin` e `senhas.dat`) para o contêiner criptográfico unificado V2 (`vault.dat`, magic `VAULTV02`).

A implementação atende integralmente a todas as diretrizes de segurança, resiliência e integridade estabelecidas na FASE 3.9.0:
1. **Serialização Canônica Independente de Compilador (`REGSV001`):** Substituição do dumping direto de structs C por serialização little-endian com prefixos de comprimento e limites estritos.
2. **Exigência Inegociável de Hardware V2:** A migração requer a derivação da chave estável de hardware `K_hw` com o dispositivo físico ou simulador via protocolo V2 (`LIVENESS` e `KEY`). Não é permitido migrar com fator de hardware nulo ou mock trivial.
3. **Fluxo de Confirmação da Recovery Key com Zero Disco:** A chave mnemônica BIP-39 de 24 palavras para o Slot 1 é gerada em memória segura (`sodium_mlock`) e exige confirmação interativa do usuário. Nenhum dado sensível ou mnemônico é gravado em disco desprotegido.
4. **Smoke Test em Memória Pré-Commit:** Antes de qualquer alteração de estado no disco, o contêiner gerado é testado via descriptografia completa de ambos os slots (Slot 0 e Slot 1) e comparação registro a registro.
5. **Journal Transacional e Resiliência a Falhas:** Máquina de estados baseada em Write-Ahead Journaling (`MIGRJRN2`) com CRC-32 e Ponto de Não Retorno (*Point of No Return*), garantindo rollback determinístico antes do commit e roll-forward após o commit.

---

## 2. Componentes Desenvolvidos

### 2.1 Esquema Canônico de Registros (`core/crypto_v2/record_payload_v2.h` e `.c`)
- **Magic:** `REGSV001` (8 bytes).
- **Versão do Esquema:** `1` (uint32 little-endian).
- **Limites Defensivos:** Até 100.000 registros; payload limitado a 64 MiB; serviços e usuários limitados a 255 bytes; senhas limitadas a 512 bytes.
- **Isolamento de Memória:** Funções de limpeza garantem que todos os campos em memória sejam zerados com `sodium_memzero()` ao término da transação.

### 2.2 Journal Transacional de Migração (`core/migration_v2/migration_journal.h` e `.c`)
- **Magic:** `MIGRJRN2` (8 bytes).
- **Estados:**
  - `MIGR_STATE_INIT`: Inicialização e lock exclusivo.
  - `MIGR_STATE_STAGED`: `vault.dat.new` gravado e verificado via smoke test.
  - `MIGR_STATE_BACKUP_VERIFIED`: Cópia de segurança V1 validada via SHA-256 em diretório `0700`.
  - `MIGR_STATE_COMMITTED`: Ponto de Não Retorno. V2 é oficialmente o cofre ativo.
  - `MIGR_STATE_FINALIZED`: Arquivos V1 limpos e journal finalizado.
- **Integridade:** Checksum CRC-32 (IEEE 802.3) calculado via `offsetof(MigrationJournal, crc32)`, imune a diferenças de alinhamento e padding.

### 2.3 Motor de Migração Transacional (`core/migration_v2/migration.h` e `.c`)
- Executa a migração em 23 passos auditáveis com lock exclusivo (`flock(migration.lock)`).
- Suporte a hooks de injeção de falhas (`MIGRATION_FAULT_INJECT_POINT`) para validação de quedas do processo.
- Criação de backup pré-migração com permissões estritas `0700` no diretório e `0600` nos arquivos.

---

## 3. Validação e Bateria de Testes

### 3.1 Testes Unitários e de Integração (`tests/test_migration_v2.c`)
Compilado com AddressSanitizer (`-fsanitize=address`) e UndefinedBehaviorSanitizer (`-fsanitize=undefined`):
- **40 asserções verificadas:**
  - Validação da independência de ABI e endianness no serializador `REGSV001`.
  - Rejeição de registros corrompidos e payloads truncados.
  - Cálculo e verificação de integridade do CRC-32 do journal.
  - Ciclo completo de migração E2E com pseudo-terminais (PTY) simulando hardware V1 e V2.
  - Validação do fluxo de confirmação da Recovery Key (rejeição em caso de discrepância e aceitação quando confirmada).
  - Rejeição em caso de senha mestra incorreta.
  - Rejeição em caso de ausência de hardware V1 ou falha no handshake V2.
  - Rejeição de tentativas de downgrade ou migração duplicada.
  - Suporte a caracteres UTF-8 e emojis nos campos de registro.
  - Migração de cofre vazio sem registros.
  - Exclusão mútua de migrações concorrentes via `flock`.
- **Resultado:** 100% de aprovação, 0 memory leaks, 0 undefined behaviors.

### 3.2 Injeção de Falhas Reais com `SIGKILL` (`tests/test_migration_fault_injection.py`)
Utilizando um helper compilado (`helper_crash_migration`) que executa a migração e aciona `raise(SIGKILL)` nos pontos de falha:
- **Ponto 1 (`CRASH_BEFORE_V2_WRITE`):** V1 original intacto; sem artefatos residuais.
- **Ponto 2 (`CRASH_DURING_V2_WRITE`):** `vault.dat.new` incompleto removido com sucesso no rollback.
- **Ponto 3 (`CRASH_AFTER_V2_STAGED`):** Rollback limpa `vault.dat.new`; V1 intacto.
- **Ponto 4 (`CRASH_DURING_BACKUP`):** Backup incompleto limpo no rollback; V1 intacto.
- **Ponto 5 (`CRASH_AFTER_BACKUP_VERIFIED`):** Rollback restaura estado inicial V1 íntegro.
- **Ponto 6 (`CRASH_AFTER_JOURNAL_COMMITTED`):** Ponto de Não Retorno! Roll-forward conclui `rename("vault.dat.new", "vault.dat")` e limpa V1 residual. Cofre V2 fica 100% íntegro e desbloqueável.
- **Ponto 7 (`CRASH_AFTER_V2_RENAMED`):** Roll-forward limpa V1 residual; V2 íntegro e operacional.
- **Ponto 8 (`CRASH_DURING_V1_CLEANUP`):** Roll-forward limpa arquivos residuais restantes; V2 íntegro.
- **Concorrência (`CONCURRENCY_LOCKING`):** Segunda instância rejeitada com erro de lock.
- **Resultado:** 100% dos testes de crash e recuperação aprovados.

---

## 4. Regressão e Compatibilidade Geral

Todos os testes de regressão anteriores foram reexecutados e aprovados:
- `test_v2_sanitize`: 107 asserções aprovadas.
- `test_hw_v2_sanitize`: 45 asserções aprovadas.
- `test_recovery_v2_sanitize`: 43 asserções aprovadas.
- `test_hardware_v2.py`: 8 testes aprovados.
- `test_firmware_compatibility.py`: 6 testes aprovados.
- `test_transactional_rotation.py`: 4 testes aprovados.
- Binário principal `gerenciador_senhas`: compilação limpa sem avisos.

---

## 5. Limitações e Observações Técnicas

1. **Escopo Restrito ao Backend:** A interface gráfica JavaFX ainda opera sob o protocolo de hardware anterior e não foi modificada nesta fase.
2. **Ambiente Seguro de Testes:** Todas as validações foram realizadas exclusivamente em diretórios temporários (`/tmp/`), sem tocar em dados reais de usuários (`~/.gerenciador_senhas/`).
3. **Commit Pendente:** Nenhum commit Git foi realizado, aguardando aprovação explícita do usuário.
