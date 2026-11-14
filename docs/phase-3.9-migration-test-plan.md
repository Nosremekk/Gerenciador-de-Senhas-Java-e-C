# Plano de Testes de Migração Transacional V1 $\rightarrow$ V2 (`phase-3.9-migration-test-plan.md`)

**Data:** 13 de novembro de 2026  
**Status:** Especificação de Testes para a FASE 3.9.1  
**Escopo:** Validação rigorosa e adversária do motor de migração transacional de cofres.

---

## 1. Visão Geral da Estratégia de Testes

A integridade do cofre de senhas do usuário é inegociável. Para certificar que nenhum dado possa ser corrompido, truncado ou perdido sob qualquer condição adversa (incluindo falhas de hardware, falta de memória, desligamento violento do sistema ou ataques de adulteração), este plano estabelece uma suíte de testes automatizada cobrindo **13 dimensões críticas de segurança e robustez**.

Os testes serão executados utilizando exclusivamente **cofres de teste sintéticos em diretórios temporários isolados**, sem interagir com `~/.gerenciador_senhas/` real.

---

## 2. Matriz de Casos de Teste da Migração

| ID | Cenário de Teste | Condição de Entrada / Injeção | Comportamento Esperado | Critério de Aprovação |
| :---: | :--- | :--- | :--- | :--- |
| **TC-01** | **Migração Nominal Completa** | Cofre V1 válido com 25 registros, senha mestra correta e simulador de HW V1 ativo. | Converte V1 em `vault.dat` V2, gera Recovery Key de 24 palavras, cria backup V1 intacto. | Todos os 25 registros decifrados em V2 conferem 100% com V1. V1 preservado em backup. |
| **TC-02** | **Cofre V1 Corrompido (`senhas.dat`)** | MAC Poly1305 de `senhas.dat` adulterado ou arquivo truncado no meio de um registro. | Desbloqueio V1 falha imediatamente na Etapa 2. Nenhum arquivo V2 gravado. | Retorna erro seguro `ERR_VAULT_CORRUPTED`. Arquivos V1 originais não são tocados. |
| **TC-03** | **Senha Mestra Incorreta** | Senha fornecida não confere com o hash em `senha_mestra.txt`. | Argon2id rejeita a senha na Etapa 2. Fluxo abortado antes de qualquer derivação. | Retorna `ERR_AUTH_FAILED`. Zero chaves mantidas na memória. |
| **TC-04** | **Hardware V1 Indisponível** | Porta serial virtual fechada ou timeout de 3 segundos no handshake V1. | Backend detecta timeout ou ausência do dispositivo físico. | Aborta a migração com `ERR_HARDWARE_TIMEOUT`. Estado do cofre V1 inalterado. |
| **TC-05** | **Limites Máximos de Registros** | Cofre V1 contendo exatamente 10.000 registros com campos preenchidos no tamanho máximo (49, 49, 511 B). | Converte integralmente o banco de ~6.2 MB para o payload V2 sem overflow. | Contagem de 10.000 registros preservada, tempos de I/O dentro dos limites aceitáveis. |
| **TC-06** | **Unicode, Emojis e Strings Especiais** | Credenciais contendo acentos, caracteres cirílicos, emojis e quebras de linha nas senhas. | Serialização e desserialização preservam codificação UTF-8 byte a byte. | Comparação binária de cada string no V2 corresponde exatamente à string original. |
| **TC-07** | **Injeção de Falha de Memória (`ENOMEM`)** | Simulação de falha de alocação no `malloc()` de buffers intermediários ou no `sodium_mlock`. | O processo trata a falha de memória de forma limpa, libera recursos e zera dados sensíveis. | Retorna erro de memória, não há vazamento nem estado inconsistente em disco. |
| **TC-08** | **Interrupção Abrupta (`SIGKILL`) em 8 Pontos** | Envio de `SIGKILL` em cada fase transacional da migração (pré-criação, pós-criação, pré-commit, pós-commit). | Rollback determinístico para pontos 1 a 7 (V1 permanece ativo). Roll-forward para pós-commit (V2 consolidado). | Nenhum estado corrompido ou ambíguo pós-reboot. Idempotência validada. |
| **TC-09** | **Concorrência entre Processos** | Instância concorrente tenta abrir o cofre ou iniciar outra migração com lock retido. | Segunda instância recebe bloqueio imediato por `flock`. | Retorna `ERR_CONCURRENCY` sem bloquear a primeira instância. |
| **TC-10** | **Falha de Escrita em Disco (`ENOSPC`/`EACCES`)** | Espaço insuficiente no disco durante a gravação de `vault.dat.new` ou backup com permissão negada. | Aborta a transação na fase de escrita, limpa resíduos parciais e restaura estado. | Cofre V1 original permanece intacto e funcional. |
| **TC-11** | **Integridade e Não-Sobrescrita de Backups** | Validação byte a byte do diretório `backup_pre_v2_<timestamp>/`. Tentativa de migração repetida. | Hashes SHA-256 dos 3 arquivos de backup batem com os originais. Migração duplicada recusada. | Backup preserva o cofre V1 permanentemente; tentativa secundária retorna erro explícito. |
| **TC-12** | **Desbloqueio e Recuperação via Slot 1** | Abertura do cofre V2 pós-migração utilizando a Recovery Key de 24 palavras (sem hardware). | Desencapsula a DEK pelo Slot 1 e decifra o payload perfeitamente. | Todos os registros são exibidos com êxito sem requerer o Pico W. |
| **TC-13** | **Desbloqueio e Recuperação via Slot 0** | Abertura do cofre V2 pós-migração utilizando a senha mestra e o novo protocolo V2. | Desencapsula a DEK pelo Slot 0 e decifra o payload com autenticação de AAD. | Acesso nominal validado com sucesso. |

---

## 3. Arquitetura do Harness de Testes Adversariais

Para simular o comportamento de falhas reais do sistema operacional:

```text
tests/test_migration_v2.c
├── Setup: Cria cofre V1 sintético em /tmp/vault_test_XXXXXX/
├── Testes de Sanitizers: Compilação com -fsanitize=address,undefined -g
├── Testes Unitários de Parsing e Validação: TC-02, TC-03, TC-05, TC-06, TC-12, TC-13
└── Harness de Injeção de Falhas (Python/C):
    ├── tests/helper_crash_migration.c (Intercepta pontos 1 a 8 com raise(SIGKILL))
    ├── tests/test_migration_fault_injection.py (Orquestra quedas e verifica consistência)
    └── Concorrência com processos filhos em paralelo (TC-09)
```

---

## 4. Critérios Estritos de Aceitação para a FASE 3.9.1

A migração só será considerada aprovada para consolidação quando:
1. **100% dos Casos de Teste** (TC-01 a TC-13) passarem sem nenhuma falha.
2. **Zero Erros nos Sanitizers:** Nenhum leak de memória no AddressSanitizer e nenhum comportamento indefinido no UndefinedBehaviorSanitizer.
3. **Preservação de Registros:** A integridade de 100% das senhas e metadados de credenciais for comprovada antes de qualquer exclusão dos arquivos originais.
4. **Validação do Backup:** O backup V1 for verificado como operacional através do motor de carga legado.
