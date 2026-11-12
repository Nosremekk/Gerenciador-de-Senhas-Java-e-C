# Estratégia de Migração Transacional V1 $\rightarrow$ V2

## 1. Princípios e Requisitos da Migração

A migração de um cofre legado (V1) para o novo formato unificado (V2) é uma operação crítica de reestruturação criptográfica. Para assegurar que nenhum dado seja corrompido ou perdido sob nenhuma circunstância, o processo obedece a 10 requisitos inegociáveis:

1. **Autenticação Prévia Obrigatória:** A migração exige autenticação completa com a senha mestra legítima e o token físico V1 conectado e validado.
2. **Descriptografia Exclusiva em Memória Protegida:** A base de registros só existe decifrada em memória RAM com páginas travadas contra swap (`sodium_mlock`). Nenhuma credencial intermediária toca o disco em texto claro.
3. **Estruturação do Formato V2:** Geração de um novo identificador único (UUIDv4), nova DEK de 256 bits e preparação do cabeçalho unificado com Slots.
4. **Geração e Confirmação da Recovery Key:** O cofre V2 não é consolidado sem que o usuário visualize e confirme interativamente a anotação da sua Emergency Recovery Key de 24 palavras.
5. **Validação Criptográfica Pré-Substituição (Smoke Test):** O novo arquivo V2 gravado em disco temporário DEVE ser lido de volta do disco e desencapsulado/decifrado antes de tocar nos arquivos canônicos.
6. **Backup Criptografado Intacto do Formato V1:** Antes de qualquer alteração, o conjunto de arquivos V1 (`senhas.dat`, `salt.bin`, `senha_mestra.txt`) é copiado para uma pasta de backup de quarentena read-only: `~/.gerenciador_senhas/backup_pre_v2_<timestamp>/`.
7. **Escrita Atômica e Barreira de Fsync:** Utilização de arquivos temporários (`.tmp`), chamadas `fsync()` no descritor de arquivo e `fsync()` no diretório pai (`O_DIRECTORY`).
8. **Resiliência a Quedas de Energia:** Integração direta com a máquina de estados do Write-Ahead Journaling (WAL) implementado na FASE 3.3.
9. **Recuperação Determinística Pós-Crash:** Se o computador desligar em qualquer nanossegundo durante a migração, a reinicialização restabelece o estado coerente sem ambiguidade.
10. **Garantia de Não-Perda de Registros:** Comparação estrita do número e integridade dos registros desserializados entre V1 e V2.

---

## 2. Máquina de Estados da Migração Transacional

```mermaid
stateDiagram-v2
    [*] --> V1_CANONICAL
    
    V1_CANONICAL --> AUTHENTICATED: 1. Autenticar senha mestra + Pico W V1
    
    AUTHENTICATED --> DECRYPTED_RAM: 2. Decifrar registros em RAM (sodium_mlock)\nContar N registros ativos
    
    DECRYPTED_RAM --> BACKUP_CREATED: 3. Criar backup criptografado V1 em pasta protegida (0700)\nfsync(dir_backup)
    
    BACKUP_CREATED --> RECOVERY_CONFIRMED: 4. Gerar DEK e Recovery Key\nUsuário confirma as palavras na UI
    
    RECOVERY_CONFIRMED --> V2_STAGED: 5. Criar vault.dat.new com Slots 0 e 1\n6. fsync(vault.dat.new)\n7. Validação Criptográfica de vault.dat.new no disco
    
    V2_STAGED --> MIGRATION_COMMITTED: 8. Gravar rotation.journal (TX_STATE_COMMITTED)\nfsync(journal) + fsync(dir) [PONTO DE NÃO-RETORNO]
    
    MIGRATION_COMMITTED --> V2_FINALIZED: 9. Mover arquivos V1 para .v1_legacy\n10. Mover vault.dat.new para vault.dat canônico\n11. fsync(dir)
    
    V2_FINALIZED --> V2_ACTIVE: 12. Remover arquivos temporários e journal\nfsync(dir)
    
    V2_ACTIVE --> [*]

    state "Falha Pré-Commit (Etapas 1 a 7)" as PreCommitFail
    DECRYPTED_RAM --> PreCommitFail: Queda / Erro / Aborto
    BACKUP_CREATED --> PreCommitFail: Queda / Erro / Aborto
    RECOVERY_CONFIRMED --> PreCommitFail: Queda / Erro / Aborto
    V2_STAGED --> PreCommitFail: Queda / Erro / Aborto
    PreCommitFail --> V1_CANONICAL: ROLLBACK:\nApagar *.new e journal.\nCofre V1 permanece 100% ativo!

    state "Falha Pós-Commit (Etapas 8 a 11)" as PostCommitFail
    MIGRATION_COMMITTED --> PostCommitFail: Queda de Energia
    V2_FINALIZED --> PostCommitFail: Queda de Energia
    PostCommitFail --> V2_ACTIVE: ROLL-FORWARD:\nFinalizar renames pendentes.\nNovo cofre V2 consolidado!
```

---

## 3. Comportamento Diante de Falhas em Cada Etapa

| Etapa da Migração | Falha Simulada / Cenário | Ação do Motor de Recuperação (WAL) | Estado Final do Cofre |
| :--- | :--- | :--- | :--- |
| **Etapa 2 (Decifra V1)** | Erro de decifragem ou senha incorreta | Interrompe imediatamente em memória. Nenhum arquivo tocado. | V1 canônico original. |
| **Etapa 3 (Criação de Backup)** | Disco cheio (`ENOSPC`) ou erro de permissão | Aborta sem alterar nada. Limpa arquivos parciais de backup. | V1 canônico original. |
| **Etapa 4 (Recovery Key)** | Usuário fecha janela ou erra palavras de confirmação | Descarta chaves da memória RAM (`sodium_memzero`). Cancela migração. | V1 canônico original. |
| **Etapa 5 (Gravação de `vault.dat.new`)** | Queda de energia ou SIGKILL durante `fwrite()` | Na reinicialização, o journal ausente ou pré-commit aciona **Rollback**: remove `vault.dat.new`. | V1 canônico original preservado. |
| **Etapa 7 (Validação Criptográfica)** | MAC inválido no arquivo `.new` gravado | Rollback imediato: deleta `vault.dat.new`. Registra alerta crítico de I/O. | V1 canônico original preservado. |
| **Etapa 8 (Commit do Journal)** | Queda de energia exatamente antes de `fsync(journal)` | Journal não possui estado `COMMITTED`: inicialização executa **Rollback**. | V1 canônico original preservado. |
| **Etapa 9 (Renomeação dos Arquivos)** | Queda de energia com `vault.dat.new` no disco e journal `COMMITTED` | Inicialização detecta `COMMITTED`: executa **Roll-Forward**, move `vault.dat.new` para `vault.dat`. | **V2 consolidado com sucesso.** |
| **Etapa 12 (Limpeza de Resíduos)** | Queda antes de apagar arquivos legados | Inicialização detecta `FINALIZED`: limpa arquivos residuais e apaga journal. | **V2 ativo e limpo.** |

---

## 4. Integração com o Motor WAL Existente

A migração utiliza a infraestrutura de transação desenvolvida na FASE 3.3 ([`core/transacao.c`](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/core/transacao.c)):
- A estrutura `RotationJournal` armazena no manifesto `gen_antiga` os hashes SHA-256 de `salt.bin`, `senha_mestra.txt` e `senhas.dat`.
- O manifesto `gen_nova` armazena o SHA-256 do novo arquivo unificado `vault.dat.new`.
- A regra de **não-ambiguidade e não-exclusão de journal corrompido** permanece rigorosamente ativa: se houver qualquer dúvida ou falha de integridade, nenhum arquivo é deletado.

---

## 5. Garantia de Preservação e Auditoria

1. **Ação Explicitamente Iniciada pelo Usuário:** A migração **nunca ocorre de forma automática ou invisível**. A interface JavaFX exibirá um banner convidativo: *"Nova versão de cofre V2 disponível com suporte a Chave de Recuperação. Deseja atualizar agora?"*
2. **Retenção de Backup V1:** O diretório de backup (`~/.gerenciador_senhas/backup_pre_v2_<timestamp>/`) só pode ser excluído manualmente pelo usuário após meses de validação, oferecendo uma garantia extra de contingência.
3. **Leitura Retroativa:** O backend C manterá o parser V1 para leitura de cofres antigos, permitindo visualização e exportação mesmo para usuários que decidirem adiar a migração.
