# Relatório Arquitetural e Plano de Implementação (FASE 3.5)

**Data:** 12 de novembro de 2026  
**Autor:** Engenheiro de Segurança de Software / DeepMind Agentic Assistant  
**Status:** Análise Concluída — Aguardando Aprovação Humana para Início da FASE 3.6  

---

## 1. Diagnóstico da Arquitetura Atual

A inspeção técnica detalhada realizada no monorepo (`core/`, `desktop/`, `firmware/`, `tests/`) confirmou os seguintes fatos concretos sobre o sistema:

### 1.1. Fatos Confirmados no Código
1. **Derivação Monolítica em C (`core/autenticacao.c`):**
   - O KDF por software executa `crypto_pwhash()` com Argon2id (`OPSLIMIT_INTERACTIVE`, `MEMLIMIT_INTERACTIVE`) sobre `senha` e `salt` (16 bytes), gerando 32 bytes de `chave_software`.
   - O backend envia os 16 bytes de `salt` convertidos em 32 hexadecimais para `/dev/ttyACM0` via `hardware_obter_chave()`.
   - O hardware responde 64 hexadecimais (32 bytes de `resposta_hardware`).
   - A chave final de decifração é o XOR direto:
     $$\text{Chave Final} = \text{chave\_software} \oplus \text{resposta\_hardware}$$
2. **Algoritmo Real do Firmware MicroPython (`firmware/pico-w/main.py`):**
   - O firmware executa:
     $$\text{Digest} = \text{SHA256}(\text{DEVICE\_SECRET\_KEY} \parallel \text{salt})$$
   - **Fato Crítico:** Isso **não é** HMAC-SHA256 padronizado (RFC 2104). É SHA-256 concatenado simples.
3. **Persistência em Disco (`core/arquivo.c`):**
   - Três arquivos separados em `~/.gerenciador_senhas/`: `salt.bin` (16 bytes brutos), `senha_mestra.txt` (string hash Argon2id) e `senhas.dat` (24 bytes nonce + XSalsa20-Poly1305 ciphertext).
   - Não há magic header, não há versão de formato, não há metadados autenticados no arquivo cifrado.
4. **Comunicação IPC V2 (`core/main.c` e `desktop/BackendService.java`):**
   - Protocolo robusto em Base64 via `stdin`/`stdout`, imune a injeções de pipe e quebras de linha, com timeouts diferenciados (10s, 15s, 30s) e exclusão de credenciais em `argv`.
5. **Controle Transacional WAL (`core/transacao.c`):**
   - Write-Ahead Journaling (`rotation.journal`, versão 2) com manifestos SHA-256 de geração antiga e nova, barreira de `fsync()` no diretório e recuperação idempotente.
6. **Interface JavaFX (`desktop/MainApp.java`):**
   - A interface bloqueia sumariamente o botão "Desbloquear" se o Pico W não estiver conectado em `/dev/ttyACM0`. Não há mecanismo para recuperação sem o hardware.

---

## 2. Vulnerabilidades e Limitações Confirmadas

| Identificador | Severidade | Vulnerabilidade / Limitação Confirmada | Impacto Real no Sistema |
| :--- | :---: | :--- | :--- |
| **VULN-04** | **Alta** | **Desafio Serial Determinístico (Sem Anti-Replay)** | Como o `salt` só muda em rotação de senha, o desafio serial é idêntico em todas as autenticações. Qualquer processo local com acesso a `/dev/ttyACM0` pode capturar a resposta uma vez e reproduzi-la indefinidamente sem o Pico W. |
| **LIMIT-02** | **Crítica** | **Ausência Total de Mecanismo de Recuperação de Emergência** | Se a placa queimar, for roubada ou a flash corromper, **100% das senhas do usuário são permanentemente perdidas**. |
| **LIMIT-03** | **Média** | **Cifragem Direta sem Separação de DEK (Falta de Key Wrapping)** | A mesma chave derivada do usuário decifra o banco todo. Não há como adicionar ou revogar fatores de autenticação sem re-encriptar todo o cofre. |
| **LIMIT-04** | **Média** | **Flash SPI Externa Não-Protegida no RP2040** | O RP2040 carrega `device_config.py` de um chip SPI externo. Um atacante com posse física e analisador lógico pode extrair o segredo lendo os pinos SPI durante a inicialização. |
| **DIVERG-01**| **Informativa** | **Divergência SHA256 Concatenado vs. HMAC-SHA256** | O firmware legado não utiliza RFC 2104. Corrigir o algoritmo para HMAC quebraria imediatamente o cofre de todos os usuários existentes. |

---

## 3. Comparação de Alternativas Arquiteturais

### 3.1. Canal Serial: Alternativa A (HMAC/HKDF) vs. Alternativa B (Sessão Cifrada ChaCha-Noise)
- **Alternativa A (Recomendada):** Autenticação de Liveness mútua baseada em nonces aleatórios com HMAC-SHA256 e HKDF-SHA256.
  - *Vantagens:* Suportada nativamente pelo MicroPython (`uhashlib`), consome < 1 KB de RAM, execução em menos de 5 ms, elimina 100% de replay e emulação estática.
  - *Limitação:* Tráfego em trânsito no barramento USB local não possui confidencialidade (mitigado pelo fato de que quem tem root no host já pode ler a RAM do processo).
- **Alternativa B:** Sessão criptográfica com handshake ECDH X25519 e cifra de fluxo ChaCha20-Poly1305.
  - *Desvantagens:* Incompatível com o MicroPython oficial no RP2040 (exige C-modules compilados ou Python puro lento com alto uso de heap); não protege se o atacante for root (pode interceptar a RAM do host antes da cifragem).

### 3.2. Formato do Cofre: Três Arquivos (V1) vs. Contêiner Unificado com Slots (V2)
- **Formato V2 Unificado (Recomendado):** Arquivo único autocontido `vault.dat` com Magic `VAULTV02`, metadados autenticados como AAD, DEK de 256 bits independente e dois slots de encapsulamento: Slot 0 (Senha + Hardware) e Slot 1 (Recovery Key BIP-39).
  - *Vantagens:* Atomicidade real por `rename()` em arquivo único; metadados imunes a tampering; rotação de senha instantânea sem re-encriptar gigabytes de credenciais; suporte a recuperação por hardware ou mnemônico.

---

## 4. Arquitetura V2 Recomendada

```mermaid
graph TD
    subgraph CofreV2 ["Contêiner Unificado V2 (vault.dat)"]
        H["Cabeçalho Autenticado (AAD):<br/>Magic VAULTV02 + UUID + Salt + KDF Params"]
        S0["Slot 0: Senha + Hardware V2<br/>Wrapped DEK via HKDF(Argon2id ⊕ K_hw)"]
        S1["Slot 1: Emergency Recovery Key<br/>Wrapped DEK via HKDF(BIP-39 Mnemonic)"]
        Payload["Payload Cifrado: Registros serializados cifrados com a DEK"]
        MAC["Poly1305 MAC: Autentica Payload + Cabeçalho AAD"]
    end

    subgraph ModosAcesso ["Modos de Desbloqueio"]
        M1["Desbloqueio Diário: Senha Mestra + Pico W (Slot 0)"]
        M2["Recuperação de Desastre: 24 Palavras BIP-39 (Slot 1)"]
    end

    M1 --> S0
    M2 --> S1
    S0 -->|"Desencapsula"| DEK["Data Encryption Key (DEK)"]
    S1 -->|"Desencapsula"| DEK
    DEK --> Payload
```

---

## 5. Fluxos Operacionais

### 5.1. Fluxo de Autenticação com Liveness (Anti-Replay)
1. **Host $\rightarrow$ Pico W:** Envia `V2_HELLO` com nonce aleatório fresco de 256 bits do host ($N_{host}$) e timestamp.
2. **Pico W $\rightarrow$ Host:** Gera nonce aleatório fresco do token ($N_{token}$), calcula $\text{Auth\_Tag} = \text{HMAC-SHA256}(K_{auth}, N_{host} \parallel N_{token})$ e responde `V2_LIVENESS`.
3. **Host:** Valida a `Auth_Tag`. Se conferir, o token físico está presente e vivo no milissegundo atual.
4. **Host $\rightarrow$ Pico W:** Envia `V2_DERIVE` solicitando a derivação para o salt do cofre.
5. **Pico W $\rightarrow$ Host:** Computa $K_{hw} = \text{HKDF}(K_{device}, Salt_{vault}, \text{"VAULT_STORAGE_FACTOR_V2"})$ e entrega o fator estável.
6. **Host:** Combina $K_{Argon2id} \oplus K_{hw}$, desencapsula o Slot 0, obtém a DEK e decifra os registros.

### 5.2. Fluxo de Recuperação (Dispositivo Quebrado / Extraviado)
1. O usuário clica em *"Recuperar cofre sem chave física"* na interface JavaFX.
2. A interface solicita as 24 palavras da Emergency Recovery Key.
3. O software valida o checksum BIP-39 em memória.
4. O backend deriva $K_{slot1} = \text{HKDF}(\text{Recovery Key}, Salt_{slot1})$ e desencapsula a DEK do Slot 1.
5. O cofre é decifrado e exibido com aviso de **Modo de Emergência**.
6. O software orienta o usuário a conectar uma nova placa Pico W e gera um novo cartão de 24 palavras para substituir o slot de recuperação.

### 5.3. Fluxo de Migração Transacional V1 $\rightarrow$ V2
1. O usuário aciona voluntariamente a migração.
2. O cofre V1 é autenticado e decifrado em memória protegida com `sodium_mlock()`.
3. O backend cria um backup integral e intacto do cofre V1 em `~/.gerenciador_senhas/backup_pre_v2_<timestamp>/`.
4. Uma nova DEK de 256 bits é gerada aleatoriamente.
5. As 24 palavras da Recovery Key são geradas e confirmadas interativamente pelo usuário.
6. O arquivo temporário `vault.dat.new` é gravado no disco com os Slots 0 e 1 e o payload cifrado.
7. O software executa validação criptográfica (smoke test) abrindo `vault.dat.new` a partir do disco.
8. O motor WAL grava o journal `COMMITTED` com barreira de `fsync()`.
9. Os arquivos V1 são arquivados e `vault.dat.new` é renomeado atomicamente para `vault.dat`.

---

## 6. Plano de Testes Detalhado

| Categoria | Descrição do Teste | Ambiente de Execução |
| :--- | :--- | :---: |
| **Unitários Criptográficos** | Vetores de teste conhecidos de HKDF-SHA256, HMAC-SHA256, Argon2id e BIP-39 checksum. | Fedora (Sem hardware) |
| **Simulação de Liveness** | Emulador PTY virtual simulando nonces repetidos, desafios malformados e timeouts. | Fedora (Sem hardware) |
| **Resistência a Replay** | Reenvio de mensagens capturadas em sessões anteriores; asserção de rejeição imediata. | Fedora (Sem hardware) |
| **Recuperação de Emergência** | Desbloqueio completo via Slot 1 (BIP-39) sem dispositivo serial presente. | Fedora (Sem hardware) |
| **Injeção de Falhas no WAL** | Quedas forçadas (`SIGKILL`) antes do commit, durante escrita e pós-commit na migração V1 $\rightarrow$ V2. | Fedora (Sem hardware) |
| **Detecção e Rejeição de Downgrade**| Tentativa forçada de abrir cofre V2 através de rotinas V1; asserção de erro seguro. | Fedora (Sem hardware) |
| **Validação com Hardware Real** | Comunicação USB física com o Raspberry Pi Pico W executando firmware V2 MicroPython. | Requer Pico W físico conectado |
| **Fuzzing de Parser Serial** | Injeção de sequências aleatórias e bytes inválidos na porta serial do microcontrolador. | Requer Pico W físico conectado |

---

## 7. Plano de Implementação Incremental (Fases 3.6 a 3.10)

```mermaid
flowchart TD
    F36["FASE 3.6: Fundação Criptográfica V2 (Core)<br/>- Primitivas HKDF-SHA256 e BIP-39<br/>- Estrutura de dados do contêiner V2<br/>- Suíte de vetores de teste unitários (Sem tocar em cofres)"]
    
    F37["FASE 3.7: Protocolo de Hardware V2 (Firmware)<br/>- Firmware V2 com Liveness dinâmico e Rate Limiting<br/>- Negociação de versão de protocolo no backend C<br/>- Testes em PTY virtual e validação física"]
    
    F38["FASE 3.8: Sistema de Recuperação Emergencial (Core)<br/>- Key Wrapping Slots (Slot 0 e Slot 1)<br/>- Gerador e validador BIP-39 em C<br/>- Testes de desencapsulamento sem hardware"]
    
    F39["FASE 3.9: Migração Transacional V1 → V2<br/>- Motor transacional com Two-Phase Commit<br/>- Backup criptografado de quarentena V1<br/>- Suíte automatizada de injeção de falhas"]
    
    F40["FASE 3.10: Integração com Frontend JavaFX<br/>- Tela de cerimônia da Recovery Key com desafio interativo<br/>- Fluxo de recuperação de emergência na UI<br/>- Banner de convite para migração"]

    F36 --> F37
    F37 --> F38
    F38 --> F39
    F39 --> F40
```

---

## 8. Questões Fundamentais que Exigem Decisão Humana

Antes de prosseguirmos para a implementação do código na **FASE 3.6**, solicitamos a manifestação e direcionamento do usuário sobre os seguintes pontos estratégicos:

1. **Aprovação da Alternativa A para a Comunicação Serial:**
   - *Decisão:* Concorda em utilizar o Protocolo Estruturado com Nonces frescos, HMAC-SHA256 e HKDF-SHA256 (Alternativa A), evitando as complexidades e o alto consumo de RAM de um canal cifrado com cifras não-nativas em MicroPython?
2. **Formato Mnemônico da Recovery Key:**
   - *Decisão:* Aprova a adoção do padrão **BIP-39 de 24 palavras** (com checksum integrado de 8 bits e 256 bits de entropia) para a representação da Recovery Key? Prefere lista de palavras em **Inglês** (compatibilidade universal) ou **Português**?
3. **Comportamento Pós-Recuperação:**
   - *Decisão:* Quando o usuário recupera o cofre via Recovery Key, o sistema deve **obrigar** a vinculação imediata de um novo Pico W antes de permitir novas alterações, ou deve permitir um modo somente-software temporário?
4. **Política de Retenção do Backup V1:**
   - *Decisão:* O backup criptografado do cofre V1 arquivado durante a migração deve ser mantido indefinidamente na pasta `~/.gerenciador_senhas/backup_pre_v2_<timestamp>/` ou excluído automaticamente após um período configurável?
