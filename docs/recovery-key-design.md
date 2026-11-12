# Sistema de Recuperação Emergencial: Emergency Recovery Key (ERK)

## 1. O Problema de Disponibilidade no Modelo 2FA Físico

O modelo de segurança do gerenciador de senhas exige a presença física de um microcontrolador Raspberry Pi Pico W como segundo fator obrigatório. No entanto, tokens físicos estão sujeitos a contingências da vida real:
- Extravio acidental ou furto de mochila.
- Falha elétrica, sobretensão na porta USB ou queima de componente por estática.
- Oxidação de trilhas metálicas ou conector Micro-USB quebrado.
- Corrupção da memória flash SPI do microcontrolador.

No protocolo legado (V1), a ocorrência de qualquer um desses eventos resulta na **perda definitiva e irreversível de todas as credenciais do usuário**. Um sistema de segurança robusto não pode tolerar um ponto único de falha de disponibilidade.

---

## 2. Arquitetura da Emergency Recovery Key (ERK)

A solução arquitetural recomendada baseia-se na separação entre a **Data Encryption Key (DEK)** e os **Mecanismos de Encapsulamento de Chave (Key Wrapping)**, formalizada no formato de cofre V2 ([`vault-v2-format.md`](vault-v2-format.md)).

```mermaid
flowchart TD
    DEK["Data Encryption Key (DEK)<br/>Chave Mestra de 256 bits"]
    
    subgraph AcessoRotineiro ["Acesso Rotineiro (Slot 0)"]
        P1["Senha Mestra"]
        P2["Pico W V2 (Hardware)"]
        K1["K_slot0 = HKDF(Argon2id(Senha) ⊕ K_hw)"]
        P1 --> K1
        P2 --> K1
        K1 -->|"Desencapsula"| DEK
    end

    subgraph AcessoRecuperacao ["Acesso de Recuperação de Emergência (Slot 1)"]
        R1["Recovery Key (24 palavras BIP-39)<br/>256 bits de pura entropia CSPRNG"]
        K2["K_slot1 = HKDF(R1, Salt)"]
        R1 --> K2
        K2 -->|"Desencapsula (Sem o Pico W)"| DEK
    end

    DEK -->|"Decifra"| Payload["Registros de Senhas do Cofre"]
```

### 2.1. Nível Criptográfico e Entropia da Chave
- **Geração:** A Recovery Key é gerada por CSPRNG criptograficamente seguro via `randombytes_buf()` da libsodium:
  $$\text{ERK} \leftarrow \text{randombytes}(32) \quad \text{(256 bits de entropia)}$$
- **Inviolabilidade:** 256 bits de entropia pura tornam qualquer ataque de força bruta computacionalmente impossível ($2^{256}$ operações), inviabilizando quebras offline mesmo com clusters de computação de alto desempenho.
- **Não Utilização de Perguntas Pessoais:** O sistema rejeita explicitamente perguntas de segurança ("qual o nome do seu primeiro animal"), pois estas possuem baixa entropia e são vulneráveis a engenharia social e OSINT.

---

## 3. Representação Humana: Padrão Mnemônico BIP-39

Para viabilizar que o usuário transcreva a chave com precisão humana em papel, adota-se a representação mnemônica padronizada **BIP-39** (24 palavras):

1. **Entropia Bruta:** 256 bits aleatórios.
2. **Soma de Verificação (Checksum):** Os primeiros 8 bits do hash SHA-256 da entropia são anexados ao final:
   $$256 \text{ bits de entropia} + 8 \text{ bits de checksum} = 264 \text{ bits}$$
3. **Mapeamento em Palavras:** Os 264 bits são divididos em 24 grupos de 11 bits ($24 \times 11 = 264$). Cada valor entre $0$ e $2047$ indexa uma palavra da lista padrão oficial BIP-39 (com suporte a listas em português e inglês).

### Exemplo Ilustrativo de Chave de Recuperação:
```text
solar  floresta  espelho  diamante  antena  castelo
trovao  oceano   martelo  planeta   viagem  silencio
janela  horizonte relogio  montanha  moeda   orvalho
navio   estrela  campo    safira    nuvem   vitoria
```

### Vantagens do Checksum Integrado:
- Se o usuário cometer um erro de digitação ao transcrever ou recuperar uma única letra ou palavra, o algoritmo detecta o erro **antes de tentar operações criptográficas**, informando exatamente qual palavra está incorreta.

---

## 4. Cerimônia de Provisionamento e Confirmação Obrigatória

Para impedir que o usuário ignore a geração da chave de emergência:

1. **Apresentação em Tela Segura:** A interface gráfica exibe a chave em uma grade clara e numerada de 1 a 24.
2. **Instruções de Custódia Física:** A aplicação instrui:
   - *"Anote as 24 palavras em papel com caneta indelével."*
   - *"NUNCA tire print de tela, foto com celular ou salve em bloco de notas na nuvem."*
   - *"Guarde este papel junto com seus documentos físicos mais importantes."*
3. **Desafio de Confirmação Obrigatória (Verification Challenge):**
   - O botão "Prosseguir" permanece bloqueado.
   - O aplicativo solicita que o usuário confirme 3 ou 4 palavras sorteadas aleatoriamente (ex.: *"Digite a palavra 4, a palavra 11 e a palavra 19"*).
   - O cofre V2 só é consolidado após a confirmação bem-sucedida da anotação física.

---

## 5. Fluxo de Recuperação Passo a Passo (Dispositivo Físico Perdido)

Caso o usuário perca o Raspberry Pi Pico W, o procedimento de recuperação é direto e autônomo:

```mermaid
sequenceDiagram
    autonumber
    actor User as Usuário
    participant UI as Interface JavaFX
    participant Core as Backend em C
    participant Vault as vault.dat (V2)

    User->>UI: Clica em "Perdi meu token / Recuperar cofre"
    UI->>User: Solicita as 24 palavras da Recovery Key
    User->>UI: Insere as 24 palavras
    UI->>Core: Envia palavras via IPC V2 seguro
    Core->>Core: Valida checksum BIP-39
    Core->>Vault: Lê Slot 1 (EMERGENCY_RECOVERY)
    Core->>Core: Deriva K_slot1 e desencapsula a DEK
    Core->>Vault: Decifra registros com a DEK
    Core->>UI: Responde OK e entrega credenciais
    UI->>User: Cofre recuperado em MODO DE EMERGÊNCIA!
    Note over UI,User: UI solicita vincular um novo Pico W ou redefinir segurança
```

---

## 6. Procedimento Pós-Recuperação: Rotação Obrigatória de Fatores

Após um cofre ser aberto via Recovery Key, o dispositivo antigo é considerado permanentemente comprometido ou perdido:

1. **Invalidação do Slot Antigo:** O Slot 0 vinculado ao Pico W perdido é desativado ou sobrescrito.
2. **Vinculação de Novo Hardware:**
   - O usuário conecta uma nova placa Raspberry Pi Pico W com uma nova chave `DEVICE_SECRET_KEY`.
   - O backend gera um novo Slot 0 encapsulando a mesma DEK com o novo hardware e a nova senha mestra.
3. **Geração de Nova Recovery Key:**
   - Como a chave antiga foi digitada em um computador que pode estar sob suspeita de auditoria, uma nova Recovery Key de 24 palavras é gerada para o Slot 1.
   - O usuário anota o novo cartão e o ciclo de segurança é restabelecido.
