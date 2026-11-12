# Especificação Formal do Protocolo de Hardware V2 (`hardware-v2-protocol.md`)

**Versão do Protocolo:** 2.0.0  
**Magic Identifier:** `PICOV02`  
**Data da Especificação:** 12 de novembro de 2026  
**Status:** Implementado e Verificado em Testes Automatizados (FASE 3.7)

---

## 1. Visão Geral e Princípios de Projeto

O Protocolo de Hardware V2 estabelece a comunicação estruturada, bidirecional e segura entre o **Backend Core em C** (executando no host) e o firmware **MicroPython no Raspberry Pi Pico W** (ou microcontrolador equivalente).

### Objetivos Principais:
1. **Resistência Absoluta a Replay:** Eliminação da vulnerabilidade do protocolo V1 por meio de nonces frescos de 256 bits gerados independentemente pelo host ($N_{host}$) e pelo token ($N_{token}$).
2. **Separação Criptográfica de Funções:**
   - **Autenticação Dinâmica (Liveness):** Prova de presença ativa via HMAC-SHA256 sobre transcript de sessão.
   - **Derivação Estável (KDF):** Geração determinística do fator de cofre ($K_{hw}$) via HKDF-SHA256, condicionado ao liveness prévio.
3. **Enquadramento com Detecção de Corrupção:** Mensagens delimitadas por quebra de linha com verificação obrigatória de integridade via CRC16-CCITT.
4. **Máquina de Estados com Timeout Estrito:** Janela de sessão descartável limitada a 3,0 segundos.

---

## 2. Enquadramento e Formato de Mensagens

Todas as mensagens transitam pela porta serial USB CDC em linhas ASCII delimitadas por `\n` (máximo de 256 bytes por frame).

### Gramática do Frame Canônico:
```text
PICOV02:<SEQ>:<CMD>:<PAYLOAD>:<CRC16>\n
```

Onde:
- **`MAGIC` (`PICOV02`):** Identificador exclusivo do protocolo V2 (7 caracteres). Diferencia inequivocamente qualquer mensagem V2 de respostas V1 legadas.
- **`SEQ`:** Identificador de sequência da sessão em hexadecimal (4 caracteres: `0001` a `FFFF`).
- **`CMD`:** Verbo do comando em letras maiúsculas:
  - `HELLO`: Iniciação de sessão e desafio do host.
  - `LIVENESS`: Resposta com nonce do dispositivo e autenticação.
  - `DERIVE`: Solicitação de derivação estável de fator de cofre.
  - `KEY`: Entrega do fator de cofre autenticado.
  - `ERROR`: Mensagem de erro estruturada.
- **`PAYLOAD`:** Campos de dados específicos do comando separados por ponto e vírgula `;`.
- **`CRC16`:** Checksum CRC16-CCITT (Polinômio 0x1021, valor inicial 0xFFFF) em hexadecimal de 4 caracteres, computado sobre todos os caracteres anteriores do frame até o `:` final inclusive.

---

## 3. Comandos e Fluxo da Sessão

```mermaid
sequenceDiagram
    autonumber
    participant Host as Backend Core (C / libsodium)
    participant Device as Raspberry Pi Pico W (MicroPython V2)

    Note over Host,Device: 1. Fase de Handshake e Prova de Presença (Liveness)
    Host->>Device: PICOV02:SEQ:HELLO:N_host;Timestamp:CRC16
    Device->>Host: PICOV02:SEQ:LIVENESS:N_token;Auth_Tag:CRC16
    Note over Host: Host valida Auth_Tag com K_auth e Transcript

    Note over Host,Device: 2. Fase de Derivação Estável (Janela de 3.0s)
    Host->>Device: PICOV02:SEQ:DERIVE:Vault_Salt;Vault_UUID;Transcript_Hash:CRC16
    Device->>Host: PICOV02:SEQ:KEY:K_hw;Key_Tag:CRC16
    Note over Device: Dispositivo encerra a sessão e retorna ao estado IDLE
```

### 3.1. Mensagem 1: `HELLO` (Host $\rightarrow$ Dispositivo)
- **Comando:** `HELLO`
- **Formato:** `PICOV02:<SEQ>:HELLO:<N_HOST>;<TIMESTAMP>:<CRC16>\n`
- **Campos:**
  - `N_HOST`: 32 bytes (64 caracteres hexadecimais minúsculos) gerados via CSPRNG da libsodium (`randombytes_buf`).
  - `TIMESTAMP`: 8 bytes (16 caracteres hexadecimais) com o timestamp Unix em segundos.
- **Efeito no Dispositivo:**
  - Gera $N_{token}$ fresco via CSPRNG de hardware.
  - Constrói $Transcript = N_{host} \parallel N_{token} \parallel \text{"password-manager/v2/hardware/liveness"}$.
  - Computa $Auth\_Tag = \text{HMAC-SHA256}(K_{auth}, Transcript)$.
  - Armazena $Transcript\_Hash = \text{SHA256}(Transcript)$.
  - Transiciona para `STATE_LIVENESS_ISSUED` e inicia temporizador de 3,0 segundos.

### 3.2. Mensagem 2: `LIVENESS` (Dispositivo $\rightarrow$ Host)
- **Comando:** `LIVENESS`
- **Formato:** `PICOV02:<SEQ>:LIVENESS:<N_TOKEN>;<AUTH_TAG>:<CRC16>\n`
- **Campos:**
  - `N_TOKEN`: 32 bytes (64 caracteres hexadecimais) de aleatoriedade do token.
  - `AUTH_TAG`: 32 bytes (64 caracteres hexadecimais) da tag HMAC de autenticação.
- **Validação no Host:**
  - Valida o CRC16 e a sequência `SEQ`.
  - **Nota de Auditoria Criptográfica (FASE 3.7.1):** Quando operando sem chave simétrica compartilhada pré-gravada no host (para evitar o comprometimento do segundo fator em caso de furto do computador), o host não valida a `AUTH_TAG` na camada serial. A autenticação do token é **diferida e confirmada pelo Poly1305 MAC do Slot 0 do cofre V2** no momento do desencapsulamento da DEK.

### 3.3. Mensagem 3: `DERIVE` (Host $\rightarrow$ Dispositivo)
- **Comando:** `DERIVE`
- **Formato:** `PICOV02:<SEQ>:DERIVE:<VAULT_SALT>;<VAULT_UUID>;<TRANSCRIPT_HASH>:<CRC16>\n`
- **Campos:**
  - `VAULT_SALT`: 32 bytes (64 caracteres hexadecimais) do salt do cofre.
  - `VAULT_UUID`: 16 bytes (32 caracteres hexadecimais) do UUID imutável do cofre.
  - `TRANSCRIPT_HASH`: 32 bytes (64 caracteres hexadecimais) do hash SHA-256 do transcript de liveness.
- **Validações no Dispositivo:**
  - O estado atual deve ser `STATE_LIVENESS_ISSUED`.
  - A sequência deve coincidir com a sessão ativa.
  - O tempo decorrido desde o `HELLO` deve ser $\le 3{,}0$ segundos.
  - O `TRANSCRIPT_HASH` deve conferir estritamente com o armazenado na sessão.
- **Cálculo Criptográfico:**
  $$K_{hw} = \text{HKDF-SHA256}(Salt_{vault}, K_{kdf}, UUID_{vault} \parallel \text{"password-manager/v2/hardware-factor"}, 32)$$
  $$Key\_Tag = \text{HMAC-SHA256}(K_{auth}, K_{hw} \parallel Transcript\_Hash)$$

### 3.4. Mensagem 4: `KEY` (Dispositivo $\rightarrow$ Host)
- **Comando:** `KEY`
- **Formato:** `PICOV02:<SEQ>:KEY:<K_HW>;<KEY_TAG>:<CRC16>\n`
- **Campos:**
  - `K_HW`: 32 bytes (64 caracteres hexadecimais) do fator estável derivado.
  - `KEY_TAG`: 32 bytes (64 caracteres hexadecimais) autenticando o fator e vinculando-o à sessão.
- **Ação:** O dispositivo zera buffers intermediários e retorna ao estado `STATE_IDLE`.

---

## 4. Máquina de Estados do Dispositivo

```mermaid
stateDiagram-v2
    [*] --> STATE_IDLE
    STATE_IDLE --> STATE_LIVENESS_ISSUED: Recebe HELLO válido
    STATE_IDLE --> STATE_IDLE: Comando inesperado (Retorna ERR_BAD_STATE)
    
    STATE_LIVENESS_ISSUED --> STATE_IDLE: Recebe DERIVE válido (Emite KEY)
    STATE_LIVENESS_ISSUED --> STATE_IDLE: Timeout > 3.0s (Retorna ERR_TIMEOUT)
    STATE_LIVENESS_ISSUED --> STATE_IDLE: Transcript_Hash divergente (Retorna ERR_BAD_STATE)
    STATE_LIVENESS_ISSUED --> STATE_IDLE: Novo HELLO (Reinicia sessão)
```

---

## 5. Mensagens de Erro Estruturadas

Em qualquer caso de falha de parsing, CRC, estado ou tempo, o frame de erro é emitido:
```text
PICOV02:<SEQ>:ERROR:<CODIGO>:<DESCRICAO>:<CRC16>\n
```

Códigos padronizados:
- `ERR_BAD_MAGIC`: Magic diferente de `PICOV02`.
- `ERR_BAD_CRC`: Checksum CRC16 divergente.
- `ERR_BAD_STATE`: Comando recebido em estado inadequado da máquina.
- `ERR_TIMEOUT`: Janela de liveness excedeu 3,0 segundos.
- `ERR_MALFORMED`: Tamanho incorreto de campos ou caracteres hexadecimais inválidos.
- `ERR_RATE_LIMIT`: Tentativa efetuada em intervalo inferior ao mínimo configurado.
- `ERR_CONFIG`: Segredo do dispositivo ausente ou mal configurado.
- `ERR_INTERNAL`: Erro no gerador de números aleatórios ou falha de sistema.
