# Arquitetura de Autenticação por Hardware V2 (Raspberry Pi Pico W HSM)

## 1. Contexto e Diagnóstico da Versão Atual (V1)

O sistema atual utiliza uma placa Raspberry Pi Pico W como um token físico de autenticação (Hardware Security Token / pseudo-HSM). Na implementação atual (V1):

1. **Protocolo Estático:** O host (software em C) envia pela porta serial POSIX (`/dev/ttyACM*`) o `salt` do cofre (32 bytes em hexadecimal seguido de quebra de linha).
2. **Resposta Determinística:** O firmware do Raspberry Pi Pico W processa o salt e devolve uma sequência fixa de 32 bytes hexadecimais (resposta de 32 bytes).
3. **Composição da Chave:** A chave mestra efetiva de cifragem é obtida por:
   $$K_{final} = K_{Argon2id}(P_{master}, Salt) \oplus K_{hardware}$$

### Vulnerabilidades Identificadas na V1:
- **Vulnerabilidade a Replay:** O canal serial não possui desafios aleatórios (*nonces*). Um invasor capaz de sniffar `/dev/ttyACM*` uma única vez (via `strace`, monitor serial USB ou eBPF) grava a resposta para aquele salt e passa a conseguir abrir o cofre indefinidamente sem a presença da chave física.
- **Acoplamento entre Prova de Presença e Derivação de Chave:** A mesma primitiva que atesta que o usuário está presente fornece os bytes da chave simétrica.
- **Ausência de Recovery Key:** Se a placa for perdida, roubada ou sofrer queima de hardware (sobretensão, degradação da flash), o cofre torna-se **criptograficamente irrecuperável**, resultando em perda permanente de todos os dados do usuário.
- **Limitações de Hardware do RP2040:** O microcontrolador RP2040 não possui memória flash interna, executando código via XIP (*eXecute-in-Place*) a partir de um chip SPI externo (ex.: W25Q16JV), além de não dispor de *eFuses* criptográficos ou aceleração resistente a *side-channel/tamper*.

---

## 2. Arquitetura Proposta para o Protocolo V2

A versão V2 do protocolo resolve essas deficiências separando categoricamente **derivação estável de chave** de **autenticação dinâmica com prova de presença (Liveness/Challenge-Response)**, implementando **encriptação de enlace serial** e provendo um mecanismo de **Recovery Key**.

```mermaid
sequenceDiagram
    autonumber
    participant Host as Desktop / Core (C)
    participant Pico as Pico W (HSM V2)

    Note over Host,Pico: Fase 1: Negociação de Sessão Cifrada (Noise Protocol / ECDH)
    Host->>Pico: CLIENT_HELLO(PubKey_Host_Ephemeral, Nonce_Host)
    Pico->>Host: SERVER_HELLO(PubKey_Pico_Ephemeral, Nonce_Pico, DeviceID)
    Note over Host,Pico: Estabelecimento de Canal Cifrado (ChaCha20-Poly1305)

    Note over Host,Pico: Fase 2: Prova de Presença Dinâmica (Liveness / Anti-Replay)
    Host->>Pico: ENCRYPTED[CHALLENGE(Nonce_Challenge, Timestamp)]
    Pico->>Host: ENCRYPTED[RESPONSE(HMAC(K_device_auth, Nonce_Challenge))]

    Note over Host,Pico: Fase 3: Derivação de Fator Físico Estável
    Host->>Pico: ENCRYPTED[DERIVE_KEY(Vault_Salt, App_Context)]
    Pico->>Host: ENCRYPTED[VAULT_KEY_PART(HMAC(K_device_kdf, Vault_Salt))]
```

---

## 3. Especificação Criptográfica do Protocolo V2

### 3.1. Separação de Chaves no Dispositivo
O firmware do dispositivo gerencia duas chaves internas independentes geradas por TRNG (True Random Number Generator):
1. **$K_{device\_auth}$ (32 bytes):** Chave de prova de vida e atestação. Nunca deixa o chip e não é utilizada para derivar chaves de cofre.
2. **$K_{device\_kdf}$ (32 bytes):** Chave raiz de derivação para cofres.

### 3.2. Prova de Presença (Liveness Challenge-Response)
Para evitar que a porta serial seja respondida por um emulador ou gravador de replay:
1. O host gera um nonce criptográfico $N_{host} \leftarrow \text{randombytes}(32)$.
2. O dispositivo calcula $\text{AuthToken} = \text{HMAC-SHA256}(K_{device\_auth}, N_{host} \parallel \text{Context})$.
3. O host valida a assinatura usando a chave pública do dispositivo ou atestação pré-registrada.
4. Nonces nunca são reutilizados; tentativas de replay falham imediatamente.

### 3.3. Derivação Estável do Fator de Hardware
Para manter a compatibilidade com a derivação do cofre:
$$K_{hw} = \text{HMAC-SHA256}(K_{device\_kdf}, Salt_{vault} \parallel \text{"COFRE_STORAGE_KEY_V2"})$$
A chave mestra final permanece calculada por combinação independente:
$$K_{master} = KDF_{Argon2id}(P_{master}, Salt_{vault}) \oplus K_{hw}$$
Desta forma, mesmo que um invasor descubra a senha mestra textual, ele não pode abrir o cofre sem $K_{hw}$. Mesmo que roube o dispositivo, não pode abrir o cofre sem $P_{master}$.

---

## 4. Mecanismo de Recovery Key (Chave de Recuperação)

### 4.1. Problema de Disponibilidade
Tokens físicos podem quebrar, sofrer oxidação, corrupção de firmware ou extravio. Um cofre de senhas não pode ser um sistema de ponto único de falha de disponibilidade.

### 4.2. Especificação da Recovery Key
No momento da criação do cofre ou da habilitação do módulo de hardware, o sistema gera e exibe uma **Emergency Recovery Key (ERK)**:
1. A ERK substitui matematicamente a contribuição do hardware:
   $$ERK = K_{hw} = \text{HMAC-SHA256}(K_{device\_kdf}, Salt_{vault})$$
2. A chave é representada em formato amigável para backup manual em papel:
   - **Formato Mnemônico:** 24 palavras no padrão BIP-39 (ou Base32 RFC 4648 com Checksum CRC32).
   - Exemplo: `7A3K-9B2X-M4QP-88RT-11YZ-ABCD-EFGH-JKLM`
3. **Fluxo de Recuperação:**
   - Caso o Raspberry Pi Pico W falhe, o usuário seleciona "Recuperar sem chave física".
   - O aplicativo solicita a Senha Mestra + a Recovery Key.
   - O sistema calcula $K_{master} = K_{Argon2id} \oplus ERK$, abre o cofre e força a vinculação de um novo dispositivo ou a transição para modo apenas software.

---

## 5. Limitações de Segurança do Raspberry Pi Pico W (RP2040)

É fundamental documentar com transparência de engenharia as limitações intrínsecas da plataforma RP2040:

1. **Memória Flash Externa (SPI):**
   - O RP2040 não armazena código nem chaves internamente. O firmware e os dados residem no chip de flash externa SPI (ex.: Winbond W25Q16JV).
   - Um atacante com posse física do dispositivo e um analisador lógico de baixo custo ($15) pode monitorar os pinos SPI durante a inicialização e extrair as chaves gravadas.
2. **Interface de Depuração SWD Ativa:**
   - O RP2040 não possui proteção permanente de bloqueio de leitura de memória via SWD (*Security Fuse Blow*).
3. **Ausência de Elemento Seguro (Secure Element / SE):**
   - O RP2040 não é resistente a ataques de injeção de falhas (*voltage/clock glitching*) ou análise de consumo de energia (*DPA - Differential Power Analysis*).

### Mitigações e Roadmap de Hardware Recomendado:
- **Para o RP2040:** Implementar armazenamento de chaves ofuscado e desativar SWD no firmware de produção.
- **Para Plataformas de Produção Futuras (HSM Real):**
  - **Opção A:** Adicionar um chip criptográfico dedicado ao barramento I2C do Pico W (ex.: **Microchip ATECC608A** ou **NXP SE050**), que possui armazenamento inviolável com certificação Common Criteria EAL 6+.
  - **Opção B:** Migrar para o novo microcontrolador **Raspberry Pi RP2350**, que introduz arquitetura de segurança de hardware completa: ARM TrustZone-M, inicialização segura criptograficamente assinada (*Secure Boot*), memória OTP (*One-Time Programmable*) com chave de 256 bits inacessível via software externo e resistores anti-glitch.

---

## 6. Estratégia de Migração Segura (V1 $\rightarrow$ V2)

Para não quebrar os cofres de usuários existentes:

1. **Detecção Automática:**
   - Ao abrir a porta serial, o host envia um comando de identificação `GET_PROTOCOL_VERSION`.
   - Firmware V1 não reconhece o comando e gera timeout ou responde no formato antigo $\rightarrow$ host assume modo legado V1 (com aviso de segurança no log/UI).
   - Firmware V2 responde `PROTOCOL_VERSION 2.0.0` com capacidades suportadas.
2. **Procedimento de Atualização sem Perda de Dados:**
   - Com o token V1 conectado, o usuário autentica no aplicativo.
   - O sistema descriptografa a base em memória.
   - O usuário conecta o novo dispositivo V2 (ou grava o firmware V2).
   - O aplicativo gera a nova chave física $K_{hw\_v2}$, deriva a nova chave mestra, gera a Recovery Key para o usuário e executa a **rotação transacional** dos dados.
3. **Requisito de Código-Fonte do Firmware:**
   - Para que a equipe possa compilar e gravar a V2, o código-fonte do firmware (projeto em C/CMake utilizando o Pico SDK) deve ser integrado ao monorepo sob o diretório `firmware/` em etapas futuras.
