# Arquitetura do Protocolo de Hardware V2 (Raspberry Pi Pico W HSM)

## 1. Diagnóstico da Arquitetura V1 e Motivação da Evolução

Na versão atual (V1), a comunicação serial entre o backend em C e o firmware MicroPython opera sob um protocolo estático unidirecional:
1. O host envia o `salt` do cofre (16 bytes = 32 caracteres hexadecimais + `\n`).
2. O firmware computa $\text{Digest} = \text{SHA256}(\text{DEVICE\_SECRET\_KEY} \parallel \text{salt})$ e responde 64 caracteres hexadecimais + `\n`.
3. O backend em C faz $\text{Chave Final} = K_{Argon2id} \oplus \text{Digest}$.

### Falhas Estruturais do Protocolo V1:
- **Vulnerabilidade a Replay:** O desafio é estático (o mesmo salt em todos os logins). Qualquer processo que monitore `/dev/ttyACM0` grava a resposta uma única vez e consegue emular o hardware para sempre.
- **Acoplamento Inadequado:** A prova de presença física do token confunde-se com a derivação do material criptográfico.
- **Inexistência de Identificação e Negociação:** Não há negociação de versão, verificação de compatibilidade ou identificadores de dispositivo.
- **Ausência de Primitivas Criptográficas Padrão:** Uso de SHA-256 concatenado em vez de HMAC ou HKDF padronizado (RFC 2104 / RFC 5869).

---

## 2. Princípios de Projeto da Arquitetura V2

A arquitetura V2 resolve essas falhas separando categoricamente dois objetivos criptográficos independentes:

```mermaid
flowchart LR
    subgraph Host ["Backend Host (C / libsodium)"]
        H1["1. Gerar Nonce Fresco (N_host)"]
        H2["2. Enviar Desafio de Liveness"]
        H3["3. Validar Prova de Presença"]
        H4["4. Solicitar Derivação Estável"]
    end

    subgraph Token ["Token Físico (Pico W / MicroPython)"]
        T1["Liveness Engine:<br/>HMAC-SHA256(K_auth, N_host || N_token)"]
        T2["KDF Engine:<br/>HKDF-SHA256(K_device, Salt_vault)"]
    end

    H1 --> H2
    H2 -->|"(N_host, Session_ID)"| T1
    T1 -->|"(N_token, Auth_Tag)"| H3
    H3 -->|"Se Válido: Pedir Fator Estável"| H4
    H4 -->|"(Vault_Salt)"| T2
    T2 -->|"Fator Criptográfico Estável"| Host
```

### 2.1. Separação Estrita dos Objetivos

#### A. Prova de Presença Dinâmica (Liveness / Anti-Replay)
- **Objetivo:** Provar que um dispositivo físico autêntico está conectado no instante da autenticação e responder ativamente a um desafio recente.
- **Mecanismo:** Utiliza desafios com **nonces frescos gerados por CSPRNG** no host ($N_{host}$) e no dispositivo ($N_{token}$).
- **Propriedade:** O resultado da prova de liveness varia a cada milissegundo e **nunca é reutilizável**. Tentativas de replay de tráfego anterior falham imediatamente.

#### B. Derivação do Fator Criptográfico Estável (Vault Key Material)
- **Objetivo:** Produzir um fator de 256 bits consistente e determinístico que permita abrir o cofre do usuário.
- **Mecanismo:** Utiliza derivação em árvore HKDF-SHA256 baseada na chave raiz do dispositivo e no salt estável do cofre:
  $$K_{hw} = \text{HKDF-Expand}(\text{HKDF-Extract}(K_{device}, Salt_{vault}), \text{"VAULT_KEY_FACTOR_V2"}, 32)$$
- **Propriedade:** Para o mesmo cofre ($Salt_{vault}$ idêntico), o fator gerado é constante, viabilizando o desbloqueio seguro do cofre.

---

## 3. Avaliação Comparativa de Canais Seriais

Avaliamos a necessidade e viabilidade técnica de cifrar integralmente o canal serial USB CDC:

| Critério de Análise | Alternativa A: Protocolo Estruturado com Primitivas Padronizadas (HMAC + HKDF) | Alternativa B: Canal de Enlace Cifrado (ECDH X25519 + ChaCha20-Poly1305) |
| :--- | :--- | :--- |
| **Confidencialidade no Barramento USB** | Desafio de liveness e tags são públicos; fator criptográfico transita pela serial após a prova de liveness. | Tráfego USB totalmente encriptado e autenticado por sessão efêmera. |
| **Mitigação Real de Ameaças** | Elimina 100% dos ataques de replay e emulação remota/estática. Requer liveness ativo do hardware. | Impede sniffer local passivo em `/dev/ttyACM0` de ler o fator de hardware durante o trânsito. |
| **Resistência a Man-in-the-Middle (MITM)** | Autenticação mútua via chave pré-compartilhada ($K_{device}$). | Exige troca prévia de chaves públicas ou certificado para evitar MITM no handshake Diffie-Hellman. |
| **Compatibilidade com MicroPython (RP2040)** | **Nativa e Imediata:** `uhashlib` e `hmac` são integrados por padrão no MicroPython oficial. | **Crítica / Complexa:** MicroPython **não possui** X25519 nem ChaCha20-Poly1305 na biblioteca padrão. Exigiria compilar C-modules externos ou usar código Python puro (lento e com alto consumo de memória). |
| **Consumo de RAM e Desempenho** | **Levíssimo:** < 1 KB de RAM; execução em menos de 5 ms no RP2040. | **Pesado:** Alto consumo de heap para chaves efêmeras e estado de cifras de fluxo. |
| **Complexidade de Manutenção** | Baixa: dependências padrão RFC 2104 / RFC 5869 já validadas na indústria. | Alta: gerenciamento de estado de sessões efêmeras, rekeying e tratamento de pacotes perdidos. |

### Decisão e Recomendação de Engenharia:
**Recomendamos a Alternativa A (Protocolo Estruturado com HMAC-SHA256 e HKDF-SHA256).**
- **Justificativa:** O Raspberry Pi Pico W é conectado fisicamente por USB diretamente à máquina do usuário. Se um invasor possui privilégios de root para interceptar o barramento do kernel Linux, a encriptação de enlace Diffie-Hellman não traz ganho real de segurança sem infraestrutura PKI de atestação de hardware (que o RP2040 não possui). Além disso, a dependência de cifras não-nativas no MicroPython traria fragilidade desproporcional ao firmware.
- A Alternativa A resolve 100% do problema de replay, mantém a execução leve no MicroPython oficial e implementa separação criptográfica de alto nível.

---

## 4. Especificação Detalhada do Protocolo V2 (Alternativa A)

### 4.1. Estrutura de Chaves no Firmware do Dispositivo
O dispositivo gerencia duas chaves derivadas por separação de domínio a partir de uma chave mestra do token ($K_{master\_token}$):
1. $K_{auth} = \text{HKDF-Expand}(K_{master\_token}, \text{"PICO_AUTH_KEY_V2"}, 32)$: Chave de atestação e liveness.
2. $K_{kdf} = \text{HKDF-Expand}(K_{master\_token}, \text{"PICO_VAULT_KDF_V2"}, 32)$: Chave de derivação de cofres.

### 4.2. Formato de Mensagens e Enquadramento Serial
A comunicação utiliza frames binários ou textuais com enquadramento explícito delimitado por quebra de linha `\n`, composto por campos separados por dois-pontos `:`:

$$\text{COMANDO} : \text{PAYLOAD\_HEX} : \text{CHECKSUM\_CRC16}$$

#### Mensagem 1: Host $\rightarrow$ Pico W (`HELLO`)
- **Comando:** `V2_HELLO`
- **Payload:** `N_host` (32 bytes em hex = 64 chars) + `:` + `Timestamp` (8 bytes uint64 em hex).
- **Objetivo:** Iniciar sessão e entregar o nonce fresco do host.

#### Mensagem 2: Pico W $\rightarrow$ Host (`CHALLENGE_REPLY`)
- **Comando:** `V2_LIVENESS`
- **Payload:** `N_token` (32 bytes em hex = 64 chars) + `:` + `Auth_Tag` (32 bytes em hex = 64 chars).
- **Cálculo da Tag:**
  $$\text{Auth\_Tag} = \text{HMAC-SHA256}(K_{auth}, N_{host} \parallel N_{token} \parallel \text{"LIVENESS_OK"})$$
- **Validação no Host:** O host valida se a `Auth_Tag` confere. Caso falhe, a sessão é abortada imediatamente.

#### Mensagem 3: Host $\rightarrow$ Pico W (`DERIVE_REQUEST`)
- **Comando:** `V2_DERIVE`
- **Payload:** `Vault_Salt` (32 bytes em hex = 64 chars) + `:` + `Session_Token` (HMAC sobre a sessão confirmada).
- **Condição:** O Pico W **só aceita** este comando se a sessão tiver completado a fase de liveness nos últimos 3 segundos.

#### Mensagem 4: Pico W $\rightarrow$ Host (`DERIVE_REPLY`)
- **Comando:** `V2_KEY_MATERIAL`
- **Payload:** $K_{hw}$ (32 bytes em hex = 64 chars) + `:` + `CRC16`.
- **Cálculo do Fator:**
  $$K_{hw} = \text{HKDF-SHA256}(K_{kdf}, Vault\_Salt, \text{"VAULT_STORAGE_FACTOR_V2"}, 32)$$

---

## 5. Tratamento de Timeouts, Erros e Desconexões

1. **Janela Estrita de Sessão:** Toda sessão de autenticação expira em **3,0 segundos**. Se o host não solicitar a derivação dentro da janela após o liveness, a sessão é invalidada.
2. **Rate Limiting em Hardware:** O firmware impõe um atraso físico obrigatório de **1,5 segundo** (`time.sleep(1.5)`) antes de responder a qualquer desafio, mitigando tentativas automatizadas de força bruta caso o Pico W seja roubado.
3. **Detecção de Desconexão no Host:** O backend em C monitora o descritor de arquivo com `select()` / `poll()`. Se a porta serial retornar `POLLERR` ou `POLLHUP` (dispositivo desconectado no meio da operação), os buffers de memória intermediários são imediatamente zerados com `sodium_memzero()` e a rotina retorna código `ERR_HARDWARE_DISCONNECTED`.

---

## 6. Limitações de Segurança e Evolução para o RP2350

- **RP2040 Atual:** A chave reside no arquivo `device_config.py` na flash SPI externa. O firmware V2 implementará pré-compilação em bytecode (`.mpy`) e ofuscação, mas a posse física por atacante com equipamento avançado ainda permite a extração da flash.
- **Roadmap Futuro (RP2350):** O novo microcontrolador **Raspberry Pi RP2350** suporta ARM TrustZone, Secure Boot com verificação de assinatura e armazenamento em **eFuses OTP (One-Time Programmable)** protegidos contra leitura externa por software. No RP2350, a chave $K_{master\_token}$ residirá diretamente nos eFuses de hardware, atingindo segurança equiparável a smartcards comerciais.
