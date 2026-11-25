# Especificação Criptográfica do Canal Autenticado Pico W V2 (`Noise_NK` / `PICOV02N`)

**Versão do Documento:** 2.1 (Atualizado na FASE 3.10.4.1.0-R1 e R4)  
**Estado:** Direção Experimental `Noise_IK_25519_ChaChaPoly_SHA256` (sem alteração de produção; histórico NK preservado)

---

## 1. Divergências Verificadas na Base Atual

1. `hardware_v2_perform_session()` possui parâmetro `k_auth`, porém `vault_service_v2.c:440` e `reprovision.c:219` passam `NULL`, desativando a verificação explícita de autenticidade no handshake.
2. `device.py:220-231` calcula `k_hw = HKDF-SHA256(vault_salt, k_kdf, vault_uuid || CTX_VAULT_FACTOR, 32)` e envia `k_hw_hex` em texto claro no frame `KEY`.
3. `CRC16-CCITT` (`protocol.py:32`, `protocol_v2.c:34`) protege apenas contra ruído acidental de linha serial.

---

## 2. Requisitos Verificáveis de Segurança

| ID | Categoria | Requisito | Critério de Aceitação / Teste |
| :--- | :--- | :--- | :--- |
| **REQ-CONF-01** | Confidencialidade | `K_hw` e segredos persistentes nunca trafegam em claro na USB. | Captura serial completa não contém `K_hw` nem bytes repetidos entre sessões (`sniff_noise_nk_test`). |
| **REQ-CONF-02** | Confidencialidade | Captura passiva de uma sessão não permite desbloqueio offline posterior com `vault.dat` + senha. | Tentativa offline usando apenas tráfego capturado falha no `unwrap` da DEK. |
| **REQ-AUTH-01** | Autenticação | Host autentica criptograficamente a identidade estática `P_dev` do Pico W via Noise `NK`. | Dispositivo sem `S_dev` falha na decifragem de `NK_MSG1` ou no tag Poly1305 de `NK_MSG2`. |
| **REQ-INT-01** | Integridade | Handshake, `vault_uuid`, versão e payload são autenticados em `SymmetricState`. | Adulteração de 1 bit em qualquer campo causa rejeição imediata. |
| **REQ-REP-01** | Replay | Mensagens gravadas de sessões anteriores são rejeitadas por ambas as partes. | Reenvio de `NK_MSG1` ou `NK_MSG2` falha na verificação AEAD com chaves efêmeras frescas. |
| **REQ-DWN-01** | Downgrade | Cofre atualizado para `PICOV02N` rejeita silenciosamente firmware `PICOV02` ou V1. | Resposta legada resulta em `VS_ERR_DOWNGRADE_REJECTED`. |
| **REQ-REC-01** | Recuperabilidade | `Slot 1` (BIP-39 24 palavras) continua abrindo a `DEK` sem Pico W; dispositivo perdido pode ser substituído. | `recovery_v2_unlock_dek()` + `reprovision` funcionam sem alteração na DEK. |

---

## 3. Construção Criptográfica Escolhida (`Noise_NK_25519_ChaChaPoly_SHA256` Estrito)

Substituindo a construção própria `SHA256-CTR + HMAC-SHA256` (bloqueada na revisão R1), o protocolo adota estritamente o padrão oficial **`Noise_NK_25519_ChaChaPoly_SHA256`** (1 ida e volta / 2 mensagens):

- **Acordo de Chaves**: `X25519` (RFC 7748).
- **Hash e KDF**: `SHA-256` + `HKDF-SHA256` conforme `SymmetricState` (`InitializeSymmetric`, `MixHash`, `MixKey`, `EncryptAndHash`, `DecryptAndHash`, `Split`) da especificação oficial do Noise Protocol Framework.
- **AEAD**: `ChaCha20-Poly1305` (RFC 8439) — `libsodium` no host C e `Monocypher` / `Mbed TLS` / `Noise-C` em firmware C/C++ (`pico-sdk`) ou módulo C nativo no RP2040.

---

## 4. Diagrama de Sequência e Contrato das Mensagens (`Noise_NK`)

```mermaid
sequenceDiagram
    autonumber
    participant H as Host C (Initiator - libsodium)
    participant P as Pico W (Responder - C/MbedTLS/Monocypher)

    Note over H: Pre-message <- s: lê P_dev (32B) de vault.dat
    Note over H: InitializeSymmetric("Noise_NK_25519_ChaChaPoly_SHA256"); MixHash(prologue); MixHash(P_dev)
    Note over H: Gera e_h = X25519_keypair(); MixHash(e_h_pub); es = DH(e_h_priv, P_dev); MixKey(es)
    Note over H: ct1 = EncryptAndHash(vault_uuid || vault_salt || N_host)
    H->>P: PICOV02N:<seq>:NK_MSG1:<e_h_pub_hex>;<ct1_hex>:<CRC16>
    Note over P: MixHash(e_h_pub); es = DH(S_dev, e_h_pub); MixKey(es)
    Note over P: DecryptAndHash(ct1) -> autentica contexto; se falhar, aborta e zera estado
    Note over P: Gera e_d = X25519_keypair(); MixHash(e_d_pub); ee = DH(e_d_priv, e_h_pub); MixKey(ee)
    Note over P: Deriva k_hw = HKDF(vault_salt, k_kdf, vault_uuid || CTX_VAULT_FACTOR)
    Note over P: ct2 = EncryptAndHash(k_hw)
    P-->>H: PICOV02N:<seq>:NK_MSG2:<e_d_pub_hex>;<ct2_hex>:<CRC16>
    Note over P: Zera e_d_priv, es, ee, k_hw e CipherState; estado -> IDLE
    Note over H: MixHash(e_d_pub); ee = DH(e_h_priv, e_d_pub); MixKey(ee)
    Note over H: k_hw = DecryptAndHash(ct2); deriva kek0 -> unwrap(DEK); zera segredos
```

### 4.1. Especificação das Mensagens

| Mensagem | Emissor → Receptor | Campos (hex ASCII) | Autenticação / Confidencialidade | Condições de Rejeição |
| :--- | :--- | :--- | :--- | :--- |
| `NK_MSG1` | Host → Pico W | `e_h_pub`(64), `ct1`(192 = 80B plaintext + 16B tag Poly1305) | AEAD `ChaCha20-Poly1305` derivado de `es` (`<- s` pré-mensagem `P_dev`) | Tag Poly1305 inválido, tamanho inválido, rate limit (`1.0s`) |
| `NK_MSG2` | Pico W → Host | `e_d_pub`(64), `ct2`(96 = 32B `K_hw` + 16B tag Poly1305) | AEAD `ChaCha20-Poly1305` derivado de `es, ee` (autentica `P_dev` + *forward secrecy*) | Tag Poly1305 inválido (dispositivo falso/MITM), `seq` divergente, timeout |

---

## 5. Derivação das Chaves de Sessão e Higiene de Memória

1. **Conformidade Noise**: Toda a derivação (`ck`, `k`, `n`, `h`) segue estritamente `SymmetricState.MixKey(dh)` e `CipherState.EncryptWithAd(h, plaintext)` da especificação oficial Noise `NK`.
2. **Prologue**: `"PICOV02N" || uint16_be(seq) || vault_uuid(16B)` vinculado no `MixHash(prologue)` inicial em ambos os lados.
3. **Sessão de uso único**: Cada desbloqueio executa 1 handshake completo e descarta imediatamente `CipherState`, `SymmetricState`, `e_h_priv`, `e_d_priv`, `es`, `ee` e `k_hw` via `sodium_memzero()` (host) e zeroização explícita em C (firmware).

---

## 6. Máquina de Estados, Timeouts e Downgrade

- **Estados do Pico W**: `IDLE` → processa `NK_MSG1` e envia `NK_MSG2` → `IDLE`.
- **Timeouts no Host**: `2000ms` para resposta de `NK_MSG2` (validar no gate físico do RP2040).
- **Rejeição de Downgrade**: Se o cofre exigir `PICOV02N` (`P_dev` ancorado) e o dispositivo responder `PICOV02:` ou V1, retornar `HARDWARE_V2_ERR_DOWNGRADE_REJECTED`.
