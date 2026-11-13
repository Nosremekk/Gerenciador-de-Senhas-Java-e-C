# Especificação de Implementação: Sistema de Recuperação Emergencial V2 (`recovery-v2-implementation.md`)

**Data:** 13 de novembro de 2026  
**Status:** Implementado e Validado (FASE 3.8)  
**Módulos:** `core/recovery_v2/` (`recovery.h/c`, `recovery_session.h/c`, `reprovision.h/c`)

---

## 1. Visão Geral

O módulo de recuperação emergencial V2 fornece um mecanismo criptográfico independente do microcontrolador original (Raspberry Pi Pico W) para restabelecer o acesso à **Data Encryption Key (DEK)** de um cofre V2 a partir de uma **Recovery Key BIP-39** de 24 palavras (256 bits de entropia CSPRNG), bem como o reprovisionamento atômico e transacional de um novo dispositivo de hardware sem necessidade de recriptografar o payload de dados.

---

## 2. Derivação e Criptografia do Slot 1 (Emergency Recovery)

Conforme consolidado nas FASES 3.6 e 3.7 e aprovado na FASE 3.8:

1. **Entropia BIP-39:**
   - 24 palavras no padrão oficial BIP-39 em inglês codificam 256 bits de entropia com 8 bits de checksum SHA-256.
   - A conversão é realizada por `bip39_mnemonic_to_entropy()`.

2. **Derivação da KEK1:**
   $$\text{KEK}_1 = \text{HKDF-SHA256}(\text{Entropy}_{256}, \text{Slot\_Salt}_1, \text{"password-manager/v2/recovery"}, 32)$$
   - `Entropy_{256}`: 32 bytes de entropia pura extraída da Recovery Key.
   - `Slot\_Salt_1`: 32 bytes gerados aleatoriamente e persistidos no Slot 1.
   - Contexto: `"password-manager/v2/recovery"`.

3. **Autenticação com AAD (Authenticated Associated Data):**
   - O desencapsulamento do Slot 1 exige o AAD canônico de 24 bytes:
     $$\text{AAD}_{slot1} = \text{UUID}_{vault}(16\text{B}) \parallel \text{version}(4\text{B}) \parallel \text{slot\_id}(2\text{B}) \parallel \text{slot\_type}(2\text{B})$$
   - Onde `slot_type = 0x0002` (`VAULT_V2_SLOT_TYPE_RECOVERY_KEY`).

4. **Desencapsulamento AEAD:**
   $$\text{DEK} = \text{XChaCha20-Poly1305-Decrypt}_{\text{KEK}_1}(\text{Wrapped\_DEK}, \text{Nonce}, \text{AAD}_{slot1})$$
   - Se o Poly1305 MAC falhar, o buffer de saída é sumariamente zerado com `sodium_memzero()`.

---

## 3. Máquina de Estados da Sessão de Recuperação

A sessão opera sob a estrutura `RecoverySession`, controlada por uma máquina de estados finita:

```mermaid
stateDiagram-v2
    [*] --> RECOVERY_STATE_IDLE
    RECOVERY_STATE_IDLE --> RECOVERY_STATE_VALIDATING: begin_session
    RECOVERY_STATE_VALIDATING --> RECOVERY_STATE_UNLOCKED: Desbloqueio e verificação OK
    RECOVERY_STATE_VALIDATING --> RECOVERY_STATE_ABORTED: Falha de autenticação / MAC inválido

    RECOVERY_STATE_UNLOCKED --> RECOVERY_STATE_REPROVISION_PENDING: prepare_reprovision OK
    RECOVERY_STATE_UNLOCKED --> RECOVERY_STATE_ABORTED: end_session

    RECOVERY_STATE_REPROVISION_PENDING --> RECOVERY_STATE_COMMITTED: commit_reprovision OK
    RECOVERY_STATE_REPROVISION_PENDING --> RECOVERY_STATE_UNLOCKED: abort_reprovision
    RECOVERY_STATE_REPROVISION_PENDING --> RECOVERY_STATE_ABORTED: end_session

    RECOVERY_STATE_COMMITTED --> RECOVERY_STATE_ABORTED: end_session
    RECOVERY_STATE_ABORTED --> [*]
```

### Invariantes de Segurança da Sessão:
- **Proteção de Memória:** A DEK é travada em RAM física com `sodium_mlock()` para evitar paginação em swap.
- **Limpeza Atômica:** No encerramento (`recovery_v2_end_session`), a DEK é limpa com `sodium_memzero()` e destravada com `sodium_munlock()`.
- **Invalidação de Handle:** O `session_id` é zerado no encerramento; operações posteriores retornam `RECOVERY_V2_ERR_SESSION_INVALID`.

---

## 4. Reprovisionamento Transacional do Slot 0

O reprovisionamento associa um novo hardware (ou simulador) ao cofre, substituindo apenas o Slot 0:

```mermaid
flowchart TD
    A["Sessão UNLOCKED com DEK em RAM"] --> B["Valida senha == confirm_password"]
    B --> C["Valida e impõe parâmetros Argon2id do cofre"]
    C --> D["Handshake com novo hardware (obtém K_hw)"]
    D --> E["K_pwd = Argon2id(senha, master_salt, ops, mem)"]
    E --> F["Gera novo slot_salt e deriva nova KEK0"]
    F --> G["Re-encapsula DEK original no Slot 0"]
    G --> H["Valida em memória: unwrap(novo Slot 0) == DEK"]
    H --> I["Estado: REPROVISION_PENDING"]
    I --> J["Adquire flock exclusivo em cofre.lock"]
    J --> K["Grava em cofre.reprov.tmp.XXXXXX (modo 0600)"]
    K --> L["fsync(fd) dos blocos"]
    L --> M["Re-lê do disco e verifica estrutura + payload"]
    M --> N["Cria backup cofre.old (0600) da versão anterior"]
    N --> O["rename(temporário, cofre) atômico"]
    O --> P["fsync no diretório pai"]
    P --> Q["Libera flock e finaliza: COMMITTED"]
```

### Garantias de Durabilidade e Atomicidade:
1. **Concorrência:** Protegida por `flock(lock_fd, LOCK_EX | LOCK_NB)` em `<vault_path>.lock`. Operações paralelas recebem `RECOVERY_V2_ERR_CONCURRENCY` imediatamente.
2. **Preservação de Versão:** Antes da substituição pelo `rename()`, a versão anterior é preservada como `<vault_path>.old` com permissões restritas `0600`.
3. **Resiliência a Quedas (SIGKILL):** Validada em 8 pontos de interrupção forçada; antes do `rename`, o arquivo original permanece intocado; após o `rename`, a nova geração está consolidada e íntegra.
