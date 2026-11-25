# FASE 3.10.4.0 — Auditoria Criptográfica e Modelagem de Ameaças do Protocolo Pico W V2

**Data:** 16 de novembro de 2026  
**Escopo:** Auditoria investigativa e documental do código real em `firmware/pico-w/v2/`, `core/hardware_v2/`, `core/crypto_v2/`, `core/recovery_v2/`, `core/migration_v2/`, `core/vault_service_v2.c` e `core/ipc_v2.c`.

---

## 1. Reconstrução da Arquitetura e Protocolo Atual

### 1.1. Fluxo Passo a Passo Verificado no Código

| Etapa | Função / Arquivo | Entradas | Saídas / Transmitido / Persistido | Garantias Efetivas |
| :--- | :--- | :--- | :--- | :--- |
| **1. Provisionamento inicial** | `config.example.py`, `device_service.py:carregar_chave()` | Chave de 32 bytes (`PICO_V2_MASTER_KEY`) gerada offline | Persistida em texto claro em `:config.py` na flash do RP2040 | Sem proteção física na flash do RP2040 |
| **2. Derivação de chaves no token** | `device.py:configurar_chaves()` | `k_master` (32B) | Em RAM no Pico W: `prk = HKDF-Extract("", k_master)`, `k_auth`, `k_kdf` | Separação de domínio (`CTX_AUTH_KEY`, `CTX_KDF_KEY`) |
| **3. Inicialização serial** | `serial_transport_v2.c:serial_transport_open()` | Caminho da porta (ex.: `/dev/ttyACM0`) | Descritor configurado em 115200 8N1 raw, `tcflush` | Sem autenticação de dispositivo USB além do path |
| **4. Sondagem de presença** | `hardware_v2.c:hardware_v2_probe_version()` | `dummy_nonce` (32B), `timestamp` | Transmite `HELLO`; classifica resposta `PICOV02` (V2) vs `ERRO`/hex (V1) | Previne downgrade silencioso em `vault_service_v2_auth_hw()` (`VS_ERR_DOWNGRADE_REJECTED`) |
| **5. Handshake (`HELLO` / `LIVENESS`)** | `hardware_v2.c:hardware_v2_perform_session()`, `device.py:_handle_hello()` | `N_host` (32B CSPRNG Linux), `seq`, `timestamp` | Pico W gera `N_token` (32B via `os.urandom` + `ticks_us` + pool), calcula `transcript_hash = SHA256(N_host \|\| N_token \|\| CTX_LIVENESS_TAG)` e `auth_tag = HMAC-SHA256(k_auth, transcript)` | **Divergência crítica:** `vault_service_v2.c:440` e `reprovision.c:219` passam `k_auth = NULL`; o host **não valida `auth_tag`** |
| **6. Derivação de `K_hw` (`DERIVE` / `KEY`)** | `device.py:_handle_derive()`, `hardware_v2.c` | `vault_salt` (32B), `vault_uuid` (16B), `transcript_hash` (32B) | Pico W valida janela `3.0s`, `state == STATE_LIVENESS_ISSUED` e `transcript_hash`; calcula `k_hw = HKDF-SHA256(vault_salt, k_kdf, vault_uuid \|\| CTX_VAULT_FACTOR, 32)` e transmite **`k_hw_hex;key_tag_hex` em claro** | **Vulnerabilidade central:** `k_hw` é estático por cofre e transmitido em texto claro; `key_tag` também não é validada quando `k_auth == NULL` |
| **7. Derivação de `K_pwd`** | `vault_service_v2.c:derive_slot0_kek_for_vault()` | `password` do usuário, `vault->master_salt` | `k_pwd = Argon2id(password, master_salt, opslimit, memlimit)` (32B) | Resistência a força bruta offline proporcional à entropia da senha |
| **8. Combinação e KEK do Slot 0** | `key_wrapping.c:key_wrapping_derive_kek_slot0()` | `k_pwd` (32B), `k_hw` (32B), `slot0->slot_salt` (32B) | `ikm = k_pwd XOR k_hw`; `kek0 = HKDF-SHA256(slot_salt, ikm, "password-manager/v2/key-wrapping", 32)` | Depende igualmente de `k_pwd` e `k_hw`; se `k_hw` vazar, reduz-se à segurança de `k_pwd` |
| **9. Desbloqueio do Slot 0** | `key_wrapping.c:key_wrapping_unwrap()` | `slot0.wrapped_dek` (48B), `kek0`, `slot0.nonce`, `aad` (24B) | Decifra `DEK` (32B) via `XChaCha20-Poly1305` | Integridade autenticada pelo tag Poly1305; única verificação efetiva de `k_hw` no fluxo atual |
| **10. Recuperação Slot 1** | `recovery.c:recovery_v2_unlock_dek()` | Frase BIP-39 (24 palavras → 32B entropia), `slot1.slot_salt` | `kek1 = HKDF-SHA256(slot1.slot_salt, entropy, CTX_RECOVERY_KEY, 32)` → `unwrap(DEK)` | Independente do Pico W; requer 256 bits da Recovery Key |
| **11. Reprovisionamento** | `reprovision.c` | Sessão em `UNLOCKED_RECOVERY`, nova senha, novo `k_hw` | Re-encapsula **apenas o Slot 0** com nova `kek0` mantendo `DEK` e `Slot 1` | Backups históricos anteriores continuam decifráveis pelo Slot 0 antigo |
| **12. Erros e Timeouts** | `serial_transport_v2.c`, `device.py`, `protocol.py` | `poll()` (`2000ms`–`3000ms` no host; `3.0s` no Pico W), rate limit `1.0s` no Pico W | `CRC16-CCITT`, `ERR_TIMEOUT`, `ERR_BAD_STATE`, `HARDWARE_V2_ERR_DOWNGRADE_REJECTED` | `CRC16-CCITT` detecta ruído acidental; **não oferece autenticação criptográfica** |

### 1.2. Diagrama de Sequência Real

```mermaid
sequenceDiagram
    autonumber
    participant UI as JavaFX / IPC
    participant C as Backend C (vault_service_v2 + hardware_v2)
    participant P as Pico W V2 (device.py)

    UI->>C: AUTH_V2|<password_b64>
    C->>C: probe_version() -> HELLO (dummy) -> verifica prefixo PICOV02
    C->>C: k_pwd = Argon2id(password, vault.master_salt)
    C->>P: PICOV02:<seq>:HELLO:<N_host>;<ts>:<CRC16>
    P->>P: Gera N_token; transcript = N_host || N_token || CTX_LIVENESS_TAG
    P-->>C: PICOV02:<seq>:LIVENESS:<N_token>;<Auth_Tag>:<CRC16>
    Note over C: vault_service_v2.c passa k_auth = NULL -> Auth_Tag NAO eh verificado!
    C->>P: PICOV02:<seq>:DERIVE:<vault_salt>;<vault_uuid>;<SHA256(transcript)>:<CRC16>
    P->>P: Valida seq, janela 3s e transcript_hash
    P->>P: k_hw = HKDF-SHA256(vault_salt, k_kdf, vault_uuid || CTX_VAULT_FACTOR)
    P-->>C: PICOV02:<seq>:KEY:<k_hw_hex>;<Key_Tag>:<CRC16>
    Note over C: k_hw trafega em claro na USB! k_auth == NULL -> Key_Tag NAO eh verificado!
    C->>C: ikm = k_pwd XOR k_hw -> kek0 = HKDF(slot0.salt, ikm)
    C->>C: DEK = XChaCha20-Poly1305_Decrypt(slot0.wrapped_dek, kek0, aad)
    C-->>UI: OK (sessao UNLOCKED_HARDWARE)
```

---

## 2. Análise Detalhada da Exposição de `K_hw`

1. **Estabilidade e determinismo**: Em `device.py:220-221`, `k_hw = hkdf_sha256(salt_bytes, self.k_kdf, uuid_bytes + CTX_VAULT_FACTOR, 32)`. Como `salt_bytes` (`vault.master_salt`), `uuid_bytes` (`vault.uuid`) e `self.k_kdf` são constantes para um mesmo cofre, **`K_hw` é idêntico em 100% das sessões de login** desse cofre.
2. **Transmissão em claro**: `k_hw_hex` é enviado em hexadecimal puro no payload da resposta `KEY` (`device.py:229-231`).
3. **Captura passiva e reuso offline**: Qualquer monitor serial USB (`usbmon`, `strace`, leitura concorrente em `/dev/ttyACM0`, analisador lógico USB) que observe uma única autenticação legítima obtém os 32 bytes exatos de `K_hw`. De posse do arquivo do cofre (`vault.dat`) e da senha mestra, o atacante executa `Argon2id` + `XOR` + `HKDF-SHA256` + `XChaCha20-Poly1305` **100% offline**, sem o Pico W.
4. **Ausência de autenticação mútua**: Embora `device.py` calcule `auth_tag` e `key_tag` com `k_auth`, `vault_service_v2.c:440` e `reprovision.c:219` invocam `hardware_v2_perform_session(..., NULL, ...)`. O host não autentica a origem de `K_hw` antes do `unwrap` (e se armazenasse `k_auth` em disco, um atacante com acesso ao disco clonaria `k_auth`).
5. **CRC16-CCITT**: Detecta exclusivamente corrupção acidental de transmissão; qualquer atacante pode recalcular o CRC16 de frames forjados.
6. **Demonstração conceitual**: Já comprovada no repositório pelo teste `adversarial_sniff_test` documentado em `docs/hardware-v2-security-analysis.md` (seção 2.2) e reproduzível com dados sintéticos: após uma sessão com `tests/pico_w_v2_simulator.py`, o valor hex antes de `;` no frame `KEY` permite derivar `kek0` com `key_wrapping_derive_kek_slot0(k_pwd, k_hw, ...)` e abrir o cofre sem o simulador.

---

## 3. Ativos Protegidos e Modelo de Ameaças

### 3.1. Ativos Críticos

- **DEK (32B)**: chave simétrica única que cifra todo o payload do cofre V2; sua exposição compromete permanentemente todos os registros daquele cofre e backups com a mesma DEK.
- **KEK (Slot 0 e Slot 1)**: chaves de encapsulamento da DEK.
- **Senha mestra / `K_pwd`**: primeiro fator do Slot 0.
- **Segredo do Pico W (`PICO_V2_MASTER_KEY` / `k_kdf` / `k_auth`)**: segundo fator armazenado na flash do RP2040.
- **Recovery Key BIP-39**: fator independente do Slot 1 (256 bits).
- **Registros descriptografados e metadados**: segredos em RAM no processo C/JVM e cabeçalho V2 (`uuid`, `master_salt`, `slots`).
- **Backups e estado transacional**: cópias históricas V1/V2 e journals de migração/rotação.

### 3.2. Matriz de Adversários

| Cenário | Pré-condições e Capacidade | Ataque e Resultado | Proteções e Limitações | Severidade |
| :--- | :--- | :--- | :--- | :--- |
| **A — Apenas cofre** | Cópia de `vault.dat` | Sem senha mestra, Recovery Key e `K_hw`, não quebra XChaCha20-Poly1305 / Argon2id | Protegido por criptografia autenticada e Argon2id | **Baixa** |
| **B — Cofre + senha mestra** | `vault.dat` + senha mestra, sem acesso prévio ao Pico W ou USB | Não conhece `K_hw` (256 bits) derivado de `k_kdf` | Protegido enquanto `K_hw` e `k_kdf` não forem capturados | **Baixa** |
| **C — Interceptação serial USB** | Observa 1 sessão USB legítima; depois obtém cofre + senha mestra | Captura `k_hw_hex` em claro no frame `KEY` e desbloqueia o Slot 0 offline sem Pico W | **Nenhuma proteção contra sniffer passivo** (`device.py:229`) | **Alta** |
| **D — Acesso temporário ao Pico W** | Conecta o Pico W em outro host por minutos | Pode consultar `DERIVE` se conhecer `vault_uuid`/`master_salt` do cofre alvo (ou ler `:config.py` via REPL/USB se não bloqueado) | Rate limit de `1.0s` não impede leitura de `:config.py` nem consulta única de `DERIVE` | **Alta** |
| **E — Acesso físico prolongado** | Posse física do Pico W | Lê a flash externa QSPI do RP2040 via BOOTSEL/SWD/leitor e extrai `PICO_V2_MASTER_KEY` | RP2040 não possui flash criptografada nem secure element | **Crítica (limitação de hardware)** |
| **F — Host comprometido** | Malware com acesso à RAM/processo/USB durante o desbloqueio | Captura senha mestra, `K_hw`, `DEK` ou registros em RAM | Fora do escopo de proteção de software local; nenhum protocolo USB impede leitura da RAM do próprio host | **Crítica (fora de fronteira)** |
| **G — Replay serial** | Grava frames `HELLO`/`DERIVE` e reenvia | Firmware rejeita (`ERR_BAD_STATE` / `ERR_TIMEOUT` 3s) | Replay de enlace bloqueado; replay offline de `K_hw` continua possível (Cenário C) | **Média (enlace protegido / fator exposto)** |
| **H — Substituição de dispositivo** | Conecta outro Pico W ou emulador falso | Sem `k_kdf` correto, `K_hw` errado falha no tag Poly1305 do Slot 0 (`unwrap` falha); firmware V1 retorna `DOWNGRADE_REJECTED` | Protegido por AEAD diferido; porém se `K_hw` antigo vazou, emulador pode só devolver o `K_hw` capturado | **Média** |
| **I — Rollback do cofre** | Substitui `vault.dat` por versão anterior válida | Versão antiga ainda abre com as mesmas credenciais | Sem contador monotônico externo no hardware | **Média** |
| **J — Backup histórico** | Obtém backup anterior ao reprovisionamento | Backups antigos ainda possuem o Slot 0 antigo e a mesma DEK; dispositivo antigo ainda os abre | Documentado; sem revogação retroativa de cópias offline | **Média** |

---

## 4. Limitações Estruturais do RP2040 (Raspberry Pi Pico W)

1. **Armazenamento em Flash QSPI externa**: O RP2040 não possui memória flash interna nem criptografia de flash em hardware; `PICO_V2_MASTER_KEY` em `:config.py` pode ser lido por BOOTSEL (modo UF2), interface SWD, REPL MicroPython serial ou extração física do chip flash.
2. **Ausência de Secure Element**: Não há isolamento de chave privada contra extração física ou clonagem da flash.
3. **Aleatoriedade (`os.urandom`)**: Baseada no *Ring Oscillator* (ROSC) do RP2040, de melhor esforço (*best-effort*), mitigada no protocolo atual pela injeção de `N_host` (256 bits do CSPRNG Linux).
4. **Distinção de garantias**:
   - *Atacante remoto sem USB/flash*: proteção forte (não possui `K_hw`).
   - *Interceptação serial passiva*: **vulnerável hoje** por transmissão de `K_hw` em claro.
   - *Acesso físico temporário (REPL/UF2)* e *extração física avançada*: **vulneráveis** no RP2040 sem hard-lock de debug/REPL ou secure element externo.
