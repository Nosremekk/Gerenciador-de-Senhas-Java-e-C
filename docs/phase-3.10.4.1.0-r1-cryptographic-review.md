# FASE 3.10.4.1.0-R1 — Revisão Criptográfica e Consolidação da Especificação Pico W V2

**Data:** 17 de novembro de 2026  
**Escopo:** Revisão crítica das decisões da FASE 3.10.4.1.0 antes de qualquer implementação.

---

## 1. Problemas Encontrados na Especificação Anterior

1. **Criptografia própria (`DEC-02`: `SHA256-CTR + HMAC-SHA256`)**: A construção proposta na FASE 3.10.4.1.0 não corresponde a nenhum padrão AEAD auditado (como RFC 8439 ou NIST SP 800-38D). Embora use primitivas conhecidas (`SHA-256`, `HMAC`), o modo CTR baseado em SHA-256 com framing próprio constitui criptografia improvisada.
2. **Uso indevido do nome "Noise NK" (`DEC-01`)**: O handshake `PICOV02E` anterior enviava `N_host` fora do payload Noise, usava 4 mensagens com `confirm_tag` manual e `th = SHA256("PICOV02E" || ...)` em vez da máquina de estados oficial do Noise Protocol Framework (`InitializeSymmetric`, `MixHash`, `MixKey`, `EncryptAndHash`, `Split`).
3. **Inviabilidade de bibliotecas maduras em MicroPython puro no RP2040**: O firmware MicroPython padrão do RP2040 (`firmware/pico-w/v2/`) dispõe apenas de `uhashlib.sha256`, `uos.urandom` e `ubinascii`; **não** possui `X25519` nem `ChaCha20-Poly1305` nem `AES-GCM` nativos. Implementar `X25519` artesanal em Python puro adiciona risco de timing/bugs e latência não comprovada.
4. **Acoplamento de identidade (`DEC-03`)**: Derivar `S_dev` da mesma `PICO_V2_MASTER_KEY` usada para `k_kdf` (`K_hw`) acopla o ciclo de vida da chave de transporte ao fator do cofre.
5. **Imprecisão sobre AAD de `P_dev` antes do desbloqueio (`DEC-04`)**: Antes de derivar `KEK_0` (que depende da senha mestra e de `K_hw`), o host **não consegue verificar** a integridade de `P_dev` lido do disco. A vinculação via AAD do Slot 0 autentica `P_dev` apenas **após** o `unwrap` bem-sucedido da DEK.

---

## 2. Revisão das Primitivas e Viabilidade no RP2040

| Requisito | MicroPython Puro (Atual) | Firmware Nativo C/C++ (`pico-sdk`) ou Módulo C Nativo MicroPython |
| :--- | :--- | :--- |
| **X25519 (RFC 7748)** | ❌ Ausente (exigiria implementação artesanal em Python) | ✅ **Comprovadamente disponível** via `Monocypher`, `TweetNaCl` ou `Mbed TLS` (integrado ao `pico-sdk`) |
| **AEAD (`ChaCha20-Poly1305` / `AES-GCM`)** | ❌ Ausente (`ChaCha20-Poly1305` ausente; `ucryptolib` sem GCM) | ✅ **Comprovadamente disponível** (`ChaCha20-Poly1305` RFC 8439 em `Monocypher`/`Mbed TLS`; `AES-GCM` em `Mbed TLS`) |
| **HKDF-SHA256 / SHA-256** | ✅ `uhashlib` + `crypto.py` | ✅ Nativo em C (`Mbed TLS` / `libsodium`-compatível) |
| **Aleatoriedade RP2040** | ⚠️ ROSC (*best-effort*) | ⚠️ ROSC (*best-effort*, mitigado por entropia do host no handshake) |

- **Classificação de viabilidade**:
  - *Viabilidade comprovada (em literatura/SDK)*: Firmware C/C++ no RP2040 com `pico-sdk` + `Mbed TLS` ou `Monocypher` implementa `X25519` + `ChaCha20-Poly1305` nativamente sem código criptográfico artesanal.
  - *Viabilidade ainda não demonstrada*: Desempenho e compatibilidade de `X25519` em MicroPython puro sem módulo C — **não** deve ser assumida como base da especificação.

---

## 3. Análise de Conformidade Noise

Para utilizar a denominação **Noise `NK`** (`Noise_NK_25519_ChaChaPoly_SHA256`), o protocolo **deve** seguir estritamente a especificação oficial do Noise Protocol Framework:
- **Pré-mensagem**: `<- s` (Iniciador/Host conhece `P_dev` estática do Respondedor/Pico W).
- **Mensagem 1 (`-> e, es`)**: Host envia chave efêmera `e` (32B) + payload cifrado/autenticado com AEAD derivado de `es = DH(e_host, s_dev)` contendo contexto da requisição (`vault_uuid`, `vault_salt`, ação).
- **Mensagem 2 (`<- e, ee`)**: Pico W envia chave efêmera `e` (32B) + payload cifrado/autenticado com AEAD derivado de `ee = DH(e_dev, e_host)` contendo `K_hw` (ou erro autenticado).
- **Benefício**: Apenas **1 ida e volta (2 mensagens)**, autenticação explícita do dispositivo já na Mensagem 1/2, *forward secrecy* na Mensagem 2 e uso exclusivo de `ChaCha20-Poly1305` (RFC 8439) + `SHA-256` + `X25519` padrão.

---

## 4. Revisão da Identidade do Dispositivo e Âncora de Confiança

1. **Identidade independente**: Gerar `(S_dev, P_dev)` X25519 de forma **independente** de `k_kdf` (separando o segredo de autenticação/transporte do dispositivo do segredo de derivação de `K_hw`), permitindo rotação independente.
2. **Âncora de confiança (`P_dev` no Slot `0x0003` + AAD do Slot 0)**:
   - **Antes do desbloqueio**: `P_dev` é lido do cabeçalho/slot público de `vault.dat` para iniciar `Noise_NK`. Nesse momento, `P_dev` **ainda não está autenticado** contra adulteração conjunta do arquivo em disco.
   - **Durante o handshake**: Um Pico W falso que não possua `S_dev` correspondente a `P_dev` falha imediatamente ao decifrar a Mensagem 1 (`-> e, es`) ou gerar o tag da Mensagem 2 (`<- e, ee`).
   - **Após a entrada da senha**: O `unwrap` do Slot 0 verifica `P_dev` dentro do AAD (`Poly1305`). Se um atacante alterou `P_dev` no disco para apontar para outro dispositivo, o `unwrap` falha (a menos que já conheça a `DEK`).
   - **Limitação explícita**: Sem assinatura externa ou PIN/TOFU verificado por canal fora-de-banda no momento do vínculo, a confiança inicial depende do TOFU (*Trust on First Use*) no provisionamento/reprovisionamento.

---

## 5. Comparação de Arquiteturas Completas

| Critério | Arq. A: **`Noise_NK_25519_ChaChaPoly_SHA256` (C/C++ ou módulo C no RP2040)** | Arq. B: TLS 1.3 PSK/RPK | Arq. C: Operação Interna (Unwrap no Pico W / OPRF) | Arq. D (Complementar): Secure Element (`ATECC608B`) |
| :--- | :---: | :---: | :---: | :---: |
| **Padronização** | ✅ Padrão Noise oficial | ✅ RFC 8446 | ⚠️ OPRF exige Ristretto255 | ✅ Hardware dedicado |
| **Sniffer passivo / MITM / Replay** | ✅ Mitigados | ✅ Mitigados | ✅ Mitigados | ✅ Mitigados |
| **Exportação de `K_hw`** | Envia cifrado no canal Noise | Envia cifrado no TLS | Não exporta `K_hw` (mas C1 exporta `K_pwd`; C2 altera Slot 0) | Não exporta segredo do chip |
| **Preserva DEK, Slot 1 e Slot 0** | ✅ Sim (só vincula `P_dev`) | ✅ Sim | ❌ C2 exige alterar Slot 0 | ✅ Sim (com Arq. A) |
| **Adequação ao RP2040** | ✅ Alta (firmware C `pico-sdk` ou módulo C `.mpy`) | ❌ Pesado para serial | ⚠️ Complexo (C2) | ✅ Requer novo hardware I2C |

---

## 6. Recomendação Final, Dependências e Riscos Residuais

- **Arquitetura recomendada**: **Arquitetura A — `Noise_NK_25519_ChaChaPoly_SHA256` estrito**, executando `X25519` + `ChaCha20-Poly1305` + `HKDF-SHA256` no RP2040 via **firmware nativo em C/C++ (`pico-sdk` + `Monocypher`/`Mbed TLS` ou `Noise-C`)** (ou módulo nativo C embarcado no MicroPython), e `libsodium` no host C.
- **Dependências identificadas**: Escolha entre migrar o firmware V2 do RP2040 para C/C++ (`pico-sdk` + `Monocypher`/`Noise-C`) vs compilar módulo C nativo para MicroPython; confirmação do toolchain de build RP2040.
- **Riscos residuais**:
  1. RP2040 sem secure element continua vulnerável à extração física da flash QSPI (BOOTSEL/SWD) e clonagem física;
  2. Host comprometido (malware em RAM) continua tendo acesso à `K_hw` e `DEK` após o desbloqueio;
  3. Backups históricos anteriores à atualização não possuem revogação retroativa.
- **Decisões pendentes**: `DEC-01` a `DEC-06` atualizadas em `docs/phase-3.10.4.1.0-design-decisions.md` aguardando aprovação explícita.
