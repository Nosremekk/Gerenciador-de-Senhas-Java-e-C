# Registro de Decisões Arquiteturais — FASE 3.10.4.1.0 (Revisado em R1)

> [!IMPORTANT]
> **Status de Governança:** Nenhuma decisão está marcada como aprovada. Estados permitidos: `PROPOSTA_REVISADA`, `BLOQUEADA`, `AGUARDANDO_VALIDACAO`, `AGUARDANDO_APROVACAO`. O histórico anterior foi preservado para rastreabilidade.

---

## DEC-01 — Protocolo e Handshake Autenticado
- **Proposta anterior**: `PICOV02E` customizado ("inspirado em Noise NK") com 4 mensagens, `N_host` extra e `confirm_tag` HMAC.
- **Problema identificado**: Não seguia a máquina de estados oficial do Noise (`SymmetricState`/`MixHash`/`MixKey`/`EncryptAndHash`).
- **Alternativas**: (A) Noise `Noise_NK_25519_ChaChaPoly_SHA256` estrito (2 mensagens); (B) TLS 1.3 sobre serial; (C) OPRF Ristretto255.
- **Nova recomendação**: Adotar **`Noise_NK_25519_ChaChaPoly_SHA256` estrito** (2 mensagens: `-> e, es`, `<- e, ee`), compatível com a especificação oficial do Noise Protocol Framework.
- **Riscos residuais**: Requer implementação compatível no host C e no RP2040.
- **Estado**: `PROPOSTA_REVISADA`

## DEC-02 — Cifragem Autenticada do Canal
- **Proposta anterior**: Construção própria `SHA256-CTR + HMAC-SHA256`.
- **Problema identificado**: Criptografia improvisada sem especificação padronizada nem auditoria formal.
- **Alternativas**: (A) Manter `SHA256-CTR`; (B) **`ChaCha20-Poly1305` (RFC 8439)** dentro de Noise `NK` usando biblioteca C auditada (`libsodium` no host; `Monocypher` ou `Mbed TLS` no RP2040); (C) `AES-256-GCM` via `Mbed TLS`.
- **Nova recomendação**: **`BLOQUEADA` a construção `SHA256-CTR + HMAC-SHA256`**; substituída por **`ChaCha20-Poly1305` (RFC 8439)** em biblioteca C madura (`DEC-02-R1`: `AGUARDANDO_APROVACAO`).
- **Estado**: `BLOQUEADA` (proposta anterior) / `PROPOSTA_REVISADA` (`ChaCha20-Poly1305` RFC 8439)

## DEC-03 — Identidade Persistente do Dispositivo
- **Proposta anterior**: Derivar `(S_dev, P_dev)` X25519 da mesma `PICO_V2_MASTER_KEY` usada para `k_kdf` (`K_hw`).
- **Problema identificado**: Acoplamento de ciclo de vida entre chave de identidade do canal e segredo de derivação de `K_hw`.
- **Alternativas**: (A) Manter derivação compartilhada; (B) Gerar par X25519 `(S_dev, P_dev)` **independente** de `k_kdf` com rotação desacoplada.
- **Nova recomendação**: **Identidade X25519 independente** de `k_kdf`.
- **Riscos residuais**: No RP2040 sem secure element, ambas as chaves residem na flash externa QSPI.
- **Estado**: `PROPOSTA_REVISADA`

## DEC-04 — Âncora de Confiança de `P_dev`
- **Proposta anterior**: Armazenar `P_dev` em slot auxiliar `0x0003` do `VaultV2Container` vinculado ao AAD do Slot 0.
- **Problema identificado**: A redação anterior não deixava explícito que `P_dev` lido do disco antes do desbloqueio **não** está autenticado até que `key_wrapping_unwrap(Slot 0)` valide o AAD após a entrada da senha.
- **Nova recomendação**: Manter `P_dev` no slot `0x0003` vinculado ao AAD do Slot 0, documentando explicitamente a distinção entre pré-autenticação (TOFU/handshake) e pós-autenticação (Poly1305 do Slot 0), preservando `DEK` e `Slot 1`.
- **Estado**: `PROPOSTA_REVISADA`

## DEC-05 — Política Anti-Downgrade e Atualização
- **Proposta anterior**: Atualização assistida de cofres V2 existentes + bloqueio de `PICOV02` após âncora `P_dev`.
- **Nova recomendação**: Mantida com exigência de confirmação transacional atômica e comunicação clara de que backups históricos anteriores permanecem vulneráveis ao protocolo legado.
- **Estado**: `AGUARDANDO_APROVACAO`

## DEC-06 — Viabilidade no RP2040 e Firmware (MicroPython vs C/C++)
- **Proposta anterior**: X25519 em MicroPython puro sujeito a benchmark `< 1500ms`.
- **Problema identificado**: MicroPython padrão do RP2040 não oferece `X25519` nem `ChaCha20-Poly1305`, tornando a abordagem em Python puro arriscada e artesanal.
- **Alternativas**: (A) Migrar firmware V2 do Pico W para **C/C++ nativo (`pico-sdk` + `Monocypher` / `Mbed TLS` / `Noise-C`)**; (B) Compilar módulo C nativo (`.mpy` / firmware customizado MicroPython) expondo `Noise_NK`; (C) Manter Python puro.
- **Nova recomendação**: **Migrar o firmware V2 do RP2040 para C/C++ nativo (`pico-sdk`) ou módulo C nativo auditado**, mantendo `AGUARDANDO_VALIDACAO` em hardware físico para confirmar toolchain e latência.
- **Estado**: `AGUARDANDO_VALIDACAO`
