# Identidade do Dispositivo, Âncora de Confiança e Provisionamento (`PICOV02E`)

**Versão:** 1.0 (FASE 3.10.4.1.0)  
**Estado:** Proposta Arquitetural

---

## 1. Identidade Criptográfica do Pico W (Revisada em R1)

- **Chave Estática de Identidade (`S_dev`, `P_dev`) Independente**:
  - Gerada de forma **independente** do segredo `k_kdf` (que deriva `K_hw`), permitindo rotação desacoplada da identidade do canal em relação ao fator do cofre:
    - `S_dev = clamp_x25519(CSPRNG(32 bytes))`
    - `P_dev = X25519(S_dev, G)` (32 bytes públicos).
  - **Distinção estrita**: `S_dev`/`P_dev` formam a identidade persistente de longo prazo do dispositivo; `e_d_priv`/`e_d_pub` são geradas do zero em cada sessão `Noise_NK` e zeradas ao final.
  - **Nota física**: No RP2040 sem secure element externo, tanto `S_dev` quanto `k_kdf` residem na flash QSPI externa (protegidos contra sniffer USB, mas não contra leitura física da flash).

---

## 2. Âncora de Confiança (`P_dev` no Cofre V2)

| Opção Avaliada | Segurança contra adulteração | Suporte ao handshake antes da senha | Decisão |
| :--- | :--- | :--- | :--- |
| Arquivo local separado (`device_pub.bin`) | Fraca (modificável sem invalidar Slot 0) | Sim | Rejeitada |
| Apenas implícita via `K_hw` | Não autentica antes de `DERIVE_E` | Não | Rejeitada |
| **Slot de Metadados Autenticados / Campo vinculado ao Slot 0** | **Forte**: `P_dev` entra no AAD do Slot 0 | **Sim** (lido do cabeçalho/slot público antes da senha) | **Recomendada** |

- **Ancoragem proposta e fronteira pré/pós-autenticação**:
  - Armazenar `P_dev` (32 bytes) em um slot auxiliar `VAULT_V2_SLOT_TYPE_HW_PUBKEY = 0x0003` dentro de `VaultV2Container` (`VAULT_V2_MAX_SLOTS = 8U`), e incluir `P_dev` no cálculo de AAD do Slot 0 (`vault_v2_compute_slot_aad`).
  - **Importante (limitação explícita)**: Antes de o usuário digitar a senha mestra e obter `K_hw`, o host **não possui `KEK_0`** e lê `P_dev` de `vault.dat` sem verificação AEAD prévia. A autenticidade de `P_dev` no arquivo só é confirmada **após** `key_wrapping_unwrap(Slot 0)` validar o tag Poly1305 com o AAD contendo `P_dev`. Ainda assim, `K_pwd` nunca sai do host na Mensagem 1 do `Noise_NK`.

---

## 3. Provisionamento Inicial, *Trust on First Use* (TOFU) e Substituição

1. **Geração da identidade**: Ao provisionar o Pico W (`config.py`), gera-se `PICO_V2_MASTER_KEY` (32B aleatórios). O firmware calcula `P_dev` na inicialização.
2. **Consulta de chave pública**: Comando `PUBKEY` (ou resposta de `PROBE_HW` estendido) retorna `P_dev` (32B hex) + versão `PICOV02E`.
3. **Confirmação TOFU no vínculo inicial (Migração ou Criação/Reprovisionamento)**:
   - Durante o vínculo inicial (*Trust on First Use*), o host exibe um **fingerprint legível** de `P_dev` (ex.: primeiros bytes de `SHA256(P_dev)` em blocos hex/Base32) na UI para confirmação explícita do usuário enquanto o dispositivo está conectado via USB.
   - **Limite do TOFU**: O TOFU assume que a porta USB conectada no momento exato do provisionamento/reprovisionamento corresponde ao dispositivo legítimo do usuário (não havendo PKI externa nem certificado de fábrica no RP2040).
4. **Registro no Cofre**: O backend C grava `P_dev` no cofre e encapsula `Slot 0` com `P_dev` no AAD, usando escrita atômica + `fsync` + journal.
5. **Impedimento de substituição silenciosa**: Qualquer tentativa de autenticar com outro Pico W resulta em falha imediata de `confirm_tag` (`ERR_HW_AUTH_FAILED`).
6. **Recuperação após perda do dispositivo**:
   - Usuário desbloqueia em modo somente leitura usando a **Recovery Key BIP-39 (Slot 1)** sem hardware.
   - Conecta o novo Pico W `PICOV02E`, confirma o novo fingerprint de `P_dev` e executa o **Reprovisionamento** (`REPROVISION_PREPARE` → `REPROVISION_COMMIT`), que atualiza `Slot 0` e o novo `P_dev` mantendo `DEK` e `Slot 1` intactos.
