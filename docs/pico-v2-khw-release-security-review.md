# Revisão de Segurança da Liberação de `K_hw`

**Data:** 17 de novembro de 2026

---

## 1. Comparação das Alternativas de Autorização e Derivação

| Critério | Alt. A: `Noise_NK` + Confirmação Física | Alt. B: `Noise_IK` (Mútua) + Confirmação Física | Alt. C: Operação Interna (Unwrap/OPRF) + Confirmação |
| :--- | :---: | :---: | :---: |
| **Captura passiva USB** | ✅ Protegida | ✅ Protegida | ✅ Protegida |
| **Host não autorizado com acesso USB temporário** | ✅ Bloqueado por botão físico | ✅ Bloqueado por allowlist + botão físico | ✅ Bloqueado por allowlist + botão físico |
| **Malware no host autorizado** | ❌ Captura `K_hw` e `DEK` quando desbloqueado | ❌ Captura `K_hw` e `DEK` quando desbloqueado | ⚠️ Unwrap ainda entrega `DEK` ao host; OPRF não exporta segredo mas exige mudar Slot 0 |
| **Clonagem física da flash RP2040** | ❌ Sem proteção no RP2040 | ❌ Sem proteção no RP2040 | ❌ Sem proteção no RP2040 (sem secure element) |
| **Compatibilidade Slot 0 / Slot 1 BIP39** | ✅ 100% preservada | ✅ 100% preservada | ❌ OPRF exige alterar Slot 0 |
| **UX / Complexidade** | Simples (sem chave no host) | Média (pareamento + allowlist) | Alta |

---

## 2. Recomendação Arquitetural (Sem Implementação em Produção)

- **Recomendação**: **Alternativa B (`Noise_IK` com allowlist de hosts no dispositivo + Confirmação Física por botão GPIO de uso único)** — com possibilidade de evoluir para **Secure Element externo (`ATECC608B`)** caso seja exigida proteção contra leitura física da flash do RP2040.
- **Justificativa**:
  1. `Noise_IK` autentica tanto o Pico W quanto o host em 1 ida e volta (2 mensagens), com lookup `O(1)` na allowlist do dispositivo.
  2. A confirmação física por botão GPIO garante presença do usuário mesmo se o host autorizado ou um segundo computador tentar solicitar `K_hw` em segundo plano.
  3. Preserva integralmente a `DEK`, o `Slot 1` (BIP-39) e a derivação do `Slot 0` (`KEK_0 = HKDF(K_pwd XOR K_hw)`).
- **Nota R4 sobre risco residual de `K_hw`**: Mesmo com `Noise_IK` + botão GPIO, `K_hw` continua estático por cofre; se um host autorizado estiver comprometido durante uma confirmação legítima, malware em RAM captura `K_hw` e pode abrir o cofre offline posteriormente.
- **Gate J (Política segura de uso de `K_hw`)**: Permanece **`BLOQUEADO`** para produção até aprovação explícita desse risco residual (ou migração para operação interna/OPRF) e resolução dos Gates E e F.
