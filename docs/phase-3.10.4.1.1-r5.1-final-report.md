# FASE 3.10.4.1.1-R5.1 — Relatório Final Consolidado

**Data:** 24 de novembro de 2026

---

## 1. Resumo Executivo

- **Gravação e validação física executadas no hardware real (`Gate G: APROVADO no escopo experimental`)**: Gravado exclusivamente `pico_noise_ik_exp_TEST_ONLY.uf2` (`c248bd91...`) via `RPI-RP2` (`2e8a:0003`) após verificação de SHA-256; o dispositivo enumerou como `2e8a:000a` (`/dev/ttyACM0`).
- **Primitivas e `Noise_IK` validados no Cortex-M0+**: `SHA-256`, `HMAC-SHA256`, `HKDF-SHA256`, `X25519`, `Poly1305`, `ChaCha20-Poly1305`, vetor `cacophony.txt` (`Noise_IK`) e loopback `Noise_IK` passaram integralmente no RP2040 (`[SELFTEST] PASS`).
- **Benchmarks reais no RP2040**: `X25519 = 99,1 ms`; `Noise_IK` loopback (2 lados) = `965,0 ms`; handshake USB CDC ponta-a-ponta = `474,2 ms`; `ChaCha20-Poly1305` (32B) = `449 µs` (enc) / `136 µs` (dec).
- **LED Integrado (`CYW43439`)**: Implementado via `pico_cyw43_arch_none` (`CYW43_LWIP=0`), porém o dispositivo físico disponível é um **Raspberry Pi Pico normal** (sem `CYW43439`); `pico_led_init()` detectou a ausência com fail-safe (`LED=0`) sem poluir o canal USB CDC.
- **`BOOTSEL` em execução normal**: Implementado em SRAM (`__no_inline_not_in_flash_func`) com interrupções desabilitadas durante `OEOVER=DISABLE`, debounce de `40 ms` e timeout de `10 s`. Validado fisicamente em `/dev/ttyACM0` tanto para timeout (`PHYS_TIMEOUT`) quanto para pressionamento/soltura reais (`[OK] K_hw sintético recebido e verificado!`).
- **Gates F e J mantidos `BLOQUEADO`**: Conforme **DEC-OWNER-04**, a restrição de hardware único não aprova automaticamente entropia (`Gate F`) nem exposição de `K_hw` em RAM/flash (`Gate J`).
- **Produção preservada**: Nenhuma alteração em backend C de produção, JavaFX, IPC, cofres V1/V2 ou `firmware/pico-w/`.

---

## 2. Quadro Atualizado dos Gates (A–J)

| Gate | Escopo | Estado | Evidência / Motivo |
| :---: | :--- | :---: | :--- |
| **A** | Biblioteca Noise (`Noise-C`) | **APROVADO** | `Noise-C` (`cfe2541`) no host (`libsodium`) e no RP2040 (`ref`) |
| **B (NK/IK)** | Conformidade criptográfica | **APROVADO** | Vetores `cacophony.txt` validados no host **e** diretamente no RP2040 (`SELFTEST PASS`) |
| **C (NK/IK)** | Interoperabilidade | **APROVADO** | Bidirecional `Noise-C ↔ dissononce` no host **e** `dissononce ↔ RP2040` via `/dev/ttyACM0` |
| **D** | Testes adversariais | **APROVADO** | 16/16 cenários NK + IK/KK + testes USB/auth/timeout reais no RP2040 |
| **E** | Compilação RP2040 | **APROVADO** | `EXPERIMENTAL_TEST_ONLY` (`791K` UF2) e `SECURE_CANDIDATE` (`37K` UF2) compilados |
| **F** | Aleatoriedade RP2040 | **BLOQUEADO** | [pico-v2-entropy-no-external-hardware.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-entropy-no-external-hardware.md) — requer `HMAC-DRBG` + ratchet em flash + saúde ROSC |
| **G** | Validação física RP2040 | **APROVADO (experimental)** | [pico-v2-hardware-validation-report.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-hardware-validation-report.md) — testes reais em `/dev/ttyACM0` |
| **H** | Autorização de hosts | **BLOQUEADO** | Allowlist validada no RP2040 (`UNAUTH_HOST` em `241,23 ms`), aguarda decisão de risco residual |
| **I** | Presença física (`BOOTSEL`) | **PARCIAL / EXPERIMENTAL** | Pressionamento/soltura/timeout validados em RP2040 real; pendente casos extremos e Pico W com `CYW43439` |
| **J** | Política de proteção de `K_hw` | **BLOQUEADO** | Flash externa clonável e `K_hw` estático capturável em host autorizado comprometido |

---

## 3. Modelo de Ameaças Candidato (Pico Único Sem Hardware Externo)

- **Proteções demonstradas**: Captura passiva USB, MITM sem chave do dispositivo, host não autorizado fora da allowlist, replay, frames malformados/truncados/oversized e execução silenciosa sem interação física (`BOOTSEL`).
- **Proteções não demonstradas / impossíveis no hardware atual**: Proteção contra clonagem física da flash QSPI externa, armazenamento não exportável de `S_dev`/`K_hw`, display confiável da operação e proteção contra malware em RAM no host autorizado no momento da confirmação legítima.
- **Riscos que exigem aceitação explícita do proprietário antes da FASE 3.10.4.1.2**:
  1. Aceitar ausência de resistência à extração física da flash do Pico (modelo de ameaça pessoal sem adversário físico prolongado com acesso ao dispositivo).
  2. Definir a estratégia de entropia (**Alternativa C** em [pico-v2-entropy-no-external-hardware.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-entropy-no-external-hardware.md)) para desbloquear `Gate F`.
  3. Aceitar o risco residual de `K_hw` estático durante uso em host autorizado (Direção A) ou especificar rotação/derivação adicional (Direção B).
