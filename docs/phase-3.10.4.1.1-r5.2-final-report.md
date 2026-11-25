# FASE 3.10.4.1.1-R5.2 — Relatório Final Consolidado

**Data:** 24 de novembro de 2026

---

## 1. Resumo Executivo

- **Plataforma corrigida para `PICO_BOARD=pico`**: Removidas dependências de `CYW43439`; LED integrado funcional no `GPIO 25` (`PICO_DEFAULT_LED_PIN`, `LED=1`). Redução do binário de `396K` (`pico_w` R5.1) para `167K` (`TEST_ONLY`) e `170K` (`EXPERIMENTAL_DRBG`).
- **Entropia (`Alternativa C`) implementada e validada**: `HMAC-DRBG(SHA-256)` (NIST SP 800-90A Rev. 1) + persistência transacional A/B em 2 páginas (`0x1FE000` / `0x1FF000`) + ratchet `HMAC-SHA256` por boot + `ROSC_RANDOMBIT`/jitter como `additional_input`, conectado ao `Noise-C` em modo fail-closed (`panic()` se não inicializado).
- **Testes no host com sanitizers**: `test_drbg_and_persist.c` (`-fsanitize=address,undefined,leak`) aprovado com vetor SP 800-90A + simulador NOR + injeção de falhas em erase/program/commit + todas as regressões anteriores (`host_primitives_bench`, `test_noise_ik_r4.py`, `test_noise_nk_suite.py`, `test_auth_and_physical_confirm.py`).
- **Validação em hardware real (`EXPERIMENTAL_DRBG` em `/dev/ttyACM0`)**: Estado inicial `UNPROVISIONED`, provisionamento com CSPRNG + `BOOTSEL`, `SELFTEST PASS` (9/9), benchmarks reais (`drbg_inst=1359 µs`, `drbg_32=774 µs`, `ik_hs=479 ms` ponta-a-ponta), 5 handshakes pré-reboot e 3 pós-reboot físico com `GEN=2 → GEN=3` (`RATCHET_US=15607`) e efêmeras todas distintas.
- **Produção preservada**: Zero alterações em backend C de produção, JavaFX, IPC, cofres V1/V2 ou `firmware/pico-w/`.

---

## 2. Comparação de Builds (`PICO_BOARD=pico` vs `pico_w` R5.1)

| Perfil / Placa | BIN | UF2 | `.text` + `.rodata` + `.data` (`text`) | `.bss` + `.ram_vector_table` (`bss`) | SHA-256 (`.uf2`) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `EXPERIMENTAL_TEST_ONLY` (`pico_w`, R5.1) | `396K` | `791K` | `404.832` B | `7.632` B | `c248bd91...` |
| `EXPERIMENTAL_TEST_ONLY` (`pico`, R5.2) | `167K` | `334K` | `170.384` B | `5.200` B | `11e61d0e...` |
| `EXPERIMENTAL_DRBG` (`pico`, R5.2) | `170K` | `340K` | `173.688` B | `5.388` B | `fee6f965...` |
| `SECURE_CANDIDATE` (`pico`, R5.2) | `19K` | `37K` | `18.552` B | `4.812` B | `7c271151...` |

---

## 3. Estado Atualizado dos Gates (A–J)

| Gate | Escopo | Estado | Evidência / Motivo |
| :---: | :--- | :---: | :--- |
| **A** | Biblioteca Noise (`Noise-C`) | **APROVADO** | `Noise-C` (`cfe2541`) no host e no RP2040 (`ref`) |
| **B** | Conformidade (`NK`, `IK`, `HMAC-DRBG`) | **APROVADO** | Vetores `cacophony.txt` e SP 800-90A aprovados no host e no RP2040 |
| **C** | Interoperabilidade | **APROVADO** | `dissononce ↔ RP2040` validado com `EXPERIMENTAL_DRBG` |
| **D** | Testes adversariais | **APROVADO** | Suíte NK/IK + injeção de falhas A/B + USB/auth/reprovisionamento |
| **E** | Compilação RP2040 (`pico`) | **APROVADO** | 3 perfis compilados; ELF verificado sem `cyw43` nem `test_state` |
| **F** | Entropia RP2040 | **APROVADO NO ESCOPO EXPERIMENTAL (aguarda revisão final para produção)** | [pico-v2-drbg-conformance-report.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-drbg-conformance-report.md), [pico-v2-persistence-fault-injection-report.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-persistence-fault-injection-report.md), [pico-v2-rp2040-rng-hardware-validation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-rp2040-rng-hardware-validation.md) |
| **G** | Hardware físico (`pico`) | **APROVADO** | LED GPIO 25, USB CDC, DRBG, ratchet pós-reboot e `BOOTSEL` reais |
| **H** | Autorização de hosts | **ARQUITETURA APROVADA PELO PROPRIETÁRIO** | Implementação definitiva de cadastro/revogação pendente para FASE 3.10.4.1.2 |
| **I** | Presença física (`BOOTSEL`) | **APROVADO NO ESCOPO EXPERIMENTAL** | [pico-v2-bootsel-final-experimental-validation.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-bootsel-final-experimental-validation.md) |
| **J** | Política de proteção de `K_hw` | **MODELO DE AMEAÇAS E RISCOS RESIDUAIS ACEITOS PELO PROPRIETÁRIO** | [pico-v2-accepted-threat-model.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-accepted-threat-model.md) — implementação definitiva pendente |

---

## 4. Plano Objetivo para FASE 3.10.4.1.2 (Não Iniciada)

1. **Firmware definitivo (`firmware/pico/`)**: portar `pico_drbg`, `pico_persist` (estendendo para armazenar identidade do dispositivo `S_dev`, `K_hw` por cofre/dispositivo e allowlist multi-host com revogação/reset), `pico_led` (`GPIO 25`) e `bootsel_btn`, com framing definitivo, versionamento e anti-downgrade.
2. **Backend C (`core/`) e IPC (`core/ipc_v2.c`)**: integrar `Noise_IK_25519_ChaChaPoly_SHA256` em `core/hardware_v2/` usando `libsodium`, mantendo handshake encapsulado no C e estendendo o Slot 0 para vincular `P_dev` (TOFU no provisionamento).
3. **UI JavaFX (`desktop/`)**: fluxo de pareamento/allowlist, indicação de confirmação física (`BOOTSEL`) e mensagens de erro de protocolo.
4. **Suíte end-to-end e regressão**: testes com `ASan`/`UBSan`, `mvn test package`, `make -C core test_ipc_v2` e validação física final.
