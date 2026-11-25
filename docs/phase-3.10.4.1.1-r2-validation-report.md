# FASE 3.10.4.1.1-R2 — Relatório de Validação Controlada (`Noise_NK`)

**Data:** 17 de novembro de 2026  
**Sistema:** Fedora release 44 (Forty Four)

---

## 1. Dependências Instaladas e Procedência

| Componente | Origem / Repositório | Versão / Commit | Licença | Localização |
| :--- | :--- | :--- | :--- | :--- |
| **`Noise-C`** | `https://github.com/rweather/noise-c.git` | `cfe25410979a87391bb9ac8d4d4bef64e9f268c6` | MIT | `~/.cache/pico-noise-nk-deps/noise-c` |
| **`dissononce`** | PyPI (venv isolado Python `3.14.10`) | Instalado em `~/.cache/pico-noise-nk-deps/venv` | MIT | `~/.cache/pico-noise-nk-deps/venv` |
| **`libsodium`** (sistema) | Pacote Fedora existente | `1.0.22` | ISC | `/usr/include/sodium.h` |
| **`arm-none-eabi-gcc-cs` / `newlib` / `ninja-build` / `pico-sdk`** | Fedora DNF / `raspberrypi/pico-sdk` | **Não instalados** (`sudo` interativo necessário) | GPL/MIT/BSD | Pendente autorização/execução do usuário |

---

## 2. Compilação Noise-C no Host e Vetores Oficiais (Gates A e B)

- Compilada `libnoiseprotocol.a` (`-DUSE_LIBSODIUM=1` para `Noise_NK_25519_ChaChaPoly_SHA256` + backend `ref` auxiliar) em `~/.cache/pico-noise-nk-deps/build/`.
- Executado `test-vector` oficial do `Noise-C` contra `tests/vector/cacophony.txt`: **`Noise_NK_25519_ChaChaPoly_SHA256 ... ok`**.
- Executado o mesmo vetor oficial (`cacophony.txt` linhas 2500–2537) independentemente em `dissononce` (`test_noise_nk_suite.py`): **100% aprovado**.

---

## 3. Interoperabilidade Cruzada Independente (Gate C)

Executada em ambas as direções usando chaves exclusivamente sintéticas:
1. **`Noise-C` iniciador (`host_nk_client` via PTY) ↔ `dissononce` respondedor**: handshake `-> e, es`, `<- e, ee`, `Split()` e transporte cifrado do payload sintético de 32 bytes (`K_hw` simulado) aprovados.
2. **`dissononce` iniciador ↔ `Noise-C` respondedor (`--responder-stdio`)**: handshake, derivação e transporte cifrado bidirecional aprovados.

---

## 4. Resultados Adversariais (Gate D)

Todos os **16 cenários adversariais** (18 subcasos) em [test_noise_nk_suite.py](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/test_noise_nk_suite.py) passaram:
- Captura passiva (sem `K_hw` em claro e sessões distintas), MITM ativo, dispositivo falso, chave pública substituída, replay completo, replay parcial, corrupção de ciphertext, corrupção de tag (`MSG2` e `TR_RESP`), mensagem truncada, mensagem duplicada, reordenação, timeout, desconexão, frame excessivamente grande (>512B), versão incompatível (`99`), chave efêmera nula (`00*32`) e falha de RNG (`--fail-rng`).

---

## 5. Bloqueio Crítico: Autenticação Unilateral (`Noise NK`)

- **`Noise_NK` autentica apenas o Pico W perante o host; NÃO autentica o host perante o Pico W.**
- Qualquer computador não autorizado que conheça `P_dev` (público) e o cabeçalho público do cofre pode executar `Noise_NK` como iniciador e obter `K_hw` pelo canal cifrado.
- **Classificação**: **BLOQUEIO DE SEGURANÇA PARA PRODUÇÃO.** Antes de ativar em produção, é obrigatório mitigar via **confirmação física no botão do Pico W** para liberar `K_hw`, **autenticação mútua (`Noise_IK`/`Noise_KK`)**, **operação interna/OPRF** ou **secure element**.

---

## 6. Compilação RP2040 (Gate E) e Aleatoriedade (Gate F)

- **Gate E (`BLOQUEADO`)**: `arm-none-eabi-gcc-cs`, `arm-none-eabi-newlib`, `ninja-build` e `pico-sdk` não estão instalados (`sudo` requer senha interativa).
- **Gate F (`BLOQUEADO`)**: A estratégia `seed + ROSC + ADC + jitter + DRBG` não possui prova de min-entropia nem proteção contra clonagem da flash no RP2040; sem secure element ou caracterização física, não há justificativa suficiente para aprovar Gate F.

---

## 7. Quadro Final dos Gates

| Gate | Requisito | Estado | Evidência |
| :---: | :--- | :---: | :--- |
| **A** | Biblioteca Noise adequada | **APROVADO** | `Noise-C` (`cfe2541`) compilada com `libsodium 1.0.22` |
| **B** | Conformidade com vetores | **APROVADO** | `cacophony.txt` (`Noise_NK_25519_ChaChaPoly_SHA256 ... ok`) em `Noise-C` e `dissononce` |
| **C** | Interoperabilidade independente | **APROVADO** | Bidirecional `Noise-C ↔ dissononce` sobre PTY e stdio |
| **D** | Testes adversariais | **APROVADO** | 16/16 cenários adversariais rejeitados em `test_noise_nk_suite.py` |
| **E** | Compilação RP2040 | **BLOQUEADO** | Toolchain ARM e `pico-sdk` ausentes (`sudo dnf install` pendente) |
| **F** | Aleatoriedade segura RP2040 | **BLOQUEADO** | Falta de TRNG no RP2040 e risco de clonagem de seed em flash |
| **G** | Validação física | **PENDENTE** | Hardware físico não autorizado nesta fase |

**Bloqueio adicional de produção**: Autenticação unilateral do `Noise_NK` permite extração de `K_hw` por host não autorizado sem confirmação física ou autenticação mútua.
