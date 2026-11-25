# FASE 3.10.4.1.1-R5.2-FINAL — Auditoria de Encerramento e Gate F

**Data:** 24 de novembro de 2026

---

## 1. Achados de Segurança e Correções Realizadas

| ID | Severidade | Achado | Correção Aplicada | Evidência |
| :--- | :---: | :--- | :--- | :--- |
| **F-01** | **ALTA** | **Cenário D (Persistência A/B)**: Após commit de `gen_n`, o slot antigo (`gen_{n-1}`) permanecia válido na flash; se `gen_n` sofresse corrupção posterior, `pico_persist_load()` retornava ao slot `gen_{n-1}` e reutilizava `drbg_seed_n` já consumida. | `pico_persist_ratchet_and_commit()` agora apaga `active_slot` (`gen_{n-1}`) **antes** de liberar `drbg_seed_out`. Se o slot ativo corromper após uso, `pico_persist_load()` falha de forma segura (`PERSIST_ERR_CORRUPT`). | [pico_persist.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/pico_persist.c) + [test_drbg_and_persist.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/test_drbg_and_persist.c) |
| **F-02** | **MÉDIA** | **Provisionamento sobre estado corrompido (`ST_CRITICAL_FAIL`)**: `main.c` verificava apenas `base_state == ST_IDLE`, permitindo que `PROVISION:` sobrescrevesse um estado corrompido/ambíguo sem `RESET_EXP` explícito. | Adicionada guarda `if (base_state != ST_UNPROVISIONED)` retornando `ERR CRITICAL_FAIL_RESET_REQ`. | [main.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/main.c) |
| **F-03** | **BAIXA** | `PROVISION` e `RESET_EXP` não diferenciavam `PHYS_HELD` de `PHYS_TIMEOUT`. | Retorno explícito de `ERR PHYS_HELD` quando `BOOTSEL` está pressionado na entrada da janela. | [main.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/main.c) |

---

## 2. Auditoria da Persistência A/B (Cenários A–F)

- **Cenário A (interrupção antes de `COMT`)**: Slot antigo (`gen_n`) permanece íntegro; `drbg_seed` nova não foi usada. Recupera `gen_n` e avança para `gen_{n+1}`.
- **Cenário B (interrupção após `COMT` e antes de apagar slot antigo / antes do uso)**: Ambos os slots têm gerações adjacentes (`|gen_{n+1} - gen_n| == 1`). `pico_persist_load()` seleciona `gen_{n+1}` e o próximo boot avança para `gen_{n+2}` (descarta 1 geração, sem reutilizar `gen_n`).
- **Cenário C (interrupção após commit + limpeza do slot antigo + uso)**: Único slot válido na flash é `gen_{n+1}`; próximo boot avança para `gen_{n+2}`.
- **Cenário D (corrupção posterior do slot ativo após uso)**: Slot antigo já foi apagado antes da liberação de `drbg_seed`; `pico_persist_load()` retorna `PERSIST_ERR_CORRUPT` (`ST_CRITICAL_FAIL`). **Sem retorno silencioso ao estado antigo.**
- **Cenário E (`COMT` nunca gravado, parcial, corrompido, geração divergente, ou `COMT` válido com corpo inválido)**: Todos rejeitados com `PERSIST_ERR_CORRUPT`.
- **Cenário F (gravações parciais bit-a-bit `1 -> 0` e apagamento interrompido)**: Validados em simulador NOR estrito (`test_drbg_and_persist.c`, ASan/UBSan/LSan).

---

## 3. Auditoria `HMAC-DRBG(SHA-256)`, Limites e Ratchet

- **Conformidade**: Implementa SP 800-90A Rev. 1 §10.1.2 (`K=0x00*32`, `V=0x01*32`, `Update` com `0x00`/`0x01`, `Instantiate`, `Reseed`, `Generate`, `reseed_counter`, `pico_secure_wipe`). Validado contra 2 vetores SP 800-90A (`COUNT=0` e `pers + add_in + reseed`) no host e `COUNT=0` no RP2040.
- **Limitação da instanciação**: Utiliza seed secreta de 32 bytes (`drbg_seed_n`) derivada de `S_n` + `generation` (8 bytes) como nonce + `ROSC_RANDOMBIT`/jitter condicionado (32 bytes) ou string de personalização. Trata-se de **uso específico do algoritmo `HMAC-DRBG`**, não de certificação NIST CAVP nem de entropia física certificada em silício.
- **Limite `PICO_DRBG_RESEED_INTERVAL=10000`**: Ao exceder `10000` gerações em uma mesma sessão, `pico_drbg_generate()` limpa o buffer e retorna `PICO_DRBG_ERR_RESEED_REQ`, fazendo `noise_rand_bytes()` abortar em modo fail-closed (`panic()`). Recuperação operacional: reiniciar o Pico para executar novo ratchet em flash (`S_n -> S_{n+1}`).
- **Ratchet**: `S_{n+1} = HMAC-SHA256(S_n, "PICOV02_RATCHET_NEXT" || le64(n+1))` e `drbg_seed_n = HMAC-SHA256(S_n, "PICOV02_DRBG_SEED" || le64(n+1))`. Com a correção **F-01**, apenas `S_{n+1}` permanece na flash durante a sessão. Sem nova entropia física confiável, comprometimento integral da flash não oferece recuperação pós-comprometimento (risco aceito em `DEC-OWNER-08`).

---

## 4. Auditoria `Noise-C`, Provisionamento e `BOOTSEL`

- **Call sites `Noise-C`**: `dh-curve25519.c:46` e `randstate.c:191` chamam `noise_rand_bytes()`, que em `EXPERIMENTAL_DRBG` chama exclusivamente `pico_drbg_generate()` com `pico_rosc_collect_conditioned()` como `additional_input` (verificado por `arm-none-eabi-nm` sem `test_state` e sem `cyw43`).
- **`SELFTEST` isolado**: `test_hmac_drbg_kat()` usa contexto local `pico_drbg_t ctx` sem alterar `g_operational_drbg`.
- **Provisionamento**: `os.urandom(32)` no host sem logging/argv, exige `ST_UNPROVISIONED` + `BOOTSEL`, rejeita reprovisionamento silencioso (`ALREADY_PROVISIONED`) e `ST_CRITICAL_FAIL` (`CRITICAL_FAIL_RESET_REQ`).
- **`BOOTSEL`**: Execução em SRAM (`0x200000e8`) com interrupções desabilitadas, debounce `40 ms`, timeout `10 s`, vínculo `(sessao, operacao)`, uso único e exclusão mútua com `hardware_flash`.

---

## 5. Classificação Final dos Gates e Decisão sobre Gate F

- **Gate F (`Entropia RP2040`)**: **`GATE F — APROVADO PARA CONSOLIDAÇÃO DO PROTOCOLO NO MODELO DE AMEAÇAS DEFINIDO`** (`DEC-OWNER-05` a `DEC-OWNER-09`).
  - Validação física pós-correções (`F-01` com `verify_slot_erased()`, `F-02`, `F-03`) executada em `/dev/ttyACM0` no artefato `pico_noise_ik_exp_DRBG.uf2` (`sha256: da72188406f2b857c27309301517dd4e15080b1bab43b7bfc701c81263862575`): `GEN=4` (`RATCHET_US=28031`), `SELFTEST PASS` (9/9), 3 efêmeras distintas, `UNAUTH_HOST` (`241,47 ms`), `ALREADY_PROVISIONED`, `PHYS_TIMEOUT` e `auth-ok` com `BOOTSEL` (`handshake=480,09 ms`, `espera+op=1803,66 ms`).
  - **Limitações preservadas**: esta aprovação autoriza a consolidação na FASE 3.10.4.1.2, mas **não** constitui certificação NIST, auditoria independente, aprovação para produção nem garantia contra extração física, clonagem, rollback malicioso ou comprometimento integral do estado.
- **Gates A, B, C, D, E, G, I (experimental)**: **`APROVADO`**.
- **Gates H, J**: Arquitetura e riscos residuais aceitos pelo proprietário; implementação definitiva pendente para **FASE 3.10.4.1.2**.

---

## 6. Proposta de Checkpoint Git (`git add` apenas após autorização)

Mensagem sugerida:
`feat(experiments): validate RP2040 Noise IK and persistent DRBG prototype`

Arquivos destinados ao checkpoint:
- `docs/` (relatórios, especificações e decisões das fases `3.10.4.0` até `3.10.4.1.1-r5.2-final-security-review.md`)
- `experiments/pico-noise-nk/README.md`
- `experiments/pico-noise-nk/Makefile`
- `experiments/pico-noise-nk/CMakeLists.txt`
- `experiments/pico-noise-nk/host_primitives_bench.c`
- `experiments/pico-noise-nk/host_nk_client.c`
- `experiments/pico-noise-nk/host_ik_kk_exp.c`
- `experiments/pico-noise-nk/test_noise_nk_suite.py`
- `experiments/pico-noise-nk/test_auth_and_physical_confirm.py`
- `experiments/pico-noise-nk/test_noise_ik_r4.py`
- `experiments/pico-noise-nk/test_drbg_and_persist.c`
- `experiments/pico-noise-nk/pico_usb_client.py`
- `experiments/pico-noise-nk/rp2040_fw/` (`CMakeLists.txt`, `build_rp2040.sh`, `compat_inc/endian.h`, `main.c`, `noise_rand_exp.c`, `pico_drbg.h`, `pico_drbg.c`, `pico_persist.h`, `pico_persist.c`, `pico_rosc.h`, `pico_rosc.c`, `pico_led.h`, `pico_led.c`, `bootsel_btn.h`, `bootsel_btn.c`, `crypto_selftest.h`, `crypto_selftest.c`)

**Excluir do checkpoint** (manter ignorados/não rastreados): binários compilados no host (`host_primitives_bench`, `host_nk_client`, `host_ik_kk_exp`, `test_drbg_and_persist`), `__pycache__/`, `~/.cache/pico-noise-nk-deps/` (SDK, Noise-C, builds UF2/ELF, venv).

---

## 7. Plano da FASE 3.10.4.1.2 (Não Iniciada)

- **3.10.4.1.2-A**: Firmware C/C++ definitivo (`firmware/pico/`) com identidade do dispositivo, `HMAC-DRBG`, persistência A/B, `Noise_IK`, `BOOTSEL`, `LED GPIO 25`, USB CDC e máquina de estados.
- **3.10.4.1.2-B**: Provisionamento e autorização definitivos (identidades de hosts, allowlist persistente, cadastro, revogação, reset, recuperação e versionamento).
- **3.10.4.1.2-C**: Cliente C isolado (`Noise_IK`, autenticação do dispositivo, identidade do host, framing, timeouts, erros, payload sintético).
- **3.10.4.1.2-D**: Validação ponta-a-ponta isolada (firmware definitivo + cliente C + testes adversariais e físicos).
- **FASE 3.10.4.1.3** (posterior): Integração ao cofre V2, `core/ipc_v2.c` e JavaFX.
