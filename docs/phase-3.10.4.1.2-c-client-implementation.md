# Relatório de Implementação — Fase 3.10.4.1.2-C (Cliente C Definitivo Candidato)

## 1. Resumo

A Fase **3.10.4.1.2-C** registrou o checkpoint local da Fase B (`fc24cc3b403f21dd82d679e801094b3db67f1963`), concluiu as verificações complementares da Fase B (incluindo correção de reutilização segura de vagas `PENDING_POP`/`REVOKED` em `pico_allowlist.c`), implementou o cliente C modular e o CLI isolado em `clients/pico_c/`, e validou o conjunto em testes unitários, PTY, sanitizers, regressões e hardware físico Raspberry Pi Pico.

## 2. Achados e Correções Realizadas

1. **Reutilização de vagas na allowlist ([pico_allowlist.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_allowlist.c))**: corrigido o bloqueio permanente após 8 cadastros abandonados (`PENDING_POP`) ou revogados (`REVOKED`). Agora, quando `host_count == PICO_MAX_HOSTS`, `pico_al_add_pending()` reutiliza o `PENDING_POP` mais antigo (ou `REVOKED` mais antigo), nunca sobrescrevendo `ACTIVE` e mantendo `AL_ERR_FULL` quando há 8 ativos.
2. **Alinhamento de framing `PROVISION` / `FACTORY_RESET` ([pico_c_client.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_client.c))**: a validação real no Pico detectou que o firmware envia `PROVISION:OK` e `FACTORY_RESET:OK` (em vez de `PROVISION_OK` / `RESET_OK`), seguido de consulta `PUBKEY`. Corrigido e retestado no hardware físico.

## 3. Resultados de Testes e Benchmarks

- **Testes C (`test_pico_c_client` com `-Wall -Wextra -Werror -fsanitize=address,undefined,leak`)**: framing, downgrade (`PICOV02`/`PICOV02N`), storage `0600`/anti-symlink/truncamento, pinning, `Noise_IK` (device falso, adulteração, replay) e PTY ponta a ponta com fragmentação aprovados.
- **Testes do firmware (`test_candidate_host`) e 5 regressões**: todos aprovados (`test_drbg_and_persist`, `host_primitives_bench`, `test_noise_ik_r4.py`, `test_noise_nk_suite.py`, `test_auth_and_physical_confirm.py`).
- **Validação física no Raspberry Pi Pico (`/dev/serial/by-id/usb-Raspberry_Pi_Pico_5303284718E7349C-if00`)**:
  - `info`: `open_us=300..1282` (`CANDIDATE_TEST_SYNTH|STATE=READY`)
  - `provision` + `BOOTSEL` + `Noise_IK` verify: `PROVISION_OK` (`open_us=615`, `hs_us=476020`, `enc_us=1`, `dec_us=5`, `op_total_us=954292`)
  - `authenticate` + `host-list`: `AUTH_OK`, `id=1 role=1 status=2` (`hs_us=477453`, `op_total_us=957007`)
  - `unk1` não autorizado: `[ERR] authenticate: UNAUTH_HOST`
  - `get-khw-test` + `BOOTSEL`: `[KHW_TEST_OK] 32 bytes recebidos, sha256_prefix=deb0e38ced1e41de` (`hs_us=478443`)
  - `get-khw-test` sem `BOOTSEL`: `[ERR] get-khw-test: PHYS_TIMEOUT`
  - `authenticate --pin wrong`: `[ERR] authenticate: PIN_MISMATCH`
