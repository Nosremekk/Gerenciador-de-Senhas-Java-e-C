# Relatório de Implementação — Fase 3.10.4.1.2-B (Provisionamento, Identidades, Allowlist e Reset)

## 1. Resumo Executivo

A Fase **3.10.4.1.2-B** consolidou os mecanismos definitivos candidatos de provisionamento, identidade do dispositivo, allowlist multi-host com papéis e Prova de Posse (PoP), revogação com proteção contra lockout e reset de fábrica reforçado no firmware RP2040 (`firmware/pico/`), preservando integralmente as decisões **DEC-OWNER-05 a DEC-OWNER-09** e mantendo o firmware legado (`firmware/pico-w/main.py`) e o backend de produção intactos.

## 2. Alterações Realizadas

- **Persistência separada A/B** ([pico_persist.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_persist.h), [pico_persist.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_persist.c)):
  - Domínio Config/Allowlist em `0x1FC000`/`0x1FD000` (`"PKC3"`, 3 páginas).
  - Domínio RNG/DRBG em `0x1FE000`/`0x1FF000` (`"PKR2"`, 2 páginas), preservando Gate F / F-01 (`verify_pages_erased()` antes da liberação da seed).
  - `pico_persist_erase_all()` para apagamento verificado dos 4 setores no reset de fábrica.
- **Allowlist multi-host** ([pico_allowlist.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_allowlist.h), [pico_allowlist.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_allowlist.c)):
  - Até 8 hosts (`ADMIN`/`USER`), ciclo `PENDING_POP -> ACTIVE -> REVOKED`, rejeição de duplicatas/chaves zeradas e bloqueio `AL_ERR_LAST_ADMIN`.
- **Protocolo e matriz de autorização** ([pico_protocol.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_protocol.h), [pico_protocol.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_protocol.c)):
  - `CONFIRM_POP` exclusivo para `PENDING_POP`; `HOST_LIST` com escopo por papel; `HOST_ADD` e `HOST_REVOKE` restritos a `ADMIN` + `BOOTSEL`; `GET_KHW` fail-closed em `CANDIDATE` (`KHW_DISABLED_PHASE_B`) e ativo em `CANDIDATE_TEST_SYNTH`.
- **Reset reforçado e firmware principal** ([bootsel_btn.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/bootsel_btn.c), [main.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/main.c), [CMakeLists.txt](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/CMakeLists.txt)):
  - `bootsel_wait_reinforced_reset()` exige 2 ciclos completos de pressionar/soltar com 3 piscadas de LED entre ciclos.
  - `PROVISION` gera `S_dev` e `khw_root` independentes no dispositivo via `HMAC-DRBG`.

## 3. Verificação em Host e Hardware Real

- **Testes de host** ([test_candidate_host.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/tests/test_candidate_host.c)): compilado com `-Wall -Wextra -Werror -fsanitize=address,undefined,leak`; todos os testes de RNG A/B, Config A/B, injeção de falha NOR, allowlist, matriz de autorização `Noise_IK` e `HMAC-DRBG` passaram.
- **Regressões existentes**: `test_drbg_and_persist`, `host_primitives_bench`, `test_noise_ik_r4.py`, `test_noise_nk_suite.py` e `test_auth_and_physical_confirm.py` aprovados.
- **Compilação cruzada RP2040**:
  - `CANDIDATE`: `pico_candidate_fw.uf2` (`6d1a6cbe63af191186be23c82b36191ea67cf9c9f1ce26d8e8bec34c0aebf3cd`)
  - `CANDIDATE_TEST_SYNTH`: `pico_candidate_test_synth.uf2` (`445f1c30d6e4648f7ab47d25dcb635397d04a6adaee38daa128de2b63bbb3554`)
- **Validação física no Raspberry Pi Pico** via [pico_candidate_harness.py](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/tests/pico_candidate_harness.py):
  - `INFO`, `SELFTEST` (PASS) e `BENCH` (`x25519_us=99050`, `drbg_32_us=775`).
  - `FACTORY_RESET` reforçado: validados `PHYS_TIMEOUT`, `PHYS_HELD` e apagamento completo (`STATE=UNPROVISIONED`).
  - `PROVISION` com `BOOTSEL`: `STATE=READY`, `RNG_GEN=2`, `CFG_GEN=1`, `RATCHET_US=15612`, `PUBKEY=eea02831...`.
  - `auth-unknown`: `[ERR] UNAUTH_HOST`.
  - `HOST_ADD` (`user1`) + `CONFIRM_POP` + `HOST_LIST` (`user1` vê só a si mesmo; `admin1` vê ambos).
  - `GET_KHW` (`admin1`): 32 bytes recebidos (`sha256_prefix=deb0e38ced1e41de`, `handshake=476.20ms`) e `test-timeout` (`ERR:PHYS_TIMEOUT`).
  - `HOST_REVOKE` (`id=2`) + `auth-revoked` (`ERR:UNAUTH_HOST`) + `INFO` (`RNG_GEN=2`, `CFG_GEN=4`, `HOSTS=2`).
