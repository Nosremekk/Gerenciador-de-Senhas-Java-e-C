# Relatório Final de Validação Ponta a Ponta — Fase 3.10.4.1.2-D

**Data:** 2026-11-29  
**Checkpoint Fase C:** `5a87cfa79584e7cbb70aba7fab5de531becfc4ce` (`main`)

---

## 1. Contrato Criptográfico Consolidado (`K_hw` por Cofre)

- Implementado em `pico_khw_derive_vault_factor()` ([pico_drbg.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/src/pico_drbg.c)), usando `HKDF-SHA256` (RFC 5869) com:
  - `IKM` = `khw_root` (32 B, nunca exportado pelo perfil `CANDIDATE`)
  - `Salt` = `vault_salt` (32 B, `VaultV2Container.master_salt`)
  - `Info` = `"PICOV02M/v1/khw-vault-factor"` (28 B) `|| 0x10 (1 B) || vault_uuid (16 B)`
  - Saída = 32 B (`K_hw`), vinculada ao comando cifrado `GET_KHW:<32hex_uuid>:<64hex_salt>` antes da confirmação física `BOOTSEL`.
- Verificado por vetores cruzados com `libsodium` (`crypto_auth_hmacsha256`) em [test_candidate_host.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/firmware/pico/tests/test_candidate_host.c) e [test_pico_c_client.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/tests/test_pico_c_client.c).
- Ver [pico-v2-khw-derivation-spec.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/pico-v2-khw-derivation-spec.md).

## 2. Testes Automatizados, Sanitizers e Regressões

- `test_pico_c_client` (`-Wall -Wextra -Werror -fsanitize=address,undefined,leak`): aprovado (framing, anti-downgrade, storage `0600`, anti-symlink, pinning, `Noise_IK`, HKDF por cofre e PTY fragmentado).
- `test_candidate_host` (`-Wall -Wextra -Werror -fsanitize=address,undefined,leak`): aprovado (RNG A/B, Config A/B, injeção de falha NOR, allowlist com reutilização de vagas, matriz de autorização, `GET_KHW` por cofre e vetores HKDF).
- Regressões: `test_drbg_and_persist`, `host_primitives_bench`, `test_noise_ik_r4.py`, `test_noise_nk_suite.py` e `test_auth_and_physical_confirm.py` — todos aprovados.

## 3. Artefatos RP2040 (`PICO_BOARD=pico`)

- `CANDIDATE`: `pico_candidate_fw.uf2` (`edee0fca20d07f5a1b621003cae2c65e125e47b68d3c2427340e36871ac2edfa`), `pico_candidate_fw.elf` (`570521982672cce679a960881d03ce16e4596350682ee0b558785653ece76546`), `pico_candidate_fw.bin` (`edaaeaa587787abdc9946b72a7367b22ab066e42ce9d54acc261ac0675f842ec`).
- `CANDIDATE_TEST_SYNTH`: `pico_candidate_test_synth.uf2` (`9da6f8f3873ceb2bcc5400a08c441b6a04f5828d1ec96719039eafc66cea8556`), `pico_candidate_test_synth.elf` (`21097b9af1a6bebdbd4eaebe9f9917f6e7eb6a4f2bb6c8a73d8321434c1eb622`), `pico_candidate_test_synth.bin` (`1501d04efa42f9e3235beadca0e78e43d10ff92d69f40d292b6d6b8c8657825d`).
- Seções (`CANDIDATE_TEST_SYNTH`): `.text=130000 B`, `.rodata=40848 B`, `.data=10912 B`, `.bss=5540 B`, `.heap=2048 B`, `.stack_dummy=2048 B`.

## 4. Bateria Física Completa no Raspberry Pi Pico

Executada com `pico_c_cli` via `/dev/serial/by-id/usb-Raspberry_Pi_Pico_5303284718E7349C-if00`:
- `factory-reset-test` (2 ciclos `BOOTSEL`): `[RESET_OK]` -> `STATE=UNPROVISIONED`.
- `provision` (`admin1` + `BOOTSEL`): `dev_pub=858b8dcce067cbe418c559bae522457dcce9d9a63256bed0d3e7440f2bfa3318`, `STATE=READY`, `RNG_GEN=2`, `CFG_GEN=1`.
- Rejeição de `unk1` desconhecido: `[ERR] authenticate: UNAUTH_HOST`.
- `host-add` (`user1`), bloqueio pré-PoP (`[ERR] get-khw-test: POP_REQUIRED`), `confirm-pop` (`[POP_OK]`), isolamento de `host-list` (`user1` vê apenas `id=2`; `admin1` vê `id=1` e `id=2`).
- Derivação por cofre (`GET_KHW`):
  - Contexto A (`admin1`): `sha256_prefix=fe2c5f37b21db3dd`
  - Contexto A (`user1`): `sha256_prefix=fe2c5f37b21db3dd` (idêntico)
  - Contexto B (`admin1`, UUID diferente): `sha256_prefix=1df5c4a3ac299d30` (distinto)
  - Timeout sem `BOOTSEL`: `[ERR] get-khw-test: PHYS_TIMEOUT`
- Revogação + reboot físico: `host-revoke --id 2` (`[REVOKED] id=2`), rejeição imediata (`UNAUTH_HOST`), desconexão e reconexão USB -> `RNG_GEN=3` (`RATCHET_US=21270`), `CFG_GEN=4`, `user1` permanece `UNAUTH_HOST`, `admin1` autentica (`[AUTH_OK]`).
- Reset final + reprovisionamento (`admin2`, pin `pico2`): nova `dev_pub=7e791aac9c684a2b175d65bcdd8490bc843bb6cbc50f483f59643e2efa43eb69`, pin antigo `pico` rejeitado com `PIN_MISMATCH`, e novo `K_hw` para Contexto A (`sha256_prefix=95d4cabfd5591d79` != `fe2c5f37b21db3dd`).

## 5. Estado dos Gates

- **Gate F (RNG e persistência)**: **APROVADO para integração** (validado em host e hardware, sem regressões).
- **Gate H (autenticação e ciclo de vida multi-host)**: **APROVADO para integração**.
- **Gate I (presença física `BOOTSEL`)**: **APROVADO para integração**.
- **Gate J (liberação autorizada de `K_hw` por cofre)**: **APROVADO para integração** (perfil `CANDIDATE` permanece bloqueado até a etapa 3.10.4.1.3-A).
