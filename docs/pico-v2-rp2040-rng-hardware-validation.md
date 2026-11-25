# Validação em Hardware Real do RNG (`EXPERIMENTAL_DRBG` no Raspberry Pi Pico)

**Data:** 24 de novembro de 2026

---

## 1. Dispositivo e Artefato

- **Placa**: Raspberry Pi Pico (`PICO_BOARD=pico`, `2e8a:0003` BOOTSEL → `2e8a:000a` `/dev/ttyACM0`).
- **Artefato gravado**: `/home/vini/.cache/pico-noise-nk-deps/rp2040_build_pico_EXPERIMENTAL_DRBG/pico_noise_ik_exp_DRBG.uf2` (`340K`, `sha256: fee6f965910fa824bb59d67973d256883e90134f9cdb3f296bac985b07bf40c9`).
- **Verificação ELF**: `arm-none-eabi-nm` confirmou `noise_rand_bytes`, `pico_drbg_generate`, `pico_rosc_collect_conditioned`, e **ausência** de `cyw43` e `test_state`.

## 2. Resultados Observados em Hardware Real (`/dev/ttyACM0`)

| Etapa | Comando / Ação | Resultado Literal Observado |
| :--- | :--- | :--- |
| **Boot inicial (não provisionado)** | `info` | `[INFO] EXPERIMENTAL_DRBG\|STATE=UNPROVISIONED\|GEN=0\|RATCHET_US=0\|LED=1\|BOOTSEL=1` |
| **Recusa sem provisionamento** | `PUBKEY` / `MSG1` | `ERR NOT_PROVISIONED` |
| **Autoteste pré-provisionamento** | `selftest` | `PASS;sha256=1;hmac=1;hkdf=1;x25519=1;poly1305=1;chachapoly=1;drbg=1;ik_vec=1;ik_loop=0` |
| **Provisionamento físico** | `provision` + `BOOTSEL` | `[OK] Provisionamento experimental concluído com CSPRNG do host` + `[PUBKEY] 65d2ad1868bdbb30297e07770d9a8e8219c50766796f3e1161fdd90c20644660` |
| **Estado pós-provisionamento** | `info` | `[INFO] EXPERIMENTAL_DRBG\|STATE=READY\|GEN=2\|RATCHET_US=5328\|LED=1\|BOOTSEL=1` |
| **Autoteste completo** | `selftest` | `PASS;sha256=1;hmac=1;hkdf=1;x25519=1;poly1305=1;chachapoly=1;drbg=1;ik_vec=1;ik_loop=1` |
| **Benchmarks RP2040** | `bench` | `x25519_us=99050;ik_hs_us=974337;enc32_us=448;dec32_us=134;drbg_inst_us=1359;drbg_32_us=774;drbg_256_us=2498` |
| **5 handshakes consecutivos** | `check-nonrepeat --count 5` | 5 `e_pub` distintos (`dc09490f...`, `983fec37...`, `34cbdd0b...`, `b8d6b65a...`, `7c0e8b18...`) |
| **Reprovisionamento silencioso** | `PROVISION:00...` | `ERR ALREADY_PROVISIONED` |
| **Operação com BOOTSEL** | `auth-ok --host 1` + `BOOTSEL` | `[OK] K_hw sintético recebido e verificado! handshake=479.12 ms, espera+op=1420.11 ms` |
| **Após reinicialização física** | `info` / `pubkey` / `selftest` | `STATE=READY\|GEN=3\|RATCHET_US=15607\|LED=1\|BOOTSEL=1`, mesmo `PUBKEY`, `SELFTEST PASS` (9/9) |
| **3 handshakes pós-reboot** | `check-nonrepeat --count 3` | 3 novos `e_pub` distintos (`3fb9e125...`, `d0907ec8...`, `743786e4...`) |
