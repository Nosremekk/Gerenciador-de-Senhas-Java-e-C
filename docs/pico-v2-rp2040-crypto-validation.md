# Validação Criptográfica no RP2040 (`Noise-C` `ref` em Cortex-M0+)

**Data:** 24 de novembro de 2026

---

## 1. Auditoria de Endianness (`compat_inc/endian.h`)

- Inspecionados `/usr/arm-none-eabi/include/machine/endian.h` e `machine/_endian.h` (Newlib 4.5.0).
- No Cortex-M0+ (`-mcpu=cortex-m0plus -mthumb`), `__ARMEB__` não é definido, logo `_BYTE_ORDER == _LITTLE_ENDIAN` (`1234`) e `_BIG_ENDIAN == 4321`.
- [compat_inc/endian.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/compat_inc/endian.h) inclui `<machine/endian.h>` e mapeia `__BYTE_ORDER`, `__BIG_ENDIAN` e `__LITTLE_ENDIAN` utilizados por `ghash.c`, `blake2-endian.h` e `goldilocks/word.h`, sem conflitos com headers do `pico-sdk 2.1.0`.

## 2. Autotestes Executados Diretamente no RP2040 (`SELFTEST`)

Implementados em [crypto_selftest.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/crypto_selftest.c) usando `libnoise_rp2040.a` (`Noise-C` backend `ref`):

| Primitiva | Origem do Vetor | Resultado no RP2040 |
| :--- | :--- | :---: |
| **SHA-256** | FIPS 180-4 / NIST CAVP (`"abc"`) | **PASS (`1`)** |
| **HMAC-SHA256** | RFC 4231 Test Case 2 (`"Jefe"`) | **PASS (`1`)** |
| **HKDF-SHA256** | RFC 5869 Apêndice A.1 + `noise_hashstate_hkdf` | **PASS (`1`)** |
| **X25519** | RFC 7748 §6.1 (Alice/Bob) | **PASS (`1`)** |
| **Poly1305** | RFC 8439 §2.5.2 | **PASS (`1`)** |
| **ChaCha20-Poly1305** | Round-trip AEAD + detecção de adulteração | **PASS (`1`)** |
| **Noise_IK (vetor oficial)** | `cacophony.txt` linhas 11492–11527 (`MSG1` + `rs`) | **PASS (`1`)** |
| **Noise_IK (loopback)** | Handshake completo + `split` + transporte `GET_KHW` | **PASS (`1`)** |

Saída literal observada via `/dev/ttyACM0`:
`[SELFTEST] PASS;sha256=1;hmac=1;hkdf=1;x25519=1;poly1305=1;chachapoly=1;ik_vec=1;ik_loop=1`

## 3. Benchmarks Reais no RP2040 (`BENCH`)

Saída literal observada via `/dev/ttyACM0`:
`[BENCH] x25519_us=99052;ik_hs_us=964975;enc32_us=449;dec32_us=136`
- **1 multiplicação escalar X25519**: `99.052 µs` (~99,1 ms)
- **Handshake `Noise_IK` loopback (ambos os lados)**: `964.975 µs` (~482 ms por lado)
- **ChaCha20-Poly1305 (32 bytes)**: `449 µs` (cifragem), `136 µs` (decifragem)
