# Especificação de Entropia e `HMAC-DRBG(SHA-256)` (RP2040)

**Data:** 24 de novembro de 2026

---

## 1. Algoritmo e Referências

- **Especificação**: NIST SP 800-90A Rev. 1, Seção 10.1.2 (`HMAC_DRBG` com `SHA-256`), RFC 2104 (`HMAC`), RFC 5869 (separação de domínios via `HMAC-SHA256` com labels distintos).
- **Implementação**: [pico_drbg.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/pico_drbg.h) e [pico_drbg.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/pico_drbg.c), usando `sha256_context_t` (`Noise-C`) em pilha com limpeza volátil (`pico_secure_wipe`).
- **Nota de conformidade**: A implementação segue a especificação matemática da SP 800-90A Rev. 1, mas **não** possui certificação NIST CAVP/CMVP.

## 2. Parâmetros e Limites

- `PICO_DRBG_SEED_LEN = 32` bytes (256 bits)
- `PICO_DRBG_MAX_REQ_BYTES = 1024` bytes por chamada
- `PICO_DRBG_RESEED_INTERVAL = 10000` requisições
- Estado interno: `K[32]`, `V[32]`, `reseed_counter`, `magic` (`0x44524247`), `error_state`.

## 3. Separação de Domínios

- `S_0` (seed de provisionamento): gerado no host por `os.urandom(32)` / `randombytes_buf()`, gravado via `PROVISION`.
- `S_{n+1} = HMAC-SHA256(S_n, "PICOV02_RATCHET_NEXT" || le64(n+1))`: estado persistente seguinte gravado na flash A/B.
- `drbg_seed_n = HMAC-SHA256(S_n, "PICOV02_DRBG_SEED" || le64(n+1))`: material de instanciação do DRBG da sessão/boot atual (nunca reutilizado como `S_{n+1}`, `S_dev` ou `K_hw`).
- `addin = HMAC-SHA256("PICOV02_ROSC_JITTER_ADDIN", rosc_samples)`: entrada complementar não confiável isoladamente ([pico_rosc.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/rp2040_fw/pico_rosc.c)), aplicada como `additional_input` quando aprovada no teste básico de saúde (`ones` e `transitions`).

## 4. Ciclo de Vida e Falha Segura (`Fail-Closed`)

- Enquanto não provisionado ou em erro de persistência, `pico_drbg_is_ready()` retorna `false` e `noise_rand_bytes()` limpa o buffer e aborta via `panic()`. Não há fallback para `pico_rand` (`xoroshiro128**`) nem para RNG determinístico no perfil `EXPERIMENTAL_DRBG`.
- **Limitação**: Sem nova entropia física certificada, o comprometimento integral de `S_n` e `(K, V)` não oferece recuperação pós-comprometimento contra adversário passivo futuro caso o `ROSC` seja previsível.
