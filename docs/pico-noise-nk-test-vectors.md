# Vetores de Teste e Conformidade `Noise_NK_25519_ChaChaPoly_SHA256` (Atualizado em R2)

**Data:** 17 de novembro de 2026  
**Estado:** **APROVADO (Gate B)**

---

## 1. Vetores Oficiais Executados

- **Origem**: `tests/vector/cacophony.txt` do repositório oficial `rweather/noise-c` (commit `cfe25410979a87391bb9ac8d4d4bef64e9f268c6`, padrão `Noise_NK_25519_ChaChaPoly_SHA256`, linhas 2500–2537).
- **Validação em `Noise-C`**: `~/.cache/pico-noise-nk-deps/build/test-vector` executou `cacophony.txt` completo com resultado `Noise_NK_25519_ChaChaPoly_SHA256 ... ok`.
- **Validação independente em `dissononce`**: `test_dissononce_official_vector()` em [test_noise_nk_suite.py](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/test_noise_nk_suite.py) reproduziu byte-a-byte `MSG1`, `MSG2` e `handshake_hash` do vetor `cacophony.txt`.

## 2. Interoperabilidade Cruzada Independente (Gate C)

- `Noise-C` iniciador (`host_nk_client --initiator-pty`) ↔ `dissononce` respondedor PTY: **APROVADO**.
- `dissononce` iniciador ↔ `Noise-C` respondedor (`host_nk_client --responder-stdio`): **APROVADO**.
