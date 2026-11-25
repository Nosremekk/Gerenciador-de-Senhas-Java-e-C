# Relatório de Conformidade e Testes `Noise_IK_25519_ChaChaPoly_SHA256` (R4)

**Data:** 19 de novembro de 2026

---

## 1. Vetores Oficiais `Noise_IK_25519_ChaChaPoly_SHA256`

- **Origem**: `cacophony.txt` (linhas 11492–11527, `rweather/noise-c` commit `cfe25410979a87391bb9ac8d4d4bef64e9f268c6`).
- **Validação**:
  - `test-vector` (`Noise-C`): aprovado (`Noise_IK_25519_ChaChaPoly_SHA256`).
  - `test_official_noise_ik_vector()` em [test_noise_ik_r4.py](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/test_noise_ik_r4.py) (`dissononce`): validou byte-a-byte `init_static`, `init_ephemeral`, `resp_static`, `resp_ephemeral`, `MSG1` (`-> e, es, s, ss`), `MSG2` (`<- e, ee, se`), `handshake_hash` e transporte cifrado pós-`Split()`.

## 2. Interoperabilidade Bidirecional `Noise_IK` (`Noise-C` ↔ `dissononce`)

1. `Noise-C` iniciador (`host_ik_kk_exp`) ↔ `dissononce` respondedor PTY: aprovado (host autorizado e 2º host autorizado).
2. `dissononce` iniciador ↔ `Noise-C` respondedor (`host_ik_kk_exp --responder-ik-stdio`): aprovado para host na allowlist e rejeitado (`UNAUTH_HOST`) para host não autorizado.

## 3. Regressão Completa e Testes de Autorização

- `host_primitives_bench`: `x25519_2ops_avg_ms = 0.0644 ms`, `chacha20poly1305_encdec_avg_ms = 0.0005 ms`, `hkdf_sha256_ok = 1`.
- `test_noise_nk_suite.py`: **16/16 cenários adversariais NK** aprovados (`SUCESSO_TOTAL_NOISE_NK_SUITE`).
- `test_auth_and_physical_confirm.py`: **IK/KK** (autorizado, 2º host, não autorizado, chave incorreta/substituída, dispositivo falso, replay, revogação) + confirmação física simulada aprovados (`SUCESSO_TOTAL_IK_KK_PHYSICAL`).
- `test_noise_ik_r4.py`: vetor oficial `IK`, interop reversa `IK` e vinculação estrita de confirmação física à `(sessao, operacao)` aprovados (`SUCESSO_NOISE_IK_R4`).
