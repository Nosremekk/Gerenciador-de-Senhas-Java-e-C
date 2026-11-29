# Arquitetura do Cliente C Definitivo Candidato — Pico V2 (Fase 3.10.4.1.2-C)

## 1. Organização Modular (`clients/pico_c/`)

O cliente foi implementado de forma isolada do cofre, IPC e JavaFX, dividido em módulos com responsabilidades bem definidas:

| Módulo | Arquivos | Responsabilidade |
|---|---|---|
| **API Pública** | [pico_c_client.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/include/pico_c_client.h) | Contexto opaco `pico_c_client_t`, códigos de erro (`pico_c_err_t`), máquina de estados, métricas e operações. |
| **Memória e Tempo** | [pico_c_mem.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_mem.h), [pico_c_mem.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_mem.c) | `sodium_memzero`, `sodium_mlock`/`sodium_munlock`, comparação em tempo constante (`sodium_memcmp`), hex e `CLOCK_MONOTONIC`. |
| **Transporte POSIX** | [pico_c_transport.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_transport.h), [pico_c_transport.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_transport.c) | Serial Linux (`termios` 115200 8N1 raw, `O_NONBLOCK`, `flock(LOCK_EX\|LOCK_NB)`), leitura/escrita parcial com `EINTR`/`EAGAIN`/`poll()`, detecção de desconexão. |
| **Framing** | [pico_c_framing.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_framing.h), [pico_c_framing.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_framing.c) | Formato estrito `PICOV02M:01:<TIPO>:<4HEX>:<PAYLOAD_HEX>\n`; rejeição explícita de downgrade (`PICOV02`, `PICOV02N`). |
| **Identidade do Host** | [pico_c_identity.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_identity.h), [pico_c_identity.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_identity.c) | Geração X25519 independente via `randombytes_buf()` e armazenamento atômico `0600`. |
| **Pinning de `P_dev`** | [pico_c_pinning.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_pinning.h), [pico_c_pinning.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_pinning.c) | Persistência explícita de `P_dev` (`PKPD01`) e rejeição estrita (`PICO_C_ERR_PIN_MISMATCH`) em divergência. |
| **Sessão Noise IK** | [pico_c_noise.h](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_noise.h), [pico_c_noise.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_noise.c) | `Noise_IK_25519_ChaChaPoly_SHA256` (Noise-C), prologue `PICOV02M_MUTUAL_V1`, limpeza imediata em falha. |
| **Orquestrador** | [pico_c_client.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_client.c) | Máquina de estados, bootstrap `PROVISION`, operações `HOST_ADD`, `CONFIRM_POP`, `HOST_LIST`, `HOST_REVOKE`, `GET_KHW`, `FACTORY_RESET`. |
| **CLI Isolado** | [pico_c_cli.c](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/src/pico_c_cli.c) | Utilitário de validação manual sem integração ao CLI de produção. |

## 2. Máquina de Estados e Modelo de Confiança

- **Seleção do dispositivo**: o caminho serial é sempre explícito (preferencialmente `/dev/serial/by-id/...` no Linux); nunca seleciona `/dev/ttyACM0` automaticamente.
- **Pinning obrigatório**: antes de qualquer `Noise_IK`, o cliente consulta `PUBKEY` e compara em tempo constante contra o arquivo `.pin`. Divergências abortam com `PICO_C_ERR_PIN_MISMATCH` sem sobrescrever o pin.
- **Não reutilização pós-falha**: qualquer erro de transporte, framing, pinning ou criptografia leva o contexto a `PICO_C_ST_ERROR` e limpa `NoiseHandshakeState`/`NoiseCipherState`.
- **Semântica `khw_root` vs `K_hw`**: nesta fase, `CANDIDATE` mantém `GET_KHW` bloqueado (`KHW_DISABLED_PHASE_B`), enquanto `CANDIDATE_TEST_SYNTH` entrega 32 bytes descartáveis apenas para validação do canal. Na integração futura com o cofre V2 (`hardware_v2_perform_session`), o protocolo deverá enviar `(vault_uuid, vault_salt)` para receber `K_hw` derivado por cofre, preservando `khw_root` dentro do dispositivo.

## 3. Compilação e Testes

- Dependências: `libsodium` (via `pkg-config`) e `Noise-C` (`NOISE_C_DIR` / `NOISE_C_LIB` configuráveis no [Makefile](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/clients/pico_c/Makefile)).
- Suporte atual: **Linux POSIX**. Windows e macOS não são suportados nesta fase.
- Compilação e execução: `make -C clients/pico_c all test`.
