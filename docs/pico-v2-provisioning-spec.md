# Especificação de Provisionamento — Firmware Candidato Pico V2 (Fase 3.10.4.1.2-B)

## 1. Escopo e Decisões Preservadas

- Hardware alvo: Raspberry Pi Pico convencional (`PICO_BOARD=pico`, RP2040, 2 MiB flash, LED GPIO 25).
- Canal: USB CDC (`/dev/ttyACM0`, 115200 bps), enquadramento `PICOV02M:01:<TIPO>:<LEN_HEX>:<PAYLOAD_HEX>\n`.
- Decisões preservadas: DEC-OWNER-05 a DEC-OWNER-09 (Noise IK, allowlist, BOOTSEL, HMAC-DRBG + ROSC, Alternativa C, `K_hw` estável no dispositivo, modelo de ameaças limitado).
- Compatibilidade: o firmware legado (`firmware/pico-w/main.py`) não é modificado.

## 2. Fluxo de Provisionamento Inicial (`PROVISION`)

### Pré-condições

- O dispositivo deve estar no estado `FW_ST_UNPROVISIONED` (setores de RNG e Config apagados/não provisionados).
- Caso já esteja provisionado (`FW_ST_READY`), o comando `PROVISION` falha de forma fechada (`ERR:ALREADY_PROVISIONED`).

### Formato do Comando

`PROVISION:<64hex_seed><64hex_admin_pub>`

- `seed`: 32 bytes de CSPRNG do host (`os.urandom(32)` ou equivalente). Nunca é registrada em logs nem ecoada em respostas.
- `admin_pub`: chave pública X25519 (32 bytes) do primeiro computador administrador (`HOST_ROLE_ADMIN`, `host_id = 1`).
- Validação de entrada: rejeita chave pública zerada ou comprimento/hex inválido (`ERR:BAD_PROVISION_PARAM`).

### Confirmação Física Obrigatória

1. O firmware exige confirmação física no botão `BOOTSEL` (`bootsel_wait_confirm(10000)`).
2. Caso o botão esteja preso desde antes da janela (`PROTO_PHYS_HELD`), falha com `ERR:PHYS_HELD`.
3. Caso o tempo expire (`PROTO_PHYS_TIMEOUT`), falha com `ERR:PHYS_TIMEOUT`.

### Geração de Segredos e Persistência

1. Coleta mistura de entropia local (`pico_rosc.c`) + `seed` recebida do host.
2. Persiste o estado inicial do RNG no par A/B de RNG (`0x1FE000`/`0x1FF000`, magic `"PKR2"`).
3. Executa `pico_rng_ratchet_and_commit()` para obter a semente persistente de uso único e instancia o `HMAC-DRBG` (`pico_drbg.c`).
4. Gera no dispositivo, de forma independente:
   - `dev_priv` (32 bytes): chave privada estática X25519 do Pico (com clamping via Noise-C / X25519).
   - `khw_root` (32 bytes): material raiz estável do dispositivo (no perfil `CANDIDATE`, `GET_KHW` permanece bloqueado nesta fase com `KHW_DISABLED_PHASE_B`; no perfil `CANDIDATE_TEST_SYNTH`, retorna `khw_root` apenas para validação experimental).
5. Persiste `dev_priv`, `khw_root` e o registro inicial da allowlist (`host_id=1`, `HOST_ROLE_ADMIN`, `HOST_ST_ACTIVE`, `admin_pub`) no par A/B de Configuração (`0x1FC000`/`0x1FD000`, magic `"PKC3"`).
6. Limpa buffers temporários em RAM (`pico_secure_wipe`) e transiciona para `FW_ST_READY`.
7. Retorna frame `PROVISION_OK` contendo a chave pública X25519 derivada do dispositivo (32 bytes).
