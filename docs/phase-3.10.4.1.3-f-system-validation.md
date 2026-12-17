# FASE 3.10.4.1.3-F — Validação Final do Sistema Integrado

**Data:** 2026-12-17  
**Checkpoint anterior (Fase E):** `af1a8c4b35c62f630c9f729cd74a56e6fafdb725` (`feat(desktop): integrate PICOV02M BOOTSEL events and Pico manager UI`)  
**Estado:** Concluída e aprovada (todas as suítes de regressão, sanitizers, IPC e JavaFX aprovadas).

---

## 1. Objetivo

Executar a bateria completa de validação do sistema integrado cobrindo todas as camadas consolidadas nas etapas A–E da FASE 3.10.4.1.3:

- Cliente C (`clients/pico_c`)
- Criptografia e contêiner V2 com `Slot 2` (`core/crypto_v2/vault_v2.*`)
- Adaptador e serviço V2 (`core/hardware_v2/hardware_v2_candidate.*`, `core/vault_service_v2.*`, `core/recovery_v2/reprovision.*`)
- IPC `--ipc-v2 --session` (`core/ipc_v2.c`)
- Interface e cliente JavaFX (`desktop/`)
- Verificação física não-destrutiva no Raspberry Pi Pico conectado via USB CDC (`/dev/serial/by-id/usb-Raspberry_Pi_Pico_5303284718E7349C-if00`) em `HOME` isolado.

---

## 2. Resultados da Suíte Integrada

Todos os comandos abaixo executaram após a última alteração de código e encerraram com código de saída `0`:

| Suíte / Comando | Sanitizers / Ambiente | Resultado |
|---|---|---|
| `make -C clients/pico_c test` | Cliente C (`Noise_IK_25519_ChaChaPoly_SHA256`, storage `0600`, pinning, PTY) | Aprovado |
| `make -C core test_vault_binding_v2_sanitize` | `ASan` + `UBSan` + `LSan` + PTY (`Slot 2`, anti-downgrade, upgrade, reprovisionamento `Slot 1`) | Aprovado |
| `make -C core test_hw_v2_candidate_sanitize` | `ASan` + `UBSan` + `LSan` + PTY (`hardware_v2_candidate`) | Aprovado |
| `make -C core test_v2_sanitize` | `ASan` + `UBSan` (HKDF, Argon2id, Key Wrapping, `VaultV2Container`) | Aprovado |
| `make -C core test_hw_v2_sanitize` | `ASan` + `UBSan` (hardware V2 legado) | Aprovado |
| `make -C core test_recovery_v2_sanitize` | `ASan` + `UBSan` (BIP-39 `Slot 1`, injeção de falhas) | Aprovado |
| `make -C core test_migration_v2_sanitize` | `ASan` + `UBSan` (migração V1 → V2 e crash recovery) | Aprovado |
| `make -C core clean all` | Compilação limpa de `core/gerenciador_senhas` (zero warnings) | Aprovado |
| `make -C core test_ipc_v2` | Integração IPC `--ipc-v2` e `--session` + comandos Fase D via PTY | Aprovado |
| `mvn -q -f desktop/pom.xml test package` | JUnit + JavaFX UI + `VaultV2ClientTest` + empacotamento Maven | Aprovado |

---

## 3. Verificação Física via IPC V2 (Sem Cofres Reais)

Executado `core/gerenciador_senhas --ipc-v2 --session` com `HOME` temporário isolado contra `/dev/serial/by-id/usb-Raspberry_Pi_Pico_5303284718E7349C-if00`:

- `PING` → `OK|PROTO_V2`
- `VAULT_HW_POLICY` → `OK|NONE`
- `PROBE_PROTO` → `OK|PICOV02M`
- `PICO_INFO` → `OK|CANDIDATE_V2|READY|3|1|1|c81ced2448ca5e35f3af850b7cc3f75bc82395079c9484b27f9aafaa3b34801c`
- `QUIT` → `OK`

Operações que exigem pressionamento físico interativo de `BOOTSEL` (`GET_KHW`, `PICO_PROVISION`, `HW_UPGRADE_STRICT`) foram validadas em PTY automatizado nesta etapa e no hardware físico nas etapas anteriores (3.10.4.1.2-D e 3.10.4.1.3-A).

---

## 4. Conclusão da FASE 3.10.4.1.3

Todas as etapas **3.10.4.1.3-A** a **3.10.4.1.3-F** foram concluídas, documentadas e validadas com sucesso, mantendo intactos `firmware/pico-w/`, `PORTFOLIO.md` e cofres reais.
