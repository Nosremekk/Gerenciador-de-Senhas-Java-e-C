# FASE 3.10.4.1.3-E — Integração JavaFX (`desktop/`)

**Data:** 2026-12-17  
**Checkpoint anterior (Fase D):** `e0e10020743813babac279f0aae46888e7cc3e70` (`feat(ipc): expose PICOV02M BOOTSEL events, policy, upgrade and host management`)  
**Estado:** Implementada e validada (aguardando revisão e autorização de checkpoint local antes da Fase 3.10.4.1.3-F).

---

## 1. Objetivo

Integrar ao cliente desktop JavaFX (`desktop/`) o suporte aos eventos de presença física (`EVENT|WAIT_BOOTSEL`, `EVENT|PHYS_*`), aos novos códigos de erro granulares e às operações `PICOV02M:01` expostas via IPC na Fase D, sem armazenar ou trafegar chaves privadas de host ou `K_hw` na JVM.

---

## 2. Alterações Implementadas

- **Mapeamento de erros (`IpcErrorCode.java` e `VaultUiErrorMapper.java`):**
  - Adicionados `PHYS_TIMEOUT`, `PHYS_HELD`, `PIN_MISMATCH`, `UNAUTH_HOST`, `POP_REQUIRED`, `NOT_PROVISIONED`, `TEST_FW_REJECTED` e `CRITICAL_FAIL`, traduzidos para mensagens claras em português brasileiro.
- **Cliente IPC Java (`VaultV2Client.java`):**
  - Adicionado `PhysicalPresenceEvent` (`PhysEventKind`: `WAIT_BOOTSEL`, `PHYS_DONE`, `PHYS_TIMEOUT`, `PHYS_HELD`, `PHYS_DISCONNECTED`, `PHYS_CANCELLED`) e `setPhysicalPresenceListener(...)`.
  - `readCheckedLine()` intercepta e despacha linhas `EVENT|...` em tempo real sem interferir nos frames `OK|...` / `ERR|...`.
  - Adicionados os métodos tipados `getVaultHwPolicy()`, `probeProtocol()`, `setHwClientConfig()`, `upgradeHwStrict()`, `prepareReprovisionStrict()`, `picoInfo()`, `picoProvision()`, `picoHostList()`, `picoHostAdd()`, `picoHostRevoke()` e `picoConfirmPop()`.
- **Interface JavaFX (`MainApp.java`, `DashboardView.java`, `PicoManagerDialog.java`):**
  - `MainApp` exibe instrução visual imediata no rótulo de status quando `EVENT|WAIT_BOOTSEL` é recebido durante `authV2`.
  - Novo diálogo `PicoManagerDialog` (acessível no menu de configurações do `DashboardView` em sessões V2: *"🛡 Gerenciar Pico (Noise IK / Hosts)..."*) para consultar `P_dev` e política do cofre, provisionar Pico virgem, migrar cofre V2 legado para `PICOV02M` e administrar a allowlist multi-host (`PICO_HOST_LIST`, `PICO_HOST_ADD`, `PICO_HOST_REVOKE`, `PICO_CONFIRM_POP`).
- **Testes (`VaultV2ClientTest.java`):**
  - Adicionados `picoCandidateEventsPolicyAndHostManagement()` e `mapsGranularPicoErrorCodes()`.

---

## 3. Regressões Executadas

- `mvn -q -f desktop/pom.xml test package`: aprovado (exit `0`).
- `make -C core test_ipc_v2`: aprovado (`[SUCESSO] Todos os testes de integracao IPC V2 (--ipc-v2 e --session) passaram!`).

---

## 4. Próxima Etapa

**FASE 3.10.4.1.3-F — Testes do Sistema Integrado:** executar a suíte completa de regressão (`ASan`/`UBSan`/`LSan`, `clients/pico_c`, `test_ipc_v2`, `mvn test package`) e testes ponta a ponta integrados (PTY + validação física no Raspberry Pi Pico quando autorizado).
