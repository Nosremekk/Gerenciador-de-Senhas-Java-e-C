# Relatório da FASE 3.10.1 — Backend C V2 Unificado e Protocolo IPC Seguro

## 1. Arquitetura Implementada

O executável principal `core/gerenciador_senhas` agora integra todos os módulos V2 (`crypto_v2/`, `hardware_v2/`, `recovery_v2/`, `migration_v2/`) preservando integralmente o fluxo V1.

- **Camada de Serviço (`core/vault_service_v2.h`, `core/vault_service_v2.c`):**
  - Centraliza detecção de formato (`VAULT_STATUS` via `migration_recover_if_needed` + `migration_check_status`), sonda de hardware (`PROBE_HW` via `hardware_v2_probe_version`), desbloqueio Slot 0 (`AUTH_V2` com Argon2id + `hardware_v2_perform_session` + HKDF + XChaCha20-Poly1305), recuperação Slot 1 (`RECOVERY_BEGIN`), CRUD V2 no esquema canônico `REGSV001`, auditoria (`AUDIT_V2`), troca de senha mestra (`CHANGE_MASTER_V2`), reprovisionamento (`REPROVISION_PREPARE` / `REPROVISION_COMMIT`) e migração transacional zero-disk (`MIGRATE_BEGIN` / `MIGRATE_CONFIRM_RECOVERY` / `MIGRATE_COMMIT`).
  - Mantém a DEK em memória protegida alocada via `sodium_malloc` (`dek_locked`) e `RecoverySession` com `sodium_mlock`.
  - Garante persistência atômica em disco com `flock` exclusivo em `.vault.lock`, arquivo temporário `0600`, `fsync`, verificação de desserialização pós-escrita, `rename` atômico e `fsync` do diretório pai.
  - Valida estritamente UTF-8, limites de tamanho do esquema `REGSV001` (`49`/`49`/`511` bytes) e rejeição de caracteres de controle em entradas CRUD.
- **Camada IPC (`core/ipc_v2.h`, `core/ipc_v2.c`):**
  - Desacoplada de `core/main.c`, mantendo compatibilidade 100% com o modo `--ipc-v2` (V1) e adicionando `--ipc-v2 --session` com máquina de estados, limite de linha de 4095 bytes e limpeza garantida no `EOF`.

## 2. Bugs Reais Detectados e Corrigidos Durante a Integração

1. **Mutação de `PICO_SERIAL_PORT` pela migração:** `migration_execute()` define `PICO_SERIAL_PORT` internamente para o dispositivo V1 durante a leitura do cofre legado. `vault_service_v2_migrate_begin()` e `vault_service_v2_migrate_commit()` agora salvam e restauram `PICO_SERIAL_PORT` ao redor da chamada.
2. **Inversão de retorno de `recovery_v2_validate_mnemonic()`:** A função retorna `RECOVERY_V2_OK` (`0`) em caso de sucesso, não `1`. Corrigido em `vault_service_v2_recovery_unlock()` e `vault_service_v2_migrate_confirm_recovery()`.
3. **Validação pós-finalização de `migration.journal`:** Após a migração, `migration.journal` permanecia no estado `MIGRATION_STATE_FINALIZED` com o SHA-256 inicial de `vault.dat`, fazendo `migration_recover_if_needed()` rejeitar atualizações legítimas posteriores (`ADD_V2`, `CHANGE_MASTER_V2`, `REPROVISION_COMMIT`). Adicionada a limpeza controlada do journal finalizado após a consolidação atômica de uma nova geração de `vault.dat`.

## 3. Limitações Conhecidas e Observações de Segurança

- **Sanitizers no ambiente host:** Os alvos `*_sanitize` (`-fsanitize=address,undefined`) não puderam ser linkados neste host Fedora porque `libasan.so.8.0.0` e `libubsan.so.1.0.0` não estão instalados no sistema.
- **Mensagens legadas V1 em `stderr`:** O módulo legado `core/hardware.c` (V1) emite mensagem informativa em `stderr` durante handshake V1. O protocolo V2 (`--ipc-v2 --session`) não emite segredos nem mensagens de diagnóstico sensíveis em `stderr`.
- **JavaFX inalterado:** Conforme especificado, nenhuma classe em `desktop/` foi modificada nesta fase.
