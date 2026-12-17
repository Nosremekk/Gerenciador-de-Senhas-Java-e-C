# Gerenciador de Senhas — Cofre V2 + Raspberry Pi Pico (Noise IK)

Sistema integrado de gerenciamento de credenciais com núcleo criptográfico em **C** ([libsodium](https://doc.libsodium.org/) + [Noise-C](https://rweather.github.io/noise-c/)), cliente serial autenticado em C, interface gráfica em **JavaFX 21** e segundo fator físico (**2FA / HSM**) em **Raspberry Pi Pico (RP2040)** com firmware nativo C/C++.

---

## Estrutura do Monorepo

```text
.
├── core/                      # Núcleo C: Vault V2 (XChaCha20-Poly1305), Argon2id, BIP-39, IPC V2
│   ├── crypto_v2/             # HKDF-SHA256, wrapping de DEK, VaultV2Container (Slots 0, 1, 2)
│   ├── hardware_v2/           # Adaptador PICOV02M (Noise IK) e compatibilidade legada PICOV02
│   ├── recovery_v2/           # Recuperação BIP-39 (Slot 1) e reprovisionamento transacional
│   ├── migration_v2/          # Migração V1 -> V2 com journal e recuperação pós-falha
│   ├── vault_service_v2.*     # Máquina de estados e operações atômicas do cofre V2
│   └── ipc_v2.c               # Protocolo --ipc-v2 --session com eventos BOOTSEL em tempo real
├── clients/
│   └── pico_c/                # Cliente C modular (Noise_IK_25519_ChaChaPoly_SHA256, pinning, storage 0600)
├── firmware/
│   ├── pico/                  # Firmware nativo C/C++ RP2040 (HMAC-DRBG, flash A/B, allowlist, BOOTSEL)
│   └── pico-w/                # Firmware MicroPython legado (V1 / V2 inicial)
├── desktop/                   # Frontend JavaFX 21 (Maven, VaultV2Client, PicoManagerDialog, temas)
├── experiments/
│   └── pico-noise-nk/         # Protótipos experimentais e suíte física de validação (Fases 3.10.4.x)
├── tests/                     # Suítes automatizadas C (ASan/UBSan/LSan/PTY) e Python (IPC V2)
├── docs/                      # Especificações, modelo de ameaças, auditorias e relatórios por fase
└── scripts/                   # Automação de build, instalação e execução
```

---

## Arquitetura de Segurança (Cofre V2 + `PICOV02M:01`)

- **Canal Autenticado Mútuo:** `Noise_IK_25519_ChaChaPoly_SHA256` entre o host (identidade X25519 armazenada com permissões `0600` e escrita atômica) e o Raspberry Pi Pico (`P_dev` com pinning explícito).
- **Vinculação ao Cofre (`Slot 2` / `0x0003`):** `VaultV2Container` armazena `P_dev` no `Slot 2`, autenticado com a `DEK` via `XChaCha20-Poly1305`. Cofres vinculados rejeitam downgrade silencioso para protocolos legados (`PICOV02` / V1).
- **Derivação de `K_hw` por Cofre:** `HKDF-SHA256` no firmware sobre `khw_root` (nunca exportado), `vault_salt` (32 bytes) e `vault_uuid` (16 bytes), combinada com `Argon2id(senha_mestra)` no `Slot 0`.
- **Presença Física (`BOOTSEL`):** Operações sensíveis (`GET_KHW`, provisionamento, cadastro/revogação de hosts e reset) exigem pressionamento e liberação do botão `BOOTSEL` no Pico dentro de 10 s, com streaming `EVENT|WAIT_BOOTSEL` via IPC para a interface JavaFX.
- **Recuperação Emergencial (`Slot 1`):** Mnemonic **BIP-39 de 24 palavras** independente do hardware físico, permitindo desbloqueio em modo somente leitura e reprovisionamento estrito (`REPROVISION_PREPARE_STRICT`) para um novo Pico.
- **Gerenciador Multi-Host:** Allowlist persistente de até 8 hosts (`ADMIN` / `USER`) com prova de posse (`CONFIRM_POP`) e proteção contra revogação do último administrador.

Consulte os documentos em [`docs/`](docs/) para detalhes do modelo de ameaças e decisões arquiteturais.

---

## Pré-requisitos (Fedora / Linux)

```bash
sudo dnf install -y gcc make pkg-config libsodium-devel java-21-openjdk-devel maven python3
```

Para compilação com `Noise-C` (dependência do `clients/pico_c` e `core`), consulte as instruções reproduzíveis em [`docs/phase-3.10.4.1.2-c-client-implementation.md`](docs/phase-3.10.4.1.2-c-client-implementation.md) e [`docs/phase-3.10.4.1.3-a-hardware-backend-integration.md`](docs/phase-3.10.4.1.3-a-hardware-backend-integration.md).

Para acesso sem root ao Pico via USB CDC:
```bash
sudo usermod -a -G dialout "$USER"
```

---

## Compilação e Testes

### Compilar Backend C, Cliente C e JavaFX
```bash
make -C clients/pico_c all
make -C core clean all
mvn -q -f desktop/pom.xml package -DskipTests
```

### Executar Suítes Automatizadas (com `ASan` / `UBSan` / `LSan` e PTY)
```bash
make -C clients/pico_c test
make -C core test_vault_binding_v2_sanitize
make -C core test_hw_v2_candidate_sanitize
make -C core test_v2_sanitize
make -C core test_recovery_v2_sanitize
make -C core test_migration_v2_sanitize
make -C core test_ipc_v2
mvn -q -f desktop/pom.xml test
```

### Execução Isolada para Testes Manuais (sem tocar em cofres reais)
```bash
export TMP_HOME="$(mktemp -d)"
export PICO_PORT="/dev/serial/by-id/usb-Raspberry_Pi_Pico_<SERIAL>-if00"
HOME="$TMP_HOME" PICO_SERIAL_PORT="$PICO_PORT" mvn -f desktop/pom.xml javafx:run
```
