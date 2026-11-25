# Relatório de Validação Física em Hardware Real (RP2040)

**Data:** 24 de novembro de 2026

---

## 1. Identificação do Dispositivo e Gravação

- **Placa física**: Raspberry Pi Pico (RP2040 sem chip `CYW43439`, conforme confirmado pelo proprietário e pela falha controlada de `cyw43_gpio_set`).
- **Modo BOOTSEL observado**: `Bus 001 Device 004: ID 2e8a:0003 Raspberry Pi RP2 Boot`, volume `/run/media/vini/RPI-RP2` (`UF2 Bootloader v3.0`, `Board-ID: RPI-RP2`).
- **Artefato gravado**: `/home/vini/.cache/pico-noise-nk-deps/rp2040_build_EXPERIMENTAL_TEST_ONLY/pico_noise_ik_exp_TEST_ONLY.uf2` (`791K`, `sha256: c248bd91dfdaa23f235c7dc7f70872a56eeb04cf45556208887e7f82efcc1767`).
- **Perfil `SECURE_CANDIDATE`**: **Não gravado** (mantido apenas compilado como fail-safe).
- **Enumeração pós-gravação**: `Bus 001 Device 007: ID 2e8a:000a Raspberry Pi Pico`, `/dev/ttyACM0`.

## 2. Testes Executados em Hardware Real (`/dev/ttyACM0`)

| Categoria | Teste / Comando | Resultado Observado |
| :--- | :--- | :--- |
| **Identificação** | `pico_usb_client.py info` | `[INFO] EXPERIMENTAL_TEST_ONLY_INSECURE|LED=0|BOOTSEL=1` |
| **Criptografia On-Device** | `pico_usb_client.py selftest` | `[SELFTEST] PASS;sha256=1;hmac=1;hkdf=1;x25519=1;poly1305=1;chachapoly=1;ik_vec=1;ik_loop=1` |
| **Benchmarks On-Device** | `pico_usb_client.py bench` | `x25519_us=99052;ik_hs_us=964975;enc32_us=449;dec32_us=136` |
| **USB CDC / Erros** | `pico_usb_client.py test-usb-errors` | Frame malformado → `BAD_FRAME`; Versão `99` → `BAD_FRAME`; Frame 600B → `BAD_FRAME`; recuperação → `INFO` OK |
| **Autenticação Host** | `pico_usb_client.py auth-unknown` | Host desconhecido (`0x99*32`) rejeitado com `ERR UNAUTH_HOST` em `241.23 ms` |
| **Timeout Físico** | `pico_usb_client.py test-timeout` | Sem pressionar BOOTSEL → rejeitado com `ERR PHYS_TIMEOUT` (~10s), sem liberar `SYNTH_KHW` |
| **Presença Física Real** | `pico_usb_client.py auth-ok --host 1` | Pressionamento/soltura reais do `BOOTSEL` → `[OK] K_hw sintético recebido e verificado! handshake=474.18 ms, espera+op=1217.58 ms` |
| **Estabilidade Pós-BOOTSEL** | `info` + `selftest` após `auth-ok` | Ambos responderam normalmente sem corrupção ou travamento USB |

## 3. Itens Não Testados Fisicamente Nesta Execução

- LED integrado em placa **Pico W** real com `CYW43439` funcional (placa disponível é um Pico normal).
- Segundo host autorizado (`--host 2`), botão mantido pressionado na entrada (`PHYS_HELD`) e desconexão física do cabo USB no meio da janela de confirmação.
