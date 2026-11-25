# Especificação de Reset de Fábrica — Pico V2 (Fase 3.10.4.1.2-B)

## 1. Objetivo

Permitir que o proprietário apague de forma segura e irreversível todo o material criptográfico e a allowlist do dispositivo, retornando ao estado `FW_ST_UNPROVISIONED`, sem risco de acionamento acidental ou remoto silencioso.

## 2. Comando e Confirmação Física Reforçada

- Comando serial: `FACTORY_RESET` (aceito tanto em `FW_ST_READY` quanto em estados de recuperação/erro não críticos).
- Confirmação física reforçada (`bootsel_wait_reinforced_reset(20000)` em `bootsel_btn.c`):
  1. Verifica que o botão `BOOTSEL` não está preso antes de iniciar (`PROTO_PHYS_HELD`).
  2. **Ciclo 1**: usuário pressiona e solta `BOOTSEL`.
  3. **Sinalização LED**: LED GPIO 25 pisca 3 vezes para confirmar a transição para o segundo ciclo.
  4. **Ciclo 2**: usuário pressiona e solta `BOOTSEL` novamente dentro da janela total (20 s).
  5. Falha por timeout (`ERR:PHYS_TIMEOUT`) ou botão preso (`ERR:PHYS_HELD`) aborta o reset sem apagar a flash.

## 3. Apagamento e Transição de Estado

1. `pico_persist_erase_all()` apaga os 4 setores reservados (`0x1FC000`, `0x1FD000`, `0x1FE000`, `0x1FF000`).
2. Verifica via leitura que todas as páginas críticas foram apagadas (`0xFF`).
3. Zera estruturas em RAM (`pico_drbg_wipe`, `pico_secure_wipe` em `cfg` e `rng_rec`).
4. Transiciona o protocolo para `FW_ST_UNPROVISIONED` e envia `RESET_OK`.
5. Após o reset, `PROVISION` volta a ser aceito e o dispositivo gerará uma nova identidade (`dev_priv`) e um novo `khw_root`.
