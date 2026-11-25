# Especificação Experimental de Confirmação Física GPIO (RP2040 / Pico W)

**Data:** 19 de novembro de 2026

---

## 1. Especificação do Circuito e Pinos (Experimental)

- **Botão momentâneo normalmente aberto (NO)**: conectado entre **`GPIO 15`** e **`GND`**.
- **Resistor interno**: `gpio_pull_up(15)` ativado; estado em repouso = `1` (`HIGH`), estado ativo = `0` (`LOW`).
- **LED indicador**: **`GPIO 14`** (saída `HIGH` durante `WAIT_PHYSICAL_CONFIRMATION`, evitando conflito com `WL_GPIO0` do chip CYW43439 no Pico W).
- **Por que não `BOOTSEL`**: o botão `BOOTSEL` compartilha `QSPI_SS` da flash externa; lê-lo em runtime exige código em RAM com interrupções desabilitadas.
- **Debounce e Anti-Bypass**: `DEBOUNCE_US = 40ms`; exige que o botão esteja **solto** no início da janela (`anti-botão preso`), detecta borda de descida + estabilização + **soltura**, com timeout de `10s`.

## 2. Máquina de Estados Vinculada à Sessão e Operação

```text
IDLE ──(MSG1)──▶ HANDSHAKE ──(Noise_IK + allowlist OK)──▶ HOST_AUTHENTICATED
  ▲                                                               │
  │                                                      (op + sess_id hash)
  │                                                               ▼
SESSION_CLOSED ◀── OPERATION_EXECUTED ◀── AUTHORIZED_ONCE ◀── WAIT_PHYSICAL_CONFIRMATION
                                                                  │ (timeout / held / mismatch)
                                                                  ▼
                                                                ERROR ──▶ IDLE
```

- A autorização de uso único é vinculada a `(session_id, operation_hash)` e consumida imediatamente na execução (`AUTHORIZED_ONCE` → `OPERATION_EXECUTED`), sendo invalidada em desconexão, timeout ou alteração da operação solicitada.
- **Gate I permanece `PENDENTE`** até teste elétrico/físico no Pico W real.
