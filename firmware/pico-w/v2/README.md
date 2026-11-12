# Firmware MicroPython — Raspberry Pi Pico W (Protocolo V2)

Este diretório contém a implementação independente da **Arquitetura de Hardware V2** para o **Raspberry Pi Pico W**, projetada na FASE 3.5 e implementada na FASE 3.7.

---

## 1. Melhorias em Relação ao Protocolo V1

| Característica | Protocolo V1 (Legado) | Protocolo V2 (Moderno) |
| :--- | :--- | :--- |
| **Primitiva Criptográfica** | $\text{SHA256}(\text{KEY} \parallel \text{Salt})$ (concatenado) | **HMAC-SHA256** (RFC 2104) + **HKDF-SHA256** (RFC 5869) |
| **Resistência a Replay** | **Vulnerável:** O salt é reutilizado, gerando resposta idêntica em 100% dos logins. | **Totalmente Imune:** Desafio de liveness dinâmico com nonces de 256 bits frescos por sessão ($N_{host}$ e $N_{token}$). |
| **Enquadramento Serial** | Texto cru sem delimitadores nem verificação de integridade. | Frames estruturados `PICOV02:<SEQ>:<CMD>:<PAYLOAD>:<CRC16>\n` com **CRC16-CCITT**. |
| **Separação de Chaves** | Uma única chave para tudo. | Separação criptográfica de domínio: chave de liveness ($K_{auth}$) e chave de derivação ($K_{kdf}$). |
| **Gestão de Sessão** | Inexistente (requisição/resposta estática). | **Máquina de estados explícita** com timeout estrito de 3,0 segundos por sessão. |
| **Rate Limiting** | Feito exclusivamente em software no host (bypassável). | Intervalo mínimo imposto pelo firmware para desacelerar tentativas abusivas. |

---

## 2. Estrutura dos Arquivos

- `crypto.py`: Implementação pura e otimizada de HMAC-SHA256, HKDF-SHA256, CSPRNG e mitigação de vazamento de memória para MicroPython.
- `protocol.py`: Definição de enquadramento, comandos (`HELLO`, `LIVENESS`, `DERIVE`, `KEY`, `ERROR`), parsing com checagem de limites e CRC16-CCITT.
- `device.py`: Máquina de estados do dispositivo, gerenciamento de sessões, verificação de liveness e derivação estável de chaves.
- `device_service.py`: Loop de serviço serial USB CDC sobre `sys.stdin`/`sys.stdout`.
- `config.example.py`: Modelo de provisionamento para `config.py`.

---

## 3. Protocolo Serial Passo a Passo

```mermaid
sequenceDiagram
    autonumber
    participant H as Host (C / libsodium)
    participant P as Pico W (MicroPython V2)

    Note over H,P: 1. Fase de Liveness (Prova de Presença Dinâmica)
    H->>P: PICOV02:0001:HELLO:N_host;Timestamp:CRC16
    P->>H: PICOV02:0001:LIVENESS:N_token;Auth_Tag:CRC16
    Note over H: Host valida Auth_Tag com K_auth e N_host

    Note over H,P: 2. Fase de Derivação Estável (Dentro de 3.0s)
    H->>P: PICOV02:0001:DERIVE:Vault_Salt;Vault_UUID;Transcript_Hash:CRC16
    P->>H: PICOV02:0001:KEY:K_hw;Key_Tag:CRC16
    Note over P: Dispositivo finaliza a sessão e volta para IDLE
```

---

## 4. Instruções de Provisionamento e Execução

> [!IMPORTANT]
> **NÃO GRAVAR NO DISPOSITIVO FÍSICO DURANTE A FASE 3.7.**
> Esta fase implementa e valida o protocolo em ambiente isolado via simulador PTY no Linux Fedora. A gravação física ocorrerá apenas em fases autorizadas de transição.

Para execução manual no Pico W quando autorizado:
1. Copie os arquivos para a raiz da flash:
   ```bash
   mpremote connect /dev/ttyACM0 cp config.example.py :config.py
   mpremote connect /dev/ttyACM0 cp crypto.py :crypto.py
   mpremote connect /dev/ttyACM0 cp protocol.py :protocol.py
   mpremote connect /dev/ttyACM0 cp device.py :device.py
   mpremote connect /dev/ttyACM0 cp device_service.py :main.py
   mpremote connect /dev/ttyACM0 soft-reset
   ```
