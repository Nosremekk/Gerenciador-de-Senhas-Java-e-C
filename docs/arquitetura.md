# Arquitetura do Sistema — Cofre de Senhas

Este documento detalha o desenho arquitetural do ecossistema de gerenciamento seguro de senhas, consolidado sob o modelo monorepo.

---

## 1. Visão Geral dos Componentes

O sistema é dividido em dois módulos principais desacoplados, além de uma camada física externa de segundo fator (HSM):

```
┌────────────────────────────────────────────────────────┐
│             Desktop (JavaFX / OpenJFX 21)              │
│       Interface Gráfica com Temas Claro e Escuro       │
└───────────────────────────┬────────────────────────────┘
                            │ Pipes IPC (stdin / stdout)
┌───────────────────────────▼────────────────────────────┐
│                  Core (C11 / POSIX)                    │
│    Motor Criptográfico, Persistência e Auditoria       │
└───────────────────────────┬────────────────────────────┘
                            │ Serial POSIX (115200 baud)
┌───────────────────────────▼────────────────────────────┐
│         Hardware HSM (Raspberry Pi Pico W)             │
│        Token Físico 2FA e Desafio Criptográfico        │
└────────────────────────────────────────────────────────┘
```

---

## 2. Componentes do Monorepo

### 2.1. Core (`core/`)
- **Linguagem:** C (padrão C11 / POSIX).
- **Responsabilidades:**
  - Criptografia simétrica autenticada e derivação de chaves.
  - Gerenciamento de memória com alocação dinâmica e sanitização segura (`sodium_memzero`).
  - Persistência atômica no sistema de arquivos local (`senhas.dat`, `salt.bin`, `senha_mestra.txt`).
  - Auditoria heurística de força de senhas e detecção de reutilização.
  - Comunicação serial direta com o token Raspberry Pi Pico W.
  - Modos de operação: CLI interativo (menu de terminal) e modo Headless orientado a IPC.

### 2.2. Desktop (`desktop/`)
- **Linguagem / Framework:** Java 21, JavaFX (OpenJFX 21.0.2).
- **Responsabilidades:**
  - Apresentação visual moderna baseada nas paletas Catppuccin (Mocha para tema escuro e Latte para claro).
  - Gerenciamento do ciclo de vida da sessão (auto-lock por inatividade de 120s ou desconexão física do token).
  - Limpeza automática da área de transferência (clipboard) após 30 segundos.
  - Monitoramento contínuo em background (`HardwareMonitor`) do dispositivo `/dev/ttyACM0`.
  - Orquestração de chamadas ao backend nativo através do `BackendService`.

### 2.3. Automação e Documentação (`scripts/`, `docs/`)
- Scripts POSIX portáveis para compilação unificada, execução e instalação limpa no `$HOME/.local` do usuário.
- Documentação técnica e especificações completas de integração.

---

## 3. Modelo Criptográfico e 2FA Físico

### 3.1. Derivação da Chave Mestra
O sistema utiliza uma abordagem híbrida de autenticação forte de dois fatores:
1. **Fator 1 (Conhecimento):** Senha mestra informada pelo usuário.
2. **Fator 2 (Posse):** Microcontrolador Raspberry Pi Pico W conectado via USB.

A chave criptográfica de 256 bits utilizada para abrir o cofre é derivada da seguinte forma:

$$\text{Chave}_{\text{software}} = \text{Argon2id}(\text{Senha Mestra}, \text{Salt}, \text{OPSLIMIT}, \text{MEMLIMIT})$$

O salt é transmitido ao Raspberry Pi Pico W via porta serial (`/dev/ttyACM0` a 115200 baud). O microcontrolador processa internamente o HMAC e responde com uma assinatura de 32 bytes:

$$\text{Chave Final} = \text{Chave}_{\text{software}} \oplus \text{Resposta do Pico W}$$

Dessa forma, caso a base cifrada e a senha mestra sejam comprometidas, o invasor **não conseguirá** descriptografar as credenciais sem a posse física da chave de hardware.

### 3.2. Criptografia em Repouso
- **Algoritmo:** XSalsa20-Poly1305 via primitiva `crypto_secretbox_easy` da [libsodium](https://doc.libsodium.org/).
- **Integridade:** Criptografia autenticada (AEAD) que garante confidencialidade contra leitura indevida e integridade contra adulteração em disco.

---

## 4. Persistência e Segurança no Sistema Operacional

1. **Isolamento de Diretório:**
   - O cofre é armazenado em `~/.gerenciador_senhas/`.
   - O diretório recebe permissão POSIX estrita `0700` (`rwx------`).
   - Os arquivos recebem permissão `0600` (`rw-------`).

2. **Escrita Atômica:**
   - Modificações gravam primeiro em um arquivo temporário (`.tmp`).
   - Sincronização via `fflush()` garante a persistência física.
   - Substituição via `rename()` atômico previne corrupção de dados por falta de energia ou interrupções abruptas.
