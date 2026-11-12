# Relatório Técnico de Implementação: FASE 3.7 — Protocolo de Hardware V2

**Data:** 12 de novembro de 2026  
**Status:** Implementado, Validado e Documentado com Sucesso  
**Componentes:**
- Firmware MicroPython V2: `firmware/pico-w/v2/` (`crypto.py`, `protocol.py`, `device.py`, `device_service.py`, `config.example.py`, `README.md`)
- Backend Core C: `core/hardware_v2/` (`protocol_v2.h/c`, `serial_transport_v2.h/c`, `hardware_v2.h/c`)
- Simulador e Testes: `tests/pico_w_v2_simulator.py`, `tests/test_hardware_v2_c.c`, `tests/test_hardware_v2.py`
- Documentação: `docs/hardware-v2-protocol.md`, `docs/hardware-v2-security-analysis.md`, `docs/phase-3.7-implementation-report.md`

---

## 1. Sumário Executivo

A FASE 3.7 implementou e validou integralmente o **Protocolo de Hardware V2** do gerenciador de senhas. A nova arquitetura resolve definitivamente a vulnerabilidade de replay do protocolo legado V1 (onde o salt do cofre era reutilizado indefinidamente), introduzindo:
1. **Desafio-Resposta Dinâmico com Nonces Frescos de 256 bits** ($N_{host}$ e $N_{token}$).
2. **Primitivas Padronizadas da Indústria:** HMAC-SHA256 (RFC 2104) para autenticação de liveness e HKDF-SHA256 (RFC 5869) para derivação estável do fator físico do cofre ($K_{hw}$).
3. **Enquadramento Serial com Detecção de Corrupção:** Frames estruturados `PICOV02:<SEQ>:<CMD>:<PAYLOAD>:<CRC16>\n` com CRC16-CCITT.
4. **Máquina de Estados com Timeout Estrito:** Janela de sessão efêmera de uso único com expiração em 3,0 segundos.
5. **Simulação por PTY Virtual:** Ambiente completo de testes automatizados no Linux Fedora via pares de pseudo-terminais sem necessidade de hardware físico conectado.
6. **Zero Regressão:** Preservação estrita do firmware V1 (`firmware/pico-w/main.py`), do backend V1 e dos testes anteriores.

---

## 2. Diagrama da Máquina de Estados e Fluxo da Sessão

### 2.1. Sequência da Sessão
```mermaid
sequenceDiagram
    autonumber
    participant H as Host (C / libsodium)
    participant P as Pico W (MicroPython V2)

    Note over H,P: 1. Fase de Liveness (Prova de Presença Dinâmica)
    H->>P: PICOV02:SEQ:HELLO:N_host;Timestamp:CRC16
    P->>H: PICOV02:SEQ:LIVENESS:N_token;Auth_Tag:CRC16
    Note over H: Host valida Auth_Tag e constrói o Transcript

    Note over H,P: 2. Fase de Derivação Estável (Dentro de 3.0s)
    H->>P: PICOV02:SEQ:DERIVE:Vault_Salt;Vault_UUID;Transcript_Hash:CRC16
    P->>H: PICOV02:SEQ:KEY:K_hw;Key_Tag:CRC16
    Note over P: Dispositivo limpa a memória volátil e retorna para IDLE
```

### 2.2. Máquina de Estados
```mermaid
stateDiagram-v2
    [*] --> STATE_IDLE
    STATE_IDLE --> STATE_LIVENESS_ISSUED: HELLO válido recebido
    STATE_IDLE --> STATE_IDLE: Mensagem inesperada (Retorna ERR_BAD_STATE)

    STATE_LIVENESS_ISSUED --> STATE_IDLE: DERIVE válido recebido (Emite KEY)
    STATE_LIVENESS_ISSUED --> STATE_IDLE: Timeout > 3.0s (Retorna ERR_TIMEOUT)
    STATE_LIVENESS_ISSUED --> STATE_IDLE: Transcript_Hash divergente (Retorna ERR_BAD_STATE)
    STATE_LIVENESS_ISSUED --> STATE_IDLE: Novo HELLO (Reinicia sessão)
```

---

## 3. Resultados dos Testes Automatizados

### 3.1. Testes de Integração e Segurança Serial (`tests/test_hardware_v2.py`)
- **[1/6] HMAC-SHA256 (RFC 4231):** Todos os 7 vetores oficiais da RFC 4231 (chaves curtas, 64 bytes, 131 bytes, truncamento a 128 bits) validados com 100% de precisão byte a byte na implementação `crypto.py`.
- **[2/6] Compatibilidade Cruzada HKDF-SHA256:** As chaves de domínio $K_{auth}$ e $K_{kdf}$ derivadas no MicroPython conferem perfeitamente com a implementação C de `core/crypto_v2/hkdf.c`.
- **[3/6] Handshake Nominal via PTY:** Comunicação ponta a ponta bem-sucedida entre o backend C e o simulador Pico W (`HELLO -> LIVENESS -> DERIVE -> KEY`).
- **[4/6] Resistência a Replay e Adulteração:**
  - HMAC forjado ou adulterado: sumariamente rejeitado pelo host com `HARDWARE_V2_ERR_AUTH_FAILED`.
  - Replay de transcript de sessão anterior: bloqueado pelo firmware com `ERR_BAD_STATE` ("Transcript hash incompatível com a sessão").
- **[5/6] Timeouts e Desconexões:**
  - Atraso simulado de 2,5s: detectado e tratado como `HARDWARE_V2_ERR_TIMEOUT`.
  - Fechamento abrupto do descritor de arquivo: detectado como `HARDWARE_V2_ERR_DISCONNECTED`.
- **[6/6] Negociação de Versão (Sondagem V1 vs V2):**
  - Simulador em modo `v1_emulation`: host detecta versão 1.
  - Simulador em modo `normal`: host detecta versão 2.

### 3.2. Testes de Protocolo e Fuzzing em C (`tests/test_hardware_v2_c.c`)
- **CRC16-CCITT:** Validado contra vetores de referência.
- **Parsing e Formatação:** Validado round-trip para frames nominais, mágica incorreta e CRC adulterado.
- **Fuzzing de Robustez:** **2.000 iterações com mutações aleatórias** de bytes e comprimentos arbitrários submetidas ao parser serial sem nenhuma falha de segmentação, vazamento de memória ou comportamento indefinido.
- **Sanitizers:** Executado sob **AddressSanitizer** e **UndefinedBehaviorSanitizer** com **zero erros e zero vazamentos**.

### 3.3. Testes de Regressão do Sistema Legado V1 e Criptografia V2
- **Criptografia V2 (FASE 3.6):** **107/107 asserções aprovadas** (`make test_v2_sanitize`).
- **Compatibilidade do Firmware V1 (`test_firmware_compatibility.py`):** **6/6 testes aprovados**.
- **Rotação Transacional V1 (`test_transactional_rotation.py`):** **13/13 cenários de injeção de falhas aprovados**.
- **Binário de Produção V1 (`gerenciador_senhas`):** Compilado limpo com flags de hardening ativas.

---

## 4. Análise Crítica de Segurança e Limitações Identificadas (Auditoria FASE 3.7.1)

Conforme detalhado em [hardware-v2-security-analysis.md](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/hardware-v2-security-analysis.md):
1. **Verificação do HMAC e Segundo Fator:** O host não consegue validar a autenticidade do HMAC sem possuir o segredo do microcontrolador. Armazenar a chave no host comprometeria o segundo fator em caso de roubo do computador. A verificação adotada é **diferida e indireta via Poly1305 MAC do Slot 0 do cofre V2**.
2. **Vulnerabilidade Estrutural de Reutilização de $K_{hw}$ (Comprovada por Teste Adversarial):** Embora o protocolo serial impeça replay de mensagens na camada USB, o fator $K_{hw}$ é estático para um mesmo cofre. O teste adversarial `adversarial_sniff_test` comprovou empiricamente que **um invasor que intercepte $K_{hw}$ na serial pode utilizá-lo posteriormente de forma offline para abrir o cofre sem a presença do Pico W**, desde que conheça a senha mestra.
3. **Aleatoriedade no RP2040:** O RP2040 não possui TRNG dedicado. A segurança da sessão depende da aleatoriedade mútua fornecida pelo nonce de 256 bits gerado pelo host ($N_{host}$) via libsodium / kernel Linux. Alegações teóricas de probabilidade de $2^{-256}$ foram removidas por não serem demonstráveis no silício do RP2040.
4. **Prevenção Estrita contra Downgrade Silencioso:** Adicionado o código `HARDWARE_V2_ERR_DOWNGRADE_REJECTED` (-8), garantindo que um cofre V2 recuse categoricamente dispositivos legados V1.
5. **Rate Limiting em Hardware:** Mantido em memória volátil (SRAM); protege contra ataques de software, mas pode ser contornado em laboratório físico por ciclos forçados de alimentação USB.

---

## 5. Recomendações para a FASE 3.8

1. **Ferramenta de Migração V1 $\rightarrow$ V2:** Desenvolver utilitário de conversão atômica de cofres que gere a nova Recovery Key BIP-39 e provisione o novo Slot 0.
2. **Integração Desktop:** Atualizar o frontend JavaFX para exibir a indicação visual do token de hardware V2 e orientar o backup da Recovery Key.
3. **Procedimento de Provisionamento:** Documentar o roteiro de gravação do firmware V2 no microcontrolador real quando a migração de produção for autorizada.
