# Análise de Segurança do Protocolo de Hardware V2 (`hardware-v2-security-analysis.md`)

**Data:** 12 de novembro de 2026  
**Auditoria:** Revisão Criptográfica Aprofundada (FASE 3.7.1)  
**Status:** Documento Oficial de Análise Criptográfica, Ameaças e Limitações Estruturais

---

## 1. Verificação do HMAC e o Isolamento do Segundo Fator

### 1.1. O Problema da Verificação Simétrica
No handshake de liveness do protocolo V2, o microcontrolador gera uma tag de autenticação:
$$Auth\_Tag = \text{HMAC-SHA256}(K_{auth}, N_{host} \parallel N_{token} \parallel \text{"password-manager/v2/hardware/liveness"})$$

**Constatação da Auditoria Criptográfica (Objetivo 1):**
- O host **NÃO consegue validar criptograficamente a autenticidade do HMAC recebido durante o handshake sem possuir a chave simétrica $K_{auth}$**.
- Se o host mantivesse uma cópia de $K_{auth}$ gravada localmente no disco:
  - Um invasor que furtasse o notebook desligado clonaria $K_{auth}$ do disco.
  - Com $K_{auth}$, um script em software emulado no computador roubado produziria respostas de handshake idênticas às do token físico.
  - **Conclusão:** O armazenamento de chaves simétricas no host para verificação prévia anularia o isolamento do segundo fator.

### 1.2. Validação Diferida via AEAD do Slot 0 (Objetivo 2)
Para não comprometer o segundo fator:
- O segredo mestre de hardware ($K_{master\_token}$) reside **exclusivamente na memória flash do microcontrolador e NUNCA no host**.
- O host não valida a $Auth\_Tag$ no instante em que a recebe via serial (quando `k_auth == NULL`).
- A autenticação do dispositivo é **estritamente diferida e indireta**, verificada pelo **Poly1305 MAC do Slot 0 do cofre V2**:
  - Se um token emulado ou atacante fornecer uma resposta incorreta ou forjada, o valor de $K_{hw}$ derivado será incorreto.
  - O desencapsulamento da chave de dados (`key_wrapping_unwrap` do Slot 0) falhará instantaneamente por violação de integridade criptográfica.

---

## 2. Vulnerabilidade Estrutural: Captura e Reutilização de $K_{hw}$ na Porta Serial (Objetivos 3 e 4)

### 2.1. Demonstração Teórica da Vulnerabilidade
A chave de encapsulamento do Slot 0 é derivada deterministicamente por:
$$K_{slot0} = \text{HKDF-SHA256}(K_{pwd} \oplus K_{hw}, Slot\_Salt, \text{"password-manager/v2/key-wrapping"}, 32)$$

Onde o fator entregue pelo dispositivo é calculado como:
$$K_{hw} = \text{HKDF-SHA256}(Salt_{vault}, K_{kdf}, UUID_{vault} \parallel \text{"password-manager/v2/hardware-factor"}, 32)$$

**Vulnerabilidade Confirmada:**
- Para um mesmo cofre, os parâmetros $Salt_{vault}$, $K_{kdf}$ e $UUID_{vault}$ são **estáticos**.
- Consequentemente, o valor de $K_{hw}$ transmitido na mensagem `KEY` é **idêntico em 100% dos logins legítimos**.
- Se um atacante monitorar passivamente o barramento serial USB uma única vez (via `strace -e read,write`, monitor USB ou processo espião local com permissão de leitura em `/dev/ttyACM0`), ele intercepta os 32 bytes de $K_{hw}$.
- Se o atacante também conhecer ou capturar a senha mestra ($K_{pwd}$):
  - **O atacante consegue derivar $K_{slot0}$ e abrir o cofre de forma 100% OFFLINE, sem qualquer participação do Raspberry Pi Pico W!**

### 2.2. Comprovação Empírica via Teste Adversarial
A vulnerabilidade foi demonstrada e comprovada pelo teste adversarial automatizado em `tests/test_hardware_v2_c.c` (`adversarial_sniff_test`):
1. O host e o simulador Pico W executam uma sessão serial nominal completa.
2. O atacante intercepta e grava o $K_{hw}$ emitido no frame `KEY`.
3. O simulador Pico W é **completamente desligado e destruído**.
4. O atacante alimenta o cofre V2 serializado apenas com a senha mestra e o $K_{hw}$ capturado:
   - A DEK é desencapsulada com sucesso (`key_wrapping_unwrap` retorna 0).
   - O payload de credenciais confidenciais é integralmente descriptografado sem o token físico!

### 2.3. Por que o Protocolo V2 não Elimina essa Vulnerabilidade sem Alterar o Formato do Cofre?
Para que a captura serial de uma sessão não permitisse abrir o cofre em sessões futuras:
- **Alternativa A (Re-encapsulamento Atômico a Cada Leitura):** A cada login, o cofre precisaria gerar um novo salt de slot e re-encapsular o Slot 0 com um fator rotativo. Isso exigiria reescrever o arquivo do cofre no disco a cada simples visualização de senhas (risco de desgaste de flash e corrupção sob queda de energia).
- **Alternativa B (Desencapsulamento no Próprio Hardware com Canal Cifrado):** O microcontrolador receberia a DEK encapsulada, decifraria internamente e enviaria a DEK cifrada sob uma chave de sessão efêmera negociada via Diffie-Hellman. O RP2040 executando MicroPython oficial **não dispõe de XChaCha20-Poly1305 nem X25519 nativos** para realizar essa operação com desempenho e sem módulos compilados externos em C.

---

## 3. Investigação Realista da Aleatoriedade no RP2040 (Objetivo 5)

### 3.1. Limitações de Entropia no Silício do RP2040
- O microcontrolador Raspberry Pi Pico W (RP2040) **não possui um gerador de números aleatórios verdadeiros (TRNG) dedicado no silício**.
- O MicroPython oficial para RP2 obtém aleatoriedade amostrando o anel oscilador interno (ROSC - *Ring Oscillator*).
- O ROSC sofre limitações de min-entropia sob condições térmicas constantes ou fontes de alimentação controladas.
- **Correção da Auditoria:** Remove-se qualquer alegação de que a probabilidade de falsificação seja teoricamente de $2^{-256}$. A entropia do token no RP2040 é estritamente **de melhor esforço (*best-effort*)**.
- A mitigação real implementada é a **aleatoriedade mútua**: o host injeta $N_{host}$ (256 bits gerados pelo CSPRNG do kernel Linux via `getrandom`), garantindo que uma fraqueza no ROSC do microcontrolador não comprometa isoladamente a imprevisibilidade do handshake de liveness.

---

## 4. Distinção entre Testes de Replay: Protocolo Serial vs. Reutilização de Chave (Objetivo 6)

A auditoria categorizou formalmente dois níveis distintos de replay:

1. **Replay de Nível de Enlace Serial (Bloqueado com Sucesso):**
   - A máquina de estados do firmware rejeita mensagens `DERIVE` contendo transcrições antigas ou hashes defasados (`ERR_BAD_STATE`).
   - Frames gravados de sessões anteriores não são aceitos para forçar o dispositivo a responder novamente.
2. **Replay de Nível de Fator de Desbloqueio (Vulnerabilidade Estrutural Identificada):**
   - Uma vez interceptado o valor numérico de $K_{hw}$, o atacante não precisa reexecutar o protocolo serial nem consultar o dispositivo físico para abrir aquele cofre específico.

---

## 5. Prevenção Estrita de Downgrade Silencioso (Objetivo 7)

- O backend em C (`core/hardware_v2/hardware_v2.c`) implementa verificação obrigatória de magic de resposta.
- Se uma operação em um cofre V2 for direcionada a um dispositivo que responda no protocolo legado V1 (formato de 64 hexadecimais puros ou string `ERRO`), a rotina rejeita imediatamente a operação com o código:
  `HARDWARE_V2_ERR_DOWNGRADE_REJECTED` (-8).
- **Garantia:** É matematicamente e logicamente impossível que um cofre V2 aceite um handshake degradado para V1 de forma silenciosa.
