# Relatório de Testes Adversariais — Protótipo `Noise_NK` (Atualizado em R2)

**Data:** 17 de novembro de 2026  
**Estado:** **APROVADO (Gate D — 16/16 cenários executados e rejeitados)**

---

## 1. Matriz de Testes Executados (`test_noise_nk_suite.py`)

| # | Cenário | Resultado Esperado | Resultado Observado | Status |
| :- | :--- | :--- | :--- | :---: |
| 1 | Captura passiva | Sem `K_hw` em claro; sessões distintas | 2 sessões PTY distintas; `SYNTH_KHW` ausente da captura | **APROVADO** |
| 2 | MITM ativo | Falha na verificação AEAD | Rejeitado (`rc=9`) | **APROVADO** |
| 3 | Dispositivo falso | Falha de autenticação / timeout | Rejeitado (`rc=5`) | **APROVADO** |
| 4 | Chave pública substituída | Falha na verificação de `P_dev` | Rejeitado (`rc=5`) | **APROVADO** |
| 5 | Replay completo | Rejeitado por chave efêmera fresca | Rejeitado (`rc=9`) | **APROVADO** |
| 6 | Replay parcial | Rejeitado em `read_message` | Rejeitado (`rc=9`) | **APROVADO** |
| 7 | Corrupção de ciphertext (`TR_RESP`) | Falha AEAD Poly1305 | Rejeitado (`rc=13`) | **APROVADO** |
| 8 | Corrupção de tag (`MSG2` e `TR_RESP`) | Falha AEAD Poly1305 | Rejeitados (`rc=9`, `rc=13`) | **APROVADO** |
| 9 | Mensagem truncada | Rejeição por timeout/EOF | Rejeitado (`rc=5`) | **APROVADO** |
| 10 | Mensagem duplicada | Rejeição na fase de transporte | Rejeitado (`rc=12`) | **APROVADO** |
| 11 | Reordenação | Rejeição por tipo inválido | Rejeitado (`rc=8`) | **APROVADO** |
| 12 | Timeout | Rejeição via `poll()` | Rejeitado (`rc=5`) | **APROVADO** |
| 13 | Desconexão abrupta | EOF detectado sem travamento | Rejeitado (`rc=7`) | **APROVADO** |
| 14 | Mensagem excessivamente grande (>512B) | Rejeição no framing | Rejeitado (`rc=6`) | **APROVADO** |
| 15 | Versão incompatível / efêmera nula | Rejeição no framing / DH | Rejeitados (`rc=6`, `rc=9`) | **APROVADO** |
| 16 | Falha de geração de aleatoriedade | Aborto antes do handshake | Rejeitado (`rc=10`) | **APROVADO** |

## 2. Bloqueio de Produção Registrado (Autenticação Unilateral)

- `Noise_NK` não autentica o iniciador (host) perante o Pico W; um computador não autorizado pode estabelecer uma sessão `Noise_NK` válida e solicitar `K_hw`. Mitigação obrigatória (confirmação física no botão do Pico W, autenticação mútua `Noise_IK`/`Noise_KK` ou secure element) deve ser definida antes da FASE 3.10.4.1.2.
