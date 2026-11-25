# Design de Confirmação Física no Pico W

**Data:** 17 de novembro de 2026

---

## 1. Avaliação das Opções de Hardware no Pico W

| Opção | Viabilidade e Limitações Reais no RP2040 / Pico W |
| :--- | :--- |
| **Botão `BOOTSEL`** | **Não recomendado como botão principal em produção**: o `BOOTSEL` compartilha o pino `QSPI_SS` (chip select da flash externa!). Lê-lo em runtime exige desabilitar interrupções e XIP temporariamente em RAM (`__not_in_flash_func`), podendo causar instabilidade sob USB/DMA se mal implementado; além disso, segurá-lo no reset entra no modo USB Mass Storage UF2. |
| **Botão tátil externo em GPIO dedicada + LED indicador** | **Recomendado**: GPIO com pull-up interno, debounce por software (`30–50ms`), detecção estrita de borda (*edge-triggered*: exige transição solto → pressionado → solto após a solicitação) e LED da placa indicando solicitação pendente. |

---

## 2. Política de Autorização de Uso Único

1. O host estabelece sessão autenticada e solicita operação sensível (`GET_KHW` / pareamento).
2. O Pico W só inicia a janela de confirmação (ex.: `10s`) se **não** houver outra solicitação pendente e se o botão **não** estiver previamente pressionado (impede bypass por botão preso/colado).
3. O usuário pressiona o botão físico **após** o início da solicitação (pressionamentos antecipados são ignorados).
4. O Pico W autoriza **exatamente uma** operação, zera imediatamente o estado de confirmação e volta a `IDLE`.

---

## 3. Resultados do Simulador (`PhysicalPresenceSimulator`)

Executados em [test_auth_and_physical_confirm.py](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/experiments/pico-noise-nk/test_auth_and_physical_confirm.py):
- Confirmação válida autorizou 1 operação (`rc=0`).
- Reutilização / ausência de confirmação rejeitada por expiração.
- Confirmação antecipada (antes da solicitação) ignorada/rejeitada.
- Pressionamento contínuo (botão preso) rejeitado.
- Solicitações simultâneas: apenas 1 autorizada; a segunda rejeitada.
- **Limitação explícita**: Testes simulados não comprovam comportamento elétrico/GPIO nem resistência física no Pico W real (**Gate I permanece `PENDENTE`/`BLOQUEADO` até validação em hardware físico**).
