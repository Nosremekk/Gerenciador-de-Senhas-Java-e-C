# FASE 3.10.4.1.1-R5.1 — Decisões Explícitas do Proprietário

**Data:** 24 de novembro de 2026

---

## 1. Registro das Decisões

- **DEC-OWNER-01 — Hardware único**: O projeto utilizará exclusivamente o **Raspberry Pi Pico W** já disponível. Não exigir botão externo, LED externo, protoboard, jumpers, secure element externo, TRNG externo ou compra de outro dispositivo. Propriedades impossíveis nesse hardware devem ser documentadas explicitamente, sem garantias artificiais.
- **DEC-OWNER-02 — Autorização de gravação**: O proprietário autoriza expressamente apagar o firmware atual do Pico W físico e gravar o firmware experimental. Não há necessidade de preservar segredos anteriores do dispositivo. **Não** autoriza apagar, modificar ou migrar cofres no computador, nem alterar o backend de produção.
- **DEC-OWNER-03 — Interface física integrada**: Utilizar, quando tecnicamente viável, o **LED integrado** (`CYW43_WL_GPIO_LED_PIN`), o botão **BOOTSEL** integrado e a comunicação **USB CDC**, sem componentes adicionais.
- **DEC-OWNER-04 — Segurança**: A restrição de hardware não implica aprovação automática dos riscos residuais de entropia, clonagem da flash ou exposição de `K_hw`. Os gates permanecem bloqueados quando não houver evidência suficiente.
