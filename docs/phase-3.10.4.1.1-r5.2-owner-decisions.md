# FASE 3.10.4.1.1-R5.2 — Decisões Definitivas do Proprietário

**Data:** 24 de novembro de 2026

---

## 1. Registro das Decisões

- **DEC-OWNER-05 — Identificação do hardware**: Plataforma principal fixada em **Raspberry Pi Pico** convencional (`PICO_BOARD=pico`, RP2040, flash QSPI 2 MiB, LED no `GPIO 25`, botão `BOOTSEL`, USB CDC, sem `CYW43439`). Suporte ao Pico W mantido apenas como compatibilidade opcional sem dependências no build principal.
- **DEC-OWNER-06 — Estratégia de entropia**: Autorizada a implementação experimental da **Alternativa C** (`HMAC-DRBG(SHA-256)` + seed inicial por CSPRNG do host + persistência transacional A/B + ratchet + entradas complementares de `ROSC`/jitter). **Não** equivale à aprovação automática do Gate F.
- **DEC-OWNER-07 — Autenticação e autorização**: Aprovada como arquitetura candidata definitiva `Noise_IK_25519_ChaChaPoly_SHA256` com autenticação mútua, identidade independente do dispositivo e de cada host, allowlist, confirmação física por `BOOTSEL`, vínculo `(sessao, operacao)`, uso único e proibição de downgrade silencioso.
- **DEC-OWNER-08 — Modelo de ameaças**: Aceito manter `K_hw` estável dentro de modelo de ameaças limitado (protege contra captura passiva USB, MITM, hosts não autorizados, replay e solicitações sem confirmação física; **não** protege contra malware em host autorizado durante uso legítimo, extração física da flash, clonagem ou rollback malicioso da flash). O Pico **não** deve ser descrito como secure element.
- **DEC-OWNER-09 — Gravação experimental**: Autorizada a substituição do firmware experimental no Pico físico; proibida qualquer alteração em cofres, backend de produção, JavaFX ou IPC.
