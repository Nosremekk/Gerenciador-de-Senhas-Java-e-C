# Estratégia de Entropia no RP2040 / Pico W Sem Hardware Externo

**Data:** 24 de novembro de 2026

---

## 1. Restrição e Objetivo

Por **DEC-OWNER-01**, a solução deve operar exclusivamente com o **Raspberry Pi Pico W** (RP2040 + flash QSPI externa + CYW43439), sem TRNG ou Secure Element externos.

## 2. Análise das Alternativas Internas

### Alternativa A — Entropia física interna pura (ROSC + ADC + jitter + HMAC-DRBG / ChaCha20-DRBG)
- **Mecanismo**: Amostrar o oscilador em anel (`ROSC_RANDOMBIT`), ruído térmico de ADC/sensor de temperatura e jitter entre `ROSC` e `XOSC`, condicionados por `HMAC-SHA256` / `ChaCha20-DRBG` com testes de saúde contínuos (NIST SP 800-90B RCT/APT).
- **Limitações**: O RP2040 não possui TRNG certificado; sob variação controlada de temperatura/tensão ou ataque físico de injeção de relógio/tensão, o ROSC pode degradar. Sem caracterização laboratorial da min-entropia por unidade, não há prova formal de entropia no boot.

### Alternativa B — Provisionamento por CSPRNG do host (`/dev/urandom` / `getrandom`)
- **Mecanismo**: Durante o provisionamento inicial, o host gera `seed_dev` (256 bits) via `randombytes_buf` (`libsodium`) e grava na flash do Pico W; o firmware atualiza o estado persistente em flash via `HMAC-DRBG` / `ChaCha20-DRBG` a cada sessão (`ratchet` forward-secure).
- **Limitações**:
  - **Clonagem da flash**: Como a flash QSPI é externa e não criptografada no RP2040, um atacante com acesso físico momentâneo que leia a flash obtém `seed_dev` e o estado atual do DRBG.
  - **Rollback / falha de energia**: Se a atualização em flash falhar ou sofrer rollback (ou se o atacante restaurar uma cópia da flash), os mesmos nonces/efêmeras serão reutilizados caso não haja entropia física fresca misturada.
  - **Host provisionador**: Exige confiar no host no momento do provisionamento inicial.

### Alternativa C — Híbrida (Seed de provisionamento + Estado persistente com ratchet + Fontes físicas internas + HMAC-DRBG) — **RECOMENDADA**
- **Mecanismo**:
  1. No provisionamento: `seed_0` de 256 bits gerada pelo CSPRNG do host (`getrandom`/`libsodium`), gravada em setor dedicado da flash com versionamento atômico (A/B + CRC/MAC).
  2. Em cada boot e antes de cada sessão: o `HMAC-DRBG(SHA-256)` (ou `ChaCha20-DRBG`) combina `estado_persistente || ROSC_samples || XOSC_timer_jitter || contador_monótono_sessao` e regrava o novo estado encadeado (forward secrecy após atualização bem-sucedida, dentro dos limites de desgaste da flash).
  3. **Nunca** utilizar valores fornecidos pelo host durante o handshake como fonte secreta de entropia do dispositivo.

## 3. Propriedades Impossíveis Sem Hardware Externo (DEC-OWNER-01)

Mesmo com a **Alternativa C**, permanecem **impossíveis** no Pico W padrão:
1. **Proteção contra clonagem física da flash**: A flash QSPI externa é legível por SWD/pinça/programador SPI externo (`S_dev`, `seed_dev` e `K_hw` podem ser extraídos).
2. **Certificação TRNG em silício**: Não há fonte física com garantia formal contra manipulação ambiental sem caracterização dedicada.
3. **Armazenamento não exportável**: Não há cofre de chaves isolado por hardware.

## 4. Status do Gate F

- **Gate F permanece `BLOQUEADO`** até implementação da Alternativa C (`HMAC-DRBG` + ratchet A/B em flash + saúde básica do ROSC) e validação experimental em hardware real; o perfil `EXPERIMENTAL_TEST_ONLY` continua restrito a chaves e dados **sintéticos**.
