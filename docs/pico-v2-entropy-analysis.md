# Análise de Entropia no RP2040 e Gate F

**Data:** 19 de novembro de 2026

---

## 1. Análise de Fontes Primárias (`pico-sdk 2.1.0`)

Inspecionado `~/.cache/pico-noise-nk-deps/pico-sdk/src/rp2_common/pico_rand/rand.c`:
- `pico_rand` utiliza **`xoroshiro128**`** (PRNG **não criptográfico** de 128 bits de estado) semeado a partir de amostras do **ROSC** (*Ring Oscillator*), hash de RAM não inicializada, `pico_unique_id` e contador de barramento.
- **Conclusão sobre `pico_rand`**: **Não** é um CSPRNG; não oferece resistência a previsão de estado futuro/passado nem substitui um DRBG criptográfico.
- **Limitações do ROSC / ADC / Jitter**: O RP2040 não possui TRNG dedicado certificado (como NIST SP 800-90B). O ROSC pode perder entropia sob condições controladas de temperatura/tensão, e aplicar SHA-256/HKDF sobre entradas previsíveis ou seeds clonadas em flash **não gera entropia nova**.

## 2. Comparação das Alternativas de Hardware

| Alternativa | Custo / Complexidade | Qualidade da Entropia | Clonagem de Flash | Observações Criptográficas |
| :--- | :---: | :---: | :---: | :--- |
| **A: RP2040 interno (ROSC+ADC+jitter+DRBG)** | Zero / Média | ⚠️ Não certificada | ❌ Vulnerável | Exige caracterização física de min-entropia e testes de saúde |
| **B: RP2040 + seed externa + atualização de estado** | Zero / Média | ⚠️ Depende de seed inicial | ❌ Clonável na flash | Se a flash for copiada, as chaves efêmeras futuras tornam-se previsíveis se o ROSC falhar |
| **C: Gerador de entropia externo dedicado (TRNG)** | Baixo / Média | ✅ Alta | ⚠️ Chave estática ainda em flash | Resolve entropia efêmera, não protege `S_dev` em flash |
| **D: Secure Element externo (ex.: `ATECC608B`)** | Baixo (~US\$1–3) / Alta | ✅ TRNG interno em silício | ✅ Chave privada protegida | **Atenção**: `ATECC608B` suporta **P-256 (ECDH/ECDSA) e SHA-256/HMAC**, **não** suporta **X25519** nem **ChaCha20-Poly1305**; X25519/Noise IK continuariam no RP2040 (ou exigiria mudar curva para P-256 ou outro chip) |

## 3. Recomendação e Status do Gate F

- **Gate F permanece `BLOQUEADO`** nesta fase: não há evidência suficiente de min-entropia no RP2040 puro sem validação física nem de proteção contra clonagem de seed em flash. Recomenda-se combinar um DRBG criptográfico (`HMAC-DRBG` / `ChaCha20-DRBG`) com fontes físicas caracterizadas em hardware real (ou TRNG/secure element compatível) antes de habilitar produção.
