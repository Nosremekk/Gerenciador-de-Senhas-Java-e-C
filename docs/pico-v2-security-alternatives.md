# Alternativas de Arquitetura para Correção do Protocolo Pico W V2

**Data:** 16 de novembro de 2026  
**Objetivo:** Avaliar alternativas técnicas para eliminar a exposição em claro de `K_hw` na porta serial USB, preservando compatibilidade, recuperação Slot 1 e realismo quanto às limitações do RP2040.

---

## 1. Análise das Alternativas

### Alternativa A — Challenge-Response Simples com HMAC
- **Mecanismo**: O host envia um desafio `C` por sessão; o Pico W responde `R = HMAC(k_master, C || vault_uuid)`.
- **Falha estrutural**:
  - Se `C` for estático (`vault_salt`), `R` é idêntico ao `K_hw` atual — continua reutilizável offline após captura.
  - Se `C` for dinâmico (nonce por sessão), `R` muda a cada sessão e **não pode derivar diretamente uma KEK estática** para desencapsular o Slot 0 sem re-encapsular o arquivo `vault.dat` no disco a cada leitura (risco de corrupção e desgaste) ou sem o host já possuir o segredo para verificar `R` (o que quebraria o isolamento de segundo fator).
- **Conclusão**: Insuficiente isoladamente para proteger a derivação da KEK sem re-wrapping constante ou canal confidencial.

### Alternativa B — Canal Efêmero Autenticado e Cifrado + Envio Protegido de `K_hw`
- **Mecanismo**: Host e Pico W estabelecem um segredo efêmero de sessão via troca de chaves (ex.: ECDH P-256 / X25519) autenticado por chave pública do dispositivo registrada no cofre (ou assinatura Ed25519/ECDSA do dispositivo sobre a transcrição). O Pico W cifra `K_hw` com a chave de sessão efêmera antes de enviá-lo pela serial USB.
- **Vantagens**:
  - Elimina **100%** a captura passiva de `K_hw` na porta serial USB (*sniffer* vê apenas ciphertext efêmero diferente a cada sessão).
  - Preserva **integralmente** a `DEK`, o `Slot 1` (Recovery Key BIP-39) e a derivação `KEK_0 = HKDF(K_pwd XOR K_hw)`.
  - Não exige reescrever `vault.dat` a cada login.
- **Desvantagens**:
  - Requer implementação de X25519/ECDH em MicroPython puro (ou módulo C nativo no firmware RP2040) e armazenamento de chave pública do dispositivo no cabeçalho/Slot 0 para autenticar o handshake contra MITM ativo na USB.
  - Em host comprometido (Adversário F), o malware ainda lê `K_hw` e `DEK` na memória do processo C.

### Alternativa C — Operação Criptográfica Interna no Dispositivo (Device-Side Unwrap / PRF Blinded)
- **Mecanismo**:
  - *Variante C1 (Unwrap no Pico W)*: O host envia `slot0.wrapped_dek` + `k_pwd` (ou `kek0` parcial) pelo canal cifrado efêmero; o Pico W combina `k_hw` internamente, desencapsula a `DEK` dentro do RP2040 e devolve a `DEK` cifrada no canal efêmero (ou mantém a `DEK` no dispositivo).
  - *Variante C2 (OPRF / Blinded Evaluation)*: O host envia um ponto cegado `H(pwd)^r`, o Pico W aplica `k_hw` internamente `(H(pwd)^r)^{k_hw}` e o host descega para obter `H(pwd)^{k_hw}` sem nunca trafegar `K_hw` nem a senha em claro.
- **Vantagens**:
  - `K_hw` nunca sai do dispositivo (nem cifrado!).
  - Em C2 (OPRF), nem o sniffer passivo nem uma captura de tráfego obtêm `K_hw` estável.
- **Desvantagens**:
  - C1 exige XChaCha20-Poly1305 + X25519 no RP2040 (MicroPython oficial não possui nativamente).
  - C2 exige aritmética de curva elíptica (Ristretto255/P-256) no RP2040 em MicroPython puro (lento ~100–400ms e maior superfície de bugs em implementação própria) e alteração na derivação do Slot 0.

### Alternativa D — Secure Element Externo (ex.: ATECC608B / SE050 via I2C)
- **Mecanismo**: Conectar um secure element dedicado (ex.: Microchip ATECC608B via I2C ao Pico W), armazenando a chave privada de identidade e/ou segredo mestre dentro do silício resistente à extração.
- **Vantagens**:
  - Única alternativa que protege efetivamente contra **extração física da flash e clonagem do RP2040** (Adversários D e E).
  - Possui TRNG real em hardware e execução interna de ECDH/ECDSA/HMAC sem exportar a chave privada.
- **Desvantagens**:
  - Exige novo hardware (módulo I2C adicional, ~US\$ 1–5 + solda/placa), novo driver I2C no MicroPython e provisionamento físico irreversível de slots do chip.

---

## 2. Matriz Comparativa Técnica

| Critério | Atual (`KEY` em claro) | Alt. A (HMAC simples) | Alt. B (Canal Efêmero ECDH) | Alt. C (Op. Interna / OPRF) | Alt. D (Secure Element + Alt. B/C) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Proteção contra sniffer serial** | ❌ Nenhuma | ❌ Insuficiente | ✅ Forte | ✅ Forte | ✅ Forte |
| **Proteção contra replay** | ⚠️ Só enlace | ⚠️ Só enlace | ✅ Forte | ✅ Forte | ✅ Forte |
| **Resistência à clonagem (flash)** | ❌ Nenhuma | ❌ Nenhuma | ❌ Nenhuma | ❌ Nenhuma | ✅ Alta (silício) |
| **Resistência à extração física** | ❌ Nenhuma | ❌ Nenhuma | ❌ Nenhuma | ❌ Nenhuma | ✅ Alta |
| **Resistência a host comprometido** | ❌ Não | ❌ Não | ❌ Não | ❌ Não | ⚠️ Parcial (chave hw isolada; RAM host exposta) |
| **Altera Slot 0?** | N/A | Sim (ou re-wrap) | Não (ou só pubkey auth) | Sim | Depende (B não; C sim) |
| **Compatibilidade Slot 1 (BIP39)** | ✅ Sim | ✅ Sim | ✅ 100% preservado | ✅ Preservado | ✅ 100% preservado |
| **Necessita migração de cofre?** | N/A | Sim | Opcional (para pubkey) | Sim (re-wrap Slot 0) | Conforme B ou C |
| **Compatibilidade V1** | ✅ Sim | ✅ Sim | ✅ Sim | ✅ Sim | ✅ Sim |
| **Complexidade em C** | Baixa | Baixa | Média (`libsodium` X25519) | Média/Alta | Média (igual B/C no host) |
| **Complexidade em MicroPython** | Baixa | Baixa | Média (X25519 puro ~80 linhas) | Alta (OPRF/AEAD) | Média + driver I2C |
| **Impacto na UI JavaFX** | Nenhum | Nenhum | Mínimo (aviso de upgrade) | Mínimo | Baixo (novo hardware) |
| **Custo adicional** | R\$ 0 | R\$ 0 | R\$ 0 | R\$ 0 | Hardware externo |

---

## 3. Recomendação Fundamentada

Recomenda-se uma **estratégia em duas camadas**:

1. **Curto prazo (FASE 3.10.4.1 — Sem novo hardware): Alternativa B (Canal Efêmero Autenticado via X25519 + ChaCha20-Poly1305/HMAC-CTR)**
   - O host (`libsodium` `crypto_kx` / `crypto_scalarmult`) e o Pico W (X25519 em MicroPython, ~70 linhas auditáveis usando aritmética modular nativa de inteiros arbitrários do Python) negociam uma chave de sessão efêmera `K_sess`.
   - O Pico W assina/autentica a transcrição e **cifra `K_hw`** com `K_sess` antes de transmiti-lo no frame `KEY`.
   - **Por que B e não C como primeiro passo?** Porque B **não altera o formato da DEK, nem o Slot 1, nem a fórmula `HKDF(K_pwd XOR K_hw)`**, eliminando imediatamente a vulnerabilidade de interceptação serial com risco mínimo de regressão criptográfica.
2. **Médio/Longo prazo (Opcional de hardware): Alternativa D (ATECC608B via I2C)**
   - Acoplar um secure element ao mesmo protocolo de canal efêmero da Alternativa B quando houver requisito de proteção contra leitura física da flash do RP2040.
