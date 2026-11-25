# Design de Autenticação do Host (`Noise NK / IK / KK`), Provisionamento e Revogação

**Data:** 17 de novembro de 2026

---

## 1. Comparação Formal: `Noise_NK` vs `Noise_IK` vs `Noise_KK`

| Critério | `Noise_NK` (`-> e, es`, `<- e, ee`) | `Noise_IK` (`-> e, es, s, ss`, `<- e, ee, se`) | `Noise_KK` (`-> e, es, ss`, `<- e, ee, se`) |
| :--- | :---: | :---: | :---: |
| **Identidade estática do iniciador (host)** | ❌ Não possui | ✅ Sim (`s` enviada cifrada em MSG1) | ✅ Sim (conhecida previamente pelo respondedor) |
| **Identidade estática do respondedor (Pico W)** | ✅ Conhecida (`<- s`) | ✅ Conhecida (`<- s`) | ✅ Conhecida (`<- s`) |
| **Autenticação do dispositivo perante host** | ✅ Sim | ✅ Sim | ✅ Sim |
| **Autenticação do host perante dispositivo** | ❌ Não | ✅ Sim (via `ss` + allowlist de `s` no Pico W) | ✅ Sim (via `ss` + tentativa contra allowlist prévia) |
| **Forward Secrecy** | ✅ Após MSG2 (`ee`) | ✅ Após MSG2 (`ee`, `se`) | ✅ Após MSG2 (`ee`, `se`) |
| **Resistência a MITM** | Unilateral (host -> dev) | Mútua | Mútua |
| **Múltiplos computadores** | N/A | ✅ Fácil (`allowlist` no Pico W, `O(1)` lookup após decifrar `s`) | ⚠️ Requer testar `MSG1` contra cada chave da allowlist |
| **Complexidade no RP2040** | Baixa | Média (`+1` DH `ss` e `+1` DH `se`) | Média/Alta (múltiplos `ss` se N hosts) |

**Distinção crítica**: Autenticação criptográfica (`IK`/`KK`) prova apenas posse da chave privada do host; **autorização** exige uma política explícita no Pico W (allowlist de chaves públicas autorizadas + revogação + confirmação física).

---

## 2. Identidade do Host, Provisionamento, Revogação e Múltiplos Computadores

1. **Armazenamento da chave privada do host**: Em arquivo dedicado por usuário (`~/.config/...` ou keyring do SO/TPM quando disponível) com permissão `0600`. **Limitação explícita**: Em software comum, se o host estiver comprometido, a chave privada pode ser copiada (`Adversary F`).
2. **Pareamento inicial e segundo computador**: O Pico W só adiciona uma nova chave pública `H_pub` à sua `allowlist` interna mediante **confirmação física presencial no dispositivo** (botão). Assim, um host não autorizado não consegue se auto-registrar silenciosamente.
3. **Revogação**: O usuário remove `H_pub` perdida da `allowlist` do Pico W (via outro host autorizado + confirmação física ou modo administrativo presencial).
4. **Perda do computador**: Como a Recovery Key BIP-39 (Slot 1) não depende da chave do host, o usuário recupera o cofre em um novo computador e pareia a nova `H_pub` no Pico W.

---

## 3. Resultados Experimentais Simulados (`host_ik_kk_exp.c` + `test_auth_and_physical_confirm.py`)

Testados com `Noise-C` ↔ `dissononce` sobre PTY (chaves sintéticas):
- **Aprovados nos testes simulados**: Host 1 autorizado (`IK` e `KK`), segundo host autorizado, rejeição de host não autorizado, chave privada incorreta, chave pública substituída, dispositivo falso, replay e revogação simulada da allowlist.
- **Gate H (Autorização de Host)**: Permanece **`BLOQUEADO` para produção** até aprovação formal da política combinada (`Noise_IK` + allowlist + botão físico GPIO) e decisão sobre o risco residual de `K_hw` estático em host autorizado comprometido (atualizado na R4).
