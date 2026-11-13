# Análise de Segurança: Sistema de Recuperação Emergencial V2 (`recovery-v2-security-analysis.md`)

**Data:** 13 de novembro de 2026  
**Auditoria:** Revisão de Segurança do Mecanismo de Recuperação (FASE 3.8)  
**Status:** Documento Oficial de Análise Criptográfica e Modelo de Ameaças

---

## 1. O Papel e os Riscos da Recovery Key (BIP-39)

### 1.1. Natureza de Fator Único de Alto Privilégio
A Recovery Key BIP-39 consiste em 24 palavras que codificam 256 bits de entropia gerados por CSPRNG (`randombytes_buf`):
- **Força Criptográfica:** O espaço de chaves de $2^{256}$ inviabiliza ataques de força bruta offline.
- **Risco Estrutural:** Como o Slot 1 foi projetado especificamente para recuperar o cofre na ausência física do token de hardware, **qualquer indivíduo que obtenha simultaneamente o arquivo do cofre e as 24 palavras poderá decifrar todas as credenciais sem o Raspberry Pi Pico W**.
- **Mitigação Recomendada:** A Recovery Key deve ser registrada exclusivamente em meio físico (papel) com custódia separada do computador, e jamais armazenada em texto plano no disco local, na nuvem ou em backups digitais desprotegidos.

### 1.2. Não-Degradação Silenciosa
O sistema de recuperação V2 **não desabilita permanentemente o fator de hardware**. Ao término do procedimento de reprovisionamento, um novo Slot 0 é obrigatoriamente consolidado, vinculando o cofre a um novo microcontrolador Pico W e restabelecendo o modelo de dois fatores (2FA).

---

## 2. Separação Estrita de Domínios Criptográficos (HKDF)

Para garantir que a derivação de chaves não sofra confusão cruzada de contexto:

| Finalidade | IKM | Salt | Info (Contexto HKDF) |
|---|---|---|---|
| KEK Slot 0 (Senha + HW) | $K_{pwd} \oplus K_{hw}$ | `slot_salt` (32B) | `"password-manager/v2/key-wrapping"` |
| KEK Slot 1 (Recovery Key) | $\text{Entropy}_{256}$ (32B) | `slot_salt` (32B) | `"password-manager/v2/recovery"` |
| Fator de Hardware ($K_{hw}$) | $Salt_{vault}$ (32B) | $K_{kdf}$ | $UUID \parallel \text{"password-manager/v2/hardware-factor"}$ |
| Autenticação de Liveness | $N_{host} \parallel N_{token}$ | $K_{auth}$ | `"password-manager/v2/liveness-auth"` |

Nenhuma colisão de chave entre slots ou entre o protocolo de hardware e o encapsulamento do cofre é matematicamente possível devido aos rótulos estritos de contexto e aos salts independentes.

---

## 3. Análise da Persistência e Vinculação de `master_salt` e Parâmetros KDF

A auditoria confirmou que o formato V2 armazena no cabeçalho imutável do contêiner:
- `kdf_algorithm`: 0x0001 (Argon2id)
- `kdf_opslimit`: Limite de iterações CPU
- `kdf_memlimit`: Limite de alocação de memória RAM
- `master_salt`: Salt global de 32 bytes

### Mitigação contra Degradação de Parâmetros KDF:
A rotina `recovery_v2_prepare_reprovision` rejeita categoricamente qualquer tentativa de passar parâmetros divergentes dos persistidos (`RECOVERY_V2_ERR_KDF_PARAM_MISMATCH`). O reprovisionamento utiliza compulsoriamente os parâmetros legítimos do cofre, impedindo ataques que tentem enfraquecer o custo de derivação da senha mestra.

---

## 4. Segurança do Reprovisionamento e Prevenção de Concorrência

1. **Atomicidade via `rename()`:** A substituição em disco é atômica no nível do sistema de arquivos POSIX. Não existe janela na qual o arquivo canônico do cofre contenha bytes parciais ou corrompidos.
2. **Durabilidade via `fsync()`:** Tanto os blocos de dados do arquivo temporário quanto o diretório pai sofrem sincronização forçada (`fsync`), prevenindo perda de metadados em caso de corte súbito de energia.
3. **Preservação de Versão Anterior:** O arquivo `<vault>.old` é mantido como cópia cifrada com modo restrito `0600`, permitindo reversão de desastre sem expor texto claro.
4. **Proteção de Concorrência:** O bloqueio exclusivo via `flock(LOCK_EX | LOCK_NB)` em `<vault>.lock` impede que duas instâncias concorrentes tentem atualizar o cofre simultaneamente.

---

## 5. Limitações Estruturais e Residuais

1. **Captura Serial Prévia de $K_{hw}$:** Conforme documentado na FASE 3.7.1, se $K_{hw}$ foi interceptado durante uma sessão com o Pico W antigo, o invasor que possua a senha mestra antiga poderá abrir cópias do cofre feitas antes do reprovisionamento. O reprovisionamento com um novo Pico W gera um novo $K_{hw}$, neutralizando o fator capturado para a nova geração.
2. **Rollback de Arquivo Completo:** Se um invasor tiver acesso de escrita ao diretório do cofre, o sistema não impede a substituição do arquivo V2 novo por uma cópia antiga válida do arquivo (rollback completo). Isso decorre da ausência de memória não-volátil monotonicamente incrementada no host.
3. **Hardware Sem Secure Element:** O RP2040 não é um Secure Element certificado; a segurança física do novo dispositivo depende da custódia do usuário.
