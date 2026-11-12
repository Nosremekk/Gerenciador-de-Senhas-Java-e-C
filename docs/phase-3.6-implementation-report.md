# Relatório de Implementação e Revisão de Segurança: FASE 3.6

**Data:** 12 de novembro de 2026  
**Status:** Revisado, Validado e Aprovado para Consolidação  
**Componentes:** `core/crypto_v2/` (`hkdf.c/h`, `recovery_key.c/h`, `key_wrapping.c/h`, `vault_v2.c/h`, `bip39_wordlist.h`), `tests/test_crypto_v2.c`, `core/Makefile`, `docs/vault-v2-format.md`

---

## 1. Sumário Executivo

A FASE 3.6 implementou e validou a **Fundação Criptográfica V2** do gerenciador de senhas. A nova fundação estabelece a base para o formato de cofre unificado, arquitetura de encapsulamento de chaves (Key Wrapping Slots), recuperação independente por meio de Recovery Key BIP-39 (24 palavras em inglês) e derivação de chaves via HKDF-SHA256 (RFC 5869).

Todos os novos componentes residem isoladamente no diretório `core/crypto_v2/`, não alteram o fluxo em execução da aplicação em produção nem manipulam os arquivos legados de `~/.gerenciador_senhas/`, garantindo **zero regressão** no sistema V1.

---

## 2. Revisão Técnica e Criptográfica

### 2.1. Vinculação Estrita de AAD nos Slots de Chave (Item 1)
O encapsulamento AEAD (XChaCha20-Poly1305) de cada slot vincula **24 bytes** de Dados Associados Autenticados (AAD), calculados canonicamente por `vault_v2_compute_slot_aad`:
1. **Identificador Exclusivo do Cofre:** 16 bytes (`uuid`). Previne o transplante de slots entre cofres distintos (*cross-vault slot swapping*).
2. **Versão do Formato:** 4 bytes (`version` uint32_le = 2). Previne ataques de confusão ou downgrade de versões de protocolo.
3. **Identificador do Slot:** 2 bytes (`slot_id` uint16_le: 0, 1, etc.). Previne a troca de ordem física de slots (*slot reordering*).
4. **Finalidade Criptográfica (Slot Type):** 2 bytes (`slot_type` uint16_le: `0x0001` para Senha Mestra + Hardware, `0x0002` para Emergency Recovery Key). Previne ataques de confusão de finalidade criptográfica (*type confusion*).

*Validação Automatizada:* A suíte de testes adulterou independentemente cada um dos 4 campos do AAD (`uuid`, `version`, `slot_id`, `slot_type`), comprovando que qualquer alteração resulta em falha imediata de autenticação Poly1305 e rejeição do desencapsulamento.

### 2.2. Independência Criptográfica de Slots e Payload (Item 2)
- **AAD Imutável do Payload (36 bytes):** Cobre exclusivamente `magic` (8B) + `version` (4B) + `uuid` (16B) + `creation_epoch` (8B).
- **Garantia de Não-Interferência:** A rotação da senha mestra atualiza apenas o Slot 0 e o timestamp de modificação (`modification_epoch`). O payload cifrado de credenciais **não é re-cifrado**, seu MAC Poly1305 **permanece 100% válido**, e o Slot 1 (Recovery Key) **permanece intacto e plenamente funcional**, abrindo o cofre mesmo após sucessivas trocas de senha mestra.

### 2.3. Limitações de Proteção contra Rollback do Arquivo Completo (Item 3)
1. **O que o Formato V2 Garante:**
   - Elimina o particionamento de estado dos 3 arquivos legados, tornando a persistência atômica.
   - Autentica integralmente todos os metadados e parâmetros KDF via AAD, impedindo ataques de enfraquecimento de iterações.
   - Bloqueia downgrades forçados de versão.
2. **Limitação em Armazenamento Puramente Local:**
   - Em um sistema de arquivos local sem suporte a Trusted Computing Base (TCB) — como um Secure Element, TPM 2.0 ou serviço de timestamping remoto imutável —, se um atacante com privilégios de escrita substituir o arquivo integral `vault.dat` (geração $N$) por um backup anterior legítimo e integral do mesmo cofre (geração $N-1$), o contêiner $N-1$ será criptograficamente válido e autenticado para a geração $N-1$.
   - O aplicativo não tem capacidade estritamente local de impedir que o usuário legítimo descriptografe um backup antigo válido utilizando a senha antiga correspondente àquela geração.
3. **Mitigação Planejada na FASE 3.7+:**
   - O emparelhamento com o Raspberry Pi Pico W (Hardware V2) permitirá que o firmware mantenha um contador monotônico persistente de épocas na memória flash do RP2040, rejeitando requisições associadas a arquivos com épocas defasadas.

### 2.4. Higiene e Proteção de Memória (Item 4)
- **Recovery Key BIP-39:** Entropia bruta (32 bytes), frases mnemônicas, cópias de tokenização, buffers de hash SHA-256 e o array de índices de 11 bits (`indices[24]`) são limpos da pilha com `sodium_memzero` antes de qualquer retorno.
- **Key Wrapping & KEKs:** O material intermediário `ikm` derivado via XOR com hardware token e as chaves KEK geradas via HKDF são limpos imediatamente após o encapsulamento ou expansão. Em caso de falha de autenticação ou MAC inválido em `key_wrapping_unwrap`, o buffer de destino da DEK é limpo com `sodium_memzero` e mantido em zeros.
- **Contêiner V2:** A função `vault_v2_free` limpa integralmente o buffer de payload decifrado e a estrutura em memória com `sodium_memzero` antes da liberação (`free`).

---

## 3. Resultados dos Testes Automatizados

### 3.1. Suíte Criptográfica V2 (`tests/test_crypto_v2.c`)
Compilação e execução sob `-Wall -Wextra -O2 -fsanitize=address,undefined`:
- **[1/4] HKDF-SHA256 (RFC 5869):** Casos 1, 2 e 3 validados integralmente (PRK e OKM conferidos).
- **[2/4] Recovery Key BIP-39:** 8 vetores oficiais de 256 bits da Trezor validados; tolerância a maiúsculas e espaços irregulares; rejeição segura de palavras fora do dicionário, contagens incorretas e checksum corrompido.
- **[3/4] Key Wrapping AEAD:** Round-trip da DEK com Slot 0 e Slot 1; rejeição com KEK incorreta; detecção de adulteração de 1 bit no ciphertext e no AAD.
- **[4/4] Contêiner V2 & Independência:** Serialização/desserialização completas; validação dos 4 testes de adulteração de campos individuais do AAD do slot; rotação transacional do Slot 0 comprovando independência de payload e preservação de Slot 1; rejeição de magic inválido, versão superior e dados truncados.
- **Total de Asserções:** **107/107 asserções aprovadas (100% de sucesso).**
- **Sanitizers:** Zero erros, zero vazamentos de memória (AddressSanitizer) e zero comportamentos indefinidos (UndefinedBehaviorSanitizer).

### 3.2. Testes de Regressão V1
- **Binário de Produção V1 (`gerenciador_senhas`):** Compilado com sucesso com todas as flags de hardening ativas (`-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -Wl,-z,relro,-z,now -Wl,-z,noexecstack -pie`).
- **Compatibilidade do Firmware (`tests/test_firmware_compatibility.py`):** **6/6 testes aprovados**.
- **Rotação Transacional V1 com Injeção de Falhas (`tests/test_transactional_rotation.py`):** **13/13 cenários aprovados**.

---

## 4. Auditoria de Arquivos para o Commit

- **Segredos reais / Chaves de produção:** Nenhum segredo ou cofre real presente.
- **`device_config.py`:** Protegido no `.gitignore`; apenas `device_config.example.py` (com segredos fictícios de demonstração) versionado.
- **Binários compilados e objetos:** Limpos e protegidos via `.gitignore` (`tests/test_crypto_v2`, `*.o`, `gerenciador_senhas`).
