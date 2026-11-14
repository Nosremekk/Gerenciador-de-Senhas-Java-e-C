# Especificação do Formato de Cofre V2 (`vault-v2-format.md`)

## 1. Visão Geral e Motivação

No formato legado (V1), o cofre é composto por três arquivos físicos separados no diretório `~/.gerenciador_senhas/`:
1. `senha_mestra.txt`: Hash de verificação de autenticação textual do Argon2id.
2. `salt.bin`: Salt bruto de 16 bytes.
3. `senhas.dat`: Banco de dados cifrado (24 bytes de nonce XSalsa20 seguido de Poly1305 MAC + registros).

### Problemas do Formato V1:
- **Particionamento de Estado:** A divisão em 3 arquivos gera o risco de perda atômica de integridade caso um arquivo seja atualizado e outro não (mitigado na FASE 3.3 via WAL, mas intrinsecamente frágil).
- **Metadados Não-Autenticados:** O salt e o hash residem em texto plano desprotegido de autenticação criptográfica de conjunto.
- **Acoplamento Monolítico de Chave:** A chave derivada decifra os dados diretamente. Não há separação entre a chave de autenticação do usuário e a chave de cifragem dos dados (Data Encryption Key - DEK).
- **Impossibilidade de Múltiplos Fatores / Chave de Recuperação:** Sem uma arquitetura de encapsulamento de chaves (Key Wrapping Slots), é impossível implementar uma Recovery Key de emergência independente sem duplicar o banco de dados.

---

## 2. Arquitetura do Contêiner Unificado V2

O formato V2 introduz um contêiner unificado e autocontido com suporte a **Slots de Encapsulamento de Chave (Key Wrapping Slots)** e autenticação de metadados via **Authenticated Associated Data (AAD)**.

### 2.1. Tabela Canônica do Layout Binário V2

```text
+--------------------------------------------------------------------------------------------------+
| Offset Inicial | Offset Final | Tamanho | Tipo / Endianness | Campo            | Descrição       |
+--------------------------------------------------------------------------------------------------+
| 0              | 7            | 8 B     | ASCII             | magic            | "VAULTV02"      |
| 8              | 11           | 4 B     | uint32_le         | version          | 0x00000002      |
| 12             | 27           | 16 B    | Raw Bytes         | uuid             | UUIDv4 do Cofre |
| 28             | 35           | 8 B     | uint64_le         | creation_epoch   | Unix timestamp  |
| 36             | 43           | 8 B     | uint64_le         | mod_epoch        | Unix timestamp  |
| 44             | 45           | 2 B     | uint16_le         | kdf_algorithm    | 0x0001=Argon2id |
| 46             | 49           | 4 B     | uint32_le         | kdf_opslimit     | OpsLimit KDF    |
| 50             | 57           | 8 B     | uint64_le         | kdf_memlimit     | MemLimit KDF    |
| 58             | 89           | 32 B    | Raw Bytes         | master_salt      | Salt Argon2id/HW|
| 90             | 91           | 2 B     | uint16_le         | slots_count      | 0 a 8 slots     |
+--------------------------------------------------------------------------------------------------+
| SLOTS SEQUENCIAIS (Cada slot possui 109 bytes; offsets: 92 + i * 109):                           |
|   +0..+1       | 2 B          | uint16_le         | slot_id          | Índice do Slot  |
|   +2..+3       | 2 B          | uint16_le         | slot_type        | 0x0001 / 0x0002 |
|   +4           | 1 B          | uint8_t           | slot_status      | 0x01 = Ativo    |
|   +5..+36      | 32 B         | Raw Bytes         | slot_salt        | Salt HKDF Slot  |
|   +37..+60     | 24 B         | Raw Bytes         | nonce            | Nonce Wrapping  |
|   +61..+108    | 48 B         | Ciphertext + MAC  | wrapped_dek      | DEK cifrada+Tag |
+--------------------------------------------------------------------------------------------------+
| PAYLOAD DE DADOS (Inicia em O_pay = 92 + slots_count * 109):                                     |
|   O_pay..+23   | 24 B         | Raw Bytes         | payload_nonce    | Nonce XChaCha20 |
|   +24..+31     | 8 B          | uint64_le         | payload_len      | Tam. Cipher+Tag |
|   +32..fim     | payload_len  | Ciphertext + MAC  | payload_data     | Registros + MAC |
+--------------------------------------------------------------------------------------------------+
```

---

## 3. Especificação Criptográfica dos Componentes

### 3.1. Chave de Cifragem de Dados (Data Encryption Key - DEK)
- A **DEK** é uma chave simétrica de 256 bits gerada aleatoriamente por CSPRNG (`randombytes_buf`) no momento da criação do cofre.
- A DEK **nunca é gravada em texto plano**.
- A DEK é utilizada exclusivamente para cifrar e decifrar o payload de registros com `crypto_secretbox_easy`.

### 3.2. Mecanismo de Key Wrapping (Encapsulamento de Chaves)
Para abrir o cofre, o software precisa desbloquear a DEK a partir de **um dos slots ativos**:

#### Autenticação de Metadados Associados (AAD do Slot):
Para prevenir ataques de reposicionamento de slots ou transplante de slots entre cofres distintos (slot-swapping), o encapsulamento AEAD (XChaCha20-Poly1305) de cada slot vincula os seguintes dados associados autenticados (24 bytes):
- **UUID do Cofre:** 16 bytes.
- **Versão do Formato:** 4 bytes (uint32_le = 2).
- **Slot ID:** 2 bytes (uint16_le: 0, 1, etc.).
- **Finalidade Criptográfica (Slot Type):** 2 bytes (uint16_le: 0x0001 = Primary Password, 0x0002 = Emergency Recovery).

#### Desbloqueio via Slot 0 (Senha Mestra + Hardware Token):
1. O host calcula $K_{pwd} = \text{Argon2id}(\text{Senha Mestra}, Master\_Salt, Ops, Mem)$ utilizando o `master_salt` (32 bytes) e os parâmetros globais de KDF persistidos no cabeçalho do cofre.
2. O Pico W gera $K_{hw} = \text{HKDF-SHA256}(Master\_Salt, K_{kdf}, UUID_{vault} \parallel \text{"password-manager/v2/hardware-factor"}, 32)$.
3. A chave de desencapsulamento (KEK0) é calculada:
   $$K_{slot0} = \text{HKDF-SHA256}(K_{pwd} \oplus K_{hw}, Slot\_Salt, \text{"password-manager/v2/key-wrapping"}, 32)$$
4. O software decifra a DEK armazenada no Slot 0 usando $K_{slot0}$ e valida a integridade via AAD do Slot 0 (XChaCha20-Poly1305). Se o MAC conferir, a DEK é recuperada em memória.

#### Desbloqueio via Slot 1 (Emergency Recovery Key):
1. O usuário digita a Recovery Key de 24 palavras (256 bits de pura entropia BIP-39).
2. O host calcula a chave de desencapsulamento (KEK1):
   $$K_{slot1} = \text{HKDF-SHA256}(Entropy_{256}, Slot\_Salt, \text{"password-manager/v2/recovery"}, 32)$$
3. O software decifra a DEK armazenada no Slot 1 usando $K_{slot1}$ e valida a integridade via AAD do Slot 1 (XChaCha20-Poly1305). Se o MAC conferir, a DEK é recuperada em memória sem necessidade do Pico W.

---

## 4. Distinção e Coexistência de Versões (V1 vs. V2)

Para garantir compatibilidade sem ambiguidade:

1. **Reconhecimento de Formato:**
   - O arquivo primário do cofre V2 é denominado `vault.dat` (ou `senhas.dat` atualizado).
   - Ao abrir o arquivo, os primeiros 8 bytes são lidos:
     - Se coincidirem com os bytes ASCII `VAULTV02` (`0x5641554C54563032`): O arquivo é processado pelo parser **V2**.
     - Se o arquivo iniciar diretamente com dados binários sem o magic `VAULTV02`, e existirem `senha_mestra.txt` e `salt.bin` no diretório: O arquivo é identificado como cofre legado **V1**.
2. **Rejeição Segura de Versões Desconhecidas:**
   - Se o magic for `VAULTVxx` com versão superior a 2 (ex.: `format_version == 3`), o software emite:
     `"ERRO_VERSAO_INCOMPATIVEL: Este cofre foi gerado por uma versao mais recente do aplicativo. Atualize o gerenciador de senhas."`
   - O arquivo **não é modificado nem sobrescrito**.
3. **Prevenção de Ataques de Downgrade:**
   - Um cofre migrado para V2 recusa qualquer tentativa de autenticação utilizando rotinas V1.
   - O backup V1 arquivado durante a migração permanece isolado e read-only em pasta de quarentena de segurança.

---

## 6. Limitações de Proteção contra Rollback de Arquivo Completo

### 6.1. O que o Formato V2 Garante
1. **Integridade Interna e Não-Particionamento:** Um único contêiner com MAC Poly1305 sobre todo o payload e AAD sobre todos os metadados imutáveis.
2. **Prevenção de Slot-Swapping:** Impossível transplantar slots de um cofre para outro ou trocar posições de slots devido ao AAD que vincula UUID, versão, Slot ID e Slot Type.
3. **Prevenção de Downgrade:** Um cofre V2 rejeita categoricamente o processamento via rotinas legadas V1.

### 6.2. Limitação Arquitetural em Armazenamento Puramente Local
Em um sistema de arquivos puramente local (sem Trusted Platform Module - TPM, sem Secure Element ou sem autoridade de sincronização remota imutável):
- Se um adversário com permissão de escrita substituir o arquivo atual `vault.dat` (geração $N$) por um backup anterior legítimo e integral do mesmo cofre (geração $N-1$), o contêiner $N-1$ será criptograficamente válido, pois possui chaves, assinaturas e AAD legítimos correspondentes ao momento da geração $N-1$.
- O software em C consegue detectar retrocessos de timestamps locais se houver estado externo persistido, mas não pode impedir a descriptografia do backup antigo pelo usuário que possuir a senha antiga válida daquela geração.

### 6.3. Mitigações e Futuras Fases
- **Modo Hardware Token V2 (Pico W):** Na FASE 3.7+, o firmware MicroPython pode manter um contador monotônico persistente de épocas na memória flash do RP2040, recusando derivar fatores para contêineres com época/geração anterior à última confirmada.
- **Modo Standalone / Recovery Key:** Quando desbloqueado exclusivamente via Recovery Key (sem hardware), a proteção contra replay de arquivo completo depende das permissões do sistema operacional e da integridade física do host.


## 7. Propriedades Operacionais do Formato V2

1. **Atomicidade de Arquivo Único:** Ao atualizar credenciais ou rotacionar senhas, um único arquivo temporário `vault.tmp` é gravado, sincronizado com `fsync()` e renomeado atomicamente com `rename()`. A eliminação do particionamento em 3 arquivos reduz a complexidade do motor de concorrência.
2. **Autenticação Imutável (AAD) e Blindagem de KDF:** O MAC Poly1305 do payload cobre os registros cifrados e vincula como AAD os metadados imutáveis (36 bytes: magic, version, uuid, creation_epoch). Os parâmetros de KDF (`master_salt`, `kdf_algorithm`, `kdf_opslimit`, `kdf_memlimit`) são autenticados indiretamente durante o desbloqueio do Slot 0 (qualquer alteração altera KEK0 e invalida a abertura via MAC do slot). O Slot 1 (Recovery Key) permanece independente e utilizável mesmo sob corrupção dos metadados de KDF.
3. **Rotação Eficiente de Credenciais:** Alterar a senha mestra exige re-encriptar apenas os 48 bytes do Slot 0 no cabeçalho. O payload de registros (que pode ter milhares de credenciais) não precisa ser re-encriptado se a DEK for mantida, permitindo rotação instantânea e segura.
