# Relatório Técnico: FASE 3.9.0 — Auditoria Pré-Migração V1 → V2

**Data:** 13 de novembro de 2026  
**Status:** Concluído / Em Revisão Técnica  
**Autor:** Engenharia Criptográfica e Segurança de Sistemas  
**Objetivo:** Especificação técnica e auditoria prévia para a migração transacional de cofres do formato legado (V1) para o formato unificado (V2).

---

## 1. Auditoria Estrutural e Criptográfica do Formato V2

A inspeção do código-fonte de serialização e desserialização em [`core/crypto_v2/vault_v2.c`](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/core/crypto_v2/vault_v2.c) e [`core/crypto_v2/vault_v2.h`](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/core/crypto_v2/vault_v2.h) permitiu estabelecer a especificação binária canônica exata do formato V2.

### 1.1. Resolução da Inconsistência de Offsets do Relatório Anterior

No relatório da FASE 3.8, foi declarado preliminarmente que o `master_salt` estaria situado no intervalo de offsets `42 a 74`. Essa declaração continha uma inconsistência aritmética, pois desconsiderava os campos de timestamps de época (`creation_epoch` e `modification_epoch`, totalizando 16 bytes) e a ordem dos parâmetros de KDF.

Conforme validado no código em `vault_v2.c`:
- `HEADER_FIXED_BYTES` é definido exatamente como `90 bytes` (constante `8 + 4 + 16 + 8 + 8 + 2 + 4 + 8 + 32 = 90`).
- O `master_salt` reside rigorosamente entre os **offsets 58 e 89** (32 bytes).
- O cabeçalho dos slots tem início no **offset 90**.

### 1.2. Tabela Canônica do Layout Binário V2

Abaixo encontra-se o mapa de memória completo de um arquivo de cofre V2 (`vault.dat`):

| Offset Inicial | Offset Final | Tamanho | Tipo / Endianness | Campo | Finalidade e Validação |
| :---: | :---: | :---: | :--- | :--- | :--- |
| `0` | `7` | 8 B | ASCII literal | `magic` | Identificador canônico `"VAULTV02"`. Rejeição sumária se diferente. |
| `8` | `11` | 4 B | `uint32_le` | `version` | Versão do contêiner (`0x00000002`). Rejeita versões $\ne 2$. |
| `12` | `27` | 16 B | Binário bruto | `uuid` | Identificador exclusivo do cofre (UUIDv4 via CSPRNG). |
| `28` | `35` | 8 B | `uint64_le` | `creation_epoch` | Timestamp UNIX (segundos) da criação do contêiner. Imutável. |
| `36` | `43` | 8 B | `uint64_le` | `modification_epoch`| Timestamp UNIX (segundos) da última alteração de slots/dados. |
| `44` | `45` | 2 B | `uint16_le` | `kdf_algorithm` | Identificador do algoritmo de KDF (`0x0001` = Argon2id). |
| `46` | `49` | 4 B | `uint32_le` | `kdf_opslimit` | Iterações de CPU do Argon2id (default: `crypto_pwhash_OPSLIMIT_INTERACTIVE`). |
| `50` | `57` | 8 B | `uint64_le` | `kdf_memlimit` | Memória em bytes para Argon2id (default: `crypto_pwhash_MEMLIMIT_INTERACTIVE`). |
| `58` | `89` | 32 B | Binário bruto | `master_salt` | Salt de 256 bits para Argon2id da senha mestra e derivação HKDF de $K_{hw}$. |
| `90` | `91` | 2 B | `uint16_le` | `slots_count` | Quantidade de slots presentes no cofre ($0 \le N \le 8$). |
| `92` | $92 + (N \times 109) - 1$ | $N \times 109$ B | Struct array | `slots[N]` | Tabela sequencial de slots serializados (ver detalhamento de slot). |
| $O_{payload}$ | $O_{payload} + 23$ | 24 B | Binário bruto | `payload_nonce` | Nonce aleatório de 192 bits para cifragem AEAD XChaCha20 do payload. |
| $O_{payload} + 24$ | $O_{payload} + 31$ | 8 B | `uint64_le` | `payload_len` | Tamanho em bytes do ciphertext do payload + 16 bytes do MAC Poly1305. |
| $O_{payload} + 32$ | $O_{final}$ | `payload_len` | Binário cifrado | `payload_data` | Dados de registros cifrados com a DEK via XChaCha20-Poly1305. |

*Onde $O_{payload} = 92 + (slots\_count \times 109)$ e $O_{final} = O_{payload} + 32 + payload\_len - 1$.*

#### Detalhamento de Cada Entrada de Slot (`SLOT_SERIALIZED_BYTES = 109 bytes`):

| Offset Relativo | Tamanho | Tipo / Endianness | Campo | Descrição |
| :---: | :---: | :--- | :--- | :--- |
| `+0` .. `+1` | 2 B | `uint16_le` | `slot_id` | Índice do slot ($0, 1, \dots$). |
| `+2` .. `+3` | 2 B | `uint16_le` | `slot_type` | `0x0001` (Senha Mestra + HW) ou `0x0002` (Recovery Key). |
| `+4` | 1 B | `uint8_t` | `slot_status` | `0x00` (Vazio / Inativo) ou `0x01` (Ativo). |
| `+5` .. `+36` | 32 B | Binário bruto | `slot_salt` | Salt exclusivo de 256 bits utilizado no HKDF daquele slot. |
| `+37` .. `+60` | 24 B | Binário bruto | `nonce` | Nonce aleatório de 192 bits para o AEAD XChaCha20 do wrapping. |
| `+61` .. `+108` | 48 B | Binário cifrado | `wrapped_dek` | DEK cifrada (32 bytes) + Tag de autenticação Poly1305 (16 bytes). |

---

## 2. Auditoria e Taxonomia da Autenticação de Metadados

Uma premissa central da segurança criptográfica é que **falha indireta na derivação de chaves não equivale a autenticação explícita via AEAD/MAC**. Abaixo categorizamos precisamente as garantias de cada campo:

### 2.1. Campos Autenticados Explicitamente via AAD do Payload (36 bytes)
Calculado por `vault_v2_compute_payload_aad()`:
$$\text{AAD}_{payload} = \text{magic (8B)} \parallel \text{version (4B)} \parallel \text{uuid (16B)} \parallel \text{creation\_epoch (8B)}$$
- **Garantia:** Qualquer modificação nesses 36 bytes faz o `crypto_aead_xchacha20poly1305_ietf_decrypt()` do payload falhar de forma imediata e garantida, mesmo que a DEK seja válida.

### 2.2. Campos Autenticados Explicitamente via AAD de Cada Slot (24 bytes)
Calculado por `vault_v2_compute_slot_aad()`:
$$\text{AAD}_{slot} = \text{uuid (16B)} \parallel \text{version (4B)} \parallel \text{slot\_id (2B)} \parallel \text{slot\_type (2B)}$$
- **Garantia:** Impede ataques de transplante de slots entre cofres diferentes (vinculado ao `uuid`), ataques de troca de tipo de slot (vinculado ao `slot_type`) e ataque de reordenação de posições (vinculado ao `slot_id`).

### 2.3. Campos Vinculados Indiretamente à Derivação de Chaves (Apenas Slot 0)
- `master_salt` (32 bytes)
- `kdf_algorithm` (2 bytes)
- `kdf_opslimit` (4 bytes)
- `kdf_memlimit` (8 bytes)
- **Mecanismo:** Esses campos entram como parâmetros na função `Argon2id` e no `HKDF-SHA256` para produzir $K_{pwd}$ e $K_{hw}$, cuja combinação XOR produz a KEK0.
- **Diferença Crucial:** Não há MAC assinado sobre esses campos no cabeçalho. Uma alteração desses bytes não gera um erro de "cabeçalho corrompido", mas sim uma chave de desencapsulamento incorreta, resultando na falha do unwrap da DEK no Slot 0.

### 2.4. Campos Não Autenticados (Totalmente Desprotegidos)
- `modification_epoch` (8 bytes): Não faz parte de nenhum AAD nem de nenhuma derivação. Um invasor com acesso ao arquivo pode alterar a data de modificação sem que nenhuma validação criptográfica falhe.
- `slots_count` (2 bytes): Não possui assinatura própria. Se for alterado para um valor menor que a quantidade real, slots válidos podem ser ignorados pelo leitor; se for inflado, causa erro de leitura por truncamento.
- **No Slot 1 (Recovery Key):** Os campos `master_salt`, `kdf_algorithm`, `kdf_opslimit` e `kdf_memlimit` são **completamente ignorados**. A Recovery Key utiliza exclusivamente a entropia BIP-39 e o `slot_salt` específico do Slot 1.

### 2.5. Análise de Risco: Adulteração de Parâmetros KDF e Negação de Serviço (DoS)
Se um adversário com permissão de escrita local modificar `kdf_opslimit` ou `kdf_memlimit` no arquivo `vault.dat`:
1. **Ataque de Exaustão de CPU:** Se `kdf_opslimit` for alterado para $2^{32}-1$, o host consumirá 100% de CPU por dias tentando derivar a chave do Slot 0.
2. **Ataque de Exaustão de Memória (OOM):** Se `kdf_memlimit` for alterado para 64 GB, o sistema tentará alocar memória excessiva, levando ao encerramento abrupto do processo pelo kernel Linux (*OOM Killer*).
3. **Comportamento no Slot 1:** A recuperação pelo Slot 1 continuará funcionando, pois ignora o Argon2id. Contudo, se a interface gráfica ou o backend tentar validar os parâmetros do cabeçalho globalmente antes de abrir o Slot 1, a adulteração do KDF poderia bloquear inadvertidamente a recuperação de emergência.
4. **Recomendação:** A rotina `vault_v2_deserialize()` deve validar limites máximos de segurança para KDF (`kdf_opslimit <= crypto_pwhash_OPSLIMIT_SENSITIVE` e `kdf_memlimit <= 512 MB`), rejeitando contêineres malformados antes de invocar a libsodium.

---

## 3. Auditoria Detalhada do Formato Legado (V1)

O formato legado V1 foi examinado em [`core/arquivo.c`](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/core/arquivo.c), [`core/autenticacao.c`](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/core/autenticacao.c), [`core/registro.h`](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/core/registro.h) e [`core/hardware.c`](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/core/hardware.c).

### 3.1. Arquitetura em Três Arquivos Desconectados
O cofre V1 é particionado no diretório `~/.gerenciador_senhas/`:
1. `senha_mestra.txt`: Hash textual em formato modular criptográfico Argon2id gerado por `crypto_pwhash_str()`.
2. `salt.bin`: 16 bytes brutos de salt (`crypto_pwhash_SALTBYTES`).
3. `senhas.dat`: Banco de registros cifrado.

### 3.2. Estrutura Binária dos Registros
Cada registro é definido pela struct em `core/registro.h`:
```c
typedef struct {
    char servico[50];
    char user[50];
    char senha[512];
    int id;
    int ativo;
} Registro;
```
- **Tamanho Físico em Memória e Disco:** 620 bytes (50 + 50 + 512 = 612; `int id` aos 612; `int ativo` aos 616; alinhamento de 4 bytes resulta em 620 bytes exatos).
- **Serialização V1:**
  - Prefixo de 4 bytes: `uint32_t total_ativos` (gravado com `memcpy` no endianness nativo da máquina host).
  - Seguido por `total_ativos * 620` bytes das structs brutas `Registro`.
- **Limitações:**
  - `MAX_REGISTROS_BANCO`: 10.000 registros.
  - Tamanho máximo do payload plano: $4 + (10.000 \times 620) = 6.200.004$ bytes.
  - Comprimento máximo útil: `servico` = 49 caracteres (+ `\0`), `user` = 49 caracteres (+ `\0`), `senha` = 511 caracteres (+ `\0`).
  - Representação: Bytes ASCII/UTF-8 não normalizados. A desserialização força terminação nula no último byte (`reg.servico[49] = '\0'`).

### 3.3. Cifragem e Integridade no V1
- **Primitiva:** `crypto_secretbox_easy` (XSalsa20-Poly1305).
- **Estrutura de `senhas.dat`:**
  - 24 bytes: Nonce XSalsa20 aleatório.
  - Restante: Texto cifrado seguido por 16 bytes de Poly1305 MAC.
- **Falha de Integridade Global:** Não há vínculo criptográfico unificado entre `senhas.dat`, `salt.bin` e `senha_mestra.txt`. A substituição do `salt.bin` impede a decifração, mas não aciona um alerta explícito de adulteração estrutural antes do KDF.

### 3.4. Acoplamento com Hardware V1
- O protocolo V1 envia o salt de 16 bytes em hexadecimal (`32 caracteres + '\n'`) via serial CDC para o Raspberry Pi Pico W.
- O microcontrolador calcula:
  $$\text{Resposta} = \text{SHA256}(\text{DEVICE\_SECRET\_KEY} \parallel \text{salt})$$
- O backend C combina:
  $$K_{mestra} = K_{software} \oplus K_{hardware}$$
- **Limitação Crítica de Migração:** O hardware V1 executa um firmware determinístico de desafio estático. **Ele NÃO pode ser reutilizado como hardware V2 sem um processo de atualização de firmware e reprovisionamento de segredos**.

---

## 4. Projeto do Fluxo de Migração Transacional V1 $\rightarrow$ V2

A migração é uma transação de re-estruturação criptográfica de mão única (V1 $\rightarrow$ V2). O fluxo foi projetado com os 11 passos rigorosos abaixo:

```mermaid
flowchart TD
    A["1. Identificação de Formato V1"] --> B["2. Autenticação e Desbloqueio V1\n(Senha Mestra + Pico W V1)"]
    B --> C["3. Validação e Sanitização dos Registros\n(Limites, UTF-8, Null-terminators)"]
    C --> D["4. Geração de DEK V2 e Recovery Key BIP-39\n(256 bits de entropia)"]
    D --> E["5. Confirmação Segura da Recovery Key\n(Desafio em RAM sem persistir texto claro)"]
    E --> F["6. Configuração dos Slots 0 e 1\ne Cifragem do Payload em vault.dat.new (0600)"]
    F --> G["7. Validação Criptográfica Integral (Smoke Test)\n(Releitura do disco, unwrap Slot 0 e Slot 1)"]
    G --> H["8. Comparação Registro a Registro\n(Origem V1 == Destino V2)"]
    H --> I["9. Criação de Backup Criptografado V1\n(Pasta 0700 com fsync)"]
    I --> J["10. Gravação do Journal de Commit\n(PONTO DE NÃO-RETORNO)"]
    J --> K["11. Publicação Atômica via rename()\ne Sincronização do Diretório Pai"]
```

### 4.1. Detalhamento dos 11 Passos Transacionais

1. **Identificação do Formato Original:**
   Verifica a presença conjunta e a integridade preliminar de `~/.gerenciador_senhas/senha_mestra.txt`, `salt.bin` e `senhas.dat`. Confirma que `vault.dat` não existe ou não está ativo.
2. **Autenticação e Desbloqueio V1:**
   Executa o handshake V1 com o Raspberry Pi Pico W legado, valida a senha mestra contra o hash Argon2id de `senha_mestra.txt` e decifra `senhas.dat` para a memória RAM protegida (`sodium_mlock`).
3. **Validação Estrita dos Registros em Memória:**
   Verifica se `total_registros <= MAX_REGISTROS_BANCO`, garante integridade de cada campo, verifica duplicidade de IDs e garante a terminação nula correta.
4. **Geração de Nova DEK V2 e Recovery Key BIP-39:**
   Gera DEK independente de 256 bits (`key_wrapping_generate_dek`) e gera entropia de 256 bits convertida em 24 palavras BIP-39 (`recovery_key_entropy_to_mnemonic`).
5. **Confirmação Interativa da Recovery Key (Zero-Disk):**
   Apresenta a frase mnemônica ao usuário. O usuário deve confirmar palavras aleatórias ou re-digitar a frase. A confirmação é checada estritamente em memória RAM. **Nenhum arquivo ou log recebe o mnemônico em texto claro.**
6. **Configuração de Slots e Escrita de Arquivo Temporário:**
   Configura o Slot 1 com a Recovery Key confirmada. Configura o Slot 0 com a senha mestra e o fator de hardware V2 (ver Seção 4.2). Cifra o payload de registros com XChaCha20-Poly1305 vinculado ao AAD. Grava `vault.dat.new` com máscara restrita `0600` e executa `fsync()`.
7. **Validação Criptográfica Integral em Disco (Smoke Test):**
   O arquivo `vault.dat.new` recém-gravado é reaberto diretamente do disco, desserializado e testado: desencapsula a DEK pelo Slot 1 e pelo Slot 0, decifra o payload e confere o MAC Poly1305.
8. **Comparação de Registros de Origem e Destino:**
   Os registros decifrados do `vault.dat.new` são comparados um a um contra os registros V1 originais em memória (contagem de ativos, campos de texto e IDs).
9. **Criação do Backup Criptografado V1:**
   Cria o diretório `~/.gerenciador_senhas/backup_pre_v2_<timestamp>/` com permissões `0700`. Copia os 3 arquivos originais V1. Executa `fsync()` nos arquivos e no diretório de backup.
10. **Gravação do Journal de Commit (Ponto de Não-Retorno):**
    Grava o `migration.journal` com estado `TX_STATE_COMMITTED` e hashes SHA-256 de origem e destino, seguido de `fsync()`.
11. **Publicação Atômica e Limpeza:**
    Executa `rename("vault.dat.new", "vault.dat")` e `fsync()` no diretório `~/.gerenciador_senhas/`. Em seguida, remove os arquivos V1 originais da pasta principal (mantendo o backup isolado) e descarta o journal.

### 4.2. Tratamento do Hardware durante a Migração
- **Regra Fundamental:** Um Raspberry Pi Pico W executando firmware V1 **não responde** ao protocolo V2 (rejeita o comando ASCII com erro ou timeout).
- **Estratégia de Hardware na Migração:**
  - **Opção A (Recomendada):** A migração conclui a criação do cofre V2 configurando o **Slot 1 (Recovery Key)** e o **Slot 0 com KEK derivada da senha mestra + provisionamento imediato do firmware V2**.
  - **Opção B (Modo Transitório):** O cofre V2 é migrado inicialmente com Slot 1 (Recovery Key) ativo e Slot 0 provisionado apenas com Senha Mestra pura ($K_{hw} = \text{NULL}$), exibindo um alerta claro de que o hardware precisará ser reprovisionado em seguida através da rotina transacional de reprovisionamento (FASE 3.8).

---

## 5. Estratégia de Coexistência e Prevenção de Falhas

Para evitar ambiguidades e corrupção de estado durante o ciclo de vida do software:

1. **Identificação Determinística:**
   - O aplicativo inspeciona prioritariamente `vault.dat`: se existir e iniciar com `VAULTV02`, o modo V2 é ativado.
   - Os arquivos V1 legados presentes na pasta principal só são lidos se `vault.dat` estiver ausente.
2. **Prevenção de Downgrade Silencioso:**
   - Se `vault.dat` existir e estiver íntegro, o sistema recusa categoricamente qualquer operação de leitura ou escrita nos arquivos legados V1.
3. **Prevenção de Sobrescrita de Backups:**
   - O diretório de backup recebe timestamp UNIX em microssegundos: `backup_pre_v2_<epoch>`. Se já existir, um sufixo numérico randômico é anexado.
4. **Prevenção de Migração Duplicada:**
   - Se o cofre V2 já existir, a rotina de migração bloqueia a execução com o código de erro `ERR_MIGRATION_ALREADY_COMPLETED`.
5. **Prevenção de Perda por Queda de Energia:**
   - Se a máquina desligar antes do Passo 10, o mecanismo de recuperação inicial descarta `vault.dat.new` e mantém o cofre V1 100% ativo.
   - Se a máquina desligar após o Passo 10, a inicialização detecta o estado `COMMITTED` no journal e conclui a publicação do cofre V2 (*Roll-forward*).

---

## 6. Conclusões e Decisões Pendentes para a FASE 3.9.1

1. **Correção Canônica Documental:** A documentação de referência ([`docs/vault-v2-format.md`](file:///home/vini/Gerenciador%20de%20Senhas%20Completo/docs/vault-v2-format.md)) deve ser atualizada para incorporar a tabela de offsets exata e esclarecer a composição dos 36 bytes de AAD do payload e 24 bytes de AAD do slot.
2. **Formato dos Registros no Payload V2:** Recomenda-se adotar codificação little-endian padronizada para os inteiros `total_registros`, `id` e `ativo` dentro do payload decifrado V2, eliminando a dependência de layout de memória do compilador C.
3. **Sanitização de Limites de KDF:** Implementar em `vault_v2_deserialize()` uma verificação preventiva para que `kdf_opslimit` e `kdf_memlimit` nunca excedam parâmetros razoáveis de segurança, prevenindo negação de serviço.
4. **Fluxo de Hardware:** Submeter à aprovação do usuário a política de hardware na migração (provisionamento V2 no assistente vs. ativação inicial com Recovery Key e subsequente pareamento).
