# Especificação do Formato de Payload de Registros V2 (`REGSV001`)

## 1. Visão Geral

No formato de cofre V1 legado, os registros de credenciais eram persistidos através da serialização direta da `struct Registro` em C via chamadas brutas a `fwrite(&reg, sizeof(Registro), 1, fp)`. Esse formato apresentava graves fragilidades arquiteturais:
- Dependência direta do layout de alinhamento e padding do compilador (`sizeof(Registro) = 620` bytes na arquitetura x86_64, com campos estáticos: `servico[50]`, `user[50]`, `senha[512]`, `id` de 4 bytes e `ativo` de 4 bytes).
- Risco de vazamento de dados não inicializados na memória persistidos no padding da struct.

A **FASE 3.9.1** estabelece o esquema canônico serializado `REGSV001` para o payload descriptografado do contêiner V2 (`VAULTV02`). Esse esquema é totalmente independente de arquitetura, alinhamento de compilador e sistema operacional, utilizando serialização estrita em little-endian com prefixos de comprimento.

---

## 2. Estrutura Binária Canônica

Todo o payload de registros é serializado de forma contígua em memória antes de ser criptografado via XChaCha20-Poly1305 pelo contêiner `VAULTV02`.

### 2.1 Cabeçalho do Payload (12 bytes)

| Offset (bytes) | Tamanho | Tipo | Campo | Descrição |
| :--- | :--- | :--- | :--- | :--- |
| `0x00 - 0x07` | 8 bytes | `uint8[8]` | `magic` | Magic identifier ASCII fixo: `"REGSV001"` (`0x52 0x45 0x47 0x53 0x56 0x30 0x30 0x31`). |
| `0x08 - 0x0B` | 4 bytes | `uint32_le` | `schema_version` | Versão do esquema de registros (atualmente `1`). |
| `0x0C - 0x0F` | 4 bytes | `uint32_le` | `total_registros` | Quantidade total de registros válidos presentes no payload. |

*(Nota: O cabeçalho possui 16 bytes no total: 8 bytes magic + 4 bytes version + 4 bytes count).*

### 2.2 Formato de Cada Registro (`Record Item`)

Cada registro subsequente possui tamanho variável e a seguinte ordenação estrita de campos:

| Campo | Tamanho | Tipo | Descrição |
| :--- | :--- | :--- | :--- |
| `id` | 4 bytes | `int32_le` | Identificador único sequencial do registro (preservado do V1). |
| `ativo` | 1 byte | `uint8` | Flag de status: `1` para ativo, `0` para inativo/removido. |
| `servico_len` | 2 bytes | `uint16_le` | Comprimento em bytes da string `servico` (sem incluir terminador nulo). Limite máximo: 255. |
| `servico` | `servico_len` bytes | `uint8[]` | Caracteres UTF-8 do nome do serviço. |
| `user_len` | 2 bytes | `uint16_le` | Comprimento em bytes da string `usuario` (sem incluir terminador nulo). Limite máximo: 255. |
| `usuario` | `user_len` bytes | `uint8[]` | Caracteres UTF-8 do nome do usuário. |
| `senha_len` | 2 bytes | `uint16_le` | Comprimento em bytes da string `senha` (sem incluir terminador nulo). Limite máximo: 512. |
| `senha` | `senha_len` bytes | `uint8[]` | Caracteres UTF-8 da senha secreta. |

---

## 3. Regras de Validação e Limites de Segurança

A implementação em `core/crypto_v2/record_payload_v2.c` impõe verificações defensivas rigorosas tanto na serialização quanto na desserialização:

1. **Validação do Magic e Versão:**
   - O campo `magic` deve ser estritamente igual a `"REGSV001"`. Se divergir, a desserialização rejeita imediatamente com `RECORD_ERR_CORRUPTED`.
   - O campo `schema_version` deve ser exatamente `1`. Versões superiores ou desconhecidas são rejeitadas para evitar interpretação equivocada de dados.
2. **Limites Máximos Globais:**
   - `total_registros`: limitado a no máximo 100.000 registros (`MAX_RECORDS_ALLOWED`).
   - `payload_len`: tamanho máximo de payload serializado é limitado a 64 MiB para mitigar ataques de esgotamento de memória por cofres forjados.
3. **Limites dos Campos de Texto:**
   - `servico_len`: máximo de 255 bytes (`MAX_FIELD_SERVICE_LEN`).
   - `user_len`: máximo de 255 bytes (`MAX_FIELD_USER_LEN`).
   - `senha_len`: máximo de 512 bytes (`MAX_FIELD_PASSWORD_LEN`).
4. **Prevenção de Truncamento:**
   - Durante a migração de registros legados V1 para `RegistroV2`, o parser valida que nenhum campo tenha sido truncado. A desserialização aloca terminadores nulos locais em memória (`\0`), garantindo que o backend em C e a GUI Java interoperem com strings C padrão de forma segura.
5. **Sanitização de Memória:**
   - Ao liberar estruturas `RegistroV2` com `record_payload_v2_free_records()`, as senhas e buffers sensíveis são sobrescritos com `sodium_memzero()` antes do `free()`.
6. **Comparador Canônico (`record_payload_v2_compare`):**
   - Função utilitária que compara duas listas de registros de ponta a ponta (verificando `id`, `ativo`, `servico`, `usuario` e `senha` em tempo constante para campos sensíveis). Utilizada no smoke test em memória e na validação pós-migração.
