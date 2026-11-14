# Matriz de Compatibilidade e Coexistência V1 / V2 (`v1-v2-compatibility-matrix.md`)

**Versão do Documento:** 1.0  
**Data:** 13 de novembro de 2026  
**Status:** Especificação Técnica Consolidada  
**Projeto:** Gerenciador de Senhas Open Source (Core C + Hardware Pico W)

---

## 1. Comparação Direta das Arquiteturas Criptográficas e Estruturais

A tabela a seguir estabelece as diferenças arquiteturais fundamentais entre o formato legado (V1) e o novo formato (V2):

| Característica / Dimensão | Formato Legado (V1) | Formato Unificado (V2) | Impacto na Migração |
| :--- | :--- | :--- | :--- |
| **Topologia de Arquivos** | Particionado em 3 arquivos (`senha_mestra.txt`, `salt.bin`, `senhas.dat`). | Contêiner único unificado (`vault.dat`). | Migração unifica os 3 arquivos em um arquivo atômico com AAD. |
| **Chave de Cifragem de Dados** | Monolítica: chave do usuário ($K_{pwd} \oplus K_{hw}$) decifra dados diretamente. | Indireta: Data Encryption Key (DEK) independente de 256 bits gerada via CSPRNG. | Gera nova DEK de alta entropia durante a migração. |
| **Mecanismo de Desbloqueio** | Fator único acoplado (Senha Mestra + HW V1 obrigatórios). | Múltiplos Slots independentes de Key Wrapping (Slot 0 e Slot 1). | Permite desbloqueio por senha/HW ou Recovery Key. |
| **Chave de Recuperação** | Inexistente. Perda do hardware ou esquecimento de senha = perda total. | Slot 1 dedicado com Recovery Key BIP-39 de 24 palavras (256 bits). | Exige que o usuário anote e confirme as 24 palavras. |
| **Cifragem Simétrica** | XSalsa20-Poly1305 (`crypto_secretbox_easy`). | XChaCha20-Poly1305 IETF (`crypto_aead_xchacha20poly1305_ietf`). | Payload e slots re-encriptados com XChaCha20 e AAD. |
| **Derivação de Chaves (KDF)** | Argon2id direto sobre a senha e o salt. | Argon2id (Master Salt) + HKDF-SHA256 (RFC 5869) por slot. | Re-deriva KEKs através de árvore de chaves independente. |
| **Fator de Hardware** | Determinístico: $\text{SHA256}(\text{KEY} \parallel \text{salt})$. Vulnerável a replay. | Dinâmico: Handshake serial com desafio aleatório e derivação HKDF. | Hardware V1 não pode operar como V2 sem reprovisionamento. |
| **Autenticação de Metadados** | Nenhuma sobre o conjunto (apenas MAC interno dos registros). | AAD explícito (36B payload, 24B slot) e vínculo implícito no KDF. | Metadados imutáveis blindados contra transplante ou adulteração. |
| **Serialização de Registros** | Binário nativo do compilador host (`memcpy` de `struct Registro`). | Payload opaco com inteiros little-endian padronizados. | Normaliza inteiros para portabilidade entre plataformas. |
| **Controle de Concorrência** | Lock consultivo em `.vault.lock` + WAL de 3 arquivos. | Lock consultivo em `<caminho>.lock` + gravação atômica `rename()`. | Simplifica o motor transacional eliminando sincronização tripla. |

---

## 2. Regras Estritas de Coexistência e Prevenção de Inconsistências

Para evitar ambiguidade na detecção do formato ou corrupção de credenciais:

### 2.1. Algoritmo de Identificação e Prioridade de Carga

```mermaid
flowchart TD
    Start["Início: Verificar Diretório ~/.gerenciador_senhas/"] --> CheckV2{"vault.dat existe?"}
    
    CheckV2 -- "Sim" --> ReadMagic["Ler primeiros 8 bytes de vault.dat"]
    ReadMagic --> MagicMatch{"Magic == 'VAULTV02'?"}
    
    MagicMatch -- "Sim" --> CheckVersion{"Version == 2?"}
    CheckVersion -- "Sim" --> ModeV2["ATIVAR MODO V2\n(Ignorar arquivos V1 legados residuais)"]
    CheckVersion -- "Não (Versão > 2)" --> ErrFuture["ERRO: Cofre gerado por versão mais recente.\nBloquear abertura para prevenir corrupção."]
    
    MagicMatch -- "Não" --> ErrCorrupt["ERRO: vault.dat corrompido ou formato desconhecido."]
    
    CheckV2 -- "Não" --> CheckV1{"Existem senha_mestra.txt,\nsalt.bin e senhas.dat?"}
    CheckV1 -- "Sim" --> ModeV1["ATIVAR MODO V1 (LEGADO)\nExibir aviso de migração recomendada."]
    CheckV1 -- "Não" --> Uninitialized["ESTADO NÃO INICIALIZADO\nOferecer criação de novo cofre V2."]
```

### 2.2. Prevenção de Downgrade Silencioso
- Uma vez que o cofre V2 é consolidado com sucesso (`vault.dat`), qualquer tentativa de forçar a autenticação pelo pipeline V1 é expressamente rejeitada.
- O software não permite retrocesso de formato se `vault.dat` estiver presente e válido.

### 2.3. Prevenção de Migração Concorrente ou Duplicada
- Antes de iniciar a migração, o processo adquire um lock exclusivo (`flock(LOCK_EX | LOCK_NB)`). Se houver outra instância executando, retorna `ERR_CONCURRENCY`.
- Se a migração for chamada em um cofre que já possui `vault.dat` ativo, o fluxo é bloqueado com `ERR_MIGRATION_ALREADY_COMPLETED`.

### 2.4. Política de Retenção e Não-Sobrescrita de Backups
- O backup dos arquivos V1 é preservado em diretório imutável:
  `~/.gerenciador_senhas/backup_pre_v2_<timestamp_microssegundos>/`
- O diretório recebe permissões restritas `0700` (`rwx------`).
- Nenhuma rotina de migração sobrescreve um diretório de backup preexistente.
- Os arquivos do backup não são modificados e permanecem como garantia definitiva de recuperação offline para o usuário.

---

## 3. Matriz de Compatibilidade Funcional entre Módulos

| Operação do Usuário | No Cofre V1 Legado | No Cofre V2 Migrado |
| :--- | :--- | :--- |
| **Desbloqueio com Senha Mestra + Pico W** | Funciona (Protocolo V1 determinístico). | Funciona (Protocolo V2 dinâmico no Slot 0). |
| **Desbloqueio com Recovery Key de 24 palavras** | **Incompatível** (Não suportado em V1). | **Totalmente Suportado** (Slot 1 via HKDF). |
| **Reprovisionamento de Novo Hardware Pico W** | Impossível sem reset total e perda do cofre. | Suportado transacionalmente sem alterar o payload. |
| **Alteração de Senha Mestra** | Exige re-encriptação de todo o banco `senhas.dat`. | Altera apenas os 48 bytes do Slot 0 (instantâneo). |
| **Exportação CSV / Leitura de Registros** | Mantida integralmente. | Mantida integralmente. |
| **Auditoria Criptográfica de Metadados** | Parcial (apenas MAC do payload). | Total (AAD imutável + integridade de slots). |
