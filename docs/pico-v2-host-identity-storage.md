# Armazenamento da Identidade do Host e Pinning — Pico V2 (Fase 3.10.4.1.2-C)

## 1. Formato Versionado

- **Identidade do Host (`<nome>.id`)**: 70 bytes binários:
  - `magic[6]`: `"PKHI01"`
  - `priv[32]`: chave privada X25519 clamped gerada via `randombytes_buf()` (libsodium)
  - `pub[32]`: chave pública X25519 derivada via `crypto_scalarmult_curve25519_base()`
- **Pinning do Dispositivo (`<alias>.pin`)**: 38 bytes binários:
  - `magic[6]`: `"PKPD01"`
  - `dev_pub[32]`: chave pública estática `P_dev` confiável do Pico.

## 2. Garantias de Sistema de Arquivos (Linux)

- Diretório aberto com `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` (`0700`).
- Escrita atômica via arquivo temporário criado com `openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)`, `fchmod(0600)`, `fsync()`, `renameat()` e `fsync(dfd)`.
- Leitura valida `O_NOFOLLOW` (rejeita symlinks com `PICO_C_ERR_SYMLINK`), `S_ISREG`, tamanho exato, ausência de bits de grupo/outros (`(st_mode & 0077) == 0`), magic e consistência criptográfica `priv -> pub`.
- Chaves privadas nunca são aceitas via `argv`, registradas em logs ou persistidas em arquivos temporários sem `0600`.

## 3. Limitações Explícitas

- Permissões `0600`/`0700` protegem contra outros usuários do sistema, mas **não** protegem contra malware executando sob o mesmo UID do usuário.
- Não há integração com TPM ou keyring nesta fase; os testes utilizam diretórios temporários isolados.
