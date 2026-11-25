# Plano de Implementação de Segurança — FASE 3.10.4.1

**Data:** 16 de novembro de 2026  
**Arquitetura Alvo:** Canal Efêmero Autenticado (Alternativa B — X25519 + Cifragem de `K_hw` em trânsito), preservando DEK, Slot 1 BIP-39 e compatibilidade V1.

---

## 1. Impacto sobre Componentes Existentes

| Componente | Impacto | Detalhe |
| :--- | :--- | :--- |
| **Cofres V1** | Nenhum | Fluxo V1 preservado integralmente. |
| **Cofres V2 existentes** | Baixo / Compatível | `DEK`, `Slot 1` e `Slot 0` continuam válidos; opcionalmente armazena-se `device_pubkey` (32B) para autenticação explícita do token. |
| **Slot 1 / Recovery Key** | Nenhum | Recuperação sem hardware continua idêntica (`recovery.c`). |
| **Reprovisionamento e Migração** | Baixo | Passam a utilizar o handshake efêmero atualizado automaticamente ao conversar com firmware V2.1+. |
| **Backups históricos** | Nenhum destrutivo | Backups antigos permanecem recuperáveis via Slot 1 ou com o hardware anterior. |
| **IPC C ↔ Java (`ipc_v2.c`, `VaultV2Client`)** | Mínimo | Sem mudança de comandos externos (`AUTH_V2`); adição apenas de código de erro específico se firmware exigir atualização (`HW_PROTOCOL_UPGRADE_REQUIRED` ou `HW_VERSION_MISMATCH`). |
| **JavaFX (`MainApp`, assistentes)** | Baixo | Exibição de aviso caso firmware conectado seja V2 legado (com `KEY` em claro) e bloqueio de downgrade silencioso. |

---

## 2. Estratégia Segura de Atualização (Sem Downgrade Silencioso)

1. **Detecção do protocolo**: `PROBE_HW` / `HELLO` passa a negociar versão de protocolo (`PICOV02` vs `PICOV02E` / flag de capacidade efêmera).
2. **Identificação da necessidade de atualização**: Se o firmware responder apenas `PICOV02` sem suporte efêmero, o backend sinaliza necessidade de atualização de firmware ao usuário (sem tentar downgrade silencioso após uma sessão efêmera já ter sido usada).
3. **Autenticação do usuário**: Usuário autentica normalmente (ou via Recovery Key Slot 1).
4. **Preservação da recuperação**: Slot 1 BIP-39 permanece intacto antes, durante e após a atualização.
5. **Provisionamento do novo mecanismo**: Gravação do firmware atualizado no Pico W (com suporte X25519 e chave pública registrada, se aplicável).
6. **Atualização do Slot 0 (se necessário vincular chave pública)**: Executada de forma atômica via arquivo temporário + `fsync` + journal transacional já existente.
7. **Verificação de desbloqueio**: Teste de leitura `AUTH_V2` antes de marcar o cofre como exigindo estritamente protocolo efêmero.
8. **Confirmação e backups**: Backups anteriores são preservados sem sobrescrita.
9. **Prevenção de downgrade silencioso**: Assim que o cofre registrar versão mínima de protocolo de hardware `V2_EPHEMERAL`, qualquer resposta `PICOV02` sem suporte efêmero é rejeitada com erro explícito.
10. **Falhas de energia / desconexão USB**: Como a DEK e o Slot 1 não são alterados durante a negociação efêmera, desconexões durante `AUTH_V2` apenas abortam a sessão sem risco ao arquivo do cofre; atualizações de metadados no Slot 0 usam o journal transacional atômico existente.

---

## 3. Plano de Testes Adversariais (Seção 13)

### 3.1. Testes Executáveis no Simulador PTY (Sem Hardware Físico)
1. **Captura serial (`sniff_ephemeral_test`)**: Gravar todo o tráfego PTY de uma sessão `AUTH_V2`; verificar que `k_hw_hex` **não aparece em claro** e que duas sessões consecutivas produzem frames `KEY` completamente distintos; tentar abrir o cofre usando o payload capturado deve falhar.
2. **Replay e reordenação**: Reenviar `HELLO` / `DERIVE` / `KEY` de sessão anterior ou inverter ordem dos frames → rejeição imediata (`ERR_BAD_STATE` / `ERR_AUTH_FAILED`).
3. **Duplicação e corrupção**: Duplicar bytes, corromper 1 bit no `KEY` cifrado ou alterar CRC16 → falha de autenticação AEAD/HMAC.
4. **Respostas forjadas e dispositivo falso**: Simulador com chave privada/mestra errada ou sem chave pública correspondente → falha no `unwrap` ou na verificação de autenticidade.
5. **Firmware incompatível e downgrade**: Simulador V1 (`v1_emulation`) ou V2 antigo sem capacidade efêmera contra cofre atualizado → rejeição explícita (`DOWNGRADE_REJECTED` / `HW_VERSION_MISMATCH`).
6. **Desconexão e timeouts**: Fechamento abrupto do PTY durante `HELLO`, `DERIVE` e `REPROVISION_COMMIT`; atraso > `timeout_ms` → retorno limpo sem travamento nem corrupção.
7. **Rollback e backups históricos**: Substituir cofre por cópia anterior e verificar comportamento documentado; validar recuperação Slot 1 sem hardware.

### 3.2. Testes Exclusivos com Hardware Físico (Quando Autorizado)
1. Latência real do X25519 em MicroPython no RP2040 (garantir `< 1500ms` por sessão para respeitar timeout USB).
2. Estabilidade sob desconexão física do cabo USB durante `AUTH_V2` e `REPROVISION_PREPARE`.
3. Verificação da impossibilidade de extração trivial via interface de serviço quando em modo operacional (e validação dos limites documentados de BOOTSEL/SWD).

### 3.3. Critérios Objetivos de Aprovação
- Zero ocorrências de `K_hw` em texto claro em capturas seriais PTY.
- 100% dos testes de replay, downgrade, corrupção e dispositivo falso rejeitados.
- 100% de preservação do acesso via Recovery Key Slot 1 e compatibilidade V1.
- Todos os testes C sanitizados (`ASan` + `UBSan`) e suíte Maven (`mvn test package`) passando sem falhas.

---

## 4. Etapas de Implementação (FASE 3.10.4.1) e Riscos

1. **Etapa 1**: Implementar primitiva X25519 + cifragem autenticada do payload `KEY` em `firmware/pico-w/v2/` e atualizar `tests/pico_w_v2_simulator.py`.
2. **Etapa 2**: Atualizar `core/hardware_v2/` para gerar par de chaves efêmero (`crypto_box_keypair` / `crypto_scalarmult` da libsodium), autenticar dispositivo e decifrar `K_hw` localmente em memória segura (`sodium_memzero`).
3. **Etapa 3**: Adicionar verificação anti-downgrade e suíte completa de testes adversariais em `tests/`.
4. **Etapa 4**: Atualizar mensagens de diagnóstico no cliente JavaFX caso o firmware conectado exija atualização.

**Principais Riscos**:
- Desempenho de X25519 em MicroPython puro no RP2040 (mitigação: benchmark prévio no hardware e ajuste de timeout apenas se necessário).
- Risco residual de extração física da flash do RP2040 permanece até eventual adoção da Alternativa D (secure element).
