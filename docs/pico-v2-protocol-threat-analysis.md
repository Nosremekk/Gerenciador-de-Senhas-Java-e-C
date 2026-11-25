# Análise Adversarial e Limitações de Segurança (`PICOV02E`)

**Versão:** 1.0 (FASE 3.10.4.1.0)

---

## 1. Avaliação dos 18 Cenários Adversariais

| # | Cenário | Classificação | Mecanismo e Justificativa |
| :- | :--- | :--- | :--- |
| 1 | **Captura passiva da USB** | **Mitigado** | `K_hw` é cifrado com `ChaCha20-Poly1305` na `NK_MSG2` do `Noise_NK` (`es, ee`). Sniffer passivo não reconstrói `es` nem `ee`. |
| 2 | **MITM ativo na USB** | **Mitigado** | Sem `S_dev` correspondente ao `P_dev` ancorado no cofre, MITM não calcula `es`, logo não decifra `NK_MSG1` nem gera `NK_MSG2` válido. |
| 3 | **Pico W falso** | **Mitigado** | Falha na verificação AEAD `ChaCha20-Poly1305` de `NK_MSG1`/`NK_MSG2`. |
| 4 | **Substituição de `P_dev` no arquivo** | **Parcialmente mitigado** | `P_dev` integra o AAD do Slot 0; substituição invalida a tag Poly1305 do Slot 0 pós-senha, mas antes do desbloqueio `P_dev` não é autenticado isoladamente. |
| 5 | **Replay completo** | **Mitigado** | `e_h` e `N_host` frescos a cada sessão invalidam mensagens gravadas. |
| 6 | **Replay parcial** | **Mitigado** | `SymmetricState` (`h`) vincula `prologue`, `P_dev`, `e_h`, `ct1`, `e_d` e `ct2`. |
| 7 | **Reordenação de mensagens** | **Mitigado** | Máquina de estados estrita (`IDLE` → `LIVENESS_E_ISSUED` → `IDLE`) + tags direcionais `"h2d"` / `"d2h"`. |
| 8 | **Mensagens truncadas** | **Mitigado** | Verificação de tamanho exato de campos, CRC16 e verificação de MAC antes de decifrar. |
| 9 | **Corrupção de ciphertext** | **Mitigado** | Encrypt-then-MAC (`HMAC-SHA256`) rejeita qualquer alteração antes da decifragem. |
| 10 | **Nonces repetidos** | **Mitigado** | Mesmo se o ROSC do RP2040 repetir `N_token`/`e_d_priv`, `N_host` e `e_h_priv` gerados pelo CSPRNG Linux garantem `th` e `dh2` únicos. |
| 11 | **Downgrade para protocolo antigo** | **Mitigado** | Cofre com `P_dev` ancorado exige `PICOV02E` e rejeita `PICOV02` / V1 com `DOWNGRADE_REJECTED`. |
| 12 | **Desconexão durante handshake** | **Mitigado** | Sessão no Pico W expira em `3.0s` / reinicia estado; arquivo do cofre não é modificado durante `AUTH_V2`. |
| 13 | **Host comprometido** | **Fora do modelo de ameaças** | Malware no host lê `k_pwd`, `K_hw` e `DEK` na RAM do processo C durante o desbloqueio. |
| 14 | **Extração de flash do RP2040** | **Não mitigado** | Limitação física do RP2040 (flash QSPI externa legível por BOOTSEL/SWD); requer Secure Element externo (Alt. D). |
| 15 | **Clonagem do dispositivo** | **Não mitigado** | Cópia física de `:config.py` clona `S_dev` e `k_kdf`. |
| 16 | **Rollback de cofre** | **Parcialmente mitigado** | Sem contador monotônico no hardware, restauração completa de `vault.dat` antigo ainda abre com credenciais da época. |
| 17 | **Backup antigo com credenciais revogadas** | **Não mitigado** | Backups históricos mantêm o Slot 0 antigo e a mesma DEK; dispositivo antigo ainda os decifra (comunicado na UI). |
| 18 | **Recuperação + Reprovisionamento** | **Mitigado** | Slot 1 permanece independente; reprovisionamento atualiza `Slot 0` e `P_dev` atomicamente mantendo a DEK. |

---

## 2. Propriedades Formais e Limites

- **Autenticação**: Unilateral explícita do dispositivo para o host (via Noise `NK`: `dh1` + `confirm_tag`).
- **Confidencialidade e *Forward Secrecy***: Garantidas para o canal serial pela chave efêmera `dh2 = X25519(e_h_priv, e_d_pub)`, **condicionadas à limpeza efetiva das chaves efêmeras da RAM e à qualidade do CSPRNG**.
- **Nota sobre comprometimento de identidade (`S_dev`)**: Como `S_dev` e `k_kdf` derivam de `PICO_V2_MASTER_KEY`, o vazamento da flash do Pico W compromete tanto a autenticação do canal quanto `K_hw`. O canal cifrado **protege o barramento USB**, mas **não transforma o Pico W em um secure element**.
