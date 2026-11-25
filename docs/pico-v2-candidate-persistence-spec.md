# Especificação de Persistência Separada RNG + Config/Allowlist — Pico V2 (Fase 3.10.4.1.2-B)

## 1. Separação de Domínios em Flash (2 MiB / RP2040)

Para garantir que atualizações administrativas na allowlist nunca interfiram no contador/ratchet do DRBG — e que o ratchet do DRBG nunca possa reverter uma revogação de host — a persistência utiliza dois pares A/B independentes nos últimos 4 setores de 4 KiB da flash:

| Domínio | Setor A | Setor B | Magic | Páginas / Slot | Conteúdo |
|---|---|---|---|---|---|
| Config / Allowlist | `0x1FC000` | `0x1FD000` | `"PKC3"` (`0x504B4333`) | 3 páginas (768 B) | `generation`, `next_host_id`, `host_count`, `dev_priv`, `khw_root`, `hosts[8]`, CRC32 + `"COMT"` |
| RNG / DRBG | `0x1FE000` | `0x1FF000` | `"PKR2"` (`0x504B5232`) | 2 páginas (512 B) | `generation`, `state[32]`, CRC32 + `"COMT"` |

## 2. Invariantes Gate F / F-01

1. **Gravação no slot inativo**: sempre escreve os dados + CRC32 nas páginas iniciais e, por último, o marcador `"COMT"` na última página do slot.
2. **Verificação pós-escrita**: lê de volta e compara byte-a-byte antes de prosseguir (`PERSIST_ERR_VERIFY` em caso de divergência).
3. **Apagamento obrigatório do slot anterior**: apaga o setor anterior e executa `verify_pages_erased()` antes de liberar a seed do DRBG (`pico_rng_ratchet_and_commit`) ou confirmar mutação de Config (`pico_cfg_commit`).
4. **Recuperação segura de interrupções**:
   - Interrupção antes de `"COMT"`: slot novo inválido/incompleto; `load` mantém o slot anterior intacto.
   - Interrupção após `"COMT"` e antes do apagamento do slot anterior (`diff == 1`): `load` seleciona a geração mais nova (cuja seed ainda não havia sido liberada ao DRBG).
   - Ambos os slots válidos com `diff != 1`: `PERSIST_ERR_AMBIGUOUS` (fail-closed -> `FW_ST_CRITICAL_FAIL`).
   - Falha no apagamento do slot anterior durante `ratchet`: seed **não** é liberada (`drbg_seed_out` zerado).
