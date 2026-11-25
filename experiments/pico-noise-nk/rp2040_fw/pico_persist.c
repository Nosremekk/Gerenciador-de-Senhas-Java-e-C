#include "pico_persist.h"
#include "pico_drbg.h"
#include <string.h>

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
    }
}

static uint32_t get_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t get_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (i * 8);
    }
    return v;
}

uint32_t pico_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static uint32_t slot_offset(int slot) {
    return (slot == 0) ? PICO_PERSIST_SLOT_A_OFF : PICO_PERSIST_SLOT_B_OFF;
}

static bool is_all_ff(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0xFFu) return false;
    }
    return true;
}

static int parse_slot(const pico_flash_ops_t *ops, int slot, pico_persist_record_t *out, bool *is_erased) {
    uint8_t p0[PICO_PERSIST_PAGE_SZ];
    uint8_t p1[PICO_PERSIST_PAGE_SZ];
    uint32_t base = slot_offset(slot);

    if (ops->read(ops->ctx, base, p0, sizeof(p0)) != 0 ||
        ops->read(ops->ctx, base + PICO_PERSIST_PAGE_SZ, p1, sizeof(p1)) != 0) {
        pico_secure_wipe(p0, sizeof(p0));
        pico_secure_wipe(p1, sizeof(p1));
        return -1; /* IO error */
    }

    if (is_all_ff(p0, sizeof(p0)) && is_all_ff(p1, sizeof(p1))) {
        *is_erased = true;
        return 0; /* empty */
    }
    *is_erased = false;

    uint32_t magic = get_le32(p0 + 0);
    uint32_t ver = get_le32(p0 + 4);
    uint64_t gen = get_le64(p0 + 8);
    uint32_t crc_body = get_le32(p0 + 112);
    uint32_t calc_body = pico_crc32(p0, 112u);

    uint32_t comt_magic = get_le32(p1 + 0);
    uint64_t comt_gen = get_le64(p1 + 4);
    uint32_t comt_crc = get_le32(p1 + 12);
    uint32_t calc_comt = pico_crc32(p1, 12u);

    bool ok = (magic == PICO_PERSIST_MAGIC_DRBG) &&
              (ver == PICO_PERSIST_VERSION) &&
              (gen >= 1ULL && gen <= PICO_PERSIST_GEN_MAX) &&
              (crc_body == calc_body) &&
              (comt_magic == PICO_PERSIST_COMT_MAGIC) &&
              (comt_gen == gen) &&
              (comt_crc == calc_comt);

    if (ok && out) {
        out->generation = gen;
        memcpy(out->state, p0 + 16, 32u);
        memcpy(out->dev_priv, p0 + 48, 32u);
        memcpy(out->host_pub, p0 + 80, 32u);
    }

    pico_secure_wipe(p0, sizeof(p0));
    pico_secure_wipe(p1, sizeof(p1));
    return ok ? 1 : -2; /* 1=valid, -2=corrupt/partial */
}

static bool verify_slot_erased(const pico_flash_ops_t *ops, int slot) {
    uint8_t buf[PICO_PERSIST_PAGE_SZ];
    uint32_t base = slot_offset(slot);
    if (ops->read(ops->ctx, base, buf, sizeof(buf)) != 0 || !is_all_ff(buf, sizeof(buf))) {
        pico_secure_wipe(buf, sizeof(buf));
        return false;
    }
    if (ops->read(ops->ctx, base + PICO_PERSIST_PAGE_SZ, buf, sizeof(buf)) != 0 || !is_all_ff(buf, sizeof(buf))) {
        pico_secure_wipe(buf, sizeof(buf));
        return false;
    }
    pico_secure_wipe(buf, sizeof(buf));
    return true;
}

static pico_persist_err_t write_slot(const pico_flash_ops_t *ops, int slot, const pico_persist_record_t *rec) {
    uint32_t base = slot_offset(slot);
    uint8_t p0[PICO_PERSIST_PAGE_SZ];
    uint8_t p1[PICO_PERSIST_PAGE_SZ];
    uint8_t verify[PICO_PERSIST_PAGE_SZ];

    memset(p0, 0xFF, sizeof(p0));
    put_le32(p0 + 0, PICO_PERSIST_MAGIC_DRBG);
    put_le32(p0 + 4, PICO_PERSIST_VERSION);
    put_le64(p0 + 8, rec->generation);
    memcpy(p0 + 16, rec->state, 32u);
    memcpy(p0 + 48, rec->dev_priv, 32u);
    memcpy(p0 + 80, rec->host_pub, 32u);
    put_le32(p0 + 112, pico_crc32(p0, 112u));

    memset(p1, 0xFF, sizeof(p1));
    put_le32(p1 + 0, PICO_PERSIST_COMT_MAGIC);
    put_le64(p1 + 4, rec->generation);
    put_le32(p1 + 12, pico_crc32(p1, 12u));

    if (ops->erase_sector(ops->ctx, base) != 0) {
        pico_secure_wipe(p0, sizeof(p0));
        pico_secure_wipe(p1, sizeof(p1));
        return PERSIST_ERR_FLASH_IO;
    }

    if (ops->program_page(ops->ctx, base, p0, sizeof(p0)) != 0 ||
        ops->read(ops->ctx, base, verify, sizeof(verify)) != 0 ||
        memcmp(p0, verify, sizeof(p0)) != 0) {
        pico_secure_wipe(p0, sizeof(p0));
        pico_secure_wipe(p1, sizeof(p1));
        pico_secure_wipe(verify, sizeof(verify));
        return PERSIST_ERR_VERIFY;
    }

    if (ops->program_page(ops->ctx, base + PICO_PERSIST_PAGE_SZ, p1, sizeof(p1)) != 0 ||
        ops->read(ops->ctx, base + PICO_PERSIST_PAGE_SZ, verify, sizeof(verify)) != 0 ||
        memcmp(p1, verify, sizeof(p1)) != 0) {
        pico_secure_wipe(p0, sizeof(p0));
        pico_secure_wipe(p1, sizeof(p1));
        pico_secure_wipe(verify, sizeof(verify));
        return PERSIST_ERR_VERIFY;
    }

    pico_secure_wipe(p0, sizeof(p0));
    pico_secure_wipe(p1, sizeof(p1));
    pico_secure_wipe(verify, sizeof(verify));
    return PERSIST_OK;
}

pico_persist_err_t pico_persist_load(const pico_flash_ops_t *ops,
                                     pico_persist_record_t *out,
                                     int *active_slot_out) {
    if (!ops || !ops->read || !out) return PERSIST_ERR_BAD_PARAM;

    pico_persist_record_t ra, rb;
    bool era_a = false, era_b = false;
    int sa = parse_slot(ops, 0, &ra, &era_a);
    int sb = parse_slot(ops, 1, &rb, &era_b);

    if (sa == -1 || sb == -1) {
        pico_secure_wipe(&ra, sizeof(ra));
        pico_secure_wipe(&rb, sizeof(rb));
        return PERSIST_ERR_FLASH_IO;
    }

    if (sa == 0 && sb == 0) {
        return PERSIST_ERR_UNPROVISIONED;
    }

    if (sa == 1 && sb == 1) {
        if (ra.generation == rb.generation) {
            pico_secure_wipe(&ra, sizeof(ra));
            pico_secure_wipe(&rb, sizeof(rb));
            return PERSIST_ERR_AMBIGUOUS;
        }
        uint64_t diff = (ra.generation > rb.generation)
                        ? (ra.generation - rb.generation)
                        : (rb.generation - ra.generation);
        if (diff != 1ULL) {
            pico_secure_wipe(&ra, sizeof(ra));
            pico_secure_wipe(&rb, sizeof(rb));
            return PERSIST_ERR_AMBIGUOUS;
        }
        if (ra.generation > rb.generation) {
            *out = ra;
            if (active_slot_out) *active_slot_out = 0;
        } else {
            *out = rb;
            if (active_slot_out) *active_slot_out = 1;
        }
        pico_secure_wipe(&ra, sizeof(ra));
        pico_secure_wipe(&rb, sizeof(rb));
        return PERSIST_OK;
    }

    if (sa == 1) {
        *out = ra;
        if (active_slot_out) *active_slot_out = 0;
        pico_secure_wipe(&ra, sizeof(ra));
        pico_secure_wipe(&rb, sizeof(rb));
        return PERSIST_OK;
    }
    if (sb == 1) {
        *out = rb;
        if (active_slot_out) *active_slot_out = 1;
        pico_secure_wipe(&ra, sizeof(ra));
        pico_secure_wipe(&rb, sizeof(rb));
        return PERSIST_OK;
    }

    pico_secure_wipe(&ra, sizeof(ra));
    pico_secure_wipe(&rb, sizeof(rb));
    return PERSIST_ERR_CORRUPT;
}

pico_persist_err_t pico_persist_provision(const pico_flash_ops_t *ops,
                                          const uint8_t init_state[32],
                                          const uint8_t dev_priv[32],
                                          const uint8_t host_pub[32]) {
    if (!ops || !ops->erase_sector || !ops->program_page || !init_state || !dev_priv || !host_pub) {
        return PERSIST_ERR_BAD_PARAM;
    }
    pico_persist_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.generation = 1ULL;
    memcpy(rec.state, init_state, 32u);
    memcpy(rec.dev_priv, dev_priv, 32u);
    memcpy(rec.host_pub, host_pub, 32u);

    pico_persist_err_t err = write_slot(ops, 0, &rec);
    pico_secure_wipe(&rec, sizeof(rec));
    if (err != PERSIST_OK) return err;

    /* Limpa slot B para evitar ambiguidade de provisionamentos antigos */
    if (ops->erase_sector(ops->ctx, slot_offset(1)) != 0) {
        return PERSIST_ERR_FLASH_IO;
    }
    return PERSIST_OK;
}

pico_persist_err_t pico_persist_ratchet_and_commit(const pico_flash_ops_t *ops,
                                                   pico_persist_record_t *cur,
                                                   uint8_t drbg_seed_out[32]) {
    if (!ops || !cur || !drbg_seed_out) return PERSIST_ERR_BAD_PARAM;
    if (cur->generation >= PICO_PERSIST_GEN_MAX) return PERSIST_ERR_COUNTER_OVERFLOW;

    int active_slot = 0;
    pico_persist_record_t loaded;
    pico_persist_err_t lerr = pico_persist_load(ops, &loaded, &active_slot);
    if (lerr != PERSIST_OK) {
        pico_secure_wipe(&loaded, sizeof(loaded));
        return lerr;
    }
    pico_secure_wipe(&loaded, sizeof(loaded));

    uint64_t next_gen = cur->generation + 1ULL;
    uint8_t gen_le[8];
    put_le64(gen_le, next_gen);

    static const char lbl_next[] = "PICOV02_RATCHET_NEXT";
    static const char lbl_seed[] = "PICOV02_DRBG_SEED";

    pico_persist_record_t next_rec = *cur;
    next_rec.generation = next_gen;

    pico_hmac_sha256(cur->state, 32u,
                     (const uint8_t *)lbl_next, sizeof(lbl_next) - 1u,
                     gen_le, sizeof(gen_le),
                     NULL, 0u,
                     next_rec.state);

    uint8_t temp_seed[32];
    pico_hmac_sha256(cur->state, 32u,
                     (const uint8_t *)lbl_seed, sizeof(lbl_seed) - 1u,
                     gen_le, sizeof(gen_le),
                     NULL, 0u,
                     temp_seed);

    int target_slot = (active_slot == 0) ? 1 : 0;
    pico_persist_err_t werr = write_slot(ops, target_slot, &next_rec);
    if (werr != PERSIST_OK) {
        pico_secure_wipe(&next_rec, sizeof(next_rec));
        pico_secure_wipe(temp_seed, sizeof(temp_seed));
        return werr;
    }

    /*
     * Invariante (Cenário D): apaga e verifica o apagamento do slot anterior antes de liberar drbg_seed_out.
     * Assim, uma corrupção posterior do slot ativo nunca provoca fallback para geração já usada.
     */
    if (ops->erase_sector(ops->ctx, slot_offset(active_slot)) != 0) {
        pico_secure_wipe(&next_rec, sizeof(next_rec));
        pico_secure_wipe(temp_seed, sizeof(temp_seed));
        return PERSIST_ERR_FLASH_IO;
    }
    if (!verify_slot_erased(ops, active_slot)) {
        pico_secure_wipe(&next_rec, sizeof(next_rec));
        pico_secure_wipe(temp_seed, sizeof(temp_seed));
        return PERSIST_ERR_VERIFY;
    }

    /* Invariante: só libera drbg_seed_out e atualiza *cur após commit verificado e limpeza do slot antigo */
    memcpy(drbg_seed_out, temp_seed, 32u);
    *cur = next_rec;

    pico_secure_wipe(&next_rec, sizeof(next_rec));
    pico_secure_wipe(temp_seed, sizeof(temp_seed));
    return PERSIST_OK;
}

pico_persist_err_t pico_persist_erase_all(const pico_flash_ops_t *ops) {
    if (!ops || !ops->erase_sector) return PERSIST_ERR_BAD_PARAM;
    if (ops->erase_sector(ops->ctx, PICO_PERSIST_SLOT_A_OFF) != 0 ||
        ops->erase_sector(ops->ctx, PICO_PERSIST_SLOT_B_OFF) != 0) {
        return PERSIST_ERR_FLASH_IO;
    }
    return PERSIST_OK;
}
