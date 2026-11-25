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
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
}

static uint32_t get_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (i * 8);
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

static bool is_all_ff(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0xFFu) return false;
    }
    return true;
}

static bool verify_pages_erased(const pico_flash_ops_t *ops, uint32_t base, size_t num_pages) {
    uint8_t buf[PICO_PERSIST_PAGE_SZ];
    for (size_t i = 0; i < num_pages; i++) {
        if (ops->read(ops->ctx, base + (uint32_t)(i * PICO_PERSIST_PAGE_SZ), buf, sizeof(buf)) != 0 ||
            !is_all_ff(buf, sizeof(buf))) {
            pico_secure_wipe(buf, sizeof(buf));
            return false;
        }
    }
    pico_secure_wipe(buf, sizeof(buf));
    return true;
}

/* ==================== RNG A/B (2 páginas: Body + COMT) ==================== */

static uint32_t rng_slot_off(int slot) {
    return (slot == 0) ? PICO_RNG_SLOT_A_OFF : PICO_RNG_SLOT_B_OFF;
}

static int parse_rng_slot(const pico_flash_ops_t *ops, int slot, pico_rng_record_t *out) {
    uint8_t p0[PICO_PERSIST_PAGE_SZ], p1[PICO_PERSIST_PAGE_SZ];
    uint32_t base = rng_slot_off(slot);
    if (ops->read(ops->ctx, base, p0, sizeof(p0)) != 0 ||
        ops->read(ops->ctx, base + PICO_PERSIST_PAGE_SZ, p1, sizeof(p1)) != 0) {
        pico_secure_wipe(p0, sizeof(p0));
        pico_secure_wipe(p1, sizeof(p1));
        return -1;
    }
    if (is_all_ff(p0, sizeof(p0)) && is_all_ff(p1, sizeof(p1))) return 0;

    uint32_t magic = get_le32(p0 + 0);
    uint32_t ver = get_le32(p0 + 4);
    uint64_t gen = get_le64(p0 + 8);
    uint32_t crc_body = get_le32(p0 + 48);
    uint32_t calc_body = pico_crc32(p0, 48u);

    uint32_t comt_magic = get_le32(p1 + 0);
    uint64_t comt_gen = get_le64(p1 + 4);
    uint32_t comt_crc = get_le32(p1 + 12);
    uint32_t calc_comt = pico_crc32(p1, 12u);

    bool ok = (magic == PICO_RNG_MAGIC) && (ver == PICO_PERSIST_VERSION) &&
              (gen >= 1ULL && gen <= PICO_PERSIST_GEN_MAX) && (crc_body == calc_body) &&
              (comt_magic == PICO_PERSIST_COMT_MAGIC) && (comt_gen == gen) && (comt_crc == calc_comt);

    if (ok && out) {
        out->generation = gen;
        memcpy(out->state, p0 + 16, 32u);
    }
    pico_secure_wipe(p0, sizeof(p0));
    pico_secure_wipe(p1, sizeof(p1));
    return ok ? 1 : -2;
}

static pico_persist_err_t write_rng_slot(const pico_flash_ops_t *ops, int slot, const pico_rng_record_t *rec) {
    uint32_t base = rng_slot_off(slot);
    uint8_t p0[PICO_PERSIST_PAGE_SZ], p1[PICO_PERSIST_PAGE_SZ], ver[PICO_PERSIST_PAGE_SZ];

    memset(p0, 0xFF, sizeof(p0));
    put_le32(p0 + 0, PICO_RNG_MAGIC);
    put_le32(p0 + 4, PICO_PERSIST_VERSION);
    put_le64(p0 + 8, rec->generation);
    memcpy(p0 + 16, rec->state, 32u);
    put_le32(p0 + 48, pico_crc32(p0, 48u));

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
        ops->read(ops->ctx, base, ver, sizeof(ver)) != 0 ||
        memcmp(p0, ver, sizeof(p0)) != 0 ||
        ops->program_page(ops->ctx, base + PICO_PERSIST_PAGE_SZ, p1, sizeof(p1)) != 0 ||
        ops->read(ops->ctx, base + PICO_PERSIST_PAGE_SZ, ver, sizeof(ver)) != 0 ||
        memcmp(p1, ver, sizeof(p1)) != 0) {
        pico_secure_wipe(p0, sizeof(p0));
        pico_secure_wipe(p1, sizeof(p1));
        pico_secure_wipe(ver, sizeof(ver));
        return PERSIST_ERR_VERIFY;
    }
    pico_secure_wipe(p0, sizeof(p0));
    pico_secure_wipe(p1, sizeof(p1));
    pico_secure_wipe(ver, sizeof(ver));
    return PERSIST_OK;
}

pico_persist_err_t pico_rng_load(const pico_flash_ops_t *ops, pico_rng_record_t *out, int *active_slot_out) {
    if (!ops || !ops->read || !out) return PERSIST_ERR_BAD_PARAM;
    pico_rng_record_t ra, rb;
    int sa = parse_rng_slot(ops, 0, &ra);
    int sb = parse_rng_slot(ops, 1, &rb);
    if (sa == -1 || sb == -1) {
        pico_secure_wipe(&ra, sizeof(ra));
        pico_secure_wipe(&rb, sizeof(rb));
        return PERSIST_ERR_FLASH_IO;
    }
    if (sa == 0 && sb == 0) return PERSIST_ERR_UNPROVISIONED;
    if (sa == 1 && sb == 1) {
        uint64_t diff = (ra.generation > rb.generation) ? (ra.generation - rb.generation) : (rb.generation - ra.generation);
        if (diff != 1ULL) {
            pico_secure_wipe(&ra, sizeof(ra));
            pico_secure_wipe(&rb, sizeof(rb));
            return PERSIST_ERR_AMBIGUOUS;
        }
        *out = (ra.generation > rb.generation) ? ra : rb;
        if (active_slot_out) *active_slot_out = (ra.generation > rb.generation) ? 0 : 1;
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

pico_persist_err_t pico_rng_provision(const pico_flash_ops_t *ops, const uint8_t init_state[32]) {
    if (!ops || !ops->erase_sector || !ops->program_page || !init_state) return PERSIST_ERR_BAD_PARAM;
    pico_rng_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.generation = 1ULL;
    memcpy(rec.state, init_state, 32u);
    pico_persist_err_t err = write_rng_slot(ops, 0, &rec);
    pico_secure_wipe(&rec, sizeof(rec));
    if (err != PERSIST_OK) return err;
    if (ops->erase_sector(ops->ctx, rng_slot_off(1)) != 0) return PERSIST_ERR_FLASH_IO;
    if (!verify_pages_erased(ops, rng_slot_off(1), 2u)) return PERSIST_ERR_VERIFY;
    return PERSIST_OK;
}

pico_persist_err_t pico_rng_ratchet_and_commit(const pico_flash_ops_t *ops,
                                               pico_rng_record_t *cur,
                                               uint8_t drbg_seed_out[32]) {
    if (!ops || !cur || !drbg_seed_out) return PERSIST_ERR_BAD_PARAM;
    if (cur->generation >= PICO_PERSIST_GEN_MAX) return PERSIST_ERR_COUNTER_OVERFLOW;

    int active_slot = 0;
    pico_rng_record_t loaded;
    pico_persist_err_t lerr = pico_rng_load(ops, &loaded, &active_slot);
    pico_secure_wipe(&loaded, sizeof(loaded));
    if (lerr != PERSIST_OK) return lerr;

    uint64_t next_gen = cur->generation + 1ULL;
    uint8_t gen_le[8];
    put_le64(gen_le, next_gen);

    static const char lbl_next[] = "PICOV02_RATCHET_NEXT";
    static const char lbl_seed[] = "PICOV02_DRBG_SEED";
    pico_rng_record_t next_rec;
    next_rec.generation = next_gen;
    pico_hmac_sha256(cur->state, 32u, (const uint8_t *)lbl_next, sizeof(lbl_next) - 1u, gen_le, 8u, NULL, 0u, next_rec.state);
    uint8_t temp_seed[32];
    pico_hmac_sha256(cur->state, 32u, (const uint8_t *)lbl_seed, sizeof(lbl_seed) - 1u, gen_le, 8u, NULL, 0u, temp_seed);

    int target_slot = (active_slot == 0) ? 1 : 0;
    pico_persist_err_t werr = write_rng_slot(ops, target_slot, &next_rec);
    if (werr != PERSIST_OK) {
        pico_secure_wipe(&next_rec, sizeof(next_rec));
        pico_secure_wipe(temp_seed, sizeof(temp_seed));
        return werr;
    }
    if (ops->erase_sector(ops->ctx, rng_slot_off(active_slot)) != 0) {
        pico_secure_wipe(&next_rec, sizeof(next_rec));
        pico_secure_wipe(temp_seed, sizeof(temp_seed));
        return PERSIST_ERR_FLASH_IO;
    }
    if (!verify_pages_erased(ops, rng_slot_off(active_slot), 2u)) {
        pico_secure_wipe(&next_rec, sizeof(next_rec));
        pico_secure_wipe(temp_seed, sizeof(temp_seed));
        return PERSIST_ERR_VERIFY;
    }

    memcpy(drbg_seed_out, temp_seed, 32u);
    *cur = next_rec;
    pico_secure_wipe(&next_rec, sizeof(next_rec));
    pico_secure_wipe(temp_seed, sizeof(temp_seed));
    return PERSIST_OK;
}

/* ==================== CONFIG / ALLOWLIST A/B (3 páginas: 512B Body + 256B COMT) ==================== */

static uint32_t cfg_slot_off(int slot) {
    return (slot == 0) ? PICO_CFG_SLOT_A_OFF : PICO_CFG_SLOT_B_OFF;
}

static bool validate_cfg_fields(const pico_cfg_record_t *c) {
    if (c->host_count == 0u || c->host_count > PICO_MAX_HOSTS) return false;
    if (c->next_host_id <= c->host_count) return false;
    uint8_t active_admins = 0;
    for (size_t i = 0; i < c->host_count; i++) {
        const pico_host_entry_t *e = &c->hosts[i];
        if (e->host_id == 0u) return false;
        if (e->role != HOST_ROLE_ADMIN && e->role != HOST_ROLE_USER) return false;
        if (e->status != HOST_ST_PENDING_POP && e->status != HOST_ST_ACTIVE && e->status != HOST_ST_REVOKED) return false;
        if (e->role == HOST_ROLE_ADMIN && e->status == HOST_ST_ACTIVE) active_admins++;
    }
    return active_admins >= 1u;
}

static int parse_cfg_slot(const pico_flash_ops_t *ops, int slot, pico_cfg_record_t *out) {
    uint8_t body[2u * PICO_PERSIST_PAGE_SZ];
    uint8_t p2[PICO_PERSIST_PAGE_SZ];
    uint32_t base = cfg_slot_off(slot);

    if (ops->read(ops->ctx, base, body, PICO_PERSIST_PAGE_SZ) != 0 ||
        ops->read(ops->ctx, base + PICO_PERSIST_PAGE_SZ, body + PICO_PERSIST_PAGE_SZ, PICO_PERSIST_PAGE_SZ) != 0 ||
        ops->read(ops->ctx, base + 2u * PICO_PERSIST_PAGE_SZ, p2, sizeof(p2)) != 0) {
        pico_secure_wipe(body, sizeof(body));
        pico_secure_wipe(p2, sizeof(p2));
        return -1;
    }

    if (is_all_ff(body, sizeof(body)) && is_all_ff(p2, sizeof(p2))) return 0;

    uint32_t magic = get_le32(body + 0);
    uint32_t ver = get_le32(body + 4);
    uint64_t gen = get_le64(body + 8);
    uint32_t next_id = get_le32(body + 16);
    uint8_t hcount = body[20];
    uint32_t crc_body = get_le32(body + 408);
    uint32_t calc_body = pico_crc32(body, 408u);

    uint32_t comt_magic = get_le32(p2 + 0);
    uint64_t comt_gen = get_le64(p2 + 4);
    uint32_t comt_crc = get_le32(p2 + 12);
    uint32_t calc_comt = pico_crc32(p2, 12u);

    bool ok = (magic == PICO_CFG_MAGIC) && (ver == PICO_PERSIST_VERSION) &&
              (gen >= 1ULL && gen <= PICO_PERSIST_GEN_MAX) &&
              (crc_body == calc_body) &&
              (comt_magic == PICO_PERSIST_COMT_MAGIC) && (comt_gen == gen) && (comt_crc == calc_comt);

    pico_cfg_record_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (ok) {
        tmp.generation = gen;
        tmp.next_host_id = next_id;
        tmp.host_count = hcount;
        memcpy(tmp.dev_priv, body + 24, 32u);
        memcpy(tmp.khw_root, body + 56, 32u);
        for (size_t i = 0; i < PICO_MAX_HOSTS; i++) {
            const uint8_t *ep = body + 88u + (i * 40u);
            tmp.hosts[i].host_id = get_le32(ep + 0);
            tmp.hosts[i].role = ep[4];
            tmp.hosts[i].status = ep[5];
            memcpy(tmp.hosts[i].pub, ep + 8, 32u);
        }
        ok = validate_cfg_fields(&tmp);
    }

    if (ok && out) *out = tmp;
    pico_secure_wipe(&tmp, sizeof(tmp));
    pico_secure_wipe(body, sizeof(body));
    pico_secure_wipe(p2, sizeof(p2));
    return ok ? 1 : -2;
}

static pico_persist_err_t write_cfg_slot(const pico_flash_ops_t *ops, int slot, const pico_cfg_record_t *rec) {
    if (!validate_cfg_fields(rec)) return PERSIST_ERR_BAD_PARAM;

    uint32_t base = cfg_slot_off(slot);
    uint8_t body[2u * PICO_PERSIST_PAGE_SZ];
    uint8_t p2[PICO_PERSIST_PAGE_SZ], ver[PICO_PERSIST_PAGE_SZ];

    memset(body, 0xFF, sizeof(body));
    put_le32(body + 0, PICO_CFG_MAGIC);
    put_le32(body + 4, PICO_PERSIST_VERSION);
    put_le64(body + 8, rec->generation);
    put_le32(body + 16, rec->next_host_id);
    body[20] = rec->host_count;
    body[21] = 0; body[22] = 0; body[23] = 0;
    memcpy(body + 24, rec->dev_priv, 32u);
    memcpy(body + 56, rec->khw_root, 32u);
    for (size_t i = 0; i < PICO_MAX_HOSTS; i++) {
        uint8_t *ep = body + 88u + (i * 40u);
        put_le32(ep + 0, rec->hosts[i].host_id);
        ep[4] = rec->hosts[i].role;
        ep[5] = rec->hosts[i].status;
        ep[6] = 0; ep[7] = 0;
        memcpy(ep + 8, rec->hosts[i].pub, 32u);
    }
    put_le32(body + 408, pico_crc32(body, 408u));

    memset(p2, 0xFF, sizeof(p2));
    put_le32(p2 + 0, PICO_PERSIST_COMT_MAGIC);
    put_le64(p2 + 4, rec->generation);
    put_le32(p2 + 12, pico_crc32(p2, 12u));

    if (ops->erase_sector(ops->ctx, base) != 0) {
        pico_secure_wipe(body, sizeof(body));
        pico_secure_wipe(p2, sizeof(p2));
        return PERSIST_ERR_FLASH_IO;
    }

    for (size_t pg = 0; pg < 2u; pg++) {
        const uint8_t *src = body + (pg * PICO_PERSIST_PAGE_SZ);
        uint32_t off = base + (uint32_t)(pg * PICO_PERSIST_PAGE_SZ);
        if (ops->program_page(ops->ctx, off, src, PICO_PERSIST_PAGE_SZ) != 0 ||
            ops->read(ops->ctx, off, ver, PICO_PERSIST_PAGE_SZ) != 0 ||
            memcmp(src, ver, PICO_PERSIST_PAGE_SZ) != 0) {
            pico_secure_wipe(body, sizeof(body));
            pico_secure_wipe(p2, sizeof(p2));
            pico_secure_wipe(ver, sizeof(ver));
            return PERSIST_ERR_VERIFY;
        }
    }

    if (ops->program_page(ops->ctx, base + 2u * PICO_PERSIST_PAGE_SZ, p2, sizeof(p2)) != 0 ||
        ops->read(ops->ctx, base + 2u * PICO_PERSIST_PAGE_SZ, ver, sizeof(ver)) != 0 ||
        memcmp(p2, ver, sizeof(p2)) != 0) {
        pico_secure_wipe(body, sizeof(body));
        pico_secure_wipe(p2, sizeof(p2));
        pico_secure_wipe(ver, sizeof(ver));
        return PERSIST_ERR_VERIFY;
    }

    pico_secure_wipe(body, sizeof(body));
    pico_secure_wipe(p2, sizeof(p2));
    pico_secure_wipe(ver, sizeof(ver));
    return PERSIST_OK;
}

pico_persist_err_t pico_cfg_load(const pico_flash_ops_t *ops, pico_cfg_record_t *out, int *active_slot_out) {
    if (!ops || !ops->read || !out) return PERSIST_ERR_BAD_PARAM;
    pico_cfg_record_t ca, cb;
    int sa = parse_cfg_slot(ops, 0, &ca);
    int sb = parse_cfg_slot(ops, 1, &cb);
    if (sa == -1 || sb == -1) {
        pico_secure_wipe(&ca, sizeof(ca));
        pico_secure_wipe(&cb, sizeof(cb));
        return PERSIST_ERR_FLASH_IO;
    }
    if (sa == 0 && sb == 0) return PERSIST_ERR_UNPROVISIONED;
    if (sa == 1 && sb == 1) {
        uint64_t diff = (ca.generation > cb.generation) ? (ca.generation - cb.generation) : (cb.generation - ca.generation);
        if (diff != 1ULL) {
            pico_secure_wipe(&ca, sizeof(ca));
            pico_secure_wipe(&cb, sizeof(cb));
            return PERSIST_ERR_AMBIGUOUS;
        }
        *out = (ca.generation > cb.generation) ? ca : cb;
        if (active_slot_out) *active_slot_out = (ca.generation > cb.generation) ? 0 : 1;
        pico_secure_wipe(&ca, sizeof(ca));
        pico_secure_wipe(&cb, sizeof(cb));
        return PERSIST_OK;
    }
    if (sa == 1) {
        *out = ca;
        if (active_slot_out) *active_slot_out = 0;
        pico_secure_wipe(&ca, sizeof(ca));
        pico_secure_wipe(&cb, sizeof(cb));
        return PERSIST_OK;
    }
    if (sb == 1) {
        *out = cb;
        if (active_slot_out) *active_slot_out = 1;
        pico_secure_wipe(&ca, sizeof(ca));
        pico_secure_wipe(&cb, sizeof(cb));
        return PERSIST_OK;
    }
    pico_secure_wipe(&ca, sizeof(ca));
    pico_secure_wipe(&cb, sizeof(cb));
    return PERSIST_ERR_CORRUPT;
}

pico_persist_err_t pico_cfg_provision(const pico_flash_ops_t *ops,
                                      const uint8_t dev_priv[32],
                                      const uint8_t khw_root[32],
                                      const uint8_t admin_pub[32]) {
    if (!ops || !ops->erase_sector || !ops->program_page || !dev_priv || !khw_root || !admin_pub) {
        return PERSIST_ERR_BAD_PARAM;
    }
    pico_cfg_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.generation = 1ULL;
    rec.next_host_id = 2u;
    rec.host_count = 1u;
    memcpy(rec.dev_priv, dev_priv, 32u);
    memcpy(rec.khw_root, khw_root, 32u);
    rec.hosts[0].host_id = 1u;
    rec.hosts[0].role = HOST_ROLE_ADMIN;
    rec.hosts[0].status = HOST_ST_ACTIVE;
    memcpy(rec.hosts[0].pub, admin_pub, 32u);

    pico_persist_err_t err = write_cfg_slot(ops, 0, &rec);
    pico_secure_wipe(&rec, sizeof(rec));
    if (err != PERSIST_OK) return err;
    if (ops->erase_sector(ops->ctx, cfg_slot_off(1)) != 0) return PERSIST_ERR_FLASH_IO;
    if (!verify_pages_erased(ops, cfg_slot_off(1), 3u)) return PERSIST_ERR_VERIFY;
    return PERSIST_OK;
}

pico_persist_err_t pico_cfg_commit(const pico_flash_ops_t *ops, pico_cfg_record_t *cur) {
    if (!ops || !cur) return PERSIST_ERR_BAD_PARAM;
    if (cur->generation >= PICO_PERSIST_GEN_MAX) return PERSIST_ERR_COUNTER_OVERFLOW;

    int active_slot = 0;
    pico_cfg_record_t loaded;
    pico_persist_err_t lerr = pico_cfg_load(ops, &loaded, &active_slot);
    pico_secure_wipe(&loaded, sizeof(loaded));
    if (lerr != PERSIST_OK) return lerr;

    pico_cfg_record_t next = *cur;
    next.generation = cur->generation + 1ULL;
    int target_slot = (active_slot == 0) ? 1 : 0;

    pico_persist_err_t werr = write_cfg_slot(ops, target_slot, &next);
    if (werr != PERSIST_OK) {
        pico_secure_wipe(&next, sizeof(next));
        return werr;
    }

    /* Invariante administrativo: apaga e verifica slot antigo antes de confirmar sucesso */
    if (ops->erase_sector(ops->ctx, cfg_slot_off(active_slot)) != 0) {
        pico_secure_wipe(&next, sizeof(next));
        return PERSIST_ERR_FLASH_IO;
    }
    if (!verify_pages_erased(ops, cfg_slot_off(active_slot), 3u)) {
        pico_secure_wipe(&next, sizeof(next));
        return PERSIST_ERR_VERIFY;
    }

    *cur = next;
    pico_secure_wipe(&next, sizeof(next));
    return PERSIST_OK;
}

pico_persist_err_t pico_persist_erase_all(const pico_flash_ops_t *ops) {
    if (!ops || !ops->erase_sector) return PERSIST_ERR_BAD_PARAM;
    uint32_t offs[4] = { PICO_CFG_SLOT_A_OFF, PICO_CFG_SLOT_B_OFF, PICO_RNG_SLOT_A_OFF, PICO_RNG_SLOT_B_OFF };
    for (size_t i = 0; i < 4u; i++) {
        if (ops->erase_sector(ops->ctx, offs[i]) != 0) return PERSIST_ERR_FLASH_IO;
    }
    for (size_t i = 0; i < 4u; i++) {
        size_t pages = (i < 2u) ? 3u : 2u;
        if (!verify_pages_erased(ops, offs[i], pages)) return PERSIST_ERR_VERIFY;
    }
    return PERSIST_OK;
}
