#include "pico_allowlist.h"
#include "pico_drbg.h"
#include <string.h>

static bool ct_eq32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (size_t i = 0; i < 32u; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static bool is_all_zero32(const uint8_t p[32]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < 32u; i++) acc |= p[i];
    return acc == 0;
}

const pico_host_entry_t *pico_al_find_by_pub(const pico_cfg_record_t *cfg, const uint8_t pub[32]) {
    if (!cfg || !pub) return NULL;
    for (size_t i = 0; i < cfg->host_count && i < PICO_MAX_HOSTS; i++) {
        if (cfg->hosts[i].status != HOST_ST_EMPTY && ct_eq32(cfg->hosts[i].pub, pub)) {
            return &cfg->hosts[i];
        }
    }
    return NULL;
}

const pico_host_entry_t *pico_al_find_by_id(const pico_cfg_record_t *cfg, uint32_t host_id) {
    if (!cfg || host_id == 0u) return NULL;
    for (size_t i = 0; i < cfg->host_count && i < PICO_MAX_HOSTS; i++) {
        if (cfg->hosts[i].status != HOST_ST_EMPTY && cfg->hosts[i].host_id == host_id) {
            return &cfg->hosts[i];
        }
    }
    return NULL;
}

pico_al_err_t pico_al_add_pending(const pico_flash_ops_t *ops,
                                  pico_cfg_record_t *cfg,
                                  uint8_t role,
                                  const uint8_t pub[32],
                                  uint32_t *out_host_id) {
    if (!ops || !cfg || !pub || !out_host_id) return AL_ERR_BAD_PARAM;
    if (role != HOST_ROLE_ADMIN && role != HOST_ROLE_USER) return AL_ERR_BAD_PARAM;
    if (is_all_zero32(pub)) return AL_ERR_BAD_PARAM;
    if (pico_al_find_by_pub(cfg, pub) != NULL) return AL_ERR_DUPLICATE;

    pico_cfg_record_t next = *cfg;
    uint32_t nid = next.next_host_id;
    if (nid == 0u) return AL_ERR_BAD_PARAM;

    pico_host_entry_t *slot = NULL;
    if (next.host_count < PICO_MAX_HOSTS) {
        slot = &next.hosts[next.host_count];
        next.host_count++;
    } else {
        /* Reutiliza vaga abandonada (PENDING_POP mais antigo) ou REVOKED mais antigo; nunca ACTIVE */
        size_t best_idx = PICO_MAX_HOSTS;
        for (size_t i = 0; i < PICO_MAX_HOSTS; i++) {
            if (next.hosts[i].status == HOST_ST_PENDING_POP) {
                if (best_idx == PICO_MAX_HOSTS || next.hosts[i].host_id < next.hosts[best_idx].host_id) {
                    best_idx = i;
                }
            }
        }
        if (best_idx == PICO_MAX_HOSTS) {
            for (size_t i = 0; i < PICO_MAX_HOSTS; i++) {
                if (next.hosts[i].status == HOST_ST_REVOKED) {
                    if (best_idx == PICO_MAX_HOSTS || next.hosts[i].host_id < next.hosts[best_idx].host_id) {
                        best_idx = i;
                    }
                }
            }
        }
        if (best_idx == PICO_MAX_HOSTS) {
            pico_secure_wipe(&next, sizeof(next));
            return AL_ERR_FULL;
        }
        slot = &next.hosts[best_idx];
        pico_secure_wipe(slot, sizeof(*slot));
    }

    next.next_host_id = nid + 1u;
    slot->host_id = nid;
    slot->role = role;
    slot->status = HOST_ST_PENDING_POP;
    memcpy(slot->pub, pub, 32u);

    if (pico_cfg_commit(ops, &next) != PERSIST_OK) {
        pico_secure_wipe(&next, sizeof(next));
        return AL_ERR_PERSIST;
    }

    *cfg = next;
    *out_host_id = nid;
    pico_secure_wipe(&next, sizeof(next));
    return AL_OK;
}

pico_al_err_t pico_al_confirm_pop(const pico_flash_ops_t *ops,
                                  pico_cfg_record_t *cfg,
                                  uint32_t host_id) {
    if (!ops || !cfg || host_id == 0u) return AL_ERR_BAD_PARAM;
    pico_cfg_record_t next = *cfg;
    bool found = false;
    for (size_t i = 0; i < next.host_count && i < PICO_MAX_HOSTS; i++) {
        if (next.hosts[i].host_id == host_id) {
            if (next.hosts[i].status != HOST_ST_PENDING_POP) {
                pico_secure_wipe(&next, sizeof(next));
                return AL_ERR_INVALID_STATE;
            }
            next.hosts[i].status = HOST_ST_ACTIVE;
            found = true;
            break;
        }
    }
    if (!found) {
        pico_secure_wipe(&next, sizeof(next));
        return AL_ERR_NOT_FOUND;
    }
    if (pico_cfg_commit(ops, &next) != PERSIST_OK) {
        pico_secure_wipe(&next, sizeof(next));
        return AL_ERR_PERSIST;
    }
    *cfg = next;
    pico_secure_wipe(&next, sizeof(next));
    return AL_OK;
}

pico_al_err_t pico_al_revoke(const pico_flash_ops_t *ops,
                             pico_cfg_record_t *cfg,
                             uint32_t host_id) {
    if (!ops || !cfg || host_id == 0u) return AL_ERR_BAD_PARAM;

    uint8_t active_admins = 0;
    for (size_t i = 0; i < cfg->host_count && i < PICO_MAX_HOSTS; i++) {
        if (cfg->hosts[i].role == HOST_ROLE_ADMIN && cfg->hosts[i].status == HOST_ST_ACTIVE) {
            active_admins++;
        }
    }

    pico_cfg_record_t next = *cfg;
    bool found = false;
    for (size_t i = 0; i < next.host_count && i < PICO_MAX_HOSTS; i++) {
        if (next.hosts[i].host_id == host_id) {
            if (next.hosts[i].status == HOST_ST_REVOKED || next.hosts[i].status == HOST_ST_EMPTY) {
                pico_secure_wipe(&next, sizeof(next));
                return AL_ERR_INVALID_STATE;
            }
            if (next.hosts[i].role == HOST_ROLE_ADMIN &&
                next.hosts[i].status == HOST_ST_ACTIVE &&
                active_admins <= 1u) {
                pico_secure_wipe(&next, sizeof(next));
                return AL_ERR_LAST_ADMIN;
            }
            next.hosts[i].status = HOST_ST_REVOKED;
            found = true;
            break;
        }
    }
    if (!found) {
        pico_secure_wipe(&next, sizeof(next));
        return AL_ERR_NOT_FOUND;
    }
    if (pico_cfg_commit(ops, &next) != PERSIST_OK) {
        pico_secure_wipe(&next, sizeof(next));
        return AL_ERR_PERSIST;
    }
    *cfg = next;
    pico_secure_wipe(&next, sizeof(next));
    return AL_OK;
}
