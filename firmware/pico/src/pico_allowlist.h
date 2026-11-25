#ifndef PICO_ALLOWLIST_H
#define PICO_ALLOWLIST_H

#include "pico_persist.h"
#include <stdbool.h>
#include <stdint.h>

typedef enum {
    AL_OK = 0,
    AL_ERR_BAD_PARAM = 1,
    AL_ERR_FULL = 2,
    AL_ERR_DUPLICATE = 3,
    AL_ERR_NOT_FOUND = 4,
    AL_ERR_LAST_ADMIN = 5,
    AL_ERR_INVALID_STATE = 6,
    AL_ERR_PERSIST = 7
} pico_al_err_t;

const pico_host_entry_t *pico_al_find_by_pub(const pico_cfg_record_t *cfg, const uint8_t pub[32]);
const pico_host_entry_t *pico_al_find_by_id(const pico_cfg_record_t *cfg, uint32_t host_id);

pico_al_err_t pico_al_add_pending(const pico_flash_ops_t *ops,
                                  pico_cfg_record_t *cfg,
                                  uint8_t role,
                                  const uint8_t pub[32],
                                  uint32_t *out_host_id);

pico_al_err_t pico_al_confirm_pop(const pico_flash_ops_t *ops,
                                  pico_cfg_record_t *cfg,
                                  uint32_t host_id);

pico_al_err_t pico_al_revoke(const pico_flash_ops_t *ops,
                             pico_cfg_record_t *cfg,
                             uint32_t host_id);

#endif
