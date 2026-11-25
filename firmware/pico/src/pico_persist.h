#ifndef PICO_PERSIST_H
#define PICO_PERSIST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PICO_FLASH_TOTAL_BYTES       (2u * 1024u * 1024u)
#define PICO_PERSIST_SECTOR_SZ       4096u
#define PICO_PERSIST_PAGE_SZ         256u
#define PICO_PERSIST_SLOT_A_OFF      (PICO_FLASH_TOTAL_BYTES - (2u * PICO_PERSIST_SECTOR_SZ)) /* 0x1FE000 */
#define PICO_PERSIST_SLOT_B_OFF      (PICO_FLASH_TOTAL_BYTES - (1u * PICO_PERSIST_SECTOR_SZ)) /* 0x1FF000 */

/* Magic distinto do protótipo ("DRB2"): impede aceitar estado experimental como candidato */
#define PICO_PERSIST_MAGIC_CANDIDATE 0x504B4332u /* "PKC2" */
#define PICO_PERSIST_VERSION         1u
#define PICO_PERSIST_COMT_MAGIC      0x434F4D54u /* "COMT" */
#define PICO_PERSIST_GEN_MAX         0xFFFFFFFFFFFFFFFEULL

typedef enum {
    PERSIST_OK = 0,
    PERSIST_ERR_UNPROVISIONED = 1,
    PERSIST_ERR_AMBIGUOUS = 2,
    PERSIST_ERR_CORRUPT = 3,
    PERSIST_ERR_BAD_PARAM = 4,
    PERSIST_ERR_FLASH_IO = 5,
    PERSIST_ERR_VERIFY = 6,
    PERSIST_ERR_COUNTER_OVERFLOW = 7
} pico_persist_err_t;

typedef struct {
    int (*read)(void *ctx, uint32_t offset, uint8_t *buf, size_t len);
    int (*erase_sector)(void *ctx, uint32_t offset);
    int (*program_page)(void *ctx, uint32_t offset, const uint8_t *buf, size_t len);
    void *ctx;
} pico_flash_ops_t;

typedef struct {
    uint64_t generation;
    uint8_t state[32];
    uint8_t dev_priv[32];
    uint8_t host_pub[32];
} pico_persist_record_t;

uint32_t pico_crc32(const uint8_t *data, size_t len);

pico_persist_err_t pico_persist_load(const pico_flash_ops_t *ops,
                                     pico_persist_record_t *out,
                                     int *active_slot_out);

pico_persist_err_t pico_persist_provision(const pico_flash_ops_t *ops,
                                          const uint8_t init_state[32],
                                          const uint8_t dev_priv[32],
                                          const uint8_t host_pub[32]);

pico_persist_err_t pico_persist_ratchet_and_commit(const pico_flash_ops_t *ops,
                                                   pico_persist_record_t *cur,
                                                   uint8_t drbg_seed_out[32]);

pico_persist_err_t pico_persist_erase_all(const pico_flash_ops_t *ops);

#endif
