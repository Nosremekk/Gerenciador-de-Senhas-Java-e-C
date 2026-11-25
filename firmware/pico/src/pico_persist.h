#ifndef PICO_PERSIST_H
#define PICO_PERSIST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PICO_FLASH_TOTAL_BYTES  (2u * 1024u * 1024u)
#define PICO_PERSIST_SECTOR_SZ  4096u
#define PICO_PERSIST_PAGE_SZ    256u

/* Layout separado na flash (últimos 4 setores de 4 KiB de 2 MiB) */
#define PICO_CFG_SLOT_A_OFF     (PICO_FLASH_TOTAL_BYTES - (4u * PICO_PERSIST_SECTOR_SZ)) /* 0x1FC000 */
#define PICO_CFG_SLOT_B_OFF     (PICO_FLASH_TOTAL_BYTES - (3u * PICO_PERSIST_SECTOR_SZ)) /* 0x1FD000 */
#define PICO_RNG_SLOT_A_OFF     (PICO_FLASH_TOTAL_BYTES - (2u * PICO_PERSIST_SECTOR_SZ)) /* 0x1FE000 */
#define PICO_RNG_SLOT_B_OFF     (PICO_FLASH_TOTAL_BYTES - (1u * PICO_PERSIST_SECTOR_SZ)) /* 0x1FF000 */
#define PICO_PERSIST_BASE_OFF   PICO_CFG_SLOT_A_OFF

#define PICO_RNG_MAGIC          0x504B5232u /* "PKR2" */
#define PICO_CFG_MAGIC          0x504B4333u /* "PKC3" */
#define PICO_PERSIST_VERSION    2u
#define PICO_PERSIST_COMT_MAGIC 0x434F4D54u /* "COMT" */
#define PICO_PERSIST_GEN_MAX    0xFFFFFFFFFFFFFFFEULL

#define PICO_MAX_HOSTS          8u

typedef enum {
    HOST_ROLE_NONE = 0,
    HOST_ROLE_ADMIN = 1,
    HOST_ROLE_USER = 2
} pico_host_role_t;

typedef enum {
    HOST_ST_EMPTY = 0,
    HOST_ST_PENDING_POP = 1,
    HOST_ST_ACTIVE = 2,
    HOST_ST_REVOKED = 3
} pico_host_status_t;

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
} pico_rng_record_t;

typedef struct {
    uint32_t host_id;
    uint8_t role;
    uint8_t status;
    uint8_t pub[32];
} pico_host_entry_t;

typedef struct {
    uint64_t generation;
    uint32_t next_host_id;
    uint8_t host_count;
    uint8_t dev_priv[32];
    uint8_t khw_root[32];
    pico_host_entry_t hosts[PICO_MAX_HOSTS];
} pico_cfg_record_t;

uint32_t pico_crc32(const uint8_t *data, size_t len);

/* Persistência RNG A/B (Gate F / F-01) */
pico_persist_err_t pico_rng_load(const pico_flash_ops_t *ops,
                                 pico_rng_record_t *out,
                                 int *active_slot_out);

pico_persist_err_t pico_rng_provision(const pico_flash_ops_t *ops,
                                      const uint8_t init_state[32]);

pico_persist_err_t pico_rng_ratchet_and_commit(const pico_flash_ops_t *ops,
                                               pico_rng_record_t *cur,
                                               uint8_t drbg_seed_out[32]);

/* Persistência Config / Allowlist A/B */
pico_persist_err_t pico_cfg_load(const pico_flash_ops_t *ops,
                                 pico_cfg_record_t *out,
                                 int *active_slot_out);

pico_persist_err_t pico_cfg_provision(const pico_flash_ops_t *ops,
                                      const uint8_t dev_priv[32],
                                      const uint8_t khw_root[32],
                                      const uint8_t admin_pub[32]);

pico_persist_err_t pico_cfg_commit(const pico_flash_ops_t *ops,
                                   pico_cfg_record_t *cur);

/* Apagamento total (Factory Reset) */
pico_persist_err_t pico_persist_erase_all(const pico_flash_ops_t *ops);

#endif
