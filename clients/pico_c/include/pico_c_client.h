#ifndef PICO_C_CLIENT_H
#define PICO_C_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PICO_C_KEY_BYTES        32u
#define PICO_C_UUID_BYTES       16u
#define PICO_C_SALT_BYTES       32u
#define PICO_C_MAX_HOSTS        8u
#define PICO_C_PROTO_MAGIC      "PICOV02M"
#define PICO_C_PROTO_VER        "01"
#define PICO_C_PROTO_PROLOGUE   "PICOV02M_MUTUAL_V1"
#define PICO_C_MAX_LINE         512u
#define PICO_C_MAX_PAYLOAD      220u
#define PICO_C_DEFAULT_IO_MS    4000u
#define PICO_C_PHYS_TIMEOUT_MS  13000u
#define PICO_C_RESET_TIMEOUT_MS 22000u

typedef enum {
    PICO_C_OK = 0,
    PICO_C_ERR_BAD_PARAM = -1,
    PICO_C_ERR_NOMEM = -2,
    PICO_C_ERR_IO = -3,
    PICO_C_ERR_TIMEOUT = -4,
    PICO_C_ERR_DISCONNECTED = -5,
    PICO_C_ERR_FRAMING = -6,
    PICO_C_ERR_DOWNGRADE = -7,
    PICO_C_ERR_STATE = -8,
    PICO_C_ERR_CRYPTO = -9,
    PICO_C_ERR_PIN_MISMATCH = -10,
    PICO_C_ERR_UNPINNED = -11,
    PICO_C_ERR_UNAUTH_HOST = -12,
    PICO_C_ERR_FORBIDDEN = -13,
    PICO_C_ERR_POP_REQUIRED = -14,
    PICO_C_ERR_PHYS_TIMEOUT = -15,
    PICO_C_ERR_PHYS_HELD = -16,
    PICO_C_ERR_NOT_PROVISIONED = -17,
    PICO_C_ERR_ALREADY_PROVISIONED = -18,
    PICO_C_ERR_DEVICE_ERR = -19,
    PICO_C_ERR_STORAGE = -20,
    PICO_C_ERR_SYMLINK = -21,
    PICO_C_ERR_BUSY = -22,
    PICO_C_ERR_KHW_DISABLED = -23,
    PICO_C_ERR_TEST_FW_REJECTED = -24,
    PICO_C_ERR_CRITICAL_FAIL = -25
} pico_c_err_t;

typedef enum {
    PICO_C_ST_DISCONNECTED = 0,
    PICO_C_ST_TRANSPORT_OPEN,
    PICO_C_ST_DEVICE_IDENTIFIED,
    PICO_C_ST_PROVISIONING,
    PICO_C_ST_HANDSHAKE,
    PICO_C_ST_SESSION_AUTH,
    PICO_C_ST_OP_REQUESTED,
    PICO_C_ST_WAIT_PHYS_CONFIRM,
    PICO_C_ST_RESP_AUTHENTICATED,
    PICO_C_ST_CLOSING,
    PICO_C_ST_ERROR
} pico_c_state_t;

typedef enum {
    PICO_C_ROLE_ADMIN = 1,
    PICO_C_ROLE_USER = 2
} pico_c_role_t;

typedef enum {
    PICO_C_PHYS_EVT_WAIT_SINGLE = 1,
    PICO_C_PHYS_EVT_WAIT_RESET_2X = 2,
    PICO_C_PHYS_EVT_DONE = 3,
    PICO_C_PHYS_EVT_TIMEOUT = 4,
    PICO_C_PHYS_EVT_HELD = 5,
    PICO_C_PHYS_EVT_DISCONNECTED = 6
} pico_c_phys_event_t;

typedef void (*pico_c_phys_cb_t)(void *user, pico_c_phys_event_t evt);

typedef struct {
    uint32_t host_id;
    uint8_t role;
    uint8_t status;
    char pub_prefix_hex[9];
} pico_c_host_info_t;

typedef struct {
    char profile[32];
    char fw_state[24];
    uint64_t rng_gen;
    uint64_t cfg_gen;
    uint32_t hosts;
    uint32_t ratchet_us;
    int led;
    int bootsel;
} pico_c_device_info_t;

typedef struct {
    uint64_t open_us;
    uint64_t handshake_us;
    uint64_t encrypt_us;
    uint64_t decrypt_us;
    uint64_t op_total_us;
} pico_c_metrics_t;

typedef struct pico_c_client pico_c_client_t;

const char *pico_c_err_str(pico_c_err_t err);
const char *pico_c_state_str(pico_c_state_t st);

pico_c_err_t pico_c_client_create(pico_c_client_t **out_client);
void pico_c_client_destroy(pico_c_client_t *client);
void pico_c_client_set_phys_cb(pico_c_client_t *client, pico_c_phys_cb_t cb, void *user);
pico_c_state_t pico_c_client_state(const pico_c_client_t *client);
pico_c_metrics_t pico_c_client_last_metrics(const pico_c_client_t *client);

/* Transporte (Linux POSIX serial / PTY; não seleciona ttyACM0 automaticamente) */
pico_c_err_t pico_c_client_open(pico_c_client_t *client, const char *device_path, uint32_t io_timeout_ms);
void pico_c_client_close(pico_c_client_t *client);

/* Identidade do host (armazenamento versionado 0600, atômico, anti-symlink) */
pico_c_err_t pico_c_identity_generate_and_save(const char *dir_path, const char *name,
                                               uint8_t out_pub[PICO_C_KEY_BYTES]);
pico_c_err_t pico_c_identity_read_public(const char *dir_path, const char *name,
                                         uint8_t out_pub[PICO_C_KEY_BYTES]);

/* Pinning explícito de P_dev */
pico_c_err_t pico_c_pin_load(const char *dir_path, const char *alias,
                             uint8_t out_dev_pub[PICO_C_KEY_BYTES]);
pico_c_err_t pico_c_pin_save(const char *dir_path, const char *alias,
                             const uint8_t dev_pub[PICO_C_KEY_BYTES], bool allow_initial);

/* Consultas públicas não autenticadas */
pico_c_err_t pico_c_get_info(pico_c_client_t *client, pico_c_device_info_t *out_info);
pico_c_err_t pico_c_get_pubkey(pico_c_client_t *client, uint8_t out_dev_pub[PICO_C_KEY_BYTES]);

/* Provisionamento inicial com pinning e verificação Noise IK */
pico_c_err_t pico_c_provision(pico_c_client_t *client,
                              const char *identity_dir,
                              const char *host_name,
                              const char *pin_alias,
                              uint8_t out_dev_pub[PICO_C_KEY_BYTES]);

/* Operações autenticadas via Noise_IK_25519_ChaChaPoly_SHA256 + pinning */
pico_c_err_t pico_c_authenticate_ping(pico_c_client_t *client,
                                      const char *identity_dir,
                                      const char *host_name,
                                      const char *pin_alias);

pico_c_err_t pico_c_host_add(pico_c_client_t *client,
                             const char *identity_dir,
                             const char *admin_name,
                             const char *pin_alias,
                             pico_c_role_t role,
                             const uint8_t new_host_pub[PICO_C_KEY_BYTES],
                             uint32_t *out_host_id);

pico_c_err_t pico_c_confirm_pop(pico_c_client_t *client,
                                const char *identity_dir,
                                const char *pending_host_name,
                                const char *pin_alias);

pico_c_err_t pico_c_host_list(pico_c_client_t *client,
                              const char *identity_dir,
                              const char *host_name,
                              const char *pin_alias,
                              pico_c_host_info_t out_hosts[PICO_C_MAX_HOSTS],
                              size_t *out_count);

pico_c_err_t pico_c_host_revoke(pico_c_client_t *client,
                                const char *identity_dir,
                                const char *admin_name,
                                const char *pin_alias,
                                uint32_t target_host_id);

/* Interface operacional candidata GET_KHW por cofre (rejeita CANDIDATE_TEST_SYNTH) */
pico_c_err_t pico_c_get_khw(pico_c_client_t *client,
                            const char *identity_dir,
                            const char *host_name,
                            const uint8_t expected_dev_pub[PICO_C_KEY_BYTES],
                            const uint8_t vault_uuid[PICO_C_UUID_BYTES],
                            const uint8_t vault_salt[PICO_C_SALT_BYTES],
                            uint8_t out_khw[PICO_C_KEY_BYTES]);

/* Interface de teste GET_KHW por cofre (aceita CANDIDATE_TEST_SYNTH via pinning) */
pico_c_err_t pico_c_get_khw_test(pico_c_client_t *client,
                                 const char *identity_dir,
                                 const char *host_name,
                                 const char *pin_alias,
                                 const uint8_t vault_uuid[PICO_C_UUID_BYTES],
                                 const uint8_t vault_salt[PICO_C_SALT_BYTES],
                                 uint8_t out_khw[PICO_C_KEY_BYTES]);

/* Reset explícito reforçado (2 ciclos BOOTSEL) */
pico_c_err_t pico_c_factory_reset_test(pico_c_client_t *client);

#ifdef __cplusplus
}
#endif

#endif /* PICO_C_CLIENT_H */
