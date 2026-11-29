#include "pico_c_client.h"
#include "pico_c_mem.h"
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void cli_phys_cb(void *user, pico_c_phys_event_t evt) {
    (void)user;
    switch (evt) {
        case PICO_C_PHYS_EVT_WAIT_SINGLE:
            printf("[AÇÃO] Pressione e solte o botão BOOTSEL do Pico em até 10s...\n");
            fflush(stdout);
            break;
        case PICO_C_PHYS_EVT_WAIT_RESET_2X:
            printf("[AÇÃO] FACTORY_RESET: pressione+solte BOOTSEL, aguarde 3 piscadas, pressione+solte novamente (20s)...\n");
            fflush(stdout);
            break;
        case PICO_C_PHYS_EVT_DONE:
            printf("[FÍSICO] Confirmação BOOTSEL concluída.\n");
            break;
        case PICO_C_PHYS_EVT_TIMEOUT:
            printf("[FÍSICO] Timeout aguardando BOOTSEL.\n");
            break;
        case PICO_C_PHYS_EVT_HELD:
            printf("[FÍSICO] Botão BOOTSEL estava mantido pressionado.\n");
            break;
        case PICO_C_PHYS_EVT_DISCONNECTED:
            printf("[FÍSICO] Dispositivo desconectado.\n");
            break;
    }
}

static void print_usage(void) {
    fprintf(stderr,
        "Uso: pico_c_cli --port <dev> --id-dir <dir> [--host <name>] [--pin <alias>] <cmd> [args]\n"
        "Comandos:\n"
        "  info\n"
        "  host-keygen --host <name>\n"
        "  host-public-key --host <name>\n"
        "  provision\n"
        "  authenticate\n"
        "  host-add --role <admin|user> --pub-hex <64hex>\n"
        "  confirm-pop\n"
        "  host-list\n"
        "  host-revoke --id <n>\n"
        "  get-khw-test\n"
        "  factory-reset-test\n");
}

int main(int argc, char **argv) {
    const char *port = NULL;
    const char *id_dir = NULL;
    const char *host = "admin1";
    const char *pin = "pico";
    const char *role_s = NULL;
    const char *pub_hex = NULL;
    const char *uuid_hex = "00112233445566778899aabbccddeeff";
    const char *salt_hex = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    uint32_t target_id = 0u;
    const char *cmd = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = argv[++i];
        else if (strcmp(argv[i], "--id-dir") == 0 && i + 1 < argc) id_dir = argv[++i];
        else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) host = argv[++i];
        else if (strcmp(argv[i], "--pin") == 0 && i + 1 < argc) pin = argv[++i];
        else if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) role_s = argv[++i];
        else if (strcmp(argv[i], "--pub-hex") == 0 && i + 1 < argc) pub_hex = argv[++i];
        else if (strcmp(argv[i], "--uuid") == 0 && i + 1 < argc) uuid_hex = argv[++i];
        else if (strcmp(argv[i], "--salt") == 0 && i + 1 < argc) salt_hex = argv[++i];
        else if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) target_id = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (argv[i][0] != '-') cmd = argv[i];
        else {
            print_usage();
            return 2;
        }
    }

    if (!cmd || !id_dir) {
        print_usage();
        return 2;
    }

    if (sodium_init() < 0) return 1;

    if (strcmp(cmd, "host-keygen") == 0) {
        uint8_t pub[32];
        pico_c_err_t err = pico_c_identity_generate_and_save(id_dir, host, pub);
        if (err != PICO_C_OK) {
            fprintf(stderr, "[ERR] %s\n", pico_c_err_str(err));
            return 1;
        }
        char hex[65];
        pico_c_hex_encode(pub, 32u, hex);
        printf("[HOST_PUB] %s %s\n", host, hex);
        return 0;
    }

    if (strcmp(cmd, "host-public-key") == 0) {
        uint8_t pub[32];
        pico_c_err_t err = pico_c_identity_read_public(id_dir, host, pub);
        if (err != PICO_C_OK) {
            fprintf(stderr, "[ERR] %s\n", pico_c_err_str(err));
            return 1;
        }
        char hex[65];
        pico_c_hex_encode(pub, 32u, hex);
        printf("[HOST_PUB] %s %s\n", host, hex);
        return 0;
    }

    if (!port) {
        fprintf(stderr, "[ERR] --port é obrigatório para comandos de dispositivo\n");
        return 2;
    }

    pico_c_client_t *c = NULL;
    pico_c_err_t err = pico_c_client_create(&c);
    if (err != PICO_C_OK) return 1;
    pico_c_client_set_phys_cb(c, cli_phys_cb, NULL);

    err = pico_c_client_open(c, port, PICO_C_DEFAULT_IO_MS);
    if (err != PICO_C_OK) {
        fprintf(stderr, "[ERR] open(%s): %s\n", port, pico_c_err_str(err));
        pico_c_client_destroy(c);
        return 1;
    }

    int rc = 0;
    if (strcmp(cmd, "info") == 0) {
        pico_c_device_info_t info;
        err = pico_c_get_info(c, &info);
        if (err == PICO_C_OK) {
            printf("[INFO] %s|STATE=%s|RNG_GEN=%llu|CFG_GEN=%llu|HOSTS=%u|RATCHET_US=%u\n",
                   info.profile, info.fw_state,
                   (unsigned long long)info.rng_gen,
                   (unsigned long long)info.cfg_gen,
                   info.hosts, info.ratchet_us);
        }
    } else if (strcmp(cmd, "provision") == 0) {
        uint8_t dev_pub[32];
        err = pico_c_provision(c, id_dir, host, pin, dev_pub);
        if (err == PICO_C_OK) {
            char hex[65];
            pico_c_hex_encode(dev_pub, 32u, hex);
            printf("[PROVISION_OK] dev_pub=%s\n", hex);
        }
    } else if (strcmp(cmd, "authenticate") == 0) {
        err = pico_c_authenticate_ping(c, id_dir, host, pin);
        if (err == PICO_C_OK) printf("[AUTH_OK]\n");
    } else if (strcmp(cmd, "host-add") == 0) {
        if (!role_s || !pub_hex) {
            err = PICO_C_ERR_BAD_PARAM;
        } else {
            uint8_t npub[32];
            if (pico_c_hex_decode(pub_hex, npub, 32u) != 0) {
                err = PICO_C_ERR_BAD_PARAM;
            } else {
                pico_c_role_t r = (strcmp(role_s, "admin") == 0) ? PICO_C_ROLE_ADMIN : PICO_C_ROLE_USER;
                uint32_t new_id = 0u;
                err = pico_c_host_add(c, id_dir, host, pin, r, npub, &new_id);
                if (err == PICO_C_OK) printf("[ADDED] id=%u PENDING_POP\n", new_id);
            }
        }
    } else if (strcmp(cmd, "confirm-pop") == 0) {
        err = pico_c_confirm_pop(c, id_dir, host, pin);
        if (err == PICO_C_OK) printf("[POP_OK]\n");
    } else if (strcmp(cmd, "host-list") == 0) {
        pico_c_host_info_t list[PICO_C_MAX_HOSTS];
        size_t cnt = 0u;
        err = pico_c_host_list(c, id_dir, host, pin, list, &cnt);
        if (err == PICO_C_OK) {
            for (size_t i = 0; i < cnt; i++) {
                printf("[HOST] id=%u role=%u status=%u pub=%s...\n",
                       list[i].host_id, list[i].role, list[i].status, list[i].pub_prefix_hex);
            }
        }
    } else if (strcmp(cmd, "host-revoke") == 0) {
        err = pico_c_host_revoke(c, id_dir, host, pin, target_id);
        if (err == PICO_C_OK) printf("[REVOKED] id=%u\n", target_id);
    } else if (strcmp(cmd, "get-khw-test") == 0) {
        uint8_t vuuid[16], vsalt[32], khw[32];
        if (pico_c_hex_decode(uuid_hex, vuuid, 16u) != 0 ||
            pico_c_hex_decode(salt_hex, vsalt, 32u) != 0) {
            err = PICO_C_ERR_BAD_PARAM;
        } else {
            err = pico_c_get_khw_test(c, id_dir, host, pin, vuuid, vsalt, khw);
            if (err == PICO_C_OK) {
                uint8_t digest[crypto_hash_sha256_BYTES];
                crypto_hash_sha256(digest, khw, sizeof(khw));
                pico_c_memzero(khw, sizeof(khw));
                char dhex[17];
                pico_c_hex_encode(digest, 8u, dhex);
                pico_c_memzero(digest, sizeof(digest));
                printf("[KHW_TEST_OK] 32 bytes recebidos, sha256_prefix=%s\n", dhex);
            }
        }
    } else if (strcmp(cmd, "factory-reset-test") == 0) {
        err = pico_c_factory_reset_test(c);
        if (err == PICO_C_OK) printf("[RESET_OK]\n");
    } else {
        fprintf(stderr, "[ERR] Comando desconhecido: %s\n", cmd);
        rc = 2;
    }

    if (err != PICO_C_OK && rc == 0) {
        fprintf(stderr, "[ERR] %s: %s\n", cmd, pico_c_err_str(err));
        rc = 1;
    }

    pico_c_metrics_t m = pico_c_client_last_metrics(c);
    if (m.handshake_us > 0 || m.open_us > 0) {
        printf("[METRICS] open_us=%llu hs_us=%llu enc_us=%llu dec_us=%llu op_total_us=%llu\n",
               (unsigned long long)m.open_us,
               (unsigned long long)m.handshake_us,
               (unsigned long long)m.encrypt_us,
               (unsigned long long)m.decrypt_us,
               (unsigned long long)m.op_total_us);
    }

    pico_c_client_destroy(c);
    return rc;
}
