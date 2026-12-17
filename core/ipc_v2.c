#include <sodium.h>
#include "ipc_v2.h"
#include "vault_service_v2.h"
#include "registro.h"
#include "arquivo.h"
#include "autenticacao.h"
#include "auditoria.h"
#include "transacao.h"
#include "pico_c_client.h"
#include "crypto_v2/vault_v2.h"
#include "hardware_v2/hardware_v2.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IPC_V2_MAX_LINE_LEN 4096

static const char *vs_err_code(int rc) {
    switch (rc) {
        case VS_OK:                         return "OK";
        case VS_ERR_INVALID_STATE:          return "INVALID_STATE";
        case VS_ERR_AUTH_FAILED:            return "AUTH_FAILED";
        case VS_ERR_VAULT_NOT_FOUND:        return "VAULT_NOT_FOUND";
        case VS_ERR_VAULT_CORRUPT:          return "VAULT_CORRUPT";
        case VS_ERR_VAULT_LOCKED:           return "VAULT_LOCKED";
        case VS_ERR_HW_NOT_CONNECTED:       return "HW_NOT_CONNECTED";
        case VS_ERR_HW_VERSION_MISMATCH:    return "HW_VERSION_MISMATCH";
        case VS_ERR_HW_FAILED:              return "HW_FAILED";
        case VS_ERR_HW_TIMEOUT:             return "HW_TIMEOUT";
        case VS_ERR_INVALID_INPUT:          return "INVALID_INPUT";
        case VS_ERR_NOT_FOUND:              return "NOT_FOUND";
        case VS_ERR_CAPACITY_EXCEEDED:      return "CAPACITY_EXCEEDED";
        case VS_ERR_IO:                     return "IO_ERROR";
        case VS_ERR_MEM:                    return "MEM_ERROR";
        case VS_ERR_MIGRATION_FAILED:       return "MIGRATION_FAILED";
        case VS_ERR_RECOVERY_CONFIRMATION:  return "RECOVERY_CONFIRMATION";
        case VS_ERR_DOWNGRADE_REJECTED:     return "DOWNGRADE_REJECTED";
        case VS_ERR_ALREADY_MIGRATED:       return "ALREADY_MIGRATED";
        case VS_ERR_READ_ONLY:              return "READ_ONLY";
        case VS_ERR_CONFLICT:               return "VAULT_CONFLICT";
        case VS_ERR_HW_PHYS_TIMEOUT:        return "PHYS_TIMEOUT";
        case VS_ERR_HW_PHYS_HELD:           return "PHYS_HELD";
        case VS_ERR_HW_PIN_MISMATCH:        return "PIN_MISMATCH";
        case VS_ERR_HW_UNAUTH_HOST:         return "UNAUTH_HOST";
        case VS_ERR_HW_POP_REQUIRED:        return "POP_REQUIRED";
        case VS_ERR_HW_NOT_PROVISIONED:     return "NOT_PROVISIONED";
        case VS_ERR_HW_TEST_FW_REJECTED:    return "TEST_FW_REJECTED";
        case VS_ERR_HW_CRITICAL_FAIL:       return "CRITICAL_FAIL";
        default:                            return "INTERNAL_ERROR";
    }
}

static void print_vs_error(int rc, const char *detail) {
    printf("ERR|%s|%s\n", vs_err_code(rc), detail != NULL ? detail : "Erro na operacao");
    fflush(stdout);
}

static void ipc_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hx[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hx[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static int ipc_hex_decode(const char *hex, uint8_t *out, size_t n) {
    if (hex == NULL || out == NULL || strlen(hex) != n * 2u) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2u, "%02x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    return 1;
}

static void ipc_phys_cb(void *user,
                        hardware_v2_phys_event_t evt,
                        const char *operation,
                        uint32_t timeout_ms) {
    (void)user;
    const char *op = (operation != NULL && operation[0] != '\0') ? operation : "HW_OP";
    switch (evt) {
        case HW_V2_PHYS_WAIT_START:
            printf("EVENT|WAIT_BOOTSEL|%s|%u\n", op, timeout_ms);
            break;
        case HW_V2_PHYS_DONE:
            printf("EVENT|PHYS_DONE|%s\n", op);
            break;
        case HW_V2_PHYS_TIMEOUT:
            printf("EVENT|PHYS_TIMEOUT|%s\n", op);
            break;
        case HW_V2_PHYS_HELD:
            printf("EVENT|PHYS_HELD|%s\n", op);
            break;
        case HW_V2_PHYS_DISCONNECTED:
            printf("EVENT|PHYS_DISCONNECTED|%s\n", op);
            break;
        case HW_V2_PHYS_CANCELLED:
            printf("EVENT|PHYS_CANCELLED|%s\n", op);
            break;
    }
    fflush(stdout);
}

static void ipc_pico_phys_cb(void *user, pico_c_phys_event_t evt) {
    const char *op = (const char *)user;
    if (op == NULL) op = "PICO_OP";
    switch (evt) {
        case PICO_C_PHYS_EVT_WAIT_SINGLE:
        case PICO_C_PHYS_EVT_WAIT_RESET_2X:
            printf("EVENT|WAIT_BOOTSEL|%s|10000\n", op);
            break;
        case PICO_C_PHYS_EVT_DONE:
            printf("EVENT|PHYS_DONE|%s\n", op);
            break;
        case PICO_C_PHYS_EVT_TIMEOUT:
            printf("EVENT|PHYS_TIMEOUT|%s\n", op);
            break;
        case PICO_C_PHYS_EVT_HELD:
            printf("EVENT|PHYS_HELD|%s\n", op);
            break;
        case PICO_C_PHYS_EVT_DISCONNECTED:
            printf("EVENT|PHYS_DISCONNECTED|%s\n", op);
            break;
    }
    fflush(stdout);
}

static int ipc_resolve_hw_client_cfg(const VaultServiceV2Session *s,
                                     char *id_dir_out, size_t id_dir_sz,
                                     const char **out_host_name) {
    if (s != NULL && s->hw_identity_dir[0] != '\0') {
        snprintf(id_dir_out, id_dir_sz, "%s", s->hw_identity_dir);
    } else {
        const char *home = getenv("HOME");
        if (home == NULL || home[0] == '\0') return 0;
        snprintf(id_dir_out, id_dir_sz, "%s/.gerenciador_senhas/pico_hosts", home);
    }
    *out_host_name = (s != NULL && s->hw_host_name[0] != '\0') ? s->hw_host_name : "default";
    return 1;
}

static int map_pico_c_to_vs_err(pico_c_err_t err) {
    switch (err) {
        case PICO_C_OK: return VS_OK;
        case PICO_C_ERR_IO:
        case PICO_C_ERR_DISCONNECTED: return VS_ERR_HW_NOT_CONNECTED;
        case PICO_C_ERR_TIMEOUT: return VS_ERR_HW_TIMEOUT;
        case PICO_C_ERR_PHYS_TIMEOUT: return VS_ERR_HW_PHYS_TIMEOUT;
        case PICO_C_ERR_PHYS_HELD: return VS_ERR_HW_PHYS_HELD;
        case PICO_C_ERR_PIN_MISMATCH:
        case PICO_C_ERR_UNPINNED: return VS_ERR_HW_PIN_MISMATCH;
        case PICO_C_ERR_UNAUTH_HOST:
        case PICO_C_ERR_FORBIDDEN: return VS_ERR_HW_UNAUTH_HOST;
        case PICO_C_ERR_POP_REQUIRED: return VS_ERR_HW_POP_REQUIRED;
        case PICO_C_ERR_NOT_PROVISIONED: return VS_ERR_HW_NOT_PROVISIONED;
        case PICO_C_ERR_TEST_FW_REJECTED: return VS_ERR_HW_TEST_FW_REJECTED;
        case PICO_C_ERR_DOWNGRADE: return VS_ERR_DOWNGRADE_REJECTED;
        case PICO_C_ERR_CRITICAL_FAIL: return VS_ERR_HW_CRITICAL_FAIL;
        case PICO_C_ERR_BAD_PARAM:
        case PICO_C_ERR_STATE: return VS_ERR_INVALID_INPUT;
        default: return VS_ERR_HW_FAILED;
    }
}

static void print_b64(const char *str) {
    if (str == NULL || str[0] == '\0') return;
    size_t len = strlen(str);
    size_t max_b64 = sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_ORIGINAL);
    char *b64 = (char *)malloc(max_b64);
    if (b64 != NULL) {
        sodium_bin2base64(b64, max_b64, (const unsigned char *)str, len, sodium_base64_VARIANT_ORIGINAL);
        printf("%s", b64);
        sodium_memzero(b64, max_b64);
        free(b64);
    }
}

static int decode_b64_field(const char *b64_in, char *out, size_t out_max) {
    if (b64_in == NULL || out == NULL || out_max == 0) return 0;
    size_t in_len = strlen(b64_in);
    if (in_len == 0) {
        out[0] = '\0';
        return 1;
    }
    size_t bin_len = 0;
    if (sodium_base642bin((unsigned char *)out, out_max - 1,
                          b64_in, in_len,
                          NULL, &bin_len, NULL,
                          sodium_base64_VARIANT_ORIGINAL) != 0) {
        sodium_memzero(out, out_max);
        return 0;
    }
    if (bin_len > 0 && memchr(out, '\0', bin_len) != NULL) {
        sodium_memzero(out, out_max);
        return 0;
    }
    out[bin_len] = '\0';
    return 1;
}

/* Lê uma linha com segurança de enquadramento: detecta bytes NUL brutos e drena linhas excedentes até '\n'/EOF. */
static int read_ipc_line(char *buf, size_t buf_size, int *out_too_large, int *out_has_nul) {
    if (out_too_large) *out_too_large = 0;
    if (out_has_nul) *out_has_nul = 0;
    if (buf == NULL || buf_size == 0) return 0;

    size_t pos = 0;
    int ch;
    int saw_any = 0;
    while ((ch = fgetc(stdin)) != EOF) {
        saw_any = 1;
        if (ch == '\n') {
            break;
        }
        if (ch == '\0') {
            if (out_has_nul) *out_has_nul = 1;
        }
        if (pos < buf_size - 1) {
            buf[pos++] = (char)ch;
        } else {
            if (out_too_large) *out_too_large = 1;
            while ((ch = fgetc(stdin)) != EOF && ch != '\n') {}
            break;
        }
    }
    if (!saw_any && ch == EOF) {
        return 0;
    }
    if (pos > 0 && buf[pos - 1] == '\r') {
        pos--;
    }
    buf[pos] = '\0';
    return 1;
}

static int read_b64_stdin_line(char *out, size_t out_max) {
    char line[IPC_V2_MAX_LINE_LEN];
    int too_large = 0;
    int has_nul = 0;
    if (!read_ipc_line(line, sizeof(line), &too_large, &has_nul) || too_large || has_nul) {
        sodium_memzero(line, sizeof(line));
        return 0;
    }
    int ok = decode_b64_field(line, out, out_max);
    sodium_memzero(line, sizeof(line));
    return ok;
}

static int parse_int_strict(const char *s, int *out_val) {
    if (s == NULL || s[0] == '\0' || out_val == NULL) return 0;
    char *endptr = NULL;
    errno = 0;
    long v = strtol(s, &endptr, 10);
    if (errno != 0 || endptr == s || *endptr != '\0' || v < 0 || v > INT_MAX) {
        return 0;
    }
    *out_val = (int)v;
    return 1;
}

/* =========================================================================
 * MODO ONE-SHOT (--ipc-v2): Compatibilidade V1 integral + Status/Probe
 * ========================================================================= */
int ipc_v2_run_oneshot(void) {
    char comando[512] = {0};
    if (fgets(comando, sizeof(comando), stdin) == NULL) {
        printf("ERR|PROTO_ERROR|Falha ao ler comando IPC\n");
        fflush(stdout);
        return 1;
    }
    comando[strcspn(comando, "\r\n")] = '\0';

    if (strcmp(comando, "VAULT_STATUS") == 0) {
        char base_dir[1024];
        int ver = 0;
        if (vault_service_v2_resolve_base_dir(base_dir, sizeof(base_dir)) != VS_OK) {
            print_vs_error(VS_ERR_IO, "Diretorio do cofre indisponivel");
            return 1;
        }
        int rc = vault_service_v2_status(base_dir, &ver);
        if (rc != VS_OK) {
            print_vs_error(rc, "Falha ao verificar status do cofre");
            return 1;
        }
        printf("OK|%s\n", ver == 2 ? "V2" : (ver == 1 ? "V1" : "EMPTY"));
        fflush(stdout);
        return 0;
    }

    if (strcmp(comando, "PROBE_HW") == 0 || strncmp(comando, "PROBE_HW|", 9) == 0) {
        char port[256] = {0};
        int ver = 0;
        if (strncmp(comando, "PROBE_HW|", 9) == 0) {
            if (!decode_b64_field(comando + 9, port, sizeof(port)) || port[0] == '\0') {
                print_vs_error(VS_ERR_INVALID_INPUT, "Porta serial invalida");
                return 1;
            }
        } else if (vault_service_v2_resolve_serial_port(port, sizeof(port)) != VS_OK) {
            print_vs_error(VS_ERR_IO, "Porta serial invalida");
            return 1;
        }
        int rc = vault_service_v2_probe_hw(port, 1500, &ver);
        if (rc != VS_OK) {
            print_vs_error(rc, "Falha na sonda de hardware");
            return 1;
        }
        printf("OK|%s\n", ver == 2 ? "V2" : (ver == 1 ? "V1" : "NONE"));
        fflush(stdout);
        return 0;
    }

    if (strcmp(comando, "AUTH") == 0) {
        char senha_mestra[128] = {0};
        if (!read_b64_stdin_line(senha_mestra, sizeof(senha_mestra)) ||
            !autenticar_com_senha(senha_mestra)) {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            fflush(stdout);
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));
        sodium_memzero(chave_mestra, sizeof(chave_mestra));
        printf("OK\n");
        fflush(stdout);
        return 0;
    }

    if (strcmp(comando, "LIST") == 0) {
        char senha_mestra[128] = {0};
        if (!read_b64_stdin_line(senha_mestra, sizeof(senha_mestra)) ||
            !autenticar_com_senha(senha_mestra)) {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            fflush(stdout);
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1) {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            fflush(stdout);
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        printf("OK\n");
        for (size_t i = 0; i < banco.tamanho; i++) {
            if (banco.itens[i].ativo) {
                printf("ITEM|%d|", banco.itens[i].id);
                print_b64(banco.itens[i].servico);
                printf("|");
                print_b64(banco.itens[i].user);
                printf("|");
                print_b64(banco.itens[i].senha);
                printf("\n");
            }
        }
        printf("END\n");
        fflush(stdout);

        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));
        return 0;
    }

    if (strcmp(comando, "ADD") == 0) {
        char senha_mestra[128] = {0};
        char servico[sizeof(((Registro *)0)->servico)] = {0};
        char user[sizeof(((Registro *)0)->user)] = {0};
        char senha[sizeof(((Registro *)0)->senha)] = {0};

        if (!read_b64_stdin_line(senha_mestra, sizeof(senha_mestra)) ||
            !read_b64_stdin_line(servico, sizeof(servico)) ||
            !read_b64_stdin_line(user, sizeof(user)) ||
            !read_b64_stdin_line(senha, sizeof(senha)) ||
            !autenticar_com_senha(senha_mestra)) {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            sodium_memzero(senha, sizeof(senha));
            printf("ERR|AUTH_FAILED|Falha de autenticacao ou leitura de dados\n");
            fflush(stdout);
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1) {
            sodium_memzero(senha, sizeof(senha));
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            fflush(stdout);
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int id_livre = retorna_id(&banco);
        if (!banco_garantir_capacidade(&banco, (size_t)id_livre + 1)) {
            banco_liberar(&banco);
            cofre_liberar_lock(lock_fd);
            sodium_memzero(senha, sizeof(senha));
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|CAPACITY_EXCEEDED|Limite maximo do cofre atingido\n");
            fflush(stdout);
            return 1;
        }

        Registro *novo = &banco.itens[id_livre];
        novo->id = id_livre;
        snprintf(novo->servico, sizeof(novo->servico), "%s", servico);
        snprintf(novo->user, sizeof(novo->user), "%s", user);
        snprintf(novo->senha, sizeof(novo->senha), "%s", senha);
        novo->ativo = 1;
        if ((size_t)id_livre >= banco.tamanho) {
            banco.tamanho = (size_t)id_livre + 1;
        }

        int ok = salvar_banco(&banco);
        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(senha, sizeof(senha));
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!ok) {
            printf("ERR|SAVE_FAILED|Erro ao salvar cofre em disco\n");
            fflush(stdout);
            return 1;
        }
        printf("OK\n");
        fflush(stdout);
        return 0;
    }

    if (strcmp(comando, "EDIT") == 0) {
        char senha_mestra[128] = {0};
        char id_str[32] = {0};
        char servico[sizeof(((Registro *)0)->servico)] = {0};
        char user[sizeof(((Registro *)0)->user)] = {0};
        char senha[sizeof(((Registro *)0)->senha)] = {0};

        if (!read_b64_stdin_line(senha_mestra, sizeof(senha_mestra)) ||
            fgets(id_str, sizeof(id_str), stdin) == NULL ||
            !read_b64_stdin_line(servico, sizeof(servico)) ||
            !read_b64_stdin_line(user, sizeof(user)) ||
            !read_b64_stdin_line(senha, sizeof(senha)) ||
            !autenticar_com_senha(senha_mestra)) {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            sodium_memzero(senha, sizeof(senha));
            printf("ERR|AUTH_FAILED|Falha de autenticacao ou leitura de dados\n");
            fflush(stdout);
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));
        id_str[strcspn(id_str, "\r\n")] = '\0';

        int id_alvo = -1;
        if (!parse_int_strict(id_str, &id_alvo)) {
            sodium_memzero(senha, sizeof(senha));
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|INVALID_ID|ID invalido\n");
            fflush(stdout);
            return 1;
        }

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1) {
            sodium_memzero(senha, sizeof(senha));
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            fflush(stdout);
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int encontrado = 0;
        for (size_t i = 0; i < banco.tamanho; i++) {
            if (banco.itens[i].id == id_alvo && banco.itens[i].ativo) {
                snprintf(banco.itens[i].servico, sizeof(banco.itens[i].servico), "%s", servico);
                snprintf(banco.itens[i].user, sizeof(banco.itens[i].user), "%s", user);
                snprintf(banco.itens[i].senha, sizeof(banco.itens[i].senha), "%s", senha);
                encontrado = 1;
                break;
            }
        }

        int ok = encontrado ? salvar_banco(&banco) : 0;
        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(senha, sizeof(senha));
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!encontrado) {
            printf("ERR|NOT_FOUND|Registro nao encontrado\n");
            fflush(stdout);
            return 1;
        }
        if (!ok) {
            printf("ERR|SAVE_FAILED|Erro ao salvar cofre em disco\n");
            fflush(stdout);
            return 1;
        }
        printf("OK\n");
        fflush(stdout);
        return 0;
    }

    if (strcmp(comando, "DELETE") == 0) {
        char senha_mestra[128] = {0};
        char id_str[32] = {0};

        if (!read_b64_stdin_line(senha_mestra, sizeof(senha_mestra)) ||
            fgets(id_str, sizeof(id_str), stdin) == NULL ||
            !autenticar_com_senha(senha_mestra)) {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            fflush(stdout);
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));
        id_str[strcspn(id_str, "\r\n")] = '\0';

        int id_alvo = -1;
        if (!parse_int_strict(id_str, &id_alvo)) {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|INVALID_ID|ID invalido\n");
            fflush(stdout);
            return 1;
        }

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1) {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            fflush(stdout);
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int encontrado = 0;
        for (size_t i = 0; i < banco.tamanho; i++) {
            if (banco.itens[i].id == id_alvo && banco.itens[i].ativo) {
                banco.itens[i].ativo = 0;
                sodium_memzero(banco.itens[i].senha, sizeof(banco.itens[i].senha));
                encontrado = 1;
                break;
            }
        }

        int ok = encontrado ? salvar_banco(&banco) : 0;
        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!encontrado) {
            printf("ERR|NOT_FOUND|Registro nao encontrado\n");
            fflush(stdout);
            return 1;
        }
        if (!ok) {
            printf("ERR|SAVE_FAILED|Erro ao salvar cofre em disco\n");
            fflush(stdout);
            return 1;
        }
        printf("OK\n");
        fflush(stdout);
        return 0;
    }

    if (strcmp(comando, "AUDIT") == 0) {
        char senha_mestra[128] = {0};
        if (!read_b64_stdin_line(senha_mestra, sizeof(senha_mestra)) ||
            !autenticar_com_senha(senha_mestra)) {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            fflush(stdout);
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1) {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            fflush(stdout);
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int total_ativos = 0, fracas = 0, medias = 0, fortes = 0, muito_fortes = 0, repetidas = 0;
        for (size_t i = 0; i < banco.tamanho; i++) {
            if (!banco.itens[i].ativo) continue;
            total_ativos++;
            AnaliseSenha a = auditar_senha_individual(banco.itens[i].senha);
            if (a.pontuacao == 1) fracas++;
            else if (a.pontuacao == 2) medias++;
            else if (a.pontuacao == 3) fortes++;
            else muito_fortes++;

            for (size_t j = i + 1; j < banco.tamanho; j++) {
                if (banco.itens[j].ativo && strcmp(banco.itens[i].senha, banco.itens[j].senha) == 0) {
                    repetidas++;
                    break;
                }
            }
        }

        printf("OK\n");
        printf("AUDIT|%d|%d|%d|%d|%d|%d\n", total_ativos, fracas, medias, fortes, muito_fortes, repetidas);
        fflush(stdout);

        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));
        return 0;
    }

    if (strcmp(comando, "EXPORT_CSV") == 0) {
        char senha_mestra[128] = {0};
        char caminho_csv[1024] = {0};
        if (!read_b64_stdin_line(senha_mestra, sizeof(senha_mestra)) ||
            !read_b64_stdin_line(caminho_csv, sizeof(caminho_csv)) ||
            !autenticar_com_senha(senha_mestra)) {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Falha de autenticacao ou leitura de dados\n");
            fflush(stdout);
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1) {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            fflush(stdout);
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);
        int ok = exportar_banco_csv(&banco, caminho_csv);
        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        printf("%s\n", ok ? "OK" : "ERR|EXPORT_FAILED|Erro ao exportar CSV");
        fflush(stdout);
        return ok ? 0 : 1;
    }

    if (strcmp(comando, "BACKUP") == 0) {
        char senha_mestra[128] = {0};
        char pasta_dest[1024] = {0};
        if (!read_b64_stdin_line(senha_mestra, sizeof(senha_mestra)) ||
            !read_b64_stdin_line(pasta_dest, sizeof(pasta_dest)) ||
            !autenticar_com_senha(senha_mestra)) {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Falha de autenticacao ou leitura de dados\n");
            fflush(stdout);
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1) {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            fflush(stdout);
            return 1;
        }

        int ok = exportar_backup_criptografado(pasta_dest);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        printf("%s\n", ok ? "OK" : "ERR|BACKUP_FAILED|Erro ao exportar backup");
        fflush(stdout);
        return ok ? 0 : 1;
    }

    if (strcmp(comando, "CHANGE_MASTER") == 0) {
        char senha_atual[128] = {0};
        char senha_nova[128] = {0};
        if (!read_b64_stdin_line(senha_atual, sizeof(senha_atual)) ||
            !read_b64_stdin_line(senha_nova, sizeof(senha_nova))) {
            sodium_memzero(senha_atual, sizeof(senha_atual));
            sodium_memzero(senha_nova, sizeof(senha_nova));
            printf("ERR|PROTO_ERROR|Falha ao ler dados de nova senha\n");
            fflush(stdout);
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        int ok = alterar_senha_mestra_direto(&banco, senha_atual, senha_nova);

        sodium_memzero(senha_atual, sizeof(senha_atual));
        sodium_memzero(senha_nova, sizeof(senha_nova));
        banco_liberar(&banco);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        printf("%s\n", ok ? "OK" : "ERR|CHANGE_FAILED|Falha ao alterar senha mestra");
        fflush(stdout);
        return ok ? 0 : 1;
    }

    printf("ERR|UNKNOWN_COMMAND|Comando IPC desconhecido\n");
    fflush(stdout);
    return 1;
}

/* =========================================================================
 * MODO SESSAO PERSISTENTE (--ipc-v2 --session): Linha unica delimitada por |
 * ========================================================================= */
static int split_pipe_fields(char *line, char *fields[], int max_fields) {
    int count = 0;
    char *p = line;
    fields[count++] = p;
    while (*p != '\0') {
        if (*p == '|') {
            *p = '\0';
            if (count >= max_fields) {
                return -1; /* Campos em excesso */
            }
            fields[count++] = p + 1;
        }
        p++;
    }
    return count;
}

int ipc_v2_run_session(void) {
    VaultServiceV2Session session;
    if (vault_service_v2_session_init(&session) != VS_OK) {
        return 1;
    }
    vault_service_v2_set_phys_callback(&session, ipc_phys_cb, NULL);

    char line[IPC_V2_MAX_LINE_LEN];
    int too_large = 0;
    int has_nul = 0;
    while (read_ipc_line(line, sizeof(line), &too_large, &has_nul)) {
        if (too_large) {
            sodium_memzero(line, sizeof(line));
            printf("ERR|MSG_TOO_LARGE|Mensagem excede o limite de %d bytes\n", IPC_V2_MAX_LINE_LEN - 1);
            fflush(stdout);
            continue;
        }
        if (has_nul) {
            sodium_memzero(line, sizeof(line));
            printf("ERR|PROTO_ERROR|Byte nulo proibido na mensagem\n");
            fflush(stdout);
            continue;
        }

        if (line[0] == '\0') {
            printf("ERR|PROTO_ERROR|Linha vazia\n");
            fflush(stdout);
            continue;
        }

        char *fields[8];
        int nfields = split_pipe_fields(line, fields, 8);
        if (nfields <= 0) {
            sodium_memzero(line, sizeof(line));
            printf("ERR|PROTO_ERROR|Formato de mensagem invalido\n");
            fflush(stdout);
            continue;
        }

        const char *cmd = fields[0];

        if (strcmp(cmd, "PING") == 0 && nfields == 1) {
            printf("OK|PROTO_V2\n");
            fflush(stdout);
        } else if (strcmp(cmd, "QUIT") == 0 && nfields == 1) {
            printf("OK\n");
            fflush(stdout);
            sodium_memzero(line, sizeof(line));
            break;
        } else if (strcmp(cmd, "VAULT_STATUS") == 0 && nfields == 1) {
            char base_dir[1024];
            int ver = 0;
            int rc = vault_service_v2_resolve_base_dir(base_dir, sizeof(base_dir));
            if (rc == VS_OK) rc = vault_service_v2_status(base_dir, &ver);
            if (rc != VS_OK) {
                print_vs_error(rc, "Falha ao verificar status do cofre");
            } else {
                printf("OK|%s\n", ver == 2 ? "V2" : (ver == 1 ? "V1" : "EMPTY"));
                fflush(stdout);
            }
        } else if (strcmp(cmd, "PROBE_HW") == 0 && (nfields == 1 || nfields == 2)) {
            char port[256] = {0};
            int ok_port = 1;
            if (nfields == 2) {
                ok_port = decode_b64_field(fields[1], port, sizeof(port));
            } else {
                ok_port = (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK);
            }
            if (!ok_port || port[0] == '\0') {
                print_vs_error(VS_ERR_INVALID_INPUT, "Porta serial invalida");
            } else {
                int ver = 0;
                int rc = vault_service_v2_probe_hw(port, 1500, &ver);
                if (rc != VS_OK) {
                    print_vs_error(rc, "Falha ao sondar dispositivo");
                } else {
                    printf("OK|%s\n", ver == 2 ? "V2" : (ver == 1 ? "V1" : "NONE"));
                    fflush(stdout);
                }
            }
        } else if (strcmp(cmd, "AUTH_V2") == 0 && nfields == 2) {
            char password[128] = {0};
            char base_dir[1024] = {0};
            char port[256] = {0};
            if (!decode_b64_field(fields[1], password, sizeof(password))) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Base64 invalido");
            } else if (vault_service_v2_resolve_base_dir(base_dir, sizeof(base_dir)) != VS_OK ||
                       vault_service_v2_resolve_serial_port(port, sizeof(port)) != VS_OK) {
                print_vs_error(VS_ERR_IO, "Falha ao resolver caminhos do cofre");
            } else {
                int rc = vault_service_v2_auth_hw(&session, base_dir, port, password);
                if (rc != VS_OK) print_vs_error(rc, "Falha na autenticacao V2");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(password, sizeof(password));
        } else if (strcmp(cmd, "LOCK_V2") == 0 && nfields == 1) {
            int rc = vault_service_v2_lock(&session);
            if (rc != VS_OK) print_vs_error(rc, "Nao foi possivel bloquear a sessao");
            else {
                printf("OK\n");
                fflush(stdout);
            }
        } else if (strcmp(cmd, "LIST_V2") == 0 && nfields == 1) {
            if ((session.state != VS_STATE_UNLOCKED_HW && session.state != VS_STATE_UNLOCKED_RECOVERY) ||
                !session.has_banco) {
                print_vs_error(VS_ERR_INVALID_STATE, "Sessao nao desbloqueada");
            } else {
                printf("OK\n");
                for (size_t i = 0; i < session.banco.tamanho; i++) {
                    if (session.banco.itens[i].ativo) {
                        printf("ITEM|%d|", session.banco.itens[i].id);
                        print_b64(session.banco.itens[i].servico);
                        printf("|");
                        print_b64(session.banco.itens[i].user);
                        printf("|");
                        print_b64(session.banco.itens[i].senha);
                        printf("\n");
                    }
                }
                printf("END\n");
                fflush(stdout);
            }
        } else if (strcmp(cmd, "ADD_V2") == 0 && nfields == 4) {
            char servico[sizeof(((Registro *)0)->servico)] = {0};
            char user[sizeof(((Registro *)0)->user)] = {0};
            char senha[sizeof(((Registro *)0)->senha)] = {0};
            if (!decode_b64_field(fields[1], servico, sizeof(servico)) ||
                !decode_b64_field(fields[2], user, sizeof(user)) ||
                !decode_b64_field(fields[3], senha, sizeof(senha))) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Payload Base64 invalido ou excede limite");
            } else {
                int new_id = -1;
                int rc = vault_service_v2_add(&session, servico, user, senha, &new_id);
                if (rc != VS_OK) print_vs_error(rc, "Falha ao adicionar registro");
                else {
                    printf("OK|%d\n", new_id);
                    fflush(stdout);
                }
            }
            sodium_memzero(senha, sizeof(senha));
        } else if (strcmp(cmd, "UPDATE_V2") == 0 && nfields == 5) {
            int id = -1;
            char servico[sizeof(((Registro *)0)->servico)] = {0};
            char user[sizeof(((Registro *)0)->user)] = {0};
            char senha[sizeof(((Registro *)0)->senha)] = {0};
            if (!parse_int_strict(fields[1], &id) ||
                !decode_b64_field(fields[2], servico, sizeof(servico)) ||
                !decode_b64_field(fields[3], user, sizeof(user)) ||
                !decode_b64_field(fields[4], senha, sizeof(senha))) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para atualizacao");
            } else {
                int rc = vault_service_v2_update(&session, id, servico, user, senha);
                if (rc != VS_OK) print_vs_error(rc, "Falha ao atualizar registro");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(senha, sizeof(senha));
        } else if (strcmp(cmd, "DELETE_V2") == 0 && nfields == 2) {
            int id = -1;
            if (!parse_int_strict(fields[1], &id)) {
                print_vs_error(VS_ERR_INVALID_INPUT, "ID invalido");
            } else {
                int rc = vault_service_v2_delete(&session, id);
                if (rc != VS_OK) print_vs_error(rc, "Falha ao remover registro");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
        } else if (strcmp(cmd, "AUDIT_V2") == 0 && nfields == 1) {
            int total = 0, fracas = 0, medias = 0, fortes = 0, muito_fortes = 0, repetidas = 0;
            int rc = vault_service_v2_audit(&session, &total, &fracas, &medias, &fortes, &muito_fortes, &repetidas);
            if (rc != VS_OK) print_vs_error(rc, "Falha ao executar auditoria");
            else {
                printf("OK\nAUDIT|%d|%d|%d|%d|%d|%d\n", total, fracas, medias, fortes, muito_fortes, repetidas);
                fflush(stdout);
            }
        } else if (strcmp(cmd, "CHANGE_MASTER_V2") == 0 && nfields == 3) {
            char cur_pw[128] = {0};
            char new_pw[128] = {0};
            if (!decode_b64_field(fields[1], cur_pw, sizeof(cur_pw)) ||
                !decode_b64_field(fields[2], new_pw, sizeof(new_pw))) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Base64 invalido");
            } else {
                int rc = vault_service_v2_change_master(&session, cur_pw, new_pw);
                if (rc != VS_OK) print_vs_error(rc, "Falha ao alterar senha mestra");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(cur_pw, sizeof(cur_pw));
            sodium_memzero(new_pw, sizeof(new_pw));
        } else if ((strcmp(cmd, "RECOVERY_BEGIN") == 0 || strcmp(cmd, "RECOVERY_UNLOCK") == 0) && nfields == 2) {
            char mnemonic[BIP39_MAX_MNEMONIC_LEN] = {0};
            char base_dir[1024] = {0};
            if (!decode_b64_field(fields[1], mnemonic, sizeof(mnemonic))) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Base64 invalido");
            } else if (vault_service_v2_resolve_base_dir(base_dir, sizeof(base_dir)) != VS_OK) {
                print_vs_error(VS_ERR_IO, "Falha ao resolver diretorio do cofre");
            } else {
                int rc = vault_service_v2_recovery_unlock(&session, base_dir, mnemonic);
                if (rc != VS_OK) print_vs_error(rc, "Falha na recuperacao emergencial");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(mnemonic, sizeof(mnemonic));
        } else if (strcmp(cmd, "RECOVERY_ABORT") == 0 && nfields == 1) {
            int rc = vault_service_v2_recovery_abort(&session);
            if (rc != VS_OK) print_vs_error(rc, "Nenhuma sessao de recuperacao ativa");
            else {
                printf("OK\n");
                fflush(stdout);
            }
        } else if (strcmp(cmd, "REPROVISION_PREPARE") == 0 && (nfields == 3 || nfields == 4)) {
            char pw[128] = {0};
            char confirm[128] = {0};
            char port[256] = {0};
            int ok_args = decode_b64_field(fields[1], pw, sizeof(pw)) &&
                          decode_b64_field(fields[2], confirm, sizeof(confirm));
            if (ok_args) {
                if (nfields == 4) ok_args = decode_b64_field(fields[3], port, sizeof(port));
                else ok_args = (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK);
            }
            if (!ok_args) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para reprovisionamento");
            } else {
                int rc = vault_service_v2_reprovision_prepare(&session, port, pw, confirm);
                if (rc != VS_OK) print_vs_error(rc, "Falha ao preparar reprovisionamento");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(pw, sizeof(pw));
            sodium_memzero(confirm, sizeof(confirm));
        } else if (strcmp(cmd, "REPROVISION_COMMIT") == 0 && nfields == 1) {
            int rc = vault_service_v2_reprovision_commit(&session);
            if (rc != VS_OK) print_vs_error(rc, "Falha ao persistir reprovisionamento");
            else {
                printf("OK\n");
                fflush(stdout);
            }
        } else if (strcmp(cmd, "MIGRATE_BEGIN") == 0 && (nfields == 2 || nfields == 4)) {
            char pw[128] = {0};
            char base_dir[1024] = {0};
            char v1_port[256] = {0};
            char v2_port[256] = {0};
            char mnemonic[BIP39_MAX_MNEMONIC_LEN] = {0};
            int ok_args = decode_b64_field(fields[1], pw, sizeof(pw)) &&
                          (vault_service_v2_resolve_base_dir(base_dir, sizeof(base_dir)) == VS_OK);
            if (ok_args) {
                if (nfields == 4) {
                    ok_args = decode_b64_field(fields[2], v1_port, sizeof(v1_port)) &&
                              decode_b64_field(fields[3], v2_port, sizeof(v2_port));
                } else {
                    ok_args = (vault_service_v2_resolve_serial_port(v1_port, sizeof(v1_port)) == VS_OK) &&
                              (vault_service_v2_resolve_serial_port(v2_port, sizeof(v2_port)) == VS_OK);
                }
            }
            if (!ok_args) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para migracao");
            } else {
                int rc = vault_service_v2_migrate_begin(&session, base_dir, v1_port, v2_port, pw, mnemonic, sizeof(mnemonic));
                if (rc != VS_OK) {
                    print_vs_error(rc, "Falha ao iniciar migracao V1->V2");
                } else {
                    printf("OK|");
                    print_b64(mnemonic);
                    printf("\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(pw, sizeof(pw));
            sodium_memzero(mnemonic, sizeof(mnemonic));
        } else if (strcmp(cmd, "MIGRATE_CONFIRM_RECOVERY") == 0 && nfields == 2) {
            char confirm[BIP39_MAX_MNEMONIC_LEN] = {0};
            if (!decode_b64_field(fields[1], confirm, sizeof(confirm))) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Base64 invalido");
            } else {
                int rc = vault_service_v2_migrate_confirm_recovery(&session, confirm);
                if (rc != VS_OK) print_vs_error(rc, "Confirmacao da Recovery Key falhou");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(confirm, sizeof(confirm));
        } else if (strcmp(cmd, "MIGRATE_COMMIT") == 0 && nfields == 1) {
            int rc = vault_service_v2_migrate_commit(&session);
            if (rc != VS_OK) print_vs_error(rc, "Falha ao concluir migracao");
            else {
                printf("OK\n");
                fflush(stdout);
            }
        } else if (strcmp(cmd, "MIGRATE_ABORT") == 0 && nfields == 1) {
            int rc = vault_service_v2_migrate_abort(&session);
            if (rc != VS_OK) print_vs_error(rc, "Nenhuma migracao pendente");
            else {
                printf("OK\n");
                fflush(stdout);
            }
        } else if (strcmp(cmd, "VAULT_HW_POLICY") == 0 && nfields == 1) {
            char base_dir[1024];
            int ver = 0;
            int rc = vault_service_v2_resolve_base_dir(base_dir, sizeof(base_dir));
            if (rc == VS_OK) rc = vault_service_v2_status(base_dir, &ver);
            if (rc != VS_OK) {
                print_vs_error(rc, "Falha ao consultar politica do cofre");
            } else if (ver != 2) {
                printf("OK|NONE\n");
                fflush(stdout);
            } else {
                char vpath[1100];
                snprintf(vpath, sizeof(vpath), "%s/vault.dat", base_dir);
                FILE *fp = fopen(vpath, "rb");
                if (!fp) {
                    print_vs_error(VS_ERR_IO, "Falha ao abrir vault.dat");
                } else {
                    fseek(fp, 0, SEEK_END);
                    long sz = ftell(fp);
                    fseek(fp, 0, SEEK_SET);
                    uint8_t *buf = (sz > 0) ? (uint8_t *)malloc((size_t)sz) : NULL;
                    if (!buf || fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
                        free(buf);
                        fclose(fp);
                        print_vs_error(VS_ERR_IO, "Falha ao ler vault.dat");
                    } else {
                        fclose(fp);
                        VaultV2Container vc;
                        if (vault_v2_deserialize(buf, (size_t)sz, &vc) != 0) {
                            sodium_memzero(buf, (size_t)sz);
                            free(buf);
                            print_vs_error(VS_ERR_VAULT_CORRUPT, "Cofre V2 corrompido");
                        } else {
                            sodium_memzero(buf, (size_t)sz);
                            free(buf);
                            uint8_t p_dev[32];
                            int has_strict = 0;
                            if (vault_v2_get_hw_identity(&vc, p_dev, &has_strict) != 0) {
                                print_vs_error(VS_ERR_VAULT_CORRUPT, "Slot 2 invalido");
                            } else if (has_strict) {
                                char phex[65];
                                ipc_hex_encode(p_dev, 32u, phex);
                                printf("OK|STRICT|%s\n", phex);
                                fflush(stdout);
                            } else {
                                printf("OK|LEGACY_UPGRADE_REQUIRED\n");
                                fflush(stdout);
                            }
                            sodium_memzero(p_dev, sizeof(p_dev));
                            vault_v2_free(&vc);
                        }
                    }
                }
            }
        } else if (strcmp(cmd, "PROBE_PROTO") == 0 && (nfields == 1 || nfields == 2)) {
            char port[256] = {0};
            int ok_port = (nfields == 2)
                              ? decode_b64_field(fields[1], port, sizeof(port))
                              : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK);
            if (!ok_port || port[0] == '\0') {
                print_vs_error(VS_ERR_INVALID_INPUT, "Porta serial invalida");
            } else {
                hardware_v2_detected_proto_t proto = HW_V2_PROTO_UNKNOWN;
                int hrc = hardware_v2_probe_protocol(port, 1500u, &proto);
                if (hrc != HARDWARE_V2_OK) {
                    print_vs_error(VS_ERR_HW_NOT_CONNECTED, "Falha ao sondar protocolo");
                } else {
                    const char *pname = "UNKNOWN";
                    if (proto == HW_V2_PROTO_PICOV02M) pname = "PICOV02M";
                    else if (proto == HW_V2_PROTO_PICOV02M_TEST) pname = "PICOV02M_TEST";
                    else if (proto == HW_V2_PROTO_PICOV02_LEGACY) pname = "PICOV02_LEGACY";
                    else if (proto == HW_V2_PROTO_V1_LEGACY) pname = "V1_LEGACY";
                    printf("OK|%s\n", pname);
                    fflush(stdout);
                }
            }
        } else if (strcmp(cmd, "HW_CLIENT_CONFIG") == 0 && nfields == 3) {
            char id_dir[1024] = {0};
            char host_name[64] = {0};
            if (!decode_b64_field(fields[1], id_dir, sizeof(id_dir)) ||
                !decode_b64_field(fields[2], host_name, sizeof(host_name))) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros Base64 invalidos");
            } else {
                int rc = vault_service_v2_set_hw_client_config(&session, id_dir, host_name);
                if (rc != VS_OK) print_vs_error(rc, "Falha ao configurar cliente hardware");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
        } else if (strcmp(cmd, "HW_UPGRADE_STRICT") == 0 && (nfields == 4 || nfields == 5)) {
            char pw[128] = {0}, confirm[128] = {0}, phex[65] = {0}, port[256] = {0};
            uint8_t p_dev[32];
            int ok = decode_b64_field(fields[1], pw, sizeof(pw)) &&
                     decode_b64_field(fields[2], confirm, sizeof(confirm)) &&
                     decode_b64_field(fields[3], phex, sizeof(phex)) &&
                     ipc_hex_decode(phex, p_dev, 32u);
            if (ok) {
                ok = (nfields == 5)
                         ? decode_b64_field(fields[4], port, sizeof(port))
                         : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK);
            }
            if (!ok) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para HW_UPGRADE_STRICT");
            } else {
                int rc = vault_service_v2_upgrade_hw_strict(&session, port, p_dev, pw, confirm);
                if (rc != VS_OK) print_vs_error(rc, "Falha ao atualizar cofre para PICOV02M");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(pw, sizeof(pw));
            sodium_memzero(confirm, sizeof(confirm));
            sodium_memzero(p_dev, sizeof(p_dev));
        } else if (strcmp(cmd, "VAULT_CREATE_STRICT") == 0 && (nfields == 4 || nfields == 5)) {
            char pw[128] = {0}, confirm[128] = {0}, phex[65] = {0}, port[256] = {0}, base_dir[1024] = {0};
            char mnemonic[BIP39_MAX_MNEMONIC_LEN] = {0};
            uint8_t p_dev[32];
            int ok = decode_b64_field(fields[1], pw, sizeof(pw)) &&
                     decode_b64_field(fields[2], confirm, sizeof(confirm)) &&
                     decode_b64_field(fields[3], phex, sizeof(phex)) &&
                     ipc_hex_decode(phex, p_dev, 32u) &&
                     (vault_service_v2_resolve_base_dir(base_dir, sizeof(base_dir)) == VS_OK);
            if (ok) {
                ok = (nfields == 5)
                         ? decode_b64_field(fields[4], port, sizeof(port))
                         : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK);
            }
            if (!ok) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para VAULT_CREATE_STRICT");
            } else {
                int rc = vault_service_v2_create_strict(&session, base_dir, port, p_dev, pw, confirm,
                                                        mnemonic, sizeof(mnemonic));
                if (rc != VS_OK) {
                    print_vs_error(rc, "Falha ao criar cofre V2 PICOV02M");
                } else {
                    printf("OK|");
                    print_b64(mnemonic);
                    printf("\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(pw, sizeof(pw));
            sodium_memzero(confirm, sizeof(confirm));
            sodium_memzero(p_dev, sizeof(p_dev));
            sodium_memzero(mnemonic, sizeof(mnemonic));
        } else if (strcmp(cmd, "REPROVISION_PREPARE_STRICT") == 0 && (nfields == 4 || nfields == 5)) {
            char pw[128] = {0}, confirm[128] = {0}, phex[65] = {0}, port[256] = {0};
            uint8_t p_dev[32];
            int ok = decode_b64_field(fields[1], pw, sizeof(pw)) &&
                     decode_b64_field(fields[2], confirm, sizeof(confirm)) &&
                     decode_b64_field(fields[3], phex, sizeof(phex)) &&
                     ipc_hex_decode(phex, p_dev, 32u);
            if (ok) {
                ok = (nfields == 5)
                         ? decode_b64_field(fields[4], port, sizeof(port))
                         : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK);
            }
            if (!ok) {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para REPROVISION_PREPARE_STRICT");
            } else {
                int rc = vault_service_v2_reprovision_prepare_strict(&session, port, p_dev, pw, confirm);
                if (rc != VS_OK) print_vs_error(rc, "Falha ao preparar reprovisionamento estrito");
                else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
            sodium_memzero(pw, sizeof(pw));
            sodium_memzero(confirm, sizeof(confirm));
            sodium_memzero(p_dev, sizeof(p_dev));
        } else if (strcmp(cmd, "PICO_INFO") == 0 && (nfields == 1 || nfields == 2)) {
            char port[256] = {0};
            int ok_port = (nfields == 2)
                              ? decode_b64_field(fields[1], port, sizeof(port))
                              : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK);
            if (!ok_port || port[0] == '\0') {
                print_vs_error(VS_ERR_INVALID_INPUT, "Porta serial invalida");
            } else {
                pico_c_client_t *cli = NULL;
                pico_c_err_t perr = pico_c_client_create(&cli);
                if (perr == PICO_C_OK) perr = pico_c_client_open(cli, port, 1500u);
                pico_c_device_info_t dinfo;
                memset(&dinfo, 0, sizeof(dinfo));
                if (perr == PICO_C_OK) perr = pico_c_get_info(cli, &dinfo);
                char phex[65] = {0};
                if (perr == PICO_C_OK && strcmp(dinfo.fw_state, "READY") == 0) {
                    uint8_t p_dev[32];
                    if (pico_c_get_pubkey(cli, p_dev) == PICO_C_OK) {
                        ipc_hex_encode(p_dev, 32u, phex);
                    }
                    sodium_memzero(p_dev, sizeof(p_dev));
                }
                pico_c_client_destroy(cli);
                if (perr != PICO_C_OK) {
                    print_vs_error(map_pico_c_to_vs_err(perr), pico_c_err_str(perr));
                } else {
                    printf("OK|%s|%s|%llu|%llu|%u|%s\n",
                           dinfo.profile, dinfo.fw_state,
                           (unsigned long long)dinfo.rng_gen,
                           (unsigned long long)dinfo.cfg_gen,
                           dinfo.hosts, phex);
                    fflush(stdout);
                }
            }
        } else if (strcmp(cmd, "PICO_PROVISION") == 0 && (nfields == 1 || nfields == 2)) {
            char port[256] = {0}, id_dir[1024] = {0};
            const char *host_name = NULL;
            int ok_args = ((nfields == 2)
                               ? decode_b64_field(fields[1], port, sizeof(port))
                               : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK)) &&
                          ipc_resolve_hw_client_cfg(&session, id_dir, sizeof(id_dir), &host_name);
            if (!ok_args || port[0] == '\0') {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para PICO_PROVISION");
            } else {
                uint8_t host_pub[32], dev_pub[32];
                pico_c_err_t perr = pico_c_identity_read_public(id_dir, host_name, host_pub);
                if (perr != PICO_C_OK) {
                    perr = pico_c_identity_generate_and_save(id_dir, host_name, host_pub);
                }
                pico_c_client_t *cli = NULL;
                if (perr == PICO_C_OK) perr = pico_c_client_create(&cli);
                if (perr == PICO_C_OK) {
                    pico_c_client_set_phys_cb(cli, ipc_pico_phys_cb, "PROVISION");
                    perr = pico_c_client_open(cli, port, 12000u);
                }
                if (perr == PICO_C_OK) {
                    perr = pico_c_provision(cli, id_dir, host_name, host_name, dev_pub);
                }
                pico_c_client_destroy(cli);
                if (perr != PICO_C_OK) {
                    print_vs_error(map_pico_c_to_vs_err(perr), pico_c_err_str(perr));
                } else {
                    char phex[65], hhex[65];
                    ipc_hex_encode(dev_pub, 32u, phex);
                    ipc_hex_encode(host_pub, 32u, hhex);
                    printf("OK|%s|%s\n", phex, hhex);
                    fflush(stdout);
                }
                sodium_memzero(host_pub, sizeof(host_pub));
                sodium_memzero(dev_pub, sizeof(dev_pub));
            }
        } else if (strcmp(cmd, "PICO_HOST_LIST") == 0 && (nfields == 1 || nfields == 2)) {
            char port[256] = {0}, id_dir[1024] = {0};
            const char *host_name = NULL;
            int ok_args = ((nfields == 2)
                               ? decode_b64_field(fields[1], port, sizeof(port))
                               : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK)) &&
                          ipc_resolve_hw_client_cfg(&session, id_dir, sizeof(id_dir), &host_name);
            if (!ok_args || port[0] == '\0') {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para PICO_HOST_LIST");
            } else {
                pico_c_host_info_t hosts[PICO_C_MAX_HOSTS];
                size_t count = 0;
                pico_c_client_t *cli = NULL;
                pico_c_err_t perr = pico_c_client_create(&cli);
                if (perr == PICO_C_OK) perr = pico_c_client_open(cli, port, 3000u);
                if (perr == PICO_C_OK) perr = pico_c_host_list(cli, id_dir, host_name, host_name, hosts, &count);
                pico_c_client_destroy(cli);
                if (perr != PICO_C_OK) {
                    print_vs_error(map_pico_c_to_vs_err(perr), pico_c_err_str(perr));
                } else {
                    printf("OK\n");
                    for (size_t i = 0; i < count; i++) {
                        const char *rstr = (hosts[i].role == PICO_C_ROLE_ADMIN) ? "ADMIN" : "USER";
                        const char *sstr = (hosts[i].status == 2u)
                                               ? "ACTIVE"
                                               : ((hosts[i].status == 1u) ? "PENDING_POP" : "REVOKED");
                        printf("HOST|%u|%s|%s|%s\n", hosts[i].host_id, rstr, sstr, hosts[i].pub_prefix_hex);
                    }
                    printf("END\n");
                    fflush(stdout);
                }
            }
        } else if (strcmp(cmd, "PICO_HOST_ADD") == 0 && (nfields == 3 || nfields == 4)) {
            char pub_hex[65] = {0}, role_str[16] = {0}, port[256] = {0}, id_dir[1024] = {0};
            uint8_t new_pub[32];
            const char *host_name = NULL;
            int ok_args = decode_b64_field(fields[1], pub_hex, sizeof(pub_hex)) &&
                          decode_b64_field(fields[2], role_str, sizeof(role_str)) &&
                          ipc_hex_decode(pub_hex, new_pub, 32u) &&
                          ((nfields == 4)
                               ? decode_b64_field(fields[3], port, sizeof(port))
                               : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK)) &&
                          ipc_resolve_hw_client_cfg(&session, id_dir, sizeof(id_dir), &host_name);
            pico_c_role_t role = PICO_C_ROLE_USER;
            if (strcmp(role_str, "ADMIN") == 0) role = PICO_C_ROLE_ADMIN;
            else if (strcmp(role_str, "USER") != 0) ok_args = 0;
            if (!ok_args || port[0] == '\0') {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para PICO_HOST_ADD");
            } else {
                uint32_t new_id = 0;
                pico_c_client_t *cli = NULL;
                pico_c_err_t perr = pico_c_client_create(&cli);
                if (perr == PICO_C_OK) {
                    pico_c_client_set_phys_cb(cli, ipc_pico_phys_cb, "HOST_ADD");
                    perr = pico_c_client_open(cli, port, 12000u);
                }
                if (perr == PICO_C_OK) {
                    perr = pico_c_host_add(cli, id_dir, host_name, host_name, role, new_pub, &new_id);
                }
                pico_c_client_destroy(cli);
                if (perr != PICO_C_OK) {
                    print_vs_error(map_pico_c_to_vs_err(perr), pico_c_err_str(perr));
                } else {
                    printf("OK|%u\n", new_id);
                    fflush(stdout);
                }
            }
            sodium_memzero(new_pub, sizeof(new_pub));
        } else if (strcmp(cmd, "PICO_HOST_REVOKE") == 0 && (nfields == 2 || nfields == 3)) {
            char id_str[16] = {0}, port[256] = {0}, id_dir[1024] = {0};
            const char *host_name = NULL;
            int ok_args = decode_b64_field(fields[1], id_str, sizeof(id_str)) &&
                          ((nfields == 3)
                               ? decode_b64_field(fields[2], port, sizeof(port))
                               : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK)) &&
                          ipc_resolve_hw_client_cfg(&session, id_dir, sizeof(id_dir), &host_name);
            char *endp = NULL;
            unsigned long target_id = ok_args ? strtoul(id_str, &endp, 10) : 0ul;
            if (!ok_args || id_str[0] == '\0' || endp == NULL || *endp != '\0' || target_id == 0ul) {
                print_vs_error(VS_ERR_INVALID_INPUT, "ID invalido para PICO_HOST_REVOKE");
            } else {
                pico_c_client_t *cli = NULL;
                pico_c_err_t perr = pico_c_client_create(&cli);
                if (perr == PICO_C_OK) {
                    pico_c_client_set_phys_cb(cli, ipc_pico_phys_cb, "HOST_REVOKE");
                    perr = pico_c_client_open(cli, port, 12000u);
                }
                if (perr == PICO_C_OK) {
                    perr = pico_c_host_revoke(cli, id_dir, host_name, host_name, (uint32_t)target_id);
                }
                pico_c_client_destroy(cli);
                if (perr != PICO_C_OK) {
                    print_vs_error(map_pico_c_to_vs_err(perr), pico_c_err_str(perr));
                } else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
        } else if (strcmp(cmd, "PICO_CONFIRM_POP") == 0 && (nfields == 1 || nfields == 2)) {
            char port[256] = {0}, id_dir[1024] = {0};
            const char *host_name = NULL;
            int ok_args = ((nfields == 2)
                               ? decode_b64_field(fields[1], port, sizeof(port))
                               : (vault_service_v2_resolve_serial_port(port, sizeof(port)) == VS_OK)) &&
                          ipc_resolve_hw_client_cfg(&session, id_dir, sizeof(id_dir), &host_name);
            if (!ok_args || port[0] == '\0') {
                print_vs_error(VS_ERR_INVALID_INPUT, "Parametros invalidos para PICO_CONFIRM_POP");
            } else {
                pico_c_client_t *cli = NULL;
                pico_c_err_t perr = pico_c_client_create(&cli);
                if (perr == PICO_C_OK) {
                    pico_c_client_set_phys_cb(cli, ipc_pico_phys_cb, "CONFIRM_POP");
                    perr = pico_c_client_open(cli, port, 12000u);
                }
                if (perr == PICO_C_OK) {
                    perr = pico_c_confirm_pop(cli, id_dir, host_name, host_name);
                }
                pico_c_client_destroy(cli);
                if (perr != PICO_C_OK) {
                    print_vs_error(map_pico_c_to_vs_err(perr), pico_c_err_str(perr));
                } else {
                    printf("OK\n");
                    fflush(stdout);
                }
            }
        } else {
            printf("ERR|PROTO_ERROR|Comando desconhecido ou numero de argumentos invalido\n");
            fflush(stdout);
        }

        sodium_memzero(line, sizeof(line));
    }

    vault_service_v2_session_cleanup(&session);
    return 0;
}
