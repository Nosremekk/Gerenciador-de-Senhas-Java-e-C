#include "record_payload_v2.h"
#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <sodium.h>

static void write_u16_le(uint8_t *dest, uint16_t val) {
    uint16_t le = htole16(val);
    memcpy(dest, &le, sizeof(le));
}

static uint16_t read_u16_le(const uint8_t *src) {
    uint16_t le;
    memcpy(&le, src, sizeof(le));
    return le16toh(le);
}

static void write_u32_le(uint8_t *dest, uint32_t val) {
    uint32_t le = htole32(val);
    memcpy(dest, &le, sizeof(le));
}

static uint32_t read_u32_le(const uint8_t *src) {
    uint32_t le;
    memcpy(&le, src, sizeof(le));
    return le32toh(le);
}

static void write_i32_le(uint8_t *dest, int32_t val) {
    uint32_t uval;
    memcpy(&uval, &val, sizeof(uval));
    uint32_t le = htole32(uval);
    memcpy(dest, &le, sizeof(le));
}

static int32_t read_i32_le(const uint8_t *src) {
    uint32_t le;
    memcpy(&le, src, sizeof(le));
    uint32_t host = le32toh(le);
    int32_t val;
    memcpy(&val, &host, sizeof(val));
    return val;
}

int record_payload_v2_validate(const BancoDeDados *banco) {
    if (banco == NULL) {
        return RECORD_PAYLOAD_ERR_NULL_PARAM;
    }

    uint32_t ativos = 0;
    for (size_t i = 0; i < banco->tamanho; i++) {
        const Registro *r = &banco->itens[i];
        if (r->ativo == 1) {
            ativos++;
            if (ativos > MAX_REGISTROS_BANCO) {
                return RECORD_PAYLOAD_ERR_COUNT_OVERFLOW;
            }
            if (r->id < 0 || r->id >= MAX_REGISTROS_BANCO) {
                return RECORD_PAYLOAD_ERR_INVALID_ID;
            }
            if (strnlen(r->servico, sizeof(r->servico)) > RECORD_PAYLOAD_V2_MAX_SERVICO) {
                return RECORD_PAYLOAD_ERR_STRING_TOO_LONG;
            }
            if (strnlen(r->user, sizeof(r->user)) > RECORD_PAYLOAD_V2_MAX_USER) {
                return RECORD_PAYLOAD_ERR_STRING_TOO_LONG;
            }
            if (strnlen(r->senha, sizeof(r->senha)) > RECORD_PAYLOAD_V2_MAX_SENHA) {
                return RECORD_PAYLOAD_ERR_STRING_TOO_LONG;
            }
        }
    }

    return RECORD_PAYLOAD_OK;
}

int record_payload_v2_serialize(const BancoDeDados *banco,
                                uint8_t **buf_out,
                                size_t *buf_len_out) {
    if (banco == NULL || buf_out == NULL || buf_len_out == NULL) {
        return RECORD_PAYLOAD_ERR_NULL_PARAM;
    }

    int val_ret = record_payload_v2_validate(banco);
    if (val_ret != RECORD_PAYLOAD_OK) {
        return val_ret;
    }

    uint32_t total_ativos = 0;
    size_t required_len = RECORD_PAYLOAD_V2_MAGIC_LEN + 4U /* schema_version */ + 4U /* total_ativos */;

    for (size_t i = 0; i < banco->tamanho; i++) {
        const Registro *r = &banco->itens[i];
        if (r->ativo == 1) {
            total_ativos++;
            size_t s_len = strnlen(r->servico, sizeof(r->servico));
            size_t u_len = strnlen(r->user, sizeof(r->user));
            size_t p_len = strnlen(r->senha, sizeof(r->senha));
            required_len += 4U /* id */ + 1U /* ativo */ + 2U + s_len + 2U + u_len + 2U + p_len;
        }
    }

    uint8_t *buf = (uint8_t *)malloc(required_len);
    if (buf == NULL) {
        return RECORD_PAYLOAD_ERR_MEM;
    }

    size_t offset = 0;
    memcpy(buf + offset, RECORD_PAYLOAD_V2_MAGIC, RECORD_PAYLOAD_V2_MAGIC_LEN);
    offset += RECORD_PAYLOAD_V2_MAGIC_LEN;

    write_u32_le(buf + offset, RECORD_PAYLOAD_V2_SCHEMA_VERSION);
    offset += 4;

    write_u32_le(buf + offset, total_ativos);
    offset += 4;

    for (size_t i = 0; i < banco->tamanho; i++) {
        const Registro *r = &banco->itens[i];
        if (r->ativo == 1) {
            write_i32_le(buf + offset, (int32_t)r->id);
            offset += 4;

            buf[offset] = 1;
            offset += 1;

            uint16_t s_len = (uint16_t)strnlen(r->servico, sizeof(r->servico));
            write_u16_le(buf + offset, s_len);
            offset += 2;
            if (s_len > 0) {
                memcpy(buf + offset, r->servico, s_len);
                offset += s_len;
            }

            uint16_t u_len = (uint16_t)strnlen(r->user, sizeof(r->user));
            write_u16_le(buf + offset, u_len);
            offset += 2;
            if (u_len > 0) {
                memcpy(buf + offset, r->user, u_len);
                offset += u_len;
            }

            uint16_t p_len = (uint16_t)strnlen(r->senha, sizeof(r->senha));
            write_u16_le(buf + offset, p_len);
            offset += 2;
            if (p_len > 0) {
                memcpy(buf + offset, r->senha, p_len);
                offset += p_len;
            }
        }
    }

    if (offset != required_len) {
        sodium_memzero(buf, required_len);
        free(buf);
        return RECORD_PAYLOAD_ERR_MEM;
    }

    *buf_out = buf;
    *buf_len_out = required_len;
    return RECORD_PAYLOAD_OK;
}

int record_payload_v2_deserialize(const uint8_t *buf,
                                  size_t buf_len,
                                  BancoDeDados *banco_out) {
    if (buf == NULL || banco_out == NULL) {
        return RECORD_PAYLOAD_ERR_NULL_PARAM;
    }

    size_t min_header = RECORD_PAYLOAD_V2_MAGIC_LEN + 4U + 4U;
    if (buf_len < min_header) {
        return RECORD_PAYLOAD_ERR_TRUNCATED;
    }

    size_t offset = 0;
    if (memcmp(buf + offset, RECORD_PAYLOAD_V2_MAGIC, RECORD_PAYLOAD_V2_MAGIC_LEN) != 0) {
        return RECORD_PAYLOAD_ERR_BAD_MAGIC;
    }
    offset += RECORD_PAYLOAD_V2_MAGIC_LEN;

    uint32_t schema = read_u32_le(buf + offset);
    offset += 4;
    if (schema != RECORD_PAYLOAD_V2_SCHEMA_VERSION) {
        return RECORD_PAYLOAD_ERR_UNSUPPORTED_SCHEMA;
    }

    uint32_t total_registros = read_u32_le(buf + offset);
    offset += 4;
    if (total_registros > MAX_REGISTROS_BANCO) {
        return RECORD_PAYLOAD_ERR_COUNT_OVERFLOW;
    }

    banco_inicializar(banco_out);

    if (total_registros == 0) {
        return RECORD_PAYLOAD_OK;
    }

    if (!banco_garantir_capacidade(banco_out, total_registros)) {
        return RECORD_PAYLOAD_ERR_MEM;
    }

    for (uint32_t i = 0; i < total_registros; i++) {
        if (offset + 4U + 1U + 2U > buf_len) {
            banco_liberar(banco_out);
            return RECORD_PAYLOAD_ERR_TRUNCATED;
        }

        int32_t id = read_i32_le(buf + offset);
        offset += 4;

        uint8_t ativo = buf[offset];
        offset += 1;

        if (id < 0 || id >= MAX_REGISTROS_BANCO) {
            banco_liberar(banco_out);
            return RECORD_PAYLOAD_ERR_INVALID_ID;
        }

        uint16_t s_len = read_u16_le(buf + offset);
        offset += 2;
        if (s_len > RECORD_PAYLOAD_V2_MAX_SERVICO || offset + s_len > buf_len) {
            banco_liberar(banco_out);
            return RECORD_PAYLOAD_ERR_TRUNCATED;
        }
        char servico[sizeof(((Registro *)0)->servico)];
        memset(servico, 0, sizeof(servico));
        if (s_len > 0) {
            memcpy(servico, buf + offset, s_len);
            offset += s_len;
        }

        if (offset + 2U > buf_len) {
            banco_liberar(banco_out);
            return RECORD_PAYLOAD_ERR_TRUNCATED;
        }
        uint16_t u_len = read_u16_le(buf + offset);
        offset += 2;
        if (u_len > RECORD_PAYLOAD_V2_MAX_USER || offset + u_len > buf_len) {
            banco_liberar(banco_out);
            return RECORD_PAYLOAD_ERR_TRUNCATED;
        }
        char user[sizeof(((Registro *)0)->user)];
        memset(user, 0, sizeof(user));
        if (u_len > 0) {
            memcpy(user, buf + offset, u_len);
            offset += u_len;
        }

        if (offset + 2U > buf_len) {
            banco_liberar(banco_out);
            return RECORD_PAYLOAD_ERR_TRUNCATED;
        }
        uint16_t p_len = read_u16_le(buf + offset);
        offset += 2;
        if (p_len > RECORD_PAYLOAD_V2_MAX_SENHA || offset + p_len > buf_len) {
            banco_liberar(banco_out);
            return RECORD_PAYLOAD_ERR_TRUNCATED;
        }
        char senha[sizeof(((Registro *)0)->senha)];
        memset(senha, 0, sizeof(senha));
        if (p_len > 0) {
            memcpy(senha, buf + offset, p_len);
            offset += p_len;
        }

        size_t idx = (size_t)id;
        if (!banco_garantir_capacidade(banco_out, idx + 1)) {
            sodium_memzero(senha, sizeof(senha));
            banco_liberar(banco_out);
            return RECORD_PAYLOAD_ERR_MEM;
        }

        Registro *r = &banco_out->itens[idx];
        r->id = (int)id;
        r->ativo = ativo ? 1 : 0;
        memcpy(r->servico, servico, sizeof(r->servico));
        memcpy(r->user, user, sizeof(r->user));
        memcpy(r->senha, senha, sizeof(r->senha));

        if (idx + 1 > banco_out->tamanho) {
            banco_out->tamanho = idx + 1;
        }

        sodium_memzero(senha, sizeof(senha));
    }

    return RECORD_PAYLOAD_OK;
}

int record_payload_v2_compare(const BancoDeDados *orig, const BancoDeDados *dest) {
    if (orig == NULL || dest == NULL) {
        return RECORD_PAYLOAD_ERR_NULL_PARAM;
    }

    uint32_t orig_ativos = 0;
    for (size_t i = 0; i < orig->tamanho; i++) {
        if (orig->itens[i].ativo == 1) orig_ativos++;
    }

    uint32_t dest_ativos = 0;
    for (size_t i = 0; i < dest->tamanho; i++) {
        if (dest->itens[i].ativo == 1) dest_ativos++;
    }

    if (orig_ativos != dest_ativos) {
        return RECORD_PAYLOAD_ERR_MISMATCH;
    }

    for (size_t i = 0; i < orig->tamanho; i++) {
        if (orig->itens[i].ativo == 1) {
            int id = orig->itens[i].id;
            const Registro *r_orig = &orig->itens[i];
            const Registro *r_dest = obter_registro_por_id((BancoDeDados *)dest, id);
            if (r_dest == NULL || r_dest->ativo != 1) {
                return RECORD_PAYLOAD_ERR_MISMATCH;
            }
            if (strcmp(r_orig->servico, r_dest->servico) != 0 ||
                strcmp(r_orig->user, r_dest->user) != 0 ||
                strcmp(r_orig->senha, r_dest->senha) != 0) {
                return RECORD_PAYLOAD_ERR_MISMATCH;
            }
        }
    }

    return RECORD_PAYLOAD_OK;
}
