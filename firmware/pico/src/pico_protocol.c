#include "pico_protocol.h"
#include "pico_drbg.h"
#include <noise/protocol.h>
#include <stdio.h>
#include <string.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool pico_proto_can_transition(pico_fw_state_t from, pico_fw_state_t to) {
    if (from == to) return true;
    switch (from) {
        case FW_ST_INIT:
            return (to == FW_ST_UNPROVISIONED || to == FW_ST_READY || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_UNPROVISIONED:
            return (to == FW_ST_READY || to == FW_ST_ERROR || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_READY:
            return (to == FW_ST_HANDSHAKE || to == FW_ST_UNPROVISIONED ||
                    to == FW_ST_ERROR || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_HANDSHAKE:
            return (to == FW_ST_SESSION_AUTH || to == FW_ST_ERROR || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_SESSION_AUTH:
            return (to == FW_ST_WAIT_PHYS_CONFIRM || to == FW_ST_ERROR || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_WAIT_PHYS_CONFIRM:
            return (to == FW_ST_OP_AUTHORIZED || to == FW_ST_ERROR || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_OP_AUTHORIZED:
            return (to == FW_ST_SESSION_CLOSING || to == FW_ST_ERROR || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_SESSION_CLOSING:
            return (to == FW_ST_READY || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_ERROR:
            return (to == FW_ST_READY || to == FW_ST_UNPROVISIONED || to == FW_ST_CRITICAL_FAIL);
        case FW_ST_CRITICAL_FAIL:
            return false; /* Terminal até reinicialização ou reset explícito */
    }
    return false;
}

bool pico_proto_transition(pico_proto_ctx_t *ctx, pico_fw_state_t to) {
    if (!ctx || !pico_proto_can_transition(ctx->state, to)) return false;
    ctx->state = to;
    if (ctx->ops && ctx->ops->on_state_change) {
        ctx->ops->on_state_change(ctx->ops->user, to);
    }
    return true;
}

int pico_frame_parse(const char *line, char type_out[16],
                     uint8_t *payload_out, size_t cap, size_t *len_out) {
    if (!line || !type_out || !payload_out || !len_out) return -1;
    size_t slen = strlen(line);
    if (slen < 22u || slen > PICO_PROTO_MAX_LINE) return -1;

    /* Formato estrito: PICOV02M:01:<TYPE>:<4HEX>:<HEX> */
    if (strncmp(line, PICO_PROTO_MAGIC ":" PICO_PROTO_VER ":", 12u) != 0) return -1;

    const char *p = line + 12u;
    const char *colon = strchr(p, ':');
    if (!colon || colon == p || (size_t)(colon - p) >= 16u) return -1;
    size_t tlen = (size_t)(colon - p);
    memcpy(type_out, p, tlen);
    type_out[tlen] = '\0';

    const char *len_str = colon + 1;
    if (strlen(len_str) < 5u || len_str[4] != ':') return -1;
    size_t expected_len = 0;
    for (int i = 0; i < 4; i++) {
        int hv = hex_val(len_str[i]);
        if (hv < 0) return -1;
        expected_len = (expected_len << 4) | (size_t)hv;
    }
    if (expected_len > cap) return -1;

    const char *hex_str = len_str + 5;
    size_t hex_chars = strlen(hex_str);
    if (hex_chars != expected_len * 2u) return -1;

    for (size_t i = 0; i < expected_len; i++) {
        int hi = hex_val(hex_str[i * 2u]);
        int lo = hex_val(hex_str[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        payload_out[i] = (uint8_t)((hi << 4) | lo);
    }
    *len_out = expected_len;
    return 0;
}

int pico_frame_format(char *out, size_t out_cap,
                      const char *type, const uint8_t *payload, size_t len) {
    if (!out || !type || (len > 0u && !payload) || len > PICO_PROTO_MAX_PAYLOAD) return -1;
    int hdr = snprintf(out, out_cap, "%s:%s:%s:%04zx:",
                       PICO_PROTO_MAGIC, PICO_PROTO_VER, type, len);
    if (hdr < 0 || (size_t)hdr + (len * 2u) + 2u > out_cap) return -1;
    static const char hex[] = "0123456789abcdef";
    char *dst = out + hdr;
    for (size_t i = 0; i < len; i++) {
        dst[i * 2u] = hex[(payload[i] >> 4) & 0x0Fu];
        dst[i * 2u + 1u] = hex[payload[i] & 0x0Fu];
    }
    dst[len * 2u] = '\n';
    dst[len * 2u + 1u] = '\0';
    return hdr + (int)(len * 2u) + 1;
}

void pico_proto_send_frame(pico_proto_ctx_t *ctx, const char *type,
                           const uint8_t *payload, size_t len) {
    if (!ctx || !ctx->ops || !ctx->ops->send_line) return;
    char line[PICO_PROTO_MAX_LINE + 4u];
    if (pico_frame_format(line, sizeof(line), type, payload, len) > 0) {
        ctx->ops->send_line(ctx->ops->user, line);
    }
    pico_secure_wipe(line, sizeof(line));
}

void pico_proto_init(pico_proto_ctx_t *ctx, pico_fw_state_t initial_base,
                     const pico_proto_ops_t *ops) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->state = FW_ST_INIT;
    ctx->base_state = initial_base;
    ctx->ops = ops;
    pico_proto_transition(ctx, initial_base);
}

static void fail_and_reset(pico_proto_ctx_t *ctx, const char *err_code) {
    pico_proto_transition(ctx, FW_ST_ERROR);
    if (err_code) {
        pico_proto_send_frame(ctx, "ERR", (const uint8_t *)err_code, strlen(err_code));
    }
    pico_proto_transition(ctx, ctx->base_state);
}

void pico_proto_handle_msg1(pico_proto_ctx_t *ctx, const char *line) {
    if (!ctx || !ctx->ops || !line) return;

    if (ctx->base_state != FW_ST_READY || !ctx->ops->is_rng_ready ||
        !ctx->ops->is_rng_ready(ctx->ops->user)) {
        pico_proto_send_frame(ctx, "ERR",
                              (const uint8_t *)(ctx->base_state == FW_ST_CRITICAL_FAIL ? "CRITICAL_FAIL" : "NOT_PROVISIONED"),
                              (ctx->base_state == FW_ST_CRITICAL_FAIL ? 13u : 15u));
        return;
    }

    char ftype[16];
    uint8_t msg1[PICO_PROTO_MAX_PAYLOAD];
    size_t msg1_len = 0;
    if (pico_frame_parse(line, ftype, msg1, sizeof(msg1), &msg1_len) != 0 ||
        strcmp(ftype, "MSG1") != 0) {
        fail_and_reset(ctx, "BAD_FRAME");
        pico_secure_wipe(msg1, sizeof(msg1));
        return;
    }

    if (!pico_proto_transition(ctx, FW_ST_HANDSHAKE)) {
        fail_and_reset(ctx, "BAD_STATE");
        pico_secure_wipe(msg1, sizeof(msg1));
        return;
    }

    uint8_t dev_priv[32];
    if (!ctx->ops->get_dev_priv || ctx->ops->get_dev_priv(ctx->ops->user, dev_priv) != 0) {
        pico_secure_wipe(dev_priv, sizeof(dev_priv));
        fail_and_reset(ctx, "NO_DEV_KEY");
        pico_secure_wipe(msg1, sizeof(msg1));
        return;
    }

    NoiseHandshakeState *hs = NULL;
    if (noise_handshakestate_new_by_name(&hs, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) != NOISE_ERROR_NONE) {
        pico_secure_wipe(dev_priv, sizeof(dev_priv));
        fail_and_reset(ctx, "HS_INIT_FAIL");
        pico_secure_wipe(msg1, sizeof(msg1));
        return;
    }
    noise_handshakestate_set_prologue(hs, PICO_PROTO_PROLOGUE, strlen(PICO_PROTO_PROLOGUE));
    NoiseDHState *s_dh = noise_handshakestate_get_local_keypair_dh(hs);
    noise_dhstate_set_keypair_private(s_dh, dev_priv, sizeof(dev_priv));
    pico_secure_wipe(dev_priv, sizeof(dev_priv));
    noise_handshakestate_start(hs);

    NoiseBuffer mbuf, pbuf;
    uint8_t hs_pay[PICO_PROTO_MAX_PAYLOAD];
    noise_buffer_set_input(mbuf, msg1, msg1_len);
    noise_buffer_set_output(pbuf, hs_pay, sizeof(hs_pay));
    if (noise_handshakestate_read_message(hs, &mbuf, &pbuf) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        pico_secure_wipe(msg1, sizeof(msg1));
        pico_secure_wipe(hs_pay, sizeof(hs_pay));
        fail_and_reset(ctx, "HS_FAIL");
        return;
    }
    pico_secure_wipe(msg1, sizeof(msg1));
    pico_secure_wipe(hs_pay, sizeof(hs_pay));

    uint8_t host_pub[32];
    NoiseDHState *rs_dh = noise_handshakestate_get_remote_public_key_dh(hs);
    if (!rs_dh || noise_dhstate_get_public_key(rs_dh, host_pub, 32) != NOISE_ERROR_NONE ||
        !ctx->ops->is_host_allowed || !ctx->ops->is_host_allowed(ctx->ops->user, host_pub)) {
        noise_handshakestate_free(hs);
        pico_secure_wipe(host_pub, sizeof(host_pub));
        fail_and_reset(ctx, "UNAUTH_HOST");
        return;
    }
    pico_secure_wipe(host_pub, sizeof(host_pub));

    if (!pico_proto_transition(ctx, FW_ST_SESSION_AUTH)) {
        noise_handshakestate_free(hs);
        fail_and_reset(ctx, "BAD_STATE");
        return;
    }

    uint8_t msg2[PICO_PROTO_MAX_PAYLOAD];
    noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
    if (noise_handshakestate_write_message(hs, &mbuf, NULL) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        pico_secure_wipe(msg2, sizeof(msg2));
        fail_and_reset(ctx, "HS_WRITE_FAIL");
        return;
    }
    pico_proto_send_frame(ctx, "MSG2", mbuf.data, mbuf.size);
    pico_secure_wipe(msg2, sizeof(msg2));

    NoiseCipherState *send_c = NULL, *recv_c = NULL;
    if (noise_handshakestate_split(hs, &send_c, &recv_c) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        fail_and_reset(ctx, "SPLIT_FAIL");
        return;
    }
    noise_handshakestate_free(hs);

    char req_line[PICO_PROTO_MAX_LINE + 2u];
    uint8_t tr_req[PICO_PROTO_MAX_PAYLOAD];
    size_t tr_req_len = 0;
    int rlen = ctx->ops->read_line(ctx->ops->user, req_line, sizeof(req_line), PICO_PROTO_REQ_TIMEOUT_MS);
    if (rlen <= 0 ||
        pico_frame_parse(req_line, ftype, tr_req, sizeof(tr_req), &tr_req_len) != 0 ||
        strcmp(ftype, "TR_REQ") != 0) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        pico_secure_wipe(req_line, sizeof(req_line));
        pico_secure_wipe(tr_req, sizeof(tr_req));
        fail_and_reset(ctx, "BAD_REQ");
        return;
    }
    pico_secure_wipe(req_line, sizeof(req_line));

    noise_buffer_set_inout(mbuf, tr_req, tr_req_len, sizeof(tr_req));
    if (noise_cipherstate_decrypt(recv_c, &mbuf) != NOISE_ERROR_NONE ||
        mbuf.size != 7u || memcmp(mbuf.data, "GET_KHW", 7u) != 0) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        pico_secure_wipe(tr_req, sizeof(tr_req));
        fail_and_reset(ctx, "INVALID_OP");
        return;
    }
    pico_secure_wipe(tr_req, sizeof(tr_req));

    if (!pico_proto_transition(ctx, FW_ST_WAIT_PHYS_CONFIRM)) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        fail_and_reset(ctx, "BAD_STATE");
        return;
    }

    pico_phys_status_t pstat = ctx->ops->wait_phys_confirm
                               ? ctx->ops->wait_phys_confirm(ctx->ops->user, PICO_PROTO_PHYS_TIMEOUT_MS)
                               : PROTO_PHYS_TIMEOUT;
    if (pstat != PROTO_PHYS_OK) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        if (pstat == PROTO_PHYS_HELD) {
            fail_and_reset(ctx, "PHYS_HELD");
        } else if (pstat == PROTO_PHYS_DISCONNECTED) {
            fail_and_reset(ctx, NULL);
        } else {
            fail_and_reset(ctx, "PHYS_TIMEOUT");
        }
        return;
    }

    if (!pico_proto_transition(ctx, FW_ST_OP_AUTHORIZED)) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        fail_and_reset(ctx, "BAD_STATE");
        return;
    }

    uint8_t out_ct[64];
    if (!ctx->ops->get_khw || ctx->ops->get_khw(ctx->ops->user, out_ct) != 0) {
        pico_secure_wipe(out_ct, sizeof(out_ct));
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        fail_and_reset(ctx, "KHW_UNAVAILABLE");
        return;
    }

    noise_buffer_set_inout(mbuf, out_ct, 32u, sizeof(out_ct));
    if (noise_cipherstate_encrypt(send_c, &mbuf) == NOISE_ERROR_NONE) {
        pico_proto_send_frame(ctx, "TR_RESP", mbuf.data, mbuf.size);
    } else {
        pico_proto_send_frame(ctx, "ERR", (const uint8_t *)"ENC_FAIL", 8u);
    }
    pico_secure_wipe(out_ct, sizeof(out_ct));

    noise_cipherstate_free(send_c);
    noise_cipherstate_free(recv_c);
    pico_proto_transition(ctx, FW_ST_SESSION_CLOSING);
    pico_proto_transition(ctx, ctx->base_state);
}
