#include "pico_allowlist.h"
#include "pico_drbg.h"
#include "pico_persist.h"
#include "pico_protocol.h"
#include <noise/protocol.h>
#include <sodium.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex_encode_32(const uint8_t in[32], char out[65]) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out[i * 2] = hx[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hx[in[i] & 0x0F];
    }
    out[64] = '\0';
}

#define FLASH_TEST_BYTES PICO_FLASH_TOTAL_BYTES

typedef struct {
    uint8_t mem[FLASH_TEST_BYTES];
    int fail_erase_at;
    int fail_prog_at;
    int partial_erase_old_after;
    int erase_calls;
    int prog_calls;
} sim_flash_t;

static void sim_init(sim_flash_t *f) {
    memset(f->mem, 0xFF, sizeof(f->mem));
    f->fail_erase_at = -1;
    f->fail_prog_at = -1;
    f->partial_erase_old_after = -1;
    f->erase_calls = 0;
    f->prog_calls = 0;
}

static int sim_read(void *ctx, uint32_t off, uint8_t *buf, size_t len) {
    sim_flash_t *f = (sim_flash_t *)ctx;
    if ((size_t)off + len > sizeof(f->mem)) return -1;
    memcpy(buf, f->mem + off, len);
    return 0;
}

static int sim_erase(void *ctx, uint32_t off) {
    sim_flash_t *f = (sim_flash_t *)ctx;
    f->erase_calls++;
    if (f->fail_erase_at == f->erase_calls) return -1;
    if (f->partial_erase_old_after == f->erase_calls) {
        /* Deixa 1 byte != 0xFF para simular apagamento parcial */
        memset(f->mem + off, 0xFF, PICO_PERSIST_SECTOR_SZ - 1u);
        f->mem[off + 12u] = 0xAA;
        return 0;
    }
    if ((size_t)off + PICO_PERSIST_SECTOR_SZ > sizeof(f->mem)) return -1;
    memset(f->mem + off, 0xFF, PICO_PERSIST_SECTOR_SZ);
    return 0;
}

static int sim_prog(void *ctx, uint32_t off, const uint8_t *buf, size_t len) {
    sim_flash_t *f = (sim_flash_t *)ctx;
    f->prog_calls++;
    if (f->fail_prog_at == f->prog_calls) return -1;
    if ((size_t)off + len > sizeof(f->mem)) return -1;
    for (size_t i = 0; i < len; i++) {
        f->mem[off + i] &= buf[i];
    }
    return 0;
}

static pico_flash_ops_t make_ops(sim_flash_t *f) {
    pico_flash_ops_t ops = { sim_read, sim_erase, sim_prog, f };
    return ops;
}

static void make_x25519_keypair(uint8_t priv[32], uint8_t pub[32], uint8_t tag) {
    memset(priv, 0, 32);
    priv[0] = tag;
    priv[31] = (uint8_t)(0x40u | tag);
    NoiseDHState *dh = NULL;
    assert(noise_dhstate_new_by_id(&dh, NOISE_DH_CURVE25519) == NOISE_ERROR_NONE);
    assert(noise_dhstate_set_keypair_private(dh, priv, 32) == NOISE_ERROR_NONE);
    assert(noise_dhstate_get_public_key(dh, pub, 32) == NOISE_ERROR_NONE);
    noise_dhstate_free(dh);
}

static void test_rng_persist_and_faults(void) {
    sim_flash_t f;
    sim_init(&f);
    pico_flash_ops_t ops = make_ops(&f);

    pico_rng_record_t rec;
    int slot = -1;
    assert(pico_rng_load(&ops, &rec, &slot) == PERSIST_ERR_UNPROVISIONED);

    uint8_t init_state[32];
    for (size_t i = 0; i < 32; i++) init_state[i] = (uint8_t)(0xA0u + i);
    assert(pico_rng_provision(&ops, init_state) == PERSIST_OK);
    assert(pico_rng_load(&ops, &rec, &slot) == PERSIST_OK);
    assert(slot == 0);
    assert(rec.generation == 1u);
    assert(memcmp(rec.state, init_state, 32) == 0);

    uint8_t seed1[32], seed2[32];
    assert(pico_rng_ratchet_and_commit(&ops, &rec, seed1) == PERSIST_OK);
    assert(rec.generation == 2u);
    assert(pico_rng_load(&ops, &rec, &slot) == PERSIST_OK);
    assert(slot == 1);

    /* Falha de escrita antes do commit: slot antigo intacto */
    f.fail_prog_at = f.prog_calls + 2; /* Falha no COMT */
    pico_rng_record_t backup = rec;
    assert(pico_rng_ratchet_and_commit(&ops, &rec, seed2) != PERSIST_OK);
    f.fail_prog_at = -1;
    assert(pico_rng_load(&ops, &rec, &slot) == PERSIST_OK);
    assert(slot == 1);
    assert(rec.generation == backup.generation);

    /* Falha de apagamento do slot antigo impede liberação da seed;
       se ambos os slots ficarem válidos com diff == 1, load recupera o mais novo (nunca usado) */
    f.fail_erase_at = f.erase_calls + 2;
    assert(pico_rng_ratchet_and_commit(&ops, &rec, seed2) == PERSIST_ERR_FLASH_IO);
    f.fail_erase_at = -1;
    assert(pico_rng_load(&ops, &rec, &slot) == PERSIST_OK);
    assert(slot == 0 && rec.generation == backup.generation + 1u);

    /* Apagamento parcial também falha de forma segura */
    sim_init(&f);
    assert(pico_rng_provision(&ops, init_state) == PERSIST_OK);
    assert(pico_rng_load(&ops, &rec, &slot) == PERSIST_OK);
    f.partial_erase_old_after = f.erase_calls + 2;
    assert(pico_rng_ratchet_and_commit(&ops, &rec, seed2) == PERSIST_ERR_VERIFY);
    f.partial_erase_old_after = -1;
}

static void test_cfg_allowlist_and_erase_all(void) {
    sim_flash_t f;
    sim_init(&f);
    pico_flash_ops_t ops = make_ops(&f);

    uint8_t dev_priv[32], dev_pub[32];
    uint8_t adm_priv[32], adm_pub[32];
    uint8_t usr_priv[32], usr_pub[32];
    uint8_t adm2_priv[32], adm2_pub[32];
    make_x25519_keypair(dev_priv, dev_pub, 1);
    make_x25519_keypair(adm_priv, adm_pub, 2);
    make_x25519_keypair(usr_priv, usr_pub, 3);
    make_x25519_keypair(adm2_priv, adm2_pub, 4);

    uint8_t khw_root[32];
    memset(khw_root, 0x5Au, sizeof(khw_root));
    uint8_t rng_init[32];
    memset(rng_init, 0x33u, sizeof(rng_init));

    assert(pico_rng_provision(&ops, rng_init) == PERSIST_OK);
    assert(pico_cfg_provision(&ops, dev_priv, khw_root, adm_pub) == PERSIST_OK);

    pico_cfg_record_t cfg;
    int cfg_slot = -1;
    assert(pico_cfg_load(&ops, &cfg, &cfg_slot) == PERSIST_OK);
    assert(cfg_slot == 0);
    assert(cfg.generation == 1u);
    assert(cfg.host_count == 1u);
    assert(cfg.hosts[0].host_id == 1u);
    assert(cfg.hosts[0].role == HOST_ROLE_ADMIN);
    assert(cfg.hosts[0].status == HOST_ST_ACTIVE);

    /* Não pode revogar último ADMIN ativo */
    assert(pico_al_revoke(&ops, &cfg, 1u) == AL_ERR_LAST_ADMIN);

    /* Rejeita pubkey zerada, role inválido e duplicata */
    uint8_t zero[32] = {0};
    uint32_t out_id = 0;
    assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_USER, zero, &out_id) == AL_ERR_BAD_PARAM);
    assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_NONE, usr_pub, &out_id) == AL_ERR_BAD_PARAM);
    assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_USER, adm_pub, &out_id) == AL_ERR_DUPLICATE);

    /* Adiciona ADMIN 2 (PENDING_POP): ainda não conta como ADMIN ativo */
    assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_ADMIN, adm2_pub, &out_id) == AL_OK);
    assert(out_id == 2u);
    assert(pico_al_revoke(&ops, &cfg, 1u) == AL_ERR_LAST_ADMIN);

    /* Confirma PoP do ADMIN 2 -> agora pode revogar ADMIN 1 */
    assert(pico_al_confirm_pop(&ops, &cfg, 2u) == AL_OK);
    assert(pico_al_confirm_pop(&ops, &cfg, 2u) == AL_ERR_INVALID_STATE);
    assert(pico_al_revoke(&ops, &cfg, 1u) == AL_OK);
    assert(pico_al_revoke(&ops, &cfg, 2u) == AL_ERR_LAST_ADMIN);

    /* Preenche até 8 hosts e verifica reutilização de vaga PENDING_POP/REVOKED vs AL_ERR_FULL com 8 ACTIVE */
    assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_USER, usr_pub, &out_id) == AL_OK);
    assert(pico_al_confirm_pop(&ops, &cfg, out_id) == AL_OK);
    uint32_t pending_ids[5];
    for (uint8_t t = 0; t < 5; t++) {
        uint8_t p[32], pub[32];
        make_x25519_keypair(p, pub, (uint8_t)(10u + t));
        assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_USER, pub, &pending_ids[t]) == AL_OK);
    }
    /* Com 1 REVOKED + 2 ACTIVE + 5 PENDING_POP (total 8): adicionar novo reutiliza o PENDING_POP mais antigo */
    uint8_t p_extra[32], pub_extra[32];
    make_x25519_keypair(p_extra, pub_extra, 99);
    assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_USER, pub_extra, &out_id) == AL_OK);
    assert(pico_al_find_by_id(&cfg, pending_ids[0]) == NULL);
    /* Confirma todos os restantes + substitui o REVOKED para ter 8 ACTIVE -> agora sim AL_ERR_FULL */
    assert(pico_al_confirm_pop(&ops, &cfg, out_id) == AL_OK);
    for (uint8_t t = 1; t < 5; t++) {
        assert(pico_al_confirm_pop(&ops, &cfg, pending_ids[t]) == AL_OK);
    }
    uint8_t p_full[32], pub_full[32];
    make_x25519_keypair(p_full, pub_full, 100);
    assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_USER, pub_full, &out_id) == AL_OK); /* Reutiliza slot REVOKED (id=1) */
    assert(pico_al_confirm_pop(&ops, &cfg, out_id) == AL_OK);
    uint8_t p_overflow[32], pub_overflow[32];
    make_x25519_keypair(p_overflow, pub_overflow, 101);
    assert(pico_al_add_pending(&ops, &cfg, HOST_ROLE_USER, pub_overflow, &out_id) == AL_ERR_FULL);

    /* Recarrega do flash e confere persistência independente do RNG */
    pico_cfg_record_t cfg2;
    assert(pico_cfg_load(&ops, &cfg2, &cfg_slot) == PERSIST_OK);
    assert(cfg2.host_count == PICO_MAX_HOSTS);
    assert(pico_al_find_by_id(&cfg2, 2u)->status == HOST_ST_ACTIVE);

    pico_rng_record_t rng_rec;
    int rng_slot = -1;
    assert(pico_rng_load(&ops, &rng_rec, &rng_slot) == PERSIST_OK);
    assert(rng_rec.generation == 1u);

    /* Factory Reset apaga todos os 4 setores */
    assert(pico_persist_erase_all(&ops) == PERSIST_OK);
    assert(pico_rng_load(&ops, &rng_rec, &rng_slot) == PERSIST_ERR_UNPROVISIONED);
    assert(pico_cfg_load(&ops, &cfg2, &cfg_slot) == PERSIST_ERR_UNPROVISIONED);
}

typedef struct {
    sim_flash_t flash;
    pico_flash_ops_t ops;
    pico_cfg_record_t cfg;
    bool rng_ready;
    bool allow_khw;
    pico_phys_status_t phys_result;
    int phys_calls;
    char next_req[PICO_PROTO_MAX_LINE];
    char last_sent[8][PICO_PROTO_MAX_LINE];
    int sent_count;
} proto_harness_t;

static bool h_is_rng_ready(void *u) {
    return ((proto_harness_t *)u)->rng_ready;
}

static int h_get_dev_priv(void *u, uint8_t out[32]) {
    memcpy(out, ((proto_harness_t *)u)->cfg.dev_priv, 32);
    return 0;
}

static const pico_host_entry_t *h_lookup_host(void *u, const uint8_t pub[32]) {
    return pico_al_find_by_pub(&((proto_harness_t *)u)->cfg, pub);
}

static pico_al_err_t h_add_host(void *u, uint8_t role, const uint8_t pub[32], uint32_t *out_id) {
    proto_harness_t *h = (proto_harness_t *)u;
    return pico_al_add_pending(&h->ops, &h->cfg, role, pub, out_id);
}

static pico_al_err_t h_confirm_pop(void *u, uint32_t host_id) {
    proto_harness_t *h = (proto_harness_t *)u;
    return pico_al_confirm_pop(&h->ops, &h->cfg, host_id);
}

static pico_al_err_t h_revoke_host(void *u, uint32_t host_id) {
    proto_harness_t *h = (proto_harness_t *)u;
    return pico_al_revoke(&h->ops, &h->cfg, host_id);
}

static int h_format_list(void *u, uint32_t caller_id, uint8_t caller_role, char *out, size_t cap) {
    proto_harness_t *h = (proto_harness_t *)u;
    size_t pos = 0;
    for (uint8_t i = 0; i < h->cfg.host_count && i < PICO_MAX_HOSTS; i++) {
        const pico_host_entry_t *e = &h->cfg.hosts[i];
        if (caller_role != HOST_ROLE_ADMIN && e->host_id != caller_id) continue;
        int n = snprintf(out + pos, cap - pos, "%s%lu:%u:%u:%02x%02x%02x%02x",
                         (pos > 0) ? ";" : "",
                         (unsigned long)e->host_id,
                         (unsigned)e->role,
                         (unsigned)e->status,
                         e->pub[0], e->pub[1], e->pub[2], e->pub[3]);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
    return (int)pos;
}

static int h_get_khw(void *u, const uint8_t vault_uuid[16], const uint8_t vault_salt[32], uint8_t out[32]) {
    proto_harness_t *h = (proto_harness_t *)u;
    if (!h->allow_khw) return -1;
    return (pico_khw_derive_vault_factor(h->cfg.khw_root, vault_uuid, vault_salt, out) == PICO_DRBG_OK) ? 0 : -1;
}

static pico_phys_status_t h_wait_phys(void *u, uint32_t timeout_ms) {
    (void)timeout_ms;
    proto_harness_t *h = (proto_harness_t *)u;
    h->phys_calls++;
    return h->phys_result;
}

static int h_read_line(void *u, char *buf, size_t cap, uint32_t timeout_ms) {
    (void)timeout_ms;
    proto_harness_t *h = (proto_harness_t *)u;
    if (h->next_req[0] == '\0') return 0;
    snprintf(buf, cap, "%s", h->next_req);
    h->next_req[0] = '\0';
    return (int)strlen(buf);
}

static void strip_eol(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = '\0';
}

static void h_send_line(void *u, const char *line) {
    proto_harness_t *h = (proto_harness_t *)u;
    if (h->sent_count < 8) {
        snprintf(h->last_sent[h->sent_count], PICO_PROTO_MAX_LINE, "%s", line);
        strip_eol(h->last_sent[h->sent_count]);
        h->sent_count++;
    }
}

static void run_client_session(proto_harness_t *h, pico_proto_ctx_t *ctx,
                               const uint8_t host_priv[32], const uint8_t dev_pub[32],
                               const char *op_str,
                               char out_resp_type[16], char out_plain[256], size_t *out_plain_len) {
    h->sent_count = 0;

    NoiseHandshakeState *hs = NULL;
    assert(noise_handshakestate_new_by_name(&hs, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_INITIATOR) == NOISE_ERROR_NONE);
    assert(noise_handshakestate_set_prologue(hs, PICO_PROTO_PROLOGUE, strlen(PICO_PROTO_PROLOGUE)) == NOISE_ERROR_NONE);
    assert(noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(hs), host_priv, 32) == NOISE_ERROR_NONE);
    assert(noise_dhstate_set_public_key(noise_handshakestate_get_remote_public_key_dh(hs), dev_pub, 32) == NOISE_ERROR_NONE);
    assert(noise_handshakestate_start(hs) == NOISE_ERROR_NONE);

    uint8_t msg1[PICO_PROTO_MAX_PAYLOAD];
    NoiseBuffer mbuf;
    noise_buffer_set_output(mbuf, msg1, sizeof(msg1));
    assert(noise_handshakestate_write_message(hs, &mbuf, NULL) == NOISE_ERROR_NONE);

    char msg1_line[PICO_PROTO_MAX_LINE];
    assert(pico_frame_format(msg1_line, sizeof(msg1_line), "MSG1", mbuf.data, mbuf.size) > 0);

    /* Pré-computa MSG2/TR_REQ apenas se MSG1 passar no responder — mas no protocolo síncrono
       precisamos interceptar MSG2. Como pico_proto_handle_msg1 lê next_req após enviar MSG2,
       podemos simular um 2-step ou pré-preparar: não dá para pré-cifrar TR_REQ sem MSG2!
       Para testar handshake real em-processo, vamos cifrar TR_REQ usando o callback read_line! */
    (void)op_str;
    (void)out_resp_type;
    (void)out_plain;
    (void)out_plain_len;
    (void)ctx;
    noise_handshakestate_free(hs);
}

typedef struct {
    proto_harness_t base;
    NoiseHandshakeState *cli_hs;
    NoiseCipherState *cli_send;
    NoiseCipherState *cli_recv;
    const char *pending_op;
} live_cli_harness_t;

static int live_read_line(void *u, char *buf, size_t cap, uint32_t timeout_ms) {
    (void)timeout_ms;
    live_cli_harness_t *lh = (live_cli_harness_t *)u;
    assert(lh->base.sent_count == 1);
    char ftype[16];
    uint8_t msg2[PICO_PROTO_MAX_PAYLOAD];
    size_t msg2_len = 0;
    assert(pico_frame_parse(lh->base.last_sent[0], ftype, msg2, sizeof(msg2), &msg2_len) == 0);
    assert(strcmp(ftype, "MSG2") == 0);

    NoiseBuffer mbuf, pbuf;
    uint8_t pay[64];
    noise_buffer_set_input(mbuf, msg2, msg2_len);
    noise_buffer_set_output(pbuf, pay, sizeof(pay));
    assert(noise_handshakestate_read_message(lh->cli_hs, &mbuf, &pbuf) == NOISE_ERROR_NONE);
    assert(noise_handshakestate_split(lh->cli_hs, &lh->cli_send, &lh->cli_recv) == NOISE_ERROR_NONE);

    uint8_t tr_req[PICO_PROTO_MAX_PAYLOAD];
    size_t op_len = strlen(lh->pending_op);
    memcpy(tr_req, lh->pending_op, op_len);
    noise_buffer_set_inout(mbuf, tr_req, op_len, sizeof(tr_req));
    assert(noise_cipherstate_encrypt(lh->cli_send, &mbuf) == NOISE_ERROR_NONE);
    assert(pico_frame_format(buf, cap, "TR_REQ", mbuf.data, mbuf.size) > 0);
    strip_eol(buf);
    return (int)strlen(buf);
}

static void exec_live_op(live_cli_harness_t *lh, pico_proto_ctx_t *ctx,
                         const uint8_t host_priv[32], const uint8_t dev_pub[32],
                         const char *op_str,
                         char out_type[16], char out_plain[256], size_t *out_len) {
    lh->base.sent_count = 0;
    lh->pending_op = op_str;
    lh->cli_send = NULL;
    lh->cli_recv = NULL;

    assert(noise_handshakestate_new_by_name(&lh->cli_hs, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_INITIATOR) == NOISE_ERROR_NONE);
    assert(noise_handshakestate_set_prologue(lh->cli_hs, PICO_PROTO_PROLOGUE, strlen(PICO_PROTO_PROLOGUE)) == NOISE_ERROR_NONE);
    assert(noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(lh->cli_hs), host_priv, 32) == NOISE_ERROR_NONE);
    assert(noise_dhstate_set_public_key(noise_handshakestate_get_remote_public_key_dh(lh->cli_hs), dev_pub, 32) == NOISE_ERROR_NONE);
    assert(noise_handshakestate_start(lh->cli_hs) == NOISE_ERROR_NONE);

    uint8_t msg1[PICO_PROTO_MAX_PAYLOAD];
    NoiseBuffer mbuf;
    noise_buffer_set_output(mbuf, msg1, sizeof(msg1));
    assert(noise_handshakestate_write_message(lh->cli_hs, &mbuf, NULL) == NOISE_ERROR_NONE);

    char msg1_line[PICO_PROTO_MAX_LINE];
    assert(pico_frame_format(msg1_line, sizeof(msg1_line), "MSG1", mbuf.data, mbuf.size) > 0);
    strip_eol(msg1_line);

    pico_proto_handle_msg1(ctx, msg1_line);

    assert(lh->base.sent_count >= 1);
    const char *last = lh->base.last_sent[lh->base.sent_count - 1];
    uint8_t payload[PICO_PROTO_MAX_PAYLOAD];
    size_t plen = 0;
    assert(pico_frame_parse(last, out_type, payload, sizeof(payload), &plen) == 0);

    if (strcmp(out_type, "TR_RESP") == 0) {
        assert(lh->cli_recv != NULL);
        noise_buffer_set_inout(mbuf, payload, plen, sizeof(payload));
        assert(noise_cipherstate_decrypt(lh->cli_recv, &mbuf) == NOISE_ERROR_NONE);
        memcpy(out_plain, mbuf.data, mbuf.size);
        out_plain[mbuf.size] = '\0';
        if (out_len) *out_len = mbuf.size;
    } else {
        memcpy(out_plain, payload, plen);
        out_plain[plen] = '\0';
        if (out_len) *out_len = plen;
    }

    if (lh->cli_hs) noise_handshakestate_free(lh->cli_hs);
    if (lh->cli_send) noise_cipherstate_free(lh->cli_send);
    if (lh->cli_recv) noise_cipherstate_free(lh->cli_recv);
    lh->cli_hs = NULL;
    lh->cli_send = NULL;
    lh->cli_recv = NULL;
}

static void test_protocol_authorization_matrix(void) {
    (void)run_client_session;
    (void)h_read_line;

    live_cli_harness_t lh;
    memset(&lh, 0, sizeof(lh));
    sim_init(&lh.base.flash);
    lh.base.ops = make_ops(&lh.base.flash);
    lh.base.rng_ready = true;
    lh.base.allow_khw = false;
    lh.base.phys_result = PROTO_PHYS_OK;

    uint8_t dev_priv[32], dev_pub[32];
    uint8_t adm_priv[32], adm_pub[32];
    uint8_t usr_priv[32], usr_pub[32];
    uint8_t unk_priv[32], unk_pub[32];
    make_x25519_keypair(dev_priv, dev_pub, 11);
    make_x25519_keypair(adm_priv, adm_pub, 12);
    make_x25519_keypair(usr_priv, usr_pub, 13);
    make_x25519_keypair(unk_priv, unk_pub, 14);

    uint8_t khw_root[32];
    for (size_t i = 0; i < 32; i++) khw_root[i] = (uint8_t)(0x70u + i);

    assert(pico_cfg_provision(&lh.base.ops, dev_priv, khw_root, adm_pub) == PERSIST_OK);
    int slot = -1;
    assert(pico_cfg_load(&lh.base.ops, &lh.base.cfg, &slot) == PERSIST_OK);

    pico_proto_ops_t pops = {
        .user = &lh,
        .is_rng_ready = h_is_rng_ready,
        .get_dev_priv = h_get_dev_priv,
        .lookup_host = h_lookup_host,
        .add_host_pending = h_add_host,
        .confirm_host_pop = h_confirm_pop,
        .revoke_host = h_revoke_host,
        .format_host_list = h_format_list,
        .get_khw = h_get_khw,
        .wait_phys_confirm = h_wait_phys,
        .read_line = live_read_line,
        .send_line = h_send_line,
        .on_state_change = NULL
    };

    pico_proto_ctx_t ctx;
    pico_proto_init(&ctx, FW_ST_UNPROVISIONED, &pops);

    char rtype[16], rplain[256];
    size_t rlen = 0;

    /* Sem provisionamento -> NOT_PROVISIONED */
    exec_live_op(&lh, &ctx, adm_priv, dev_pub, "HOST_LIST", rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "NOT_PROVISIONED") == 0);

    /* Pronto */
    pico_proto_init(&ctx, FW_ST_READY, &pops);

    /* Host desconhecido -> UNAUTH_HOST */
    exec_live_op(&lh, &ctx, unk_priv, dev_pub, "HOST_LIST", rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "UNAUTH_HOST") == 0);

    /* ADMIN adiciona USER via HOST_ADD (com BOOTSEL) */
    char add_cmd[96] = "HOST_ADD:2:";
    hex_encode_32(usr_pub, add_cmd + 11);
    exec_live_op(&lh, &ctx, adm_priv, dev_pub, add_cmd, rtype, rplain, &rlen);
    assert(strcmp(rtype, "TR_RESP") == 0 && strcmp(rplain, "ADDED:2:PENDING_POP") == 0);
    assert(lh.base.phys_calls == 1);

    const char *khw_cmd_a =
        "GET_KHW:00112233445566778899aabbccddeeff:101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    const char *khw_cmd_b =
        "GET_KHW:ffeeddccbbaa99887766554433221100:101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

    /* USER PENDING_POP não pode rodar HOST_LIST ou GET_KHW */
    exec_live_op(&lh, &ctx, usr_priv, dev_pub, khw_cmd_a, rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "POP_REQUIRED") == 0);

    /* USER PENDING_POP executa CONFIRM_POP */
    exec_live_op(&lh, &ctx, usr_priv, dev_pub, "CONFIRM_POP", rtype, rplain, &rlen);
    assert(strcmp(rtype, "TR_RESP") == 0 && strcmp(rplain, "POP_OK") == 0);

    /* USER ACTIVE roda HOST_LIST -> vê apenas a si mesmo */
    exec_live_op(&lh, &ctx, usr_priv, dev_pub, "HOST_LIST", rtype, rplain, &rlen);
    assert(strcmp(rtype, "TR_RESP") == 0 && strncmp(rplain, "2:2:2:", 6) == 0 && strchr(rplain, ';') == NULL);

    /* ADMIN ACTIVE roda HOST_LIST -> vê ambos */
    exec_live_op(&lh, &ctx, adm_priv, dev_pub, "HOST_LIST", rtype, rplain, &rlen);
    assert(strcmp(rtype, "TR_RESP") == 0 && strchr(rplain, ';') != NULL);

    /* USER ACTIVE tenta HOST_REVOKE -> FORBIDDEN antes mesmo de pedir BOOTSEL */
    int prev_phys = lh.base.phys_calls;
    exec_live_op(&lh, &ctx, usr_priv, dev_pub, "HOST_REVOKE:1", rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "FORBIDDEN") == 0);
    assert(lh.base.phys_calls == prev_phys);

    /* GET_KHW sem parâmetros ou com UUID zerado falha antes de BOOTSEL */
    prev_phys = lh.base.phys_calls;
    exec_live_op(&lh, &ctx, usr_priv, dev_pub, "GET_KHW", rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "INVALID_OP") == 0);
    assert(lh.base.phys_calls == prev_phys);

    exec_live_op(&lh, &ctx, usr_priv, dev_pub,
                 "GET_KHW:00000000000000000000000000000000:101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
                 rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "BAD_KHW_PARAM") == 0);
    assert(lh.base.phys_calls == prev_phys);

    /* GET_KHW no perfil CANDIDATE fail-closed -> KHW_DISABLED_PHASE_B */
    exec_live_op(&lh, &ctx, usr_priv, dev_pub, khw_cmd_a, rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "KHW_DISABLED_PHASE_B") == 0);

    /* GET_KHW no perfil CANDIDATE_TEST_SYNTH -> retorna 32 bytes derivados (nunca khw_root), iguais para USER/ADMIN */
    lh.base.allow_khw = true;
    uint8_t khw_user_a[32], khw_adm_a[32], khw_adm_b[32];
    exec_live_op(&lh, &ctx, usr_priv, dev_pub, khw_cmd_a, rtype, rplain, &rlen);
    assert(strcmp(rtype, "TR_RESP") == 0 && rlen == 32 && memcmp(rplain, khw_root, 32) != 0);
    memcpy(khw_user_a, rplain, 32);

    exec_live_op(&lh, &ctx, adm_priv, dev_pub, khw_cmd_a, rtype, rplain, &rlen);
    assert(strcmp(rtype, "TR_RESP") == 0 && rlen == 32);
    memcpy(khw_adm_a, rplain, 32);
    assert(memcmp(khw_user_a, khw_adm_a, 32) == 0);

    exec_live_op(&lh, &ctx, adm_priv, dev_pub, khw_cmd_b, rtype, rplain, &rlen);
    assert(strcmp(rtype, "TR_RESP") == 0 && rlen == 32);
    memcpy(khw_adm_b, rplain, 32);
    assert(memcmp(khw_adm_a, khw_adm_b, 32) != 0);

    /* BOOTSEL HELD / TIMEOUT */
    lh.base.phys_result = PROTO_PHYS_HELD;
    exec_live_op(&lh, &ctx, adm_priv, dev_pub, khw_cmd_a, rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "PHYS_HELD") == 0);

    lh.base.phys_result = PROTO_PHYS_TIMEOUT;
    exec_live_op(&lh, &ctx, adm_priv, dev_pub, khw_cmd_a, rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "PHYS_TIMEOUT") == 0);

    /* ADMIN revoga USER */
    lh.base.phys_result = PROTO_PHYS_OK;
    exec_live_op(&lh, &ctx, adm_priv, dev_pub, "HOST_REVOKE:2", rtype, rplain, &rlen);
    assert(strcmp(rtype, "TR_RESP") == 0 && strcmp(rplain, "REVOKED:2") == 0);

    /* USER revogado é rejeitado no handshake */
    exec_live_op(&lh, &ctx, usr_priv, dev_pub, khw_cmd_a, rtype, rplain, &rlen);
    assert(strcmp(rtype, "ERR") == 0 && strcmp(rplain, "UNAUTH_HOST") == 0);
}

static void test_drbg_determinism(void) {
    pico_drbg_t d1, d2;
    uint8_t s[32];
    memset(s, 0x42, sizeof(s));
    const uint8_t nonce[16] = {1,2,3,4};
    const char *p = "PICO_TEST";
    assert(pico_drbg_instantiate(&d1, s, sizeof(s), nonce, sizeof(nonce), (const uint8_t *)p, strlen(p)) == PICO_DRBG_OK);
    assert(pico_drbg_instantiate(&d2, s, sizeof(s), nonce, sizeof(nonce), (const uint8_t *)p, strlen(p)) == PICO_DRBG_OK);
    uint8_t o1[32], o2[32], o3[32];
    assert(pico_drbg_generate(&d1, o1, sizeof(o1), NULL, 0) == PICO_DRBG_OK);
    assert(pico_drbg_generate(&d2, o2, sizeof(o2), NULL, 0) == PICO_DRBG_OK);
    assert(memcmp(o1, o2, 32) == 0);
    assert(pico_drbg_generate(&d1, o3, sizeof(o3), NULL, 0) == PICO_DRBG_OK);
    assert(memcmp(o1, o3, 32) != 0);
    pico_drbg_wipe(&d1);
    pico_drbg_wipe(&d2);
}

static void test_khw_derivation_and_vectors(void) {
    uint8_t root[32], uuid1[16], uuid2[16], salt1[32], salt2[32], zero32[32] = {0}, zero16[16] = {0};
    for (size_t i = 0; i < 32; i++) {
        root[i] = (uint8_t)(0xA0u + i);
        salt1[i] = (uint8_t)(0x10u + i);
        salt2[i] = (uint8_t)(0x40u + i);
    }
    for (size_t i = 0; i < 16; i++) {
        uuid1[i] = (uint8_t)(i);
        uuid2[i] = (uint8_t)(0xFFu - i);
    }

    uint8_t k1[32], k1_rep[32], k_u2[32], k_s2[32], ref[32];
    assert(pico_khw_derive_vault_factor(root, uuid1, salt1, k1) == PICO_DRBG_OK);
    assert(pico_khw_derive_vault_factor(root, uuid1, salt1, k1_rep) == PICO_DRBG_OK);
    assert(memcmp(k1, k1_rep, 32) == 0);

    /* Verificação independente com libsodium HKDF-SHA256 */
    uint8_t prk[32], info[45];
    crypto_auth_hmacsha256(prk, root, 32u, salt1);
    memcpy(info, PICO_KHW_DERIVE_CTX, 28u);
    info[28] = 16u;
    memcpy(info + 29u, uuid1, 16u);
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, prk, 32u);
    crypto_auth_hmacsha256_update(&st, info, sizeof(info));
    uint8_t one = 0x01u;
    crypto_auth_hmacsha256_update(&st, &one, 1u);
    crypto_auth_hmacsha256_final(&st, ref);
    assert(memcmp(k1, ref, 32) == 0);

    /* Alteração de UUID ou salt altera saída */
    assert(pico_khw_derive_vault_factor(root, uuid2, salt1, k_u2) == PICO_DRBG_OK);
    assert(pico_khw_derive_vault_factor(root, uuid1, salt2, k_s2) == PICO_DRBG_OK);
    assert(memcmp(k1, k_u2, 32) != 0);
    assert(memcmp(k1, k_s2, 32) != 0);

    /* Casos negativos */
    assert(pico_khw_derive_vault_factor(zero32, uuid1, salt1, k1) == PICO_DRBG_ERR_BAD_PARAM);
    assert(pico_khw_derive_vault_factor(root, zero16, salt1, k1) == PICO_DRBG_ERR_BAD_PARAM);
    assert(pico_khw_derive_vault_factor(root, uuid1, zero32, k1) == PICO_DRBG_ERR_BAD_PARAM);
}

int main(void) {
    assert(noise_init() == NOISE_ERROR_NONE);
    assert(sodium_init() >= 0);
    test_rng_persist_and_faults();
    test_cfg_allowlist_and_erase_all();
    test_protocol_authorization_matrix();
    test_drbg_determinism();
    test_khw_derivation_and_vectors();
    printf("[OK] test_candidate_host: todos os testes passaram!\n");
    return 0;
}
