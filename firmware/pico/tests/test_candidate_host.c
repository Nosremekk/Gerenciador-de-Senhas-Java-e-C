#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <noise/protocol.h>

#include "../src/pico_drbg.h"
#include "../src/pico_persist.h"
#include "../src/pico_protocol.h"

/* ---------------- Simulador estrito de Flash NOR ---------------- */
typedef struct {
    uint8_t mem[PICO_FLASH_TOTAL_BYTES];
    int fail_on_op;
    int op_count;
    int inject_partial_bytes;
} nor_sim_t;

static void nor_init(nor_sim_t *sim) {
    memset(sim->mem, 0xFF, sizeof(sim->mem));
    sim->fail_on_op = 0;
    sim->op_count = 0;
    sim->inject_partial_bytes = 0;
}

static int nor_read(void *ctx, uint32_t offset, uint8_t *buf, size_t len) {
    nor_sim_t *sim = (nor_sim_t *)ctx;
    if (offset + len > PICO_FLASH_TOTAL_BYTES) return -1;
    memcpy(buf, sim->mem + offset, len);
    return 0;
}

static int nor_erase(void *ctx, uint32_t offset) {
    nor_sim_t *sim = (nor_sim_t *)ctx;
    if ((offset % PICO_PERSIST_SECTOR_SZ) != 0 || offset + PICO_PERSIST_SECTOR_SZ > PICO_FLASH_TOTAL_BYTES) {
        return -1;
    }
    sim->op_count++;
    if (sim->fail_on_op > 0 && sim->op_count == sim->fail_on_op) {
        sim->mem[offset] &= 0x55u;
        return -2;
    }
    memset(sim->mem + offset, 0xFF, PICO_PERSIST_SECTOR_SZ);
    return 0;
}

static int nor_program(void *ctx, uint32_t offset, const uint8_t *buf, size_t len) {
    nor_sim_t *sim = (nor_sim_t *)ctx;
    if ((offset % PICO_PERSIST_PAGE_SZ) != 0 || (len % PICO_PERSIST_PAGE_SZ) != 0 ||
        offset + len > PICO_FLASH_TOTAL_BYTES) {
        return -1;
    }
    sim->op_count++;
    size_t limit = len;
    bool fail_after = false;
    if (sim->fail_on_op > 0 && sim->op_count == sim->fail_on_op) {
        limit = (sim->inject_partial_bytes > 0 && (size_t)sim->inject_partial_bytes < len)
                ? (size_t)sim->inject_partial_bytes
                : 0u;
        fail_after = true;
    }
    for (size_t i = 0; i < limit; i++) {
        sim->mem[offset + i] &= buf[i];
    }
    if (fail_after) return -2;
    return 0;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned int v = 0;
        assert(sscanf(hex + (i * 2), "%02x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* ---------------- 1. Testes DRBG + Persistência ("PKC2" vs "DRB2") ---------------- */
static void test_drbg_and_persist_candidate(void) {
    uint8_t ent[32], non[16], o1[32], o2[32], exp1[32], exp2[32];
    hex_to_bytes("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee287f00001e3159b", ent, 32);
    hex_to_bytes("98344b23920b0393b601c79a416b7820", non, 16);
    hex_to_bytes("0da6f9f64bc61d6e89e0c6ec1379b072b0cb76a3ddce6ac82b0fea68f860d81d", exp1, 32);
    hex_to_bytes("0169b20027359f4652aae6e401afead82cc797968b42108b19266d114d885ee9", exp2, 32);

    pico_drbg_t d;
    assert(pico_drbg_instantiate(&d, ent, 32, non, 16, NULL, 0) == PICO_DRBG_OK);
    assert(pico_drbg_generate(&d, o1, 32, NULL, 0) == PICO_DRBG_OK);
    assert(pico_drbg_generate(&d, o2, 32, NULL, 0) == PICO_DRBG_OK);
    assert(memcmp(o1, exp1, 32) == 0 && memcmp(o2, exp2, 32) == 0);
    pico_drbg_wipe(&d);

    nor_sim_t *sim = calloc(1, sizeof(nor_sim_t));
    nor_sim_t *scr = calloc(1, sizeof(nor_sim_t));
    assert(sim && scr);
    nor_init(sim);
    pico_flash_ops_t ops = { nor_read, nor_erase, nor_program, sim };

    pico_persist_record_t rec, loaded;
    int slot = -1;
    assert(pico_persist_load(&ops, &rec, &slot) == PERSIST_ERR_UNPROVISIONED);

    uint8_t st[32], dp[32], hp[32], seed[32];
    memset(st, 0x11, 32);
    memset(dp, 0x22, 32);
    memset(hp, 0x33, 32);
    assert(pico_persist_provision(&ops, st, dp, hp) == PERSIST_OK);
    assert(pico_persist_load(&ops, &rec, &slot) == PERSIST_OK);
    assert(pico_persist_ratchet_and_commit(&ops, &rec, seed) == PERSIST_OK);

    /* Rejeita registro legado com magic "DRB2" do protótipo */
    *scr = *sim;
    pico_flash_ops_t sops = { nor_read, nor_erase, nor_program, scr };
    assert(pico_persist_load(&sops, &loaded, &slot) == PERSIST_OK);
    uint32_t off = (slot == 0) ? PICO_PERSIST_SLOT_A_OFF : PICO_PERSIST_SLOT_B_OFF;
    scr->mem[off + 0] = 'X'; /* altera magic "PKC2" */
    assert(pico_persist_load(&sops, &loaded, &slot) == PERSIST_ERR_CORRUPT);

    /* Cenário D: corrupção do slot ativo não retorna ao slot anterior */
    *scr = *sim;
    scr->mem[off + 20] ^= 0xFFu;
    assert(pico_persist_load(&sops, &loaded, &slot) == PERSIST_ERR_CORRUPT);

    free(sim);
    free(scr);
    printf("[OK] DRBG + persistência PKC2 + rejeição DRB2 + Cenário D aprovados\n");
}

/* ---------------- 2. Máquina de estados e Framing ---------------- */
static void test_state_machine_and_framing(void) {
    assert(pico_proto_can_transition(FW_ST_INIT, FW_ST_UNPROVISIONED));
    assert(pico_proto_can_transition(FW_ST_INIT, FW_ST_READY));
    assert(pico_proto_can_transition(FW_ST_READY, FW_ST_HANDSHAKE));
    assert(pico_proto_can_transition(FW_ST_HANDSHAKE, FW_ST_SESSION_AUTH));
    assert(pico_proto_can_transition(FW_ST_SESSION_AUTH, FW_ST_WAIT_PHYS_CONFIRM));
    assert(pico_proto_can_transition(FW_ST_WAIT_PHYS_CONFIRM, FW_ST_OP_AUTHORIZED));
    assert(pico_proto_can_transition(FW_ST_OP_AUTHORIZED, FW_ST_SESSION_CLOSING));
    assert(pico_proto_can_transition(FW_ST_SESSION_CLOSING, FW_ST_READY));

    /* Transições proibidas (sem bypass de confirmação física nem saída de CRITICAL_FAIL) */
    assert(!pico_proto_can_transition(FW_ST_SESSION_AUTH, FW_ST_OP_AUTHORIZED));
    assert(!pico_proto_can_transition(FW_ST_READY, FW_ST_OP_AUTHORIZED));
    assert(!pico_proto_can_transition(FW_ST_UNPROVISIONED, FW_ST_HANDSHAKE));
    assert(!pico_proto_can_transition(FW_ST_CRITICAL_FAIL, FW_ST_READY));

    char buf[PICO_PROTO_MAX_LINE + 4];
    const uint8_t pay[4] = { 0xde, 0xad, 0xbe, 0xef };
    assert(pico_frame_format(buf, sizeof(buf), "MSG1", pay, 4) > 0);
    buf[strlen(buf) - 1] = '\0'; /* remove \n */
    char type[16];
    uint8_t out[PICO_PROTO_MAX_PAYLOAD];
    size_t olen = 0;
    assert(pico_frame_parse(buf, type, out, sizeof(out), &olen) == 0);
    assert(strcmp(type, "MSG1") == 0 && olen == 4 && memcmp(out, pay, 4) == 0);

    /* Rejeita downgrade de versão e tamanhos inválidos */
    assert(pico_frame_parse("PICOV02M:00:MSG1:0004:deadbeef", type, out, sizeof(out), &olen) != 0);
    assert(pico_frame_parse("PICOV02M:01:MSG1:0005:deadbeef", type, out, sizeof(out), &olen) != 0);
    assert(pico_frame_parse("GARBAGE", type, out, sizeof(out), &olen) != 0);
    printf("[OK] Máquina de estados formal e framing aprovados\n");
}

/* ---------------- 3. Sessão Noise_IK ponta-a-ponta no harness C ---------------- */
typedef struct {
    bool rng_ready;
    uint8_t dev_priv[32];
    uint8_t host_pub[32];
    uint8_t khw[32];
    bool allow_khw;
    pico_phys_status_t phys_status;
    NoiseHandshakeState *client_hs;
    NoiseCipherState *client_send;
    NoiseCipherState *client_recv;
    char next_req[PICO_PROTO_MAX_LINE + 4];
    char last_tx[PICO_PROTO_MAX_LINE + 4];
    char last_tr_resp[PICO_PROTO_MAX_LINE + 4];
} mock_hw_t;

static bool m_rng_ready(void *u) { return ((mock_hw_t *)u)->rng_ready; }
static int m_dev_priv(void *u, uint8_t o[32]) { memcpy(o, ((mock_hw_t *)u)->dev_priv, 32); return 0; }
static bool m_host_ok(void *u, const uint8_t p[32]) { return memcmp(p, ((mock_hw_t *)u)->host_pub, 32) == 0; }
static int m_get_khw(void *u, uint8_t o[32]) {
    mock_hw_t *m = (mock_hw_t *)u;
    if (!m->allow_khw) return -1;
    memcpy(o, m->khw, 32);
    return 0;
}
static pico_phys_status_t m_wait_phys(void *u, uint32_t t) { (void)t; return ((mock_hw_t *)u)->phys_status; }
static int m_read_line(void *u, char *b, size_t c, uint32_t t) {
    (void)t;
    mock_hw_t *m = (mock_hw_t *)u;
    if (m->next_req[0] == '\0') return -1;
    strncpy(b, m->next_req, c - 1);
    b[c - 1] = '\0';
    m->next_req[0] = '\0';
    return (int)strlen(b);
}
static void m_send_line(void *u, const char *l) {
    mock_hw_t *m = (mock_hw_t *)u;
    strncpy(m->last_tx, l, sizeof(m->last_tx) - 1);
    size_t n = strlen(m->last_tx);
    if (n > 0 && m->last_tx[n - 1] == '\n') m->last_tx[n - 1] = '\0';

    char ftype[16];
    uint8_t pay[PICO_PROTO_MAX_PAYLOAD];
    size_t plen = 0;
    if (pico_frame_parse(m->last_tx, ftype, pay, sizeof(pay), &plen) == 0) {
        if (strcmp(ftype, "MSG2") == 0 && m->client_hs) {
            NoiseBuffer mbuf, pbuf;
            uint8_t dummy[32];
            noise_buffer_set_input(mbuf, pay, plen);
            noise_buffer_set_output(pbuf, dummy, sizeof(dummy));
            assert(noise_handshakestate_read_message(m->client_hs, &mbuf, &pbuf) == NOISE_ERROR_NONE);
            assert(noise_handshakestate_split(m->client_hs, &m->client_send, &m->client_recv) == NOISE_ERROR_NONE);
            uint8_t req_buf[64];
            memcpy(req_buf, "GET_KHW", 7);
            noise_buffer_set_inout(mbuf, req_buf, 7, sizeof(req_buf));
            assert(noise_cipherstate_encrypt(m->client_send, &mbuf) == NOISE_ERROR_NONE);
            assert(pico_frame_format(m->next_req, sizeof(m->next_req), "TR_REQ", mbuf.data, mbuf.size) > 0);
            m->next_req[strlen(m->next_req) - 1] = '\0';
        } else if (strcmp(ftype, "TR_RESP") == 0) {
            strncpy(m->last_tr_resp, m->last_tx, sizeof(m->last_tr_resp) - 1);
        }
    }
}

static void test_protocol_sessions(void) {
    assert(noise_init() == NOISE_ERROR_NONE);

    mock_hw_t hw;
    memset(&hw, 0, sizeof(hw));
    hw.rng_ready = true;
    hw.allow_khw = true;
    hw.phys_status = PROTO_PHYS_OK;
    memset(hw.dev_priv, 0x22, 32);
    memset(hw.khw, 0x33, 32);

    uint8_t host_priv[32], unauth_priv[32], dev_pub[32];
    memset(host_priv, 0x11, 32);
    memset(unauth_priv, 0x99, 32);

    NoiseDHState *dh = NULL;
    assert(noise_dhstate_new_by_name(&dh, "25519") == NOISE_ERROR_NONE);
    assert(noise_dhstate_set_keypair_private(dh, hw.dev_priv, 32) == NOISE_ERROR_NONE);
    assert(noise_dhstate_get_public_key(dh, dev_pub, 32) == NOISE_ERROR_NONE);
    assert(noise_dhstate_set_keypair_private(dh, host_priv, 32) == NOISE_ERROR_NONE);
    assert(noise_dhstate_get_public_key(dh, hw.host_pub, 32) == NOISE_ERROR_NONE);
    noise_dhstate_free(dh);

    pico_proto_ops_t ops = { &hw, m_rng_ready, m_dev_priv, m_host_ok, m_get_khw, m_wait_phys, m_read_line, m_send_line, NULL };
    pico_proto_ctx_t ctx;

    /* 1. Estado UNPROVISIONED recusa MSG1 */
    pico_proto_init(&ctx, FW_ST_UNPROVISIONED, &ops);
    pico_proto_handle_msg1(&ctx, "PICOV02M:01:MSG1:0001:00");
    assert(strstr(hw.last_tx, "4e4f545f50524f564953494f4e4544") != NULL); /* NOT_PROVISIONED */

    /* 2. Estado READY -> Host desconhecido rejeitado */
    pico_proto_init(&ctx, FW_ST_READY, &ops);
    NoiseHandshakeState *hsi = NULL;
    assert(noise_handshakestate_new_by_name(&hsi, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_INITIATOR) == NOISE_ERROR_NONE);
    noise_handshakestate_set_prologue(hsi, PICO_PROTO_PROLOGUE, strlen(PICO_PROTO_PROLOGUE));
    noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(hsi), unauth_priv, 32);
    noise_dhstate_set_public_key(noise_handshakestate_get_remote_public_key_dh(hsi), dev_pub, 32);
    noise_handshakestate_start(hsi);
    uint8_t m1[128];
    NoiseBuffer mbuf;
    noise_buffer_set_output(mbuf, m1, sizeof(m1));
    assert(noise_handshakestate_write_message(hsi, &mbuf, NULL) == NOISE_ERROR_NONE);
    noise_handshakestate_free(hsi);

    char msg1_line[PICO_PROTO_MAX_LINE + 4];
    assert(pico_frame_format(msg1_line, sizeof(msg1_line), "MSG1", mbuf.data, mbuf.size) > 0);
    msg1_line[strlen(msg1_line) - 1] = '\0';
    pico_proto_handle_msg1(&ctx, msg1_line);
    assert(strstr(hw.last_tx, "554e415554485f484f5354") != NULL); /* UNAUTH_HOST */
    assert(ctx.state == FW_ST_READY);

    /* 3. Host autorizado + confirmação física OK -> recebe SYNTH_KHW cifrado */
    assert(noise_handshakestate_new_by_name(&hsi, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_INITIATOR) == NOISE_ERROR_NONE);
    noise_handshakestate_set_prologue(hsi, PICO_PROTO_PROLOGUE, strlen(PICO_PROTO_PROLOGUE));
    noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(hsi), host_priv, 32);
    noise_dhstate_set_public_key(noise_handshakestate_get_remote_public_key_dh(hsi), dev_pub, 32);
    noise_handshakestate_start(hsi);
    noise_buffer_set_output(mbuf, m1, sizeof(m1));
    assert(noise_handshakestate_write_message(hsi, &mbuf, NULL) == NOISE_ERROR_NONE);
    assert(pico_frame_format(msg1_line, sizeof(msg1_line), "MSG1", mbuf.data, mbuf.size) > 0);
    msg1_line[strlen(msg1_line) - 1] = '\0';

    hw.client_hs = hsi;
    hw.phys_status = PROTO_PHYS_OK;
    pico_proto_handle_msg1(&ctx, msg1_line);
    char ftype[16];
    uint8_t resp_ct[PICO_PROTO_MAX_PAYLOAD];
    size_t resp_len = 0;
    assert(pico_frame_parse(hw.last_tr_resp, ftype, resp_ct, sizeof(resp_ct), &resp_len) == 0);
    assert(strcmp(ftype, "TR_RESP") == 0);
    noise_buffer_set_inout(mbuf, resp_ct, resp_len, sizeof(resp_ct));
    assert(noise_cipherstate_decrypt(hw.client_recv, &mbuf) == NOISE_ERROR_NONE);
    assert(mbuf.size == 32 && memcmp(mbuf.data, hw.khw, 32) == 0);
    noise_cipherstate_free(hw.client_send);
    noise_cipherstate_free(hw.client_recv);
    noise_handshakestate_free(hsi);
    hw.client_hs = NULL; hw.client_send = NULL; hw.client_recv = NULL;

    /* 4. Botão preso (PHYS_HELD) rejeita sem liberar */
    assert(noise_handshakestate_new_by_name(&hsi, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_INITIATOR) == NOISE_ERROR_NONE);
    noise_handshakestate_set_prologue(hsi, PICO_PROTO_PROLOGUE, strlen(PICO_PROTO_PROLOGUE));
    noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(hsi), host_priv, 32);
    noise_dhstate_set_public_key(noise_handshakestate_get_remote_public_key_dh(hsi), dev_pub, 32);
    noise_handshakestate_start(hsi);
    noise_buffer_set_output(mbuf, m1, sizeof(m1));
    assert(noise_handshakestate_write_message(hsi, &mbuf, NULL) == NOISE_ERROR_NONE);
    assert(pico_frame_format(msg1_line, sizeof(msg1_line), "MSG1", mbuf.data, mbuf.size) > 0);
    msg1_line[strlen(msg1_line) - 1] = '\0';
    hw.client_hs = hsi;
    hw.phys_status = PROTO_PHYS_HELD;
    pico_proto_handle_msg1(&ctx, msg1_line);
    assert(strstr(hw.last_tx, "504859535f48454c44") != NULL); /* PHYS_HELD */
    noise_cipherstate_free(hw.client_send);
    noise_cipherstate_free(hw.client_recv);
    noise_handshakestate_free(hsi);
    printf("[OK] Sessões completas Noise_IK candidato (UNPROVISIONED, UNAUTH_HOST, OK, PHYS_HELD) aprovadas\n");
}

int main(void) {
    test_drbg_and_persist_candidate();
    test_state_machine_and_framing();
    test_protocol_sessions();
    printf("SUCESSO_CANDIDATE_HOST_SUITE\n");
    return 0;
}
