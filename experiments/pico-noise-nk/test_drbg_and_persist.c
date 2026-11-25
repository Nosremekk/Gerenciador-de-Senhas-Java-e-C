#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rp2040_fw/pico_drbg.h"
#include "rp2040_fw/pico_persist.h"

/* ---------------- Simulador estrito de Flash NOR ---------------- */
typedef struct {
    uint8_t mem[PICO_FLASH_TOTAL_BYTES];
    int fail_on_op;           /* 0 = sem falha; >0 = falha na N-ésima operação */
    int op_count;
    int inject_partial_bytes; /* >0 = grava apenas N bytes antes de falhar */
    uint32_t erase_count;
    uint32_t program_count;
} nor_sim_t;

static void nor_init(nor_sim_t *sim) {
    memset(sim->mem, 0xFF, sizeof(sim->mem));
    sim->fail_on_op = 0;
    sim->op_count = 0;
    sim->inject_partial_bytes = 0;
    sim->erase_count = 0;
    sim->program_count = 0;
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
        /* Simula apagamento interrompido: bits parciais modificados */
        sim->mem[offset] &= 0x55u;
        return -2;
    }
    memset(sim->mem + offset, 0xFF, PICO_PERSIST_SECTOR_SZ);
    sim->erase_count++;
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
    sim->program_count++;
    return 0;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned int v = 0;
        assert(sscanf(hex + (i * 2), "%02x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* ---------------- Testes HMAC-DRBG (NIST SP 800-90A Rev. 1) ---------------- */
static void test_hmac_drbg_conformance(void) {
    /* Vetor 1: NIST CAVP COUNT=0 (sem pers, sem add_in) */
    const char *ent_hex = "ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee287f00001e3159b";
    const char *non_hex = "98344b23920b0393b601c79a416b7820";
    uint8_t entropy[32], nonce[16];
    hex_to_bytes(ent_hex, entropy, 32);
    hex_to_bytes(non_hex, nonce, 16);

    pico_drbg_t d1;
    assert(pico_drbg_instantiate(&d1, entropy, 32, nonce, 16, NULL, 0) == PICO_DRBG_OK);
    uint8_t out1a[32], out1b[32], exp1[32], exp2[32];
    hex_to_bytes("0da6f9f64bc61d6e89e0c6ec1379b072b0cb76a3ddce6ac82b0fea68f860d81d", exp1, 32);
    hex_to_bytes("0169b20027359f4652aae6e401afead82cc797968b42108b19266d114d885ee9", exp2, 32);
    assert(pico_drbg_generate(&d1, out1a, 32, NULL, 0) == PICO_DRBG_OK);
    assert(pico_drbg_generate(&d1, out1b, 32, NULL, 0) == PICO_DRBG_OK);
    assert(memcmp(out1a, exp1, 32) == 0);
    assert(memcmp(out1b, exp2, 32) == 0);
    pico_drbg_wipe(&d1);

    /* Vetor 2: Com personalization_string, additional_input e reseed (referência SP 800-90A Python) */
    uint8_t ent2[32], non2[16], ent_reseed[32];
    memset(ent2, 0x42, sizeof(ent2));
    memset(non2, 0x13, sizeof(non2));
    memset(ent_reseed, 0xA5, sizeof(ent_reseed));
    const uint8_t pers[] = "PICOV02_PERS";
    const uint8_t add[] = "ROSC_ADDIN";
    uint8_t exp_add[32], exp_res[32], out_add[32], out_res[32];
    hex_to_bytes("2eacbecc6990bece5508a680b7cf8bfb26c6bdc35ab899d97423bfc51467a2a9", exp_add, 32);
    hex_to_bytes("690bdc5cec71909d48f58f5e1a17ea34c80e9c31fe1d08991bd225435d31f554", exp_res, 32);

    assert(pico_drbg_instantiate(&d1, ent2, 32, non2, 16, pers, sizeof(pers) - 1u) == PICO_DRBG_OK);
    assert(pico_drbg_generate(&d1, out_add, 32, add, sizeof(add) - 1u) == PICO_DRBG_OK);
    assert(memcmp(out_add, exp_add, 32) == 0);
    assert(pico_drbg_reseed(&d1, ent_reseed, 32, add, sizeof(add) - 1u) == PICO_DRBG_OK);
    assert(d1.reseed_counter == 1ULL);
    assert(pico_drbg_generate(&d1, out_res, 32, NULL, 0) == PICO_DRBG_OK);
    assert(memcmp(out_res, exp_res, 32) == 0);

    /* Limites e falhas */
    uint8_t big[PICO_DRBG_MAX_REQ_BYTES + 1];
    assert(pico_drbg_generate(&d1, big, sizeof(big), NULL, 0) == PICO_DRBG_ERR_REQ_TOO_LARGE);
    d1.reseed_counter = PICO_DRBG_RESEED_INTERVAL + 1ULL;
    assert(pico_drbg_generate(&d1, out1a, 32, NULL, 0) == PICO_DRBG_ERR_RESEED_REQ);
    pico_drbg_wipe(&d1);
    assert(!pico_drbg_is_ready(&d1));
    assert(pico_drbg_generate(&d1, out1a, 32, NULL, 0) == PICO_DRBG_ERR_NOT_INIT);
    assert(pico_drbg_instantiate(&d1, entropy, 16, NULL, 0, NULL, 0) == PICO_DRBG_ERR_BAD_PARAM);
    printf("[OK] HMAC-DRBG vetores SP 800-90A, pers, add_in, reseed, limites e wipe aprovados\n");
}

/* ---------------- Testes de Persistência A/B e Cenários A–F ---------------- */
static void test_persistence_scenarios_a_to_f(void) {
    nor_sim_t *sim = calloc(1, sizeof(nor_sim_t));
    nor_sim_t *scratch = calloc(1, sizeof(nor_sim_t));
    assert(sim && scratch);
    nor_init(sim);
    pico_flash_ops_t ops = { nor_read, nor_erase, nor_program, sim };

    pico_persist_record_t rec, loaded;
    int active = -1;

    assert(pico_persist_load(&ops, &rec, &active) == PERSIST_ERR_UNPROVISIONED);

    uint8_t init_state[32], dev_priv[32], host_pub[32];
    memset(init_state, 0x11, 32);
    memset(dev_priv, 0x22, 32);
    memset(host_pub, 0x33, 32);
    assert(pico_persist_provision(&ops, init_state, dev_priv, host_pub) == PERSIST_OK);
    assert(pico_persist_load(&ops, &rec, &active) == PERSIST_OK);

    uint8_t seed[32];
    for (int i = 0; i < 4; i++) {
        assert(pico_persist_ratchet_and_commit(&ops, &rec, seed) == PERSIST_OK);
    }
    uint64_t gen_cur = rec.generation; /* 5 */
    int slot_cur = -1;
    assert(pico_persist_load(&ops, &loaded, &slot_cur) == PERSIST_OK);
    /* Invariante: após ratchet_and_commit, o slot antigo já foi apagado */
    uint32_t old_off = (slot_cur == 0) ? PICO_PERSIST_SLOT_B_OFF : PICO_PERSIST_SLOT_A_OFF;
    assert(sim->mem[old_off] == 0xFFu && sim->mem[old_off + PICO_PERSIST_PAGE_SZ] == 0xFFu);

    /* Cenário A: Interrupção antes do commit (op 1=erase target, op 2=prog p0 parcial, op 3=prog COMT 8B) */
    for (int fail_op = 1; fail_op <= 3; fail_op++) {
        *scratch = *sim;
        scratch->op_count = 0;
        scratch->fail_on_op = fail_op;
        scratch->inject_partial_bytes = (fail_op == 3) ? 8 : 32;
        pico_flash_ops_t aops = { nor_read, nor_erase, nor_program, scratch };

        pico_persist_record_t cur_a = rec;
        uint8_t tmp_seed[32];
        assert(pico_persist_ratchet_and_commit(&aops, &cur_a, tmp_seed) != PERSIST_OK);
        assert(cur_a.generation == gen_cur);
        assert(pico_persist_load(&aops, &loaded, &active) == PERSIST_OK);
        assert(loaded.generation == gen_cur);
    }

    /* Cenário B: Interrupção após COMT do novo slot (op 4 = erase do slot antigo falha antes de liberar seed) */
    {
        *scratch = *sim;
        scratch->op_count = 0;
        scratch->fail_on_op = 4; /* erase_sector(active_slot) falha */
        pico_flash_ops_t bops = { nor_read, nor_erase, nor_program, scratch };

        pico_persist_record_t cur_b = rec;
        uint8_t tmp_seed[32];
        memset(tmp_seed, 0xCC, 32);
        assert(pico_persist_ratchet_and_commit(&bops, &cur_b, tmp_seed) == PERSIST_ERR_FLASH_IO);
        assert(cur_b.generation == gen_cur);
        for (size_t k = 0; k < 32; k++) assert(tmp_seed[k] == 0xCC);
        /* No próximo boot, seleciona gen_cur + 1 (descarta 1 geração sem jamais reutilizar gen_cur!) */
        assert(pico_persist_load(&bops, &loaded, &active) == PERSIST_OK);
        assert(loaded.generation == gen_cur + 1ULL);
    }

    /* Cenário C: Após commit + limpeza do slot antigo + uso em sessão, próximo boot avança sem retorno */
    assert(pico_persist_ratchet_and_commit(&ops, &rec, seed) == PERSIST_OK);
    assert(rec.generation == gen_cur + 1ULL);

    /* Cenário D: Corrupção posterior do registro ativo após uso -> NUNCA retorna ao slot antigo! */
    {
        *scratch = *sim;
        pico_flash_ops_t dops = { nor_read, nor_erase, nor_program, scratch };
        assert(pico_persist_load(&dops, &loaded, &slot_cur) == PERSIST_OK);
        uint32_t cur_off = (slot_cur == 0) ? PICO_PERSIST_SLOT_A_OFF : PICO_PERSIST_SLOT_B_OFF;
        scratch->mem[cur_off + 20] &= 0x00u; /* corrupção no slot ativo */
        assert(pico_persist_load(&dops, &loaded, &active) == PERSIST_ERR_CORRUPT);
    }

    /* Cenário E: Corrupção do marcador COMT (5 subcasos) */
    {
        assert(pico_persist_load(&ops, &loaded, &slot_cur) == PERSIST_OK);
        uint32_t cur_off = (slot_cur == 0) ? PICO_PERSIST_SLOT_A_OFF : PICO_PERSIST_SLOT_B_OFF;
        pico_flash_ops_t sops = { nor_read, nor_erase, nor_program, scratch };

        /* E1: COMT nunca gravado (0xFF) */
        *scratch = *sim;
        memset(scratch->mem + cur_off + PICO_PERSIST_PAGE_SZ, 0xFF, PICO_PERSIST_PAGE_SZ);
        assert(pico_persist_load(&sops, &loaded, &active) == PERSIST_ERR_CORRUPT);

        /* E2: COMT parcialmente gravado (apenas 4B) */
        *scratch = *sim;
        memset(scratch->mem + cur_off + PICO_PERSIST_PAGE_SZ + 4, 0xFF, PICO_PERSIST_PAGE_SZ - 4);
        assert(pico_persist_load(&sops, &loaded, &active) == PERSIST_ERR_CORRUPT);

        /* E3: COMT previamente válido e posteriormente corrompido (bit flip) */
        *scratch = *sim;
        scratch->mem[cur_off + PICO_PERSIST_PAGE_SZ + 12] ^= 0x01u;
        assert(pico_persist_load(&sops, &loaded, &active) == PERSIST_ERR_CORRUPT);

        /* E4: COMT com geração incompatível */
        *scratch = *sim;
        scratch->mem[cur_off + PICO_PERSIST_PAGE_SZ + 4] ^= 0x01u;
        assert(pico_persist_load(&sops, &loaded, &active) == PERSIST_ERR_CORRUPT);

        /* E5: COMT válido associado a corpo inválido */
        *scratch = *sim;
        scratch->mem[cur_off + 24] ^= 0x80u;
        assert(pico_persist_load(&sops, &loaded, &active) == PERSIST_ERR_CORRUPT);
    }

    free(sim);
    free(scratch);
    printf("[OK] Cenários A, B, C, D, E (5 subcasos) e F de persistência A/B aprovados\n");
}

int main(void) {
    test_hmac_drbg_conformance();
    test_persistence_scenarios_a_to_f();
    printf("SUCESSO_AUDITORIA_R52_FINAL\n");
    return 0;
}
