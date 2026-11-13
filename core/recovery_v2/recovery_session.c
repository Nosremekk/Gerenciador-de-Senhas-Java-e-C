#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sodium.h>
#include "recovery_session.h"

int recovery_v2_session_init(RecoverySession *session) {
    if (session == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    memset(session, 0, sizeof(RecoverySession));
    session->state = RECOVERY_STATE_IDLE;
    session->session_id = 0;
    session->has_vault = 0;
    session->has_dek = 0;
    session->has_staged_vault = 0;

    return RECOVERY_V2_OK;
}

int recovery_v2_begin_session(RecoverySession *session,
                              const VaultV2Container *vault,
                              const char *mnemonic) {
    if (session == NULL || vault == NULL || mnemonic == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    if (session->state != RECOVERY_STATE_IDLE) {
        return RECOVERY_V2_ERR_BAD_STATE;
    }

    session->state = RECOVERY_STATE_VALIDATING;

    uint8_t temp_dek[KEY_WRAPPING_DEK_BYTES];
    int unlock_res = recovery_v2_unlock_dek(vault, mnemonic, temp_dek);
    if (unlock_res != RECOVERY_V2_OK) {
        session->state = RECOVERY_STATE_ABORTED;
        return unlock_res;
    }

    int verify_res = recovery_v2_verify_payload(vault, temp_dek);
    if (verify_res != RECOVERY_V2_OK) {
        sodium_memzero(temp_dek, sizeof(temp_dek));
        session->state = RECOVERY_STATE_ABORTED;
        return verify_res;
    }

    int clone_res = recovery_v2_vault_clone(vault, &session->vault);
    if (clone_res != RECOVERY_V2_OK) {
        sodium_memzero(temp_dek, sizeof(temp_dek));
        session->state = RECOVERY_STATE_ABORTED;
        return clone_res;
    }
    session->has_vault = 1;

    memcpy(session->dek, temp_dek, sizeof(session->dek));
    sodium_memzero(temp_dek, sizeof(temp_dek));

    /* Trava a região da DEK na RAM física contra paginação em swap */
    sodium_mlock(session->dek, sizeof(session->dek));
    session->has_dek = 1;

    uint32_t sid = 0;
    while (sid == 0) {
        sid = randombytes_random();
    }
    session->session_id = sid;
    session->session_start_epoch = (uint64_t)time(NULL);

    session->state = RECOVERY_STATE_UNLOCKED;
    return RECOVERY_V2_OK;
}

int recovery_v2_session_get_payload(RecoverySession *session,
                                    uint8_t **plaintext_out,
                                    size_t *plaintext_len_out) {
    if (session == NULL || plaintext_out == NULL || plaintext_len_out == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    if (!recovery_v2_session_is_active(session)) {
        return RECOVERY_V2_ERR_SESSION_INVALID;
    }

    if (session->state != RECOVERY_STATE_UNLOCKED &&
        session->state != RECOVERY_STATE_REPROVISION_PENDING) {
        return RECOVERY_V2_ERR_BAD_STATE;
    }

    int res = vault_v2_decrypt_payload(&session->vault, session->dek, plaintext_out, plaintext_len_out);
    if (res != 0) {
        return RECOVERY_V2_ERR_PAYLOAD_CORRUPT;
    }

    return RECOVERY_V2_OK;
}

int recovery_v2_end_session(RecoverySession *session) {
    if (session == NULL) {
        return RECOVERY_V2_ERR_NULL_PARAM;
    }

    if (session->has_dek) {
        sodium_memzero(session->dek, sizeof(session->dek));
        sodium_munlock(session->dek, sizeof(session->dek));
        session->has_dek = 0;
    }

    if (session->has_vault) {
        vault_v2_free(&session->vault);
        session->has_vault = 0;
    }

    if (session->has_staged_vault) {
        vault_v2_free(&session->staged_vault);
        session->has_staged_vault = 0;
    }

    session->session_id = 0;
    session->state = RECOVERY_STATE_ABORTED;

    return RECOVERY_V2_OK;
}

int recovery_v2_session_is_active(const RecoverySession *session) {
    if (session == NULL) {
        return 0;
    }

    if (session->session_id == 0 || !session->has_dek || !session->has_vault) {
        return 0;
    }

    if (session->state == RECOVERY_STATE_UNLOCKED ||
        session->state == RECOVERY_STATE_REPROVISION_PENDING) {
        return 1;
    }

    return 0;
}
