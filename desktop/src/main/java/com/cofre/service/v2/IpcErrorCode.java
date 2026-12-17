package com.cofre.service.v2;

/**
 * Códigos de erro estruturados retornados pelo protocolo IPC V2 ou pela fronteira de processo.
 */
public enum IpcErrorCode {
    AUTH_FAILED,
    HW_NOT_CONNECTED,
    HW_VERSION_MISMATCH,
    DOWNGRADE_REJECTED,
    HW_FAILED,
    HW_TIMEOUT,
    PHYS_TIMEOUT,
    PHYS_HELD,
    PIN_MISMATCH,
    UNAUTH_HOST,
    POP_REQUIRED,
    NOT_PROVISIONED,
    TEST_FW_REJECTED,
    CRITICAL_FAIL,
    VAULT_NOT_FOUND,
    VAULT_CORRUPT,
    VAULT_LOCKED,
    VAULT_CONFLICT,
    INVALID_STATE,
    READ_ONLY,
    INVALID_INPUT,
    NOT_FOUND,
    CAPACITY_EXCEEDED,
    RECOVERY_CONFIRMATION,
    ALREADY_MIGRATED,
    TRANSACTIONAL_ERROR,
    TIMEOUT,
    PROCESS_TERMINATED,
    UNEXPECTED_EOF,
    MALFORMED_RESPONSE,
    UNKNOWN_ERROR;

    public static IpcErrorCode fromBackendCode(String backendCode) {
        if (backendCode == null || backendCode.isBlank()) {
            return MALFORMED_RESPONSE;
        }
        return switch (backendCode.trim()) {
            case "AUTH_FAILED" -> AUTH_FAILED;
            case "HW_NOT_CONNECTED" -> HW_NOT_CONNECTED;
            case "HW_VERSION_MISMATCH" -> HW_VERSION_MISMATCH;
            case "DOWNGRADE_REJECTED" -> DOWNGRADE_REJECTED;
            case "HW_FAILED" -> HW_FAILED;
            case "HW_TIMEOUT" -> HW_TIMEOUT;
            case "PHYS_TIMEOUT" -> PHYS_TIMEOUT;
            case "PHYS_HELD" -> PHYS_HELD;
            case "PIN_MISMATCH" -> PIN_MISMATCH;
            case "UNAUTH_HOST" -> UNAUTH_HOST;
            case "POP_REQUIRED" -> POP_REQUIRED;
            case "NOT_PROVISIONED" -> NOT_PROVISIONED;
            case "TEST_FW_REJECTED" -> TEST_FW_REJECTED;
            case "CRITICAL_FAIL" -> CRITICAL_FAIL;
            case "VAULT_NOT_FOUND" -> VAULT_NOT_FOUND;
            case "VAULT_CORRUPT" -> VAULT_CORRUPT;
            case "VAULT_LOCKED" -> VAULT_LOCKED;
            case "VAULT_CONFLICT" -> VAULT_CONFLICT;
            case "INVALID_STATE" -> INVALID_STATE;
            case "READ_ONLY" -> READ_ONLY;
            case "INVALID_INPUT" -> INVALID_INPUT;
            case "NOT_FOUND" -> NOT_FOUND;
            case "CAPACITY_EXCEEDED" -> CAPACITY_EXCEEDED;
            case "RECOVERY_CONFIRMATION" -> RECOVERY_CONFIRMATION;
            case "ALREADY_MIGRATED" -> ALREADY_MIGRATED;
            case "MIGRATION_FAILED", "IO_ERROR", "MEM_ERROR", "INTERNAL_ERROR" -> TRANSACTIONAL_ERROR;
            case "PROTO_ERROR", "MSG_TOO_LARGE", "UNKNOWN_COMMAND" -> MALFORMED_RESPONSE;
            default -> UNKNOWN_ERROR;
        };
    }

    public boolean isCommunicationFailure() {
        return this == TIMEOUT
                || this == PROCESS_TERMINATED
                || this == UNEXPECTED_EOF
                || this == MALFORMED_RESPONSE;
    }
}
