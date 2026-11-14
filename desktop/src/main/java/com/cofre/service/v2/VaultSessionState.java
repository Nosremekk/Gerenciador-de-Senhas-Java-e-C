package com.cofre.service.v2;

/**
 * Máquina de estados da sessão Java espelhando o estado autoritativo do backend C V2.
 */
public enum VaultSessionState {
    DISCONNECTED,
    LOCKED,
    UNLOCKED_HARDWARE,
    UNLOCKED_RECOVERY,
    MIGRATION_PENDING,
    REPROVISION_PENDING,
    TRANSACTION_IN_PROGRESS,
    INDETERMINATE_TRANSACTION,
    ERROR
}
