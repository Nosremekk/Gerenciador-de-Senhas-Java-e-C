package com.cofre.service.v2;

/**
 * Exceção tipada para falhas de protocolo, autenticação, estado ou transporte no backend V2.
 */
public class VaultV2Exception extends Exception {

    private final IpcErrorCode errorCode;
    private final boolean outcomeIndeterminate;

    public VaultV2Exception(IpcErrorCode errorCode, String safeMessage) {
        this(errorCode, safeMessage, null, false);
    }

    public VaultV2Exception(IpcErrorCode errorCode, String safeMessage, Throwable cause) {
        this(errorCode, safeMessage, cause, false);
    }

    public VaultV2Exception(IpcErrorCode errorCode, String safeMessage, Throwable cause, boolean outcomeIndeterminate) {
        super(safeMessage, cause);
        this.errorCode = errorCode != null ? errorCode : IpcErrorCode.UNKNOWN_ERROR;
        this.outcomeIndeterminate = outcomeIndeterminate;
    }

    public IpcErrorCode getErrorCode() {
        return errorCode;
    }

    public boolean isCommunicationFailure() {
        return errorCode.isCommunicationFailure();
    }

    /**
     * Indica que uma operação transacional não recebeu confirmação final devido a timeout,
     * EOF ou falha de comunicação; o estado persistido deve ser consultado antes de qualquer nova ação.
     */
    public boolean isOutcomeIndeterminate() {
        return outcomeIndeterminate;
    }
}
