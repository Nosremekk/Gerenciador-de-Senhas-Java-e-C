package com.cofre.service.v2;

/**
 * Estado persistido do cofre reportado pelo comando {@code VAULT_STATUS}.
 */
public enum VaultStatus {
    EMPTY,
    V1,
    V2;

    public static VaultStatus fromToken(String token) throws VaultV2Exception {
        if ("EMPTY".equals(token)) return EMPTY;
        if ("V1".equals(token)) return V1;
        if ("V2".equals(token)) return V2;
        throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Resposta de status do cofre inválida");
    }
}
