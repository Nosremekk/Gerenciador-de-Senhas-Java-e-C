package com.cofre.service.v2;

/**
 * Resultado da sonda de protocolo do hardware Pico W ({@code PROBE_HW}).
 */
public enum HardwareProbeResult {
    NONE,
    V1,
    V2;

    public static HardwareProbeResult fromToken(String token) throws VaultV2Exception {
        if ("NONE".equals(token)) return NONE;
        if ("V1".equals(token)) return V1;
        if ("V2".equals(token)) return V2;
        throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Resposta de sonda de hardware inválida");
    }
}
