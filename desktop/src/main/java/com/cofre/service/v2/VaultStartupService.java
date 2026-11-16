package com.cofre.service.v2;

import java.util.Objects;

/**
 * Serviço de inicialização que identifica de forma assíncrona e não destrutiva
 * o estado do cofre ({@code EMPTY}, {@code V1}, {@code V2}, {@code CORRUPT_OR_INVALID},
 * {@code BACKEND_UNAVAILABLE}) via {@code VAULT_STATUS}.
 */
public final class VaultStartupService {

    public enum StartupStatus {
        EMPTY,
        V1,
        V2,
        CORRUPT_OR_INVALID,
        BACKEND_UNAVAILABLE
    }

    public record StartupCheckResult(StartupStatus status, String message) {
        public StartupCheckResult {
            Objects.requireNonNull(status, "status");
        }
    }

    @FunctionalInterface
    public interface ClientFactory {
        VaultV2Client create() throws VaultV2Exception;
    }

    private final ClientFactory clientFactory;

    public VaultStartupService() {
        this(VaultV2Client::new);
    }

    public VaultStartupService(ClientFactory clientFactory) {
        this.clientFactory = Objects.requireNonNull(clientFactory, "clientFactory");
    }

    public StartupCheckResult inspectVault() {
        try (VaultV2Client client = clientFactory.create()) {
            client.connect();
            VaultStatus vs = client.getVaultStatus();
            return switch (vs) {
                case EMPTY -> new StartupCheckResult(StartupStatus.EMPTY,
                        "Nenhum cofre encontrado. Crie ou inicialize um cofre antes de continuar.");
                case V1 -> new StartupCheckResult(StartupStatus.V1,
                        "Cofre V1 legado detectado.");
                case V2 -> new StartupCheckResult(StartupStatus.V2,
                        "Cofre V2 (XChaCha20-Poly1305 + BIP39) detectado.");
            };
        } catch (VaultV2Exception e) {
            IpcErrorCode code = e.getErrorCode();
            if (code == IpcErrorCode.VAULT_CORRUPT
                    || code == IpcErrorCode.INVALID_INPUT
                    || code == IpcErrorCode.MALFORMED_RESPONSE) {
                return new StartupCheckResult(StartupStatus.CORRUPT_OR_INVALID,
                        "Cofre inválido ou corrompido (" + code.name() + "). Nenhum arquivo foi sobrescrito.");
            }
            return new StartupCheckResult(StartupStatus.BACKEND_UNAVAILABLE,
                    "Falha de comunicação com o backend (" + code.name() + ").");
        } catch (RuntimeException e) {
            return new StartupCheckResult(StartupStatus.BACKEND_UNAVAILABLE,
                    "Executável do backend indisponível ou falha inesperada ao iniciar.");
        }
    }
}
