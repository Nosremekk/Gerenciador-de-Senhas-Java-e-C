package com.cofre.service.v2;

import com.cofre.model.ResultadoAuditoria;
import com.cofre.security.SecretBuffer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * Cliente Java tipado para o protocolo {@code --ipc-v2 --session} do backend C V2.
 *
 * <p>Mantém a máquina de estados sincronizada exclusivamente com as respostas autoritativas
 * do processo nativo e minimiza a permanência de segredos na heap da JVM.
 */
public final class VaultV2Client implements AutoCloseable {

    public static final int MAX_IPC_REQUEST_LINE_BYTES = 4095;
    public static final long DEFAULT_FAST_TIMEOUT_MS = 5_000L;
    public static final long DEFAULT_AUTH_TIMEOUT_MS = 20_000L;
    public static final long DEFAULT_TX_TIMEOUT_MS = 45_000L;

    private final IpcTransport transport;
    private final ReentrantLock lock = new ReentrantLock(true);
    private volatile VaultSessionState state = VaultSessionState.DISCONNECTED;
    private volatile Consumer<PhysicalPresenceEvent> physListener;

    public enum PhysEventKind {
        WAIT_BOOTSEL,
        PHYS_DONE,
        PHYS_TIMEOUT,
        PHYS_HELD,
        PHYS_DISCONNECTED,
        PHYS_CANCELLED
    }

    public record PhysicalPresenceEvent(PhysEventKind kind, String operation, long timeoutMs) {
    }

    public record VaultHwPolicy(boolean strict, String expectedDevPubHex, boolean legacyUpgradeRequired) {
    }

    public enum ProtocolProbeResult {
        PICOV02M,
        PICOV02M_TEST,
        PICOV02_LEGACY,
        V1_LEGACY,
        UNKNOWN
    }

    public record PicoDeviceInfo(String profile, String fwState, long rngGen, long cfgGen, int hosts, String devPubHex) {
    }

    public record PicoProvisionResult(String devPubHex, String hostPubHex) {
    }

    public record PicoHostEntry(long hostId, String role, String status, String pubPrefixHex) {
    }

    public void setPhysicalPresenceListener(Consumer<PhysicalPresenceEvent> listener) {
        this.physListener = listener;
    }

    public VaultV2Client() {
        this(new SubprocessIpcTransport());
    }

    public VaultV2Client(IpcTransport transport) {
        if (transport == null) {
            throw new IllegalArgumentException("IpcTransport não pode ser nulo");
        }
        this.transport = transport;
    }

    public VaultSessionState getState() {
        return state;
    }

    /**
     * Inicia o subprocesso e valida o handshake {@code PING -> OK|PROTO_V2}.
     */
    public void connect() throws VaultV2Exception {
        lock.lock();
        try {
            if (state != VaultSessionState.DISCONNECTED && transport.isAlive()) {
                return;
            }
            transport.start();
            String resp = sendAndReadSingle("PING", DEFAULT_FAST_TIMEOUT_MS);
            if (!"OK|PROTO_V2".equals(resp)) {
                state = VaultSessionState.ERROR;
                transport.forceTerminate();
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE,
                        "Handshake IPC V2 inválido recebido do backend");
            }
            state = VaultSessionState.LOCKED;
        } finally {
            lock.unlock();
        }
    }

    public VaultStatus getVaultStatus() throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            String resp = sendAndReadSingle("VAULT_STATUS", DEFAULT_FAST_TIMEOUT_MS);
            String token = requireOkWithPayload(resp);
            return VaultStatus.fromToken(token);
        } finally {
            lock.unlock();
        }
    }

    public HardwareProbeResult probeHardware(String optionalPort) throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            String resp;
            if (optionalPort != null && !optionalPort.isBlank()) {
                byte[] portB64 = encodeUtf8Base64(optionalPort);
                try {
                    resp = sendFrameAndReadSingle(DEFAULT_FAST_TIMEOUT_MS, "PROBE_HW", portB64);
                } finally {
                    Arrays.fill(portB64, (byte) 0);
                }
            } else {
                resp = sendAndReadSingle("PROBE_HW", DEFAULT_FAST_TIMEOUT_MS);
            }
            String token = requireOkWithPayload(resp);
            return HardwareProbeResult.fromToken(token);
        } finally {
            lock.unlock();
        }
    }

    public void authV2(SecretBuffer masterPassword) throws VaultV2Exception {
        if (masterPassword == null || masterPassword.isEmpty()) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Senha mestra não pode ser vazia");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.LOCKED);
            byte[] pwB64 = masterPassword.toBase64Bytes();
            try {
                String resp = sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "AUTH_V2", pwB64);
                requireExactOk(resp);
                state = VaultSessionState.UNLOCKED_HARDWARE;
            } finally {
                Arrays.fill(pwB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void lock() throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            if (state == VaultSessionState.TRANSACTION_IN_PROGRESS) {
                throw new VaultV2Exception(IpcErrorCode.INVALID_STATE,
                        "Não é possível bloquear durante operação transacional");
            }
            String resp = sendAndReadSingle("LOCK_V2", DEFAULT_FAST_TIMEOUT_MS);
            requireExactOk(resp);
            state = VaultSessionState.LOCKED;
        } finally {
            lock.unlock();
        }
    }

    public List<V2Record> listRecords() throws VaultV2Exception {
        lock.lock();
        try {
            ensureAnyState(VaultSessionState.UNLOCKED_HARDWARE, VaultSessionState.UNLOCKED_RECOVERY);
            List<String> lines = sendAndReadUntil("LIST_V2", "END", DEFAULT_FAST_TIMEOUT_MS);
            List<V2Record> records = new ArrayList<>(Math.max(0, lines.size() - 2));
            for (int i = 1; i < lines.size() - 1; i++) {
                records.add(parseItemLine(lines.get(i)));
            }
            return records;
        } finally {
            lock.unlock();
        }
    }

    public int addRecord(String servico, String usuario, SecretBuffer senha) throws VaultV2Exception {
        if (servico == null || usuario == null || senha == null) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Campos obrigatórios ausentes");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.UNLOCKED_HARDWARE);
            byte[] srvB64 = encodeUtf8Base64(servico);
            byte[] usrB64 = encodeUtf8Base64(usuario);
            byte[] pwdB64 = senha.toBase64Bytes();
            try {
                String resp = sendFrameAndReadSingle(DEFAULT_FAST_TIMEOUT_MS, "ADD_V2", srvB64, usrB64, pwdB64);
                String idStr = requireOkWithPayload(resp);
                return parseStrictId(idStr);
            } finally {
                Arrays.fill(srvB64, (byte) 0);
                Arrays.fill(usrB64, (byte) 0);
                Arrays.fill(pwdB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void updateRecord(int id, String servico, String usuario, SecretBuffer senha) throws VaultV2Exception {
        if (id < 0 || servico == null || usuario == null || senha == null) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Parâmetros inválidos para atualização");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.UNLOCKED_HARDWARE);
            byte[] idBytes = Integer.toString(id).getBytes(StandardCharsets.US_ASCII);
            byte[] srvB64 = encodeUtf8Base64(servico);
            byte[] usrB64 = encodeUtf8Base64(usuario);
            byte[] pwdB64 = senha.toBase64Bytes();
            try {
                String resp = sendFrameAndReadSingle(DEFAULT_FAST_TIMEOUT_MS, "UPDATE_V2",
                        idBytes, srvB64, usrB64, pwdB64);
                requireExactOk(resp);
            } finally {
                Arrays.fill(srvB64, (byte) 0);
                Arrays.fill(usrB64, (byte) 0);
                Arrays.fill(pwdB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void deleteRecord(int id) throws VaultV2Exception {
        if (id < 0) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "ID inválido");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.UNLOCKED_HARDWARE);
            byte[] idBytes = Integer.toString(id).getBytes(StandardCharsets.US_ASCII);
            String resp = sendFrameAndReadSingle(DEFAULT_FAST_TIMEOUT_MS, "DELETE_V2", idBytes);
            requireExactOk(resp);
        } finally {
            lock.unlock();
        }
    }

    public ResultadoAuditoria audit() throws VaultV2Exception {
        lock.lock();
        try {
            ensureAnyState(VaultSessionState.UNLOCKED_HARDWARE, VaultSessionState.UNLOCKED_RECOVERY);
            writeFrameAndFlush("AUDIT_V2".getBytes(StandardCharsets.US_ASCII));
            String header = readCheckedLine(DEFAULT_FAST_TIMEOUT_MS);
            requireExactOk(header);
            String auditLine = readCheckedLine(DEFAULT_FAST_TIMEOUT_MS);
            if (!auditLine.startsWith("AUDIT|")) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Resposta de auditoria malformada");
            }
            String[] f = auditLine.split("\\|", -1);
            if (f.length != 7) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Campos insuficientes na auditoria");
            }
            try {
                return new ResultadoAuditoria(
                        Integer.parseInt(f[1].trim()),
                        Integer.parseInt(f[2].trim()),
                        Integer.parseInt(f[3].trim()),
                        Integer.parseInt(f[4].trim()),
                        Integer.parseInt(f[5].trim()),
                        Integer.parseInt(f[6].trim())
                );
            } catch (NumberFormatException e) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Valores numéricos inválidos na auditoria", e);
            }
        } finally {
            lock.unlock();
        }
    }

    public void changeMasterPassword(SecretBuffer currentPassword, SecretBuffer newPassword) throws VaultV2Exception {
        if (currentPassword == null || newPassword == null) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Senhas não podem ser nulas");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.UNLOCKED_HARDWARE);
            byte[] curB64 = currentPassword.toBase64Bytes();
            byte[] newB64 = newPassword.toBase64Bytes();
            VaultSessionState prev = state;
            state = VaultSessionState.TRANSACTION_IN_PROGRESS;
            try {
                String resp = sendFrameAndReadSingle(DEFAULT_TX_TIMEOUT_MS, "CHANGE_MASTER_V2", curB64, newB64);
                requireExactOk(resp);
                state = VaultSessionState.UNLOCKED_HARDWARE;
            } catch (VaultV2Exception e) {
                if (e.isCommunicationFailure()) {
                    state = VaultSessionState.INDETERMINATE_TRANSACTION;
                    throw new VaultV2Exception(e.getErrorCode(),
                            "Resultado de CHANGE_MASTER_V2 indeterminado por falha de comunicação; consulte o estado persistido do cofre",
                            e, true);
                }
                state = prev;
                throw e;
            } finally {
                Arrays.fill(curB64, (byte) 0);
                Arrays.fill(newB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * Inicia e desbloqueia sessão de recuperação emergencial pelo Slot 1 (sem hardware Pico W).
     */
    public void unlockWithRecoveryKey(SecretBuffer mnemonic) throws VaultV2Exception {
        if (mnemonic == null || mnemonic.isEmpty()) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Recovery Key não pode ser vazia");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.LOCKED);
            byte[] mnemB64 = mnemonic.toBase64Bytes();
            try {
                String resp = sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "RECOVERY_BEGIN", mnemB64);
                requireExactOk(resp);
                state = VaultSessionState.UNLOCKED_RECOVERY;
            } finally {
                Arrays.fill(mnemB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void abortRecovery() throws VaultV2Exception {
        lock.lock();
        try {
            ensureAnyState(VaultSessionState.UNLOCKED_RECOVERY, VaultSessionState.REPROVISION_PENDING);
            String resp = sendAndReadSingle("RECOVERY_ABORT", DEFAULT_FAST_TIMEOUT_MS);
            requireExactOk(resp);
            state = VaultSessionState.LOCKED;
        } finally {
            lock.unlock();
        }
    }

    public void prepareReprovision(SecretBuffer masterPassword, SecretBuffer confirmPassword, String optionalPort)
            throws VaultV2Exception {
        if (masterPassword == null || confirmPassword == null) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Senhas não podem ser nulas");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.UNLOCKED_RECOVERY);
            byte[] pwB64 = masterPassword.toBase64Bytes();
            byte[] confB64 = confirmPassword.toBase64Bytes();
            byte[] portB64 = (optionalPort != null && !optionalPort.isBlank()) ? encodeUtf8Base64(optionalPort) : null;
            try {
                String resp = portB64 != null
                        ? sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "REPROVISION_PREPARE", pwB64, confB64, portB64)
                        : sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "REPROVISION_PREPARE", pwB64, confB64);
                requireExactOk(resp);
                state = VaultSessionState.REPROVISION_PENDING;
            } finally {
                Arrays.fill(pwB64, (byte) 0);
                Arrays.fill(confB64, (byte) 0);
                if (portB64 != null) Arrays.fill(portB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void commitReprovision() throws VaultV2Exception {
        lock.lock();
        try {
            ensureState(VaultSessionState.REPROVISION_PENDING);
            state = VaultSessionState.TRANSACTION_IN_PROGRESS;
            try {
                String resp = sendAndReadSingle("REPROVISION_COMMIT", DEFAULT_TX_TIMEOUT_MS);
                requireExactOk(resp);
                state = VaultSessionState.LOCKED;
            } catch (VaultV2Exception e) {
                if (e.isCommunicationFailure()) {
                    state = VaultSessionState.INDETERMINATE_TRANSACTION;
                    throw new VaultV2Exception(e.getErrorCode(),
                            "Resultado de REPROVISION_COMMIT indeterminado por falha de comunicação; consulte o estado persistido do cofre",
                            e, true);
                }
                state = VaultSessionState.REPROVISION_PENDING;
                throw e;
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * Inicia a migração V1 -> V2 gerando as 24 palavras BIP-39 em RAM no backend.
     * O {@link SecretBuffer} retornado deve ser limpo com {@code close()} assim que exibido/confirmado.
     */
    public SecretBuffer beginMigration(SecretBuffer masterPassword, String v1Port, String v2Port)
            throws VaultV2Exception {
        if (masterPassword == null || masterPassword.isEmpty()) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Senha mestra não pode ser vazia");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.LOCKED);
            byte[] pwB64 = masterPassword.toBase64Bytes();
            boolean hasPorts = (v1Port != null && !v1Port.isBlank() && v2Port != null && !v2Port.isBlank());
            byte[] p1B64 = hasPorts ? encodeUtf8Base64(v1Port) : null;
            byte[] p2B64 = hasPorts ? encodeUtf8Base64(v2Port) : null;
            try {
                String resp = hasPorts
                        ? sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "MIGRATE_BEGIN", pwB64, p1B64, p2B64)
                        : sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "MIGRATE_BEGIN", pwB64);
                String wordsB64 = requireOkWithPayload(resp);
                byte[] decodedWords;
                try {
                    decodedWords = Base64.getDecoder().decode(wordsB64.getBytes(StandardCharsets.US_ASCII));
                } catch (IllegalArgumentException e) {
                    throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Recovery Key Base64 inválida", e);
                }
                try {
                    state = VaultSessionState.MIGRATION_PENDING;
                    return SecretBuffer.fromUtf8Bytes(decodedWords);
                } finally {
                    Arrays.fill(decodedWords, (byte) 0);
                }
            } finally {
                Arrays.fill(pwB64, (byte) 0);
                if (p1B64 != null) Arrays.fill(p1B64, (byte) 0);
                if (p2B64 != null) Arrays.fill(p2B64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void confirmMigrationRecovery(SecretBuffer confirmationMnemonic) throws VaultV2Exception {
        if (confirmationMnemonic == null || confirmationMnemonic.isEmpty()) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Confirmação da Recovery Key não pode ser vazia");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.MIGRATION_PENDING);
            byte[] confB64 = confirmationMnemonic.toBase64Bytes();
            try {
                String resp = sendFrameAndReadSingle(DEFAULT_FAST_TIMEOUT_MS, "MIGRATE_CONFIRM_RECOVERY", confB64);
                requireExactOk(resp);
            } finally {
                Arrays.fill(confB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void commitMigration() throws VaultV2Exception {
        lock.lock();
        try {
            ensureState(VaultSessionState.MIGRATION_PENDING);
            state = VaultSessionState.TRANSACTION_IN_PROGRESS;
            try {
                String resp = sendAndReadSingle("MIGRATE_COMMIT", DEFAULT_TX_TIMEOUT_MS);
                requireExactOk(resp);
                state = VaultSessionState.LOCKED;
            } catch (VaultV2Exception e) {
                if (e.isCommunicationFailure()) {
                    state = VaultSessionState.INDETERMINATE_TRANSACTION;
                    throw new VaultV2Exception(e.getErrorCode(),
                            "Resultado de MIGRATE_COMMIT indeterminado por falha de comunicação; consulte o estado persistido do cofre",
                            e, true);
                }
                state = VaultSessionState.MIGRATION_PENDING;
                throw e;
            }
        } finally {
            lock.unlock();
        }
    }

    public void abortMigration() throws VaultV2Exception {
        lock.lock();
        try {
            ensureState(VaultSessionState.MIGRATION_PENDING);
            String resp = sendAndReadSingle("MIGRATE_ABORT", DEFAULT_FAST_TIMEOUT_MS);
            requireExactOk(resp);
            state = VaultSessionState.LOCKED;
        } finally {
            lock.unlock();
        }
    }

    public VaultHwPolicy getVaultHwPolicy() throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            String payload = requireOkWithPayload(sendAndReadSingle("VAULT_HW_POLICY", DEFAULT_FAST_TIMEOUT_MS));
            if ("NONE".equals(payload)) {
                return new VaultHwPolicy(false, "", false);
            }
            if ("LEGACY_UPGRADE_REQUIRED".equals(payload)) {
                return new VaultHwPolicy(false, "", true);
            }
            if (payload.startsWith("STRICT|")) {
                String phex = payload.substring("STRICT|".length());
                return new VaultHwPolicy(true, phex, false);
            }
            throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Resposta VAULT_HW_POLICY inválida");
        } finally {
            lock.unlock();
        }
    }

    public ProtocolProbeResult probeProtocol(String optionalPort) throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            String resp;
            if (optionalPort != null && !optionalPort.isBlank()) {
                byte[] portB64 = encodeUtf8Base64(optionalPort);
                try {
                    resp = sendFrameAndReadSingle(DEFAULT_FAST_TIMEOUT_MS, "PROBE_PROTO", portB64);
                } finally {
                    Arrays.fill(portB64, (byte) 0);
                }
            } else {
                resp = sendAndReadSingle("PROBE_PROTO", DEFAULT_FAST_TIMEOUT_MS);
            }
            String token = requireOkWithPayload(resp);
            return switch (token) {
                case "PICOV02M" -> ProtocolProbeResult.PICOV02M;
                case "PICOV02M_TEST" -> ProtocolProbeResult.PICOV02M_TEST;
                case "PICOV02_LEGACY" -> ProtocolProbeResult.PICOV02_LEGACY;
                case "V1_LEGACY" -> ProtocolProbeResult.V1_LEGACY;
                default -> ProtocolProbeResult.UNKNOWN;
            };
        } finally {
            lock.unlock();
        }
    }

    public void setHwClientConfig(String identityDir, String hostName) throws VaultV2Exception {
        if (identityDir == null || identityDir.isBlank() || hostName == null || hostName.isBlank()) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Diretório e nome do host são obrigatórios");
        }
        lock.lock();
        try {
            ensureConnected();
            byte[] dirB64 = encodeUtf8Base64(identityDir);
            byte[] hostB64 = encodeUtf8Base64(hostName);
            try {
                requireExactOk(sendFrameAndReadSingle(DEFAULT_FAST_TIMEOUT_MS, "HW_CLIENT_CONFIG", dirB64, hostB64));
            } finally {
                Arrays.fill(dirB64, (byte) 0);
                Arrays.fill(hostB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void upgradeHwStrict(SecretBuffer masterPassword, SecretBuffer confirmPassword, String pDevHex, String optionalPort)
            throws VaultV2Exception {
        if (masterPassword == null || confirmPassword == null || pDevHex == null || pDevHex.length() != 64) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Parâmetros inválidos para atualização PICOV02M");
        }
        lock.lock();
        try {
            ensureAnyState(VaultSessionState.UNLOCKED_HARDWARE, VaultSessionState.UNLOCKED_RECOVERY);
            byte[] pwB64 = masterPassword.toBase64Bytes();
            byte[] confB64 = confirmPassword.toBase64Bytes();
            byte[] phexB64 = encodeUtf8Base64(pDevHex);
            byte[] portB64 = (optionalPort != null && !optionalPort.isBlank()) ? encodeUtf8Base64(optionalPort) : null;
            try {
                String resp = portB64 != null
                        ? sendFrameAndReadSingle(DEFAULT_TX_TIMEOUT_MS, "HW_UPGRADE_STRICT", pwB64, confB64, phexB64, portB64)
                        : sendFrameAndReadSingle(DEFAULT_TX_TIMEOUT_MS, "HW_UPGRADE_STRICT", pwB64, confB64, phexB64);
                requireExactOk(resp);
                state = VaultSessionState.LOCKED;
            } finally {
                Arrays.fill(pwB64, (byte) 0);
                Arrays.fill(confB64, (byte) 0);
                Arrays.fill(phexB64, (byte) 0);
                if (portB64 != null) Arrays.fill(portB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public SecretBuffer createVaultStrict(SecretBuffer masterPassword, SecretBuffer confirmPassword, String pDevHex, String optionalPort)
            throws VaultV2Exception {
        if (masterPassword == null || masterPassword.isEmpty() || confirmPassword == null || pDevHex == null || pDevHex.length() != 64) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Parâmetros inválidos para criar cofre V2");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.LOCKED);
            byte[] pwB64 = masterPassword.toBase64Bytes();
            byte[] confB64 = confirmPassword.toBase64Bytes();
            byte[] phexB64 = encodeUtf8Base64(pDevHex);
            byte[] portB64 = (optionalPort != null && !optionalPort.isBlank()) ? encodeUtf8Base64(optionalPort) : null;
            try {
                String resp = portB64 != null
                        ? sendFrameAndReadSingle(DEFAULT_TX_TIMEOUT_MS, "VAULT_CREATE_STRICT", pwB64, confB64, phexB64, portB64)
                        : sendFrameAndReadSingle(DEFAULT_TX_TIMEOUT_MS, "VAULT_CREATE_STRICT", pwB64, confB64, phexB64);
                String wordsB64 = requireOkWithPayload(resp);
                byte[] decoded = Base64.getDecoder().decode(wordsB64.getBytes(StandardCharsets.US_ASCII));
                try {
                    return SecretBuffer.fromUtf8Bytes(decoded);
                } finally {
                    Arrays.fill(decoded, (byte) 0);
                }
            } catch (IllegalArgumentException e) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Recovery Key Base64 inválida", e);
            } finally {
                Arrays.fill(pwB64, (byte) 0);
                Arrays.fill(confB64, (byte) 0);
                Arrays.fill(phexB64, (byte) 0);
                if (portB64 != null) Arrays.fill(portB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void prepareReprovisionStrict(SecretBuffer masterPassword, SecretBuffer confirmPassword, String pDevHex, String optionalPort)
            throws VaultV2Exception {
        if (masterPassword == null || confirmPassword == null || pDevHex == null || pDevHex.length() != 64) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Parâmetros inválidos para reprovisionamento estrito");
        }
        lock.lock();
        try {
            ensureState(VaultSessionState.UNLOCKED_RECOVERY);
            byte[] pwB64 = masterPassword.toBase64Bytes();
            byte[] confB64 = confirmPassword.toBase64Bytes();
            byte[] phexB64 = encodeUtf8Base64(pDevHex);
            byte[] portB64 = (optionalPort != null && !optionalPort.isBlank()) ? encodeUtf8Base64(optionalPort) : null;
            try {
                String resp = portB64 != null
                        ? sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "REPROVISION_PREPARE_STRICT", pwB64, confB64, phexB64, portB64)
                        : sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "REPROVISION_PREPARE_STRICT", pwB64, confB64, phexB64);
                requireExactOk(resp);
                state = VaultSessionState.REPROVISION_PENDING;
            } finally {
                Arrays.fill(pwB64, (byte) 0);
                Arrays.fill(confB64, (byte) 0);
                Arrays.fill(phexB64, (byte) 0);
                if (portB64 != null) Arrays.fill(portB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public PicoDeviceInfo picoInfo(String optionalPort) throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            String resp;
            if (optionalPort != null && !optionalPort.isBlank()) {
                byte[] portB64 = encodeUtf8Base64(optionalPort);
                try {
                    resp = sendFrameAndReadSingle(DEFAULT_FAST_TIMEOUT_MS, "PICO_INFO", portB64);
                } finally {
                    Arrays.fill(portB64, (byte) 0);
                }
            } else {
                resp = sendAndReadSingle("PICO_INFO", DEFAULT_FAST_TIMEOUT_MS);
            }
            String payload = requireOkWithPayload(resp);
            String[] parts = payload.split("\\|", -1);
            if (parts.length < 6) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Resposta PICO_INFO malformada");
            }
            try {
                return new PicoDeviceInfo(
                        parts[0],
                        parts[1],
                        Long.parseLong(parts[2]),
                        Long.parseLong(parts[3]),
                        Integer.parseInt(parts[4]),
                        parts[5]
                );
            } catch (NumberFormatException e) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Contadores PICO_INFO inválidos", e);
            }
        } finally {
            lock.unlock();
        }
    }

    public PicoProvisionResult picoProvision(String optionalPort) throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            String resp;
            if (optionalPort != null && !optionalPort.isBlank()) {
                byte[] portB64 = encodeUtf8Base64(optionalPort);
                try {
                    resp = sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "PICO_PROVISION", portB64);
                } finally {
                    Arrays.fill(portB64, (byte) 0);
                }
            } else {
                resp = sendAndReadSingle("PICO_PROVISION", DEFAULT_AUTH_TIMEOUT_MS);
            }
            String payload = requireOkWithPayload(resp);
            String[] parts = payload.split("\\|", -1);
            if (parts.length < 2) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Resposta PICO_PROVISION malformada");
            }
            return new PicoProvisionResult(parts[0], parts[1]);
        } finally {
            lock.unlock();
        }
    }

    public List<PicoHostEntry> picoHostList(String optionalPort) throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            String cmd;
            byte[] portB64 = (optionalPort != null && !optionalPort.isBlank()) ? encodeUtf8Base64(optionalPort) : null;
            try {
                cmd = portB64 != null
                        ? "PICO_HOST_LIST|" + new String(portB64, StandardCharsets.US_ASCII)
                        : "PICO_HOST_LIST";
            } finally {
                if (portB64 != null) Arrays.fill(portB64, (byte) 0);
            }
            List<String> lines = sendAndReadUntil(cmd, "END", DEFAULT_FAST_TIMEOUT_MS);
            List<PicoHostEntry> out = new ArrayList<>();
            for (int i = 1; i < lines.size() - 1; i++) {
                String line = lines.get(i);
                if (!line.startsWith("HOST|")) {
                    throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Linha HOST inválida");
                }
                String[] parts = line.split("\\|", -1);
                if (parts.length < 5) {
                    throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Campos HOST insuficientes");
                }
                out.add(new PicoHostEntry(Long.parseLong(parts[1]), parts[2], parts[3], parts[4]));
            }
            return out;
        } finally {
            lock.unlock();
        }
    }

    public long picoHostAdd(String newHostPubHex, String role, String optionalPort) throws VaultV2Exception {
        if (newHostPubHex == null || newHostPubHex.length() != 64 || role == null || role.isBlank()) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Chave pública ou papel inválido");
        }
        lock.lock();
        try {
            ensureConnected();
            byte[] pubB64 = encodeUtf8Base64(newHostPubHex);
            byte[] roleB64 = encodeUtf8Base64(role);
            byte[] portB64 = (optionalPort != null && !optionalPort.isBlank()) ? encodeUtf8Base64(optionalPort) : null;
            try {
                String resp = portB64 != null
                        ? sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "PICO_HOST_ADD", pubB64, roleB64, portB64)
                        : sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "PICO_HOST_ADD", pubB64, roleB64);
                return Long.parseLong(requireOkWithPayload(resp));
            } catch (NumberFormatException e) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "ID retornado por PICO_HOST_ADD inválido", e);
            } finally {
                Arrays.fill(pubB64, (byte) 0);
                Arrays.fill(roleB64, (byte) 0);
                if (portB64 != null) Arrays.fill(portB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void picoHostRevoke(long hostId, String optionalPort) throws VaultV2Exception {
        if (hostId <= 0) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "ID do host inválido");
        }
        lock.lock();
        try {
            ensureConnected();
            byte[] idB64 = encodeUtf8Base64(Long.toString(hostId));
            byte[] portB64 = (optionalPort != null && !optionalPort.isBlank()) ? encodeUtf8Base64(optionalPort) : null;
            try {
                String resp = portB64 != null
                        ? sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "PICO_HOST_REVOKE", idB64, portB64)
                        : sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "PICO_HOST_REVOKE", idB64);
                requireExactOk(resp);
            } finally {
                Arrays.fill(idB64, (byte) 0);
                if (portB64 != null) Arrays.fill(portB64, (byte) 0);
            }
        } finally {
            lock.unlock();
        }
    }

    public void picoConfirmPop(String optionalPort) throws VaultV2Exception {
        lock.lock();
        try {
            ensureConnected();
            String resp;
            if (optionalPort != null && !optionalPort.isBlank()) {
                byte[] portB64 = encodeUtf8Base64(optionalPort);
                try {
                    resp = sendFrameAndReadSingle(DEFAULT_AUTH_TIMEOUT_MS, "PICO_CONFIRM_POP", portB64);
                } finally {
                    Arrays.fill(portB64, (byte) 0);
                }
            } else {
                resp = sendAndReadSingle("PICO_CONFIRM_POP", DEFAULT_AUTH_TIMEOUT_MS);
            }
            requireExactOk(resp);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void close() {
        boolean acquired = false;
        long waitMs = (state == VaultSessionState.TRANSACTION_IN_PROGRESS)
                ? DEFAULT_TX_TIMEOUT_MS + 2_000L
                : 500L;
        try {
            acquired = lock.tryLock(waitMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (!acquired) {
            forceTerminate();
            return;
        }
        try {
            if (state != VaultSessionState.DISCONNECTED && transport.isAlive()) {
                try {
                    writeFrameAndFlush("QUIT".getBytes(StandardCharsets.US_ASCII));
                    transport.readLine(2_000L);
                } catch (VaultV2Exception ignored) {
                    // Encerramento best-effort; close() abaixo garante término sem órfãos
                }
            }
            transport.close();
            state = VaultSessionState.DISCONNECTED;
        } finally {
            lock.unlock();
        }
    }

    public void forceTerminate() {
        transport.forceTerminate();
        state = VaultSessionState.DISCONNECTED;
    }

    /* =====================================================================
     * Helpers privados de protocolo e validação
     * ===================================================================== */

    private void ensureConnected() throws VaultV2Exception {
        if (state == VaultSessionState.DISCONNECTED || state == VaultSessionState.ERROR || !transport.isAlive()) {
            state = VaultSessionState.DISCONNECTED;
            throw new VaultV2Exception(IpcErrorCode.PROCESS_TERMINATED, "Sessão IPC V2 desconectada");
        }
    }

    private void ensureState(VaultSessionState expected) throws VaultV2Exception {
        ensureConnected();
        if (state != expected) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_STATE,
                    "Operação não permitida no estado atual da sessão: " + state);
        }
    }

    private void ensureAnyState(VaultSessionState s1, VaultSessionState s2) throws VaultV2Exception {
        ensureConnected();
        if (state != s1 && state != s2) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_STATE,
                    "Operação não permitida no estado atual da sessão: " + state);
        }
    }

    private String sendAndReadSingle(String command, long timeoutMs) throws VaultV2Exception {
        writeFrameAndFlush(command.getBytes(StandardCharsets.US_ASCII));
        return readCheckedLine(timeoutMs);
    }

    private static final class WipeableByteArrayOutputStream extends ByteArrayOutputStream {
        WipeableByteArrayOutputStream(int size) {
            super(size);
        }

        void wipe() {
            if (buf != null) {
                Arrays.fill(buf, (byte) 0);
            }
        }
    }

    private String sendFrameAndReadSingle(long timeoutMs, String command, byte[]... args) throws VaultV2Exception {
        WipeableByteArrayOutputStream baos = new WipeableByteArrayOutputStream(256);
        byte[] frame = null;
        try {
            try {
                baos.write(command.getBytes(StandardCharsets.US_ASCII));
                for (byte[] arg : args) {
                    baos.write('|');
                    if (arg != null && arg.length > 0) {
                        baos.write(arg);
                    }
                }
            } catch (IOException e) {
                throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Erro ao montar comando IPC", e);
            }
            frame = baos.toByteArray();
            if (frame.length > MAX_IPC_REQUEST_LINE_BYTES) {
                throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT,
                        "Mensagem IPC excede o limite máximo de " + MAX_IPC_REQUEST_LINE_BYTES + " bytes");
            }
            writeFrameAndFlush(frame);
        } finally {
            if (frame != null) {
                Arrays.fill(frame, (byte) 0);
            }
            baos.wipe();
        }
        return readCheckedLine(timeoutMs);
    }

    private void writeFrameAndFlush(byte[] frame) throws VaultV2Exception {
        try {
            transport.writeLine(frame);
        } catch (VaultV2Exception e) {
            if (e.isCommunicationFailure()) {
                state = VaultSessionState.DISCONNECTED;
            }
            throw e;
        }
    }

    private String readCheckedLine(long timeoutMs) throws VaultV2Exception {
        try {
            while (true) {
                String line = transport.readLine(timeoutMs);
                if (line != null && line.startsWith("EVENT|")) {
                    dispatchPhysicalEvent(line);
                    continue;
                }
                return line;
            }
        } catch (VaultV2Exception e) {
            if (e.getErrorCode() == IpcErrorCode.UNEXPECTED_EOF ||
                e.getErrorCode() == IpcErrorCode.PROCESS_TERMINATED) {
                state = VaultSessionState.DISCONNECTED;
            } else if (e.isCommunicationFailure()) {
                state = VaultSessionState.ERROR;
            }
            throw e;
        }
    }

    private void dispatchPhysicalEvent(String line) {
        Consumer<PhysicalPresenceEvent> listener = this.physListener;
        if (listener == null) {
            return;
        }
        String[] parts = line.split("\\|", -1);
        if (parts.length < 2) {
            return;
        }
        PhysEventKind kind;
        try {
            kind = PhysEventKind.valueOf(parts[1]);
        } catch (IllegalArgumentException e) {
            return;
        }
        String op = parts.length >= 3 ? parts[2] : "HW_OP";
        long tmo = 0L;
        if (parts.length >= 4) {
            try {
                tmo = Long.parseLong(parts[3]);
            } catch (NumberFormatException ignored) {
                tmo = 0L;
            }
        }
        listener.accept(new PhysicalPresenceEvent(kind, op, tmo));
    }

    private List<String> sendAndReadUntil(String command, String endMarker, long timeoutMs) throws VaultV2Exception {
        writeFrameAndFlush(command.getBytes(StandardCharsets.US_ASCII));
        String first = readCheckedLine(timeoutMs);
        requireExactOk(first);
        List<String> lines = new ArrayList<>();
        lines.add(first);
        while (true) {
            String line = readCheckedLine(timeoutMs);
            lines.add(line);
            if (endMarker.equals(line)) {
                break;
            }
            if (line.startsWith("ERR|")) {
                throw parseBackendError(line);
            }
        }
        return lines;
    }

    private void requireExactOk(String resp) throws VaultV2Exception {
        if ("OK".equals(resp)) {
            return;
        }
        if (resp != null && resp.startsWith("ERR|")) {
            throw parseBackendError(resp);
        }
        throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Resposta inesperada do backend");
    }

    private String requireOkWithPayload(String resp) throws VaultV2Exception {
        if (resp != null && resp.startsWith("OK|")) {
            String payload = resp.substring(3);
            if (payload.isEmpty()) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Payload OK vazio");
            }
            return payload;
        }
        if (resp != null && resp.startsWith("ERR|")) {
            throw parseBackendError(resp);
        }
        throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Resposta inesperada do backend");
    }

    private VaultV2Exception parseBackendError(String line) {
        String[] parts = line.split("\\|", 3);
        if (parts.length < 2) {
            return new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Erro malformado do backend");
        }
        IpcErrorCode code = IpcErrorCode.fromBackendCode(parts[1]);
        String safeDetail = parts.length >= 3 && !parts[2].isBlank() ? parts[2] : "Operação rejeitada pelo backend";
        return new VaultV2Exception(code, safeDetail);
    }

    private V2Record parseItemLine(String line) throws VaultV2Exception {
        if (line == null || !line.startsWith("ITEM|")) {
            throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Linha de item malformada");
        }
        String[] parts = line.split("\\|", -1);
        if (parts.length != 5) {
            throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Número inválido de campos no item");
        }
        int id = parseStrictId(parts[1]);
        String servico = decodeBase64ToString(parts[2]);
        String usuario = decodeBase64ToString(parts[3]);
        byte[] pwdUtf8;
        try {
            pwdUtf8 = parts[4].isEmpty()
                    ? new byte[0]
                    : Base64.getDecoder().decode(parts[4].getBytes(StandardCharsets.US_ASCII));
        } catch (IllegalArgumentException e) {
            throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Senha em Base64 inválida", e);
        }
        try {
            SecretBuffer senha = SecretBuffer.fromUtf8Bytes(pwdUtf8);
            return new V2Record(id, servico, usuario, senha);
        } finally {
            Arrays.fill(pwdUtf8, (byte) 0);
        }
    }

    private int parseStrictId(String s) throws VaultV2Exception {
        try {
            int id = Integer.parseInt(s.trim());
            if (id < 0) {
                throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "ID negativo retornado pelo backend");
            }
            return id;
        } catch (NumberFormatException e) {
            throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "ID numérico inválido retornado pelo backend", e);
        }
    }

    private static byte[] encodeUtf8Base64(String value) {
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        try {
            return Base64.getEncoder().encode(utf8);
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }

    private static String decodeBase64ToString(String b64) throws VaultV2Exception {
        if (b64 == null || b64.isEmpty()) {
            return "";
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(b64.getBytes(StandardCharsets.US_ASCII));
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE, "Campo Base64 inválido na resposta", e);
        }
    }
}
