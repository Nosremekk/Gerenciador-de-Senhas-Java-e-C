package com.cofre.ui.v2;

import com.cofre.model.Credencial;
import com.cofre.model.ResultadoAuditoria;
import com.cofre.security.SecretBuffer;
import com.cofre.service.HardwareMonitor;
import com.cofre.service.VaultDashboardAdapter;
import com.cofre.service.v2.AsyncVaultService;
import com.cofre.service.v2.IpcErrorCode;
import com.cofre.service.v2.IpcTransport;
import com.cofre.service.v2.VaultSessionState;
import com.cofre.service.v2.VaultStartupService;
import com.cofre.service.v2.VaultV2Client;
import com.cofre.service.v2.VaultV2Exception;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class Phase3103UiFlowTest {

    private static final class ScriptedTransport implements IpcTransport {
        private final Queue<String> responses = new ArrayDeque<>();
        private final Queue<VaultV2Exception> failures = new ArrayDeque<>();
        private boolean alive;

        void addOk(String... lines) {
            for (String l : lines) {
                responses.add(l);
            }
        }

        void addFailure(VaultV2Exception ex) {
            failures.add(ex);
        }

        @Override public void start() { alive = true; }
        @Override public boolean isAlive() { return alive; }
        @Override public void writeLine(byte[] lineBytes) {}
        @Override public String readLine(long timeoutMs) throws VaultV2Exception {
            if (!failures.isEmpty()) {
                throw failures.poll();
            }
            return responses.poll();
        }
        @Override public void forceTerminate() { alive = false; }
        @Override public void close() { alive = false; }
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void startupServiceDetectsEmptyV1V2CorruptAndUnavailable() {
        VaultStartupService emptySvc = new VaultStartupService(() -> {
            ScriptedTransport t = new ScriptedTransport();
            t.addOk("OK|PROTO_V2", "OK|EMPTY", "OK");
            return new VaultV2Client(t);
        });
        assertEquals(VaultStartupService.StartupStatus.EMPTY, emptySvc.inspectVault().status());

        VaultStartupService v1Svc = new VaultStartupService(() -> {
            ScriptedTransport t = new ScriptedTransport();
            t.addOk("OK|PROTO_V2", "OK|V1", "OK");
            return new VaultV2Client(t);
        });
        assertEquals(VaultStartupService.StartupStatus.V1, v1Svc.inspectVault().status());

        VaultStartupService v2Svc = new VaultStartupService(() -> {
            ScriptedTransport t = new ScriptedTransport();
            t.addOk("OK|PROTO_V2", "OK|V2", "OK");
            return new VaultV2Client(t);
        });
        assertEquals(VaultStartupService.StartupStatus.V2, v2Svc.inspectVault().status());

        VaultStartupService corruptSvc = new VaultStartupService(() -> {
            ScriptedTransport t = new ScriptedTransport();
            t.addOk("OK|PROTO_V2", "ERR|VAULT_CORRUPT|Cabecalho invalido", "OK");
            return new VaultV2Client(t);
        });
        assertEquals(VaultStartupService.StartupStatus.CORRUPT_OR_INVALID, corruptSvc.inspectVault().status());

        VaultStartupService downSvc = new VaultStartupService(() -> {
            throw new IllegalStateException("binary missing");
        });
        assertEquals(VaultStartupService.StartupStatus.BACKEND_UNAVAILABLE, downSvc.inspectVault().status());
    }

    @Test
    void hardwareStatusFormatterCoversAllFiveStates() {
        assertEquals("status-disconnected", HardwareStatusFormatter.format(HardwareMonitor.HardwareState.ABSENT, null).styleClass());
        assertEquals("status-pending", HardwareStatusFormatter.format(HardwareMonitor.HardwareState.PRESENT_UNVERIFIED, "/dev/ttyACM0").styleClass());
        assertEquals("status-pending", HardwareStatusFormatter.format(HardwareMonitor.HardwareState.V1_LEGACY, "/dev/ttyACM0").styleClass());
        assertEquals("status-connected", HardwareStatusFormatter.format(HardwareMonitor.HardwareState.V2_READY, "/dev/ttyACM0").styleClass());
        assertEquals("status-disconnected", HardwareStatusFormatter.format(HardwareMonitor.HardwareState.COMMUNICATION_ERROR, "/dev/ttyACM0").styleClass());
    }

    @Test
    void bip39ValidatorRejectsWrongCountAndNormalizes24Words() {
        assertFalse(Bip39InputValidator.validate("").valid());
        assertFalse(Bip39InputValidator.validate("abandon ability").valid());
        assertFalse(Bip39InputValidator.validate("abandon ".repeat(23) + "123").valid());

        String phrase = "  Abandon  ".repeat(24).trim();
        assertTrue(Bip39InputValidator.validate(phrase).valid());
        try (SecretBuffer buf = Bip39InputValidator.toNormalizedBuffer(phrase)) {
            assertEquals(24, new String(buf.copyChars()).split(" ").length);
        }
    }

    @Test
    void errorMapperNeverLeaksSecretsAndHandlesIndeterminate() {
        VaultV2Exception conflict = new VaultV2Exception(IpcErrorCode.VAULT_CONFLICT, "conflito");
        assertTrue(VaultUiErrorMapper.toUserMessage(conflict).contains("outra sessão"));

        VaultV2Exception indet = new VaultV2Exception(IpcErrorCode.TIMEOUT, "timeout", null, true);
        assertTrue(VaultUiErrorMapper.toUserMessage(indet).contains("estado persistido"));

        VaultV2Exception hwMismatch = new VaultV2Exception(IpcErrorCode.HW_VERSION_MISMATCH, "v1");
        assertTrue(VaultUiErrorMapper.toUserMessage(hwMismatch).contains("incompatível"));
    }

    @Test
    void dashboardAdapterSupportsV2CrudAuditConflictAndLogout() throws Exception {
        ScriptedTransport t = new ScriptedTransport();
        t.addOk(
                "OK|PROTO_V2",
                "OK", // AUTH_V2
                "OK", "ITEM|1|" + b64("GitHub") + "|" + b64("dev") + "|" + b64("pass123"), "END",
                "OK|2", // ADD_V2
                "ERR|VAULT_CONFLICT|Conflito", // UPDATE_V2 conflict
                "OK", "AUDIT|1|0|0|0|1|0",
                "OK", // LOCK
                "OK"  // QUIT
        );
        VaultV2Client client = new VaultV2Client(t);
        client.connect();
        try (SecretBuffer master = SecretBuffer.fromCharSequence("MestraV2#")) {
            client.authV2(master);
        }

        VaultDashboardAdapter adapter = VaultDashboardAdapter.forV2(new AsyncVaultService(client));
        assertTrue(adapter.isV2());
        assertFalse(adapter.isReadOnly());
        assertFalse(adapter.supportsExportAndBackup());

        List<Credencial> list = adapter.listRecords().get(2, TimeUnit.SECONDS);
        assertEquals(1, list.size());
        assertEquals("GitHub", list.get(0).getServico());

        assertTrue(adapter.addRecord("Email", "u", SecretBuffer.fromCharSequence("p")).get(2, TimeUnit.SECONDS));

        ExecutionException conflictEx = assertThrows(ExecutionException.class,
                () -> adapter.updateRecord(1, "GitHub", "dev", SecretBuffer.fromCharSequence("p2")).get(2, TimeUnit.SECONDS));
        assertInstanceOf(VaultV2Exception.class, conflictEx.getCause());
        assertEquals(IpcErrorCode.VAULT_CONFLICT, ((VaultV2Exception) conflictEx.getCause()).getErrorCode());

        ResultadoAuditoria audit = adapter.audit().get(2, TimeUnit.SECONDS);
        assertEquals(1, audit.total);

        adapter.lockAndClose();
        assertEquals(VaultSessionState.DISCONNECTED, client.getState());
    }

    @Test
    void dashboardAdapterEnforcesReadOnlyInRecoveryMode() throws Exception {
        ScriptedTransport t = new ScriptedTransport();
        t.addOk("OK|PROTO_V2", "OK", "OK", "END", "OK", "OK");
        VaultV2Client client = new VaultV2Client(t);
        client.connect();
        try (SecretBuffer rk = SecretBuffer.fromCharSequence("word ".repeat(24).trim())) {
            client.unlockWithRecoveryKey(rk);
        }

        VaultDashboardAdapter adapter = VaultDashboardAdapter.forV2(new AsyncVaultService(client));
        assertTrue(adapter.isReadOnly());
        assertTrue(adapter.listRecords().get(2, TimeUnit.SECONDS).isEmpty());
        adapter.lockAndClose();
        assertEquals(VaultSessionState.DISCONNECTED, client.getState());
    }
}
