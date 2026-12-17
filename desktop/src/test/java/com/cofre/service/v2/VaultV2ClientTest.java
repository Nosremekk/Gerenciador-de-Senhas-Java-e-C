package com.cofre.service.v2;

import com.cofre.model.ResultadoAuditoria;
import com.cofre.security.SecretBuffer;
import com.cofre.service.HardwareMonitor;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class VaultV2ClientTest {

    private static final class MockIpcTransport implements IpcTransport {
        private final Queue<List<String>> scriptedResponses = new ArrayDeque<>();
        private final List<String> sentFrames = new ArrayList<>();
        private boolean alive = false;
        private boolean forceTerminated = false;
        private VaultV2Exception nextReadFailure = null;
        private boolean nextTimeout = false;

        void enqueue(String... lines) {
            scriptedResponses.add(List.of(lines));
        }

        void failNextRead(VaultV2Exception ex) {
            this.nextReadFailure = ex;
        }

        void timeoutNextRead() {
            this.nextTimeout = true;
        }

        List<String> getSentFrames() {
            return sentFrames;
        }

        boolean wasForceTerminated() {
            return forceTerminated;
        }

        @Override
        public void start() {
            alive = true;
        }

        @Override
        public boolean isAlive() {
            return alive;
        }

        @Override
        public void writeLine(byte[] lineBytes) {
            sentFrames.add(new String(lineBytes, StandardCharsets.UTF_8));
        }

        @Override
        public String readLine(long timeoutMs) throws VaultV2Exception {
            if (nextTimeout) {
                nextTimeout = false;
                throw new VaultV2Exception(IpcErrorCode.TIMEOUT, "Timeout simulado");
            }
            if (nextReadFailure != null) {
                VaultV2Exception ex = nextReadFailure;
                nextReadFailure = null;
                throw ex;
            }
            List<String> current = scriptedResponses.peek();
            if (current == null) {
                return null;
            }
            if (current.isEmpty()) {
                scriptedResponses.poll();
                return null;
            }
            String first = current.get(0);
            if (current.size() == 1) {
                scriptedResponses.poll();
            } else {
                scriptedResponses.poll();
                Queue<List<String>> rest = new ArrayDeque<>();
                rest.add(current.subList(1, current.size()));
                rest.addAll(scriptedResponses);
                scriptedResponses.clear();
                scriptedResponses.addAll(rest);
            }
            return first;
        }

        @Override
        public void forceTerminate() {
            alive = false;
            forceTerminated = true;
        }

        @Override
        public void close() {
            alive = false;
        }
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void secretBufferWipesMemoryAndDoesNotLeakToString() {
        char[] raw = "S3nha-Ultra-Secreta!".toCharArray();
        SecretBuffer buf = SecretBuffer.fromChars(raw);
        Arrays.fill(raw, '\0');

        assertFalse(buf.isWiped());
        assertEquals(20, buf.length());
        assertFalse(buf.toString().contains("S3nha"));

        byte[] b64Bytes = buf.toBase64Bytes();
        assertEquals(b64("S3nha-Ultra-Secreta!"), new String(b64Bytes, StandardCharsets.UTF_8));
        Arrays.fill(b64Bytes, (byte) 0);

        buf.close();
        assertTrue(buf.isWiped());
        assertThrows(IllegalStateException.class, buf::copyChars);
        assertThrows(IllegalStateException.class, buf::length);
    }

    @Test
    void connectHandshakeAndInvalidHandshake() throws Exception {
        MockIpcTransport okTransport = new MockIpcTransport();
        okTransport.enqueue("OK|PROTO_V2");

        try (VaultV2Client client = new VaultV2Client(okTransport)) {
            assertEquals(VaultSessionState.DISCONNECTED, client.getState());
            client.connect();
            assertEquals(VaultSessionState.LOCKED, client.getState());
            assertEquals(List.of("PING"), okTransport.getSentFrames());
        }

        MockIpcTransport badTransport = new MockIpcTransport();
        badTransport.enqueue("OK|PROTO_V1");
        try (VaultV2Client badClient = new VaultV2Client(badTransport)) {
            VaultV2Exception ex = assertThrows(VaultV2Exception.class, badClient::connect);
            assertEquals(IpcErrorCode.MALFORMED_RESPONSE, ex.getErrorCode());
            assertEquals(VaultSessionState.ERROR, badClient.getState());
            assertTrue(badTransport.wasForceTerminated());
        }
    }

    @Test
    void authCrudAuditUtf8AndLockLifecycle() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("OK|V2");
        transport.enqueue("OK|V2");
        transport.enqueue("OK"); // AUTH_V2
        transport.enqueue("OK", "ITEM|7|" + b64("Serviço 🔐") + "|" + b64("usuário@ex.com") + "|" + b64("p@ss-🔑"), "END");
        transport.enqueue("OK|8"); // ADD
        transport.enqueue("OK"); // UPDATE
        transport.enqueue("OK"); // DELETE
        transport.enqueue("OK", "AUDIT|1|0|0|0|1|0");
        transport.enqueue("OK"); // LOCK

        try (VaultV2Client client = new VaultV2Client(transport);
             SecretBuffer master = SecretBuffer.fromCharSequence("Mestre-Super-Segura-123");
             SecretBuffer itemPass = SecretBuffer.fromCharSequence("p@ss-🔑")) {
            client.connect();
            assertEquals(VaultStatus.V2, client.getVaultStatus());
            assertEquals(HardwareProbeResult.V2, client.probeHardware(null));

            client.authV2(master);
            assertEquals(VaultSessionState.UNLOCKED_HARDWARE, client.getState());

            List<V2Record> records = client.listRecords();
            assertEquals(1, records.size());
            assertEquals(7, records.get(0).getId());
            assertEquals("Serviço 🔐", records.get(0).getServico());
            assertEquals("usuário@ex.com", records.get(0).getUsuario());
            assertArrayEquals("p@ss-🔑".toCharArray(), records.get(0).getSenha().copyChars());
            records.get(0).close();

            int newId = client.addRecord("GitHub", "dev", itemPass);
            assertEquals(8, newId);
            client.updateRecord(8, "GitHub", "dev2", itemPass);
            client.deleteRecord(8);

            ResultadoAuditoria audit = client.audit();
            assertNotNull(audit);
            assertEquals(1, audit.total);
            assertEquals(1, audit.muitoFortes);

            client.lock();
            assertEquals(VaultSessionState.LOCKED, client.getState());
        }
    }

    @Test
    void authFailureNeverLeaksSecretInException() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("ERR|AUTH_FAILED");

        try (VaultV2Client client = new VaultV2Client(transport);
             SecretBuffer wrong = SecretBuffer.fromCharSequence("SegredoMuitoSensivel999")) {
            client.connect();
            VaultV2Exception ex = assertThrows(VaultV2Exception.class, () -> client.authV2(wrong));
            assertEquals(IpcErrorCode.AUTH_FAILED, ex.getErrorCode());
            assertEquals(VaultSessionState.LOCKED, client.getState());
            assertFalse(ex.getMessage().contains("SegredoMuitoSensivel999"));
        }
    }

    @Test
    void recoveryModeEnforcesReadOnlyAndAllowsLock() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("OK"); // UNLOCK_RECOVERY
        transport.enqueue("OK", "END"); // LIST
        transport.enqueue("OK"); // ABORT_RECOVERY

        try (VaultV2Client client = new VaultV2Client(transport);
             SecretBuffer rk = SecretBuffer.fromCharSequence("RK-1111-2222-3333");
             SecretBuffer pass = SecretBuffer.fromCharSequence("abc")) {
            client.connect();
            client.unlockWithRecoveryKey(rk);
            assertEquals(VaultSessionState.UNLOCKED_RECOVERY, client.getState());

            assertTrue(client.listRecords().isEmpty());

            VaultV2Exception ex = assertThrows(VaultV2Exception.class,
                    () -> client.addRecord("S", "U", pass));
            assertEquals(IpcErrorCode.INVALID_STATE, ex.getErrorCode());

            client.abortRecovery();
            assertEquals(VaultSessionState.LOCKED, client.getState());
        }
    }

    @Test
    void migrationAndReprovisionStateTransitions() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("OK|" + b64("RK-GENERATED-1234")); // MIGRATE_BEGIN
        transport.enqueue("OK"); // MIGRATE_CONFIRM_RECOVERY
        transport.enqueue("OK"); // MIGRATE_COMMIT
        transport.enqueue("OK"); // UNLOCK_RECOVERY
        transport.enqueue("OK"); // REPROVISION_PREPARE
        transport.enqueue("OK"); // REPROVISION_COMMIT

        try (VaultV2Client client = new VaultV2Client(transport);
             SecretBuffer oldMaster = SecretBuffer.fromCharSequence("OldV1Pass");
             SecretBuffer newMaster = SecretBuffer.fromCharSequence("NewV2Pass");
             SecretBuffer rkRecover = SecretBuffer.fromCharSequence("RK-GENERATED-1234")) {
            client.connect();

            try (SecretBuffer rk = client.beginMigration(oldMaster, "/dev/ttyACM0", "/dev/ttyACM0")) {
                assertEquals(VaultSessionState.MIGRATION_PENDING, client.getState());
                assertArrayEquals("RK-GENERATED-1234".toCharArray(), rk.copyChars());
                client.confirmMigrationRecovery(rk);
            }
            client.commitMigration();
            assertEquals(VaultSessionState.LOCKED, client.getState());

            client.unlockWithRecoveryKey(rkRecover);
            assertEquals(VaultSessionState.UNLOCKED_RECOVERY, client.getState());
            client.prepareReprovision(newMaster, newMaster, "/dev/ttyACM0");
            assertEquals(VaultSessionState.REPROVISION_PENDING, client.getState());
            client.commitReprovision();
            assertEquals(VaultSessionState.LOCKED, client.getState());
        }
    }

    @Test
    void rejectsOversizedFrameTimeoutAndUnexpectedEof() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("OK"); // AUTH_V2

        try (VaultV2Client client = new VaultV2Client(transport);
             SecretBuffer master = SecretBuffer.fromCharSequence("Master");
             SecretBuffer huge = SecretBuffer.fromCharSequence("A".repeat(4000))) {
            client.connect();
            client.authV2(master);

            VaultV2Exception sizeEx = assertThrows(VaultV2Exception.class,
                    () -> client.addRecord("Srv", "Usr", huge));
            assertEquals(IpcErrorCode.INVALID_INPUT, sizeEx.getErrorCode());

            transport.timeoutNextRead();
            VaultV2Exception timeoutEx = assertThrows(VaultV2Exception.class, client::listRecords);
            assertEquals(IpcErrorCode.TIMEOUT, timeoutEx.getErrorCode());
            assertEquals(VaultSessionState.ERROR, client.getState());
        }

        MockIpcTransport eofTransport = new MockIpcTransport();
        eofTransport.enqueue("OK|PROTO_V2");
        try (VaultV2Client eofClient = new VaultV2Client(eofTransport)) {
            eofClient.connect();
            eofTransport.failNextRead(new VaultV2Exception(IpcErrorCode.UNEXPECTED_EOF, "broken pipe"));
            VaultV2Exception eofEx = assertThrows(VaultV2Exception.class, eofClient::getVaultStatus);
            assertEquals(IpcErrorCode.UNEXPECTED_EOF, eofEx.getErrorCode());
            assertEquals(VaultSessionState.DISCONNECTED, eofClient.getState());
        }
    }

    @Test
    void vaultConflictMapsCorrectlyAndPreservesState() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("OK"); // AUTH_V2
        transport.enqueue("ERR|VAULT_CONFLICT");

        try (VaultV2Client client = new VaultV2Client(transport);
             SecretBuffer master = SecretBuffer.fromCharSequence("Master");
             SecretBuffer pass = SecretBuffer.fromCharSequence("Pass")) {
            client.connect();
            client.authV2(master);
            VaultV2Exception ex = assertThrows(VaultV2Exception.class,
                    () -> client.addRecord("S", "U", pass));
            assertEquals(IpcErrorCode.VAULT_CONFLICT, ex.getErrorCode());
            assertEquals(VaultSessionState.UNLOCKED_HARDWARE, client.getState());
        }
    }

    @Test
    void asyncVaultServiceRunsAndSupportsCooperativeCancellation() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        try (VaultV2Client client = new VaultV2Client(transport);
             AsyncVaultService async = new AsyncVaultService(client)) {
            CompletableFuture<String> ok = async.submit(() -> "done");
            assertEquals("done", ok.get(2, TimeUnit.SECONDS));

            CountDownLatch started = new CountDownLatch(1);
            AtomicBoolean cancelled = new AtomicBoolean(false);
            CompletableFuture<String> longTask = async.submit(() -> {
                started.countDown();
                try {
                    Thread.sleep(5000);
                } catch (InterruptedException e) {
                    cancelled.set(true);
                }
                return "never";
            });
            assertTrue(started.await(2, TimeUnit.SECONDS));
            async.cancelCooperatively(longTask);
            assertTrue(longTask.isCancelled());
        }
    }

    @Test
    void hardwareMonitorMapsProbeResultsWithoutBlockingRecovery() {
        assertEquals(HardwareMonitor.HardwareState.V2_READY,
                HardwareMonitor.mapearResultadoSondagem(HardwareProbeResult.V2));
        assertEquals(HardwareMonitor.HardwareState.V1_LEGACY,
                HardwareMonitor.mapearResultadoSondagem(HardwareProbeResult.V1));
        assertEquals(HardwareMonitor.HardwareState.COMMUNICATION_ERROR,
                HardwareMonitor.mapearResultadoSondagem(HardwareProbeResult.NONE));
        assertEquals(HardwareMonitor.HardwareState.COMMUNICATION_ERROR,
                HardwareMonitor.mapearResultadoSondagem(null));
    }

    @Test
    void indeterminateOutcomeOnCommitAndChangeMasterTimeoutsWithoutAutoRetry() throws Exception {
        // 1. MIGRATE_COMMIT timeout -> INDETERMINATE_TRANSACTION, sem retry automático
        MockIpcTransport migTransport = new MockIpcTransport();
        migTransport.enqueue("OK|PROTO_V2");
        migTransport.enqueue("OK|" + b64("RK-INDET"));
        try (VaultV2Client client = new VaultV2Client(migTransport);
             SecretBuffer master = SecretBuffer.fromCharSequence("OldPass")) {
            client.connect();
            try (SecretBuffer rk = client.beginMigration(master, "/dev/ttyACM0", "/dev/ttyACM0")) {
                assertNotNull(rk);
            }
            migTransport.timeoutNextRead();
            VaultV2Exception ex = assertThrows(VaultV2Exception.class, client::commitMigration);
            assertEquals(IpcErrorCode.TIMEOUT, ex.getErrorCode());
            assertTrue(ex.isOutcomeIndeterminate());
            assertEquals(VaultSessionState.INDETERMINATE_TRANSACTION, client.getState());
            long commitCount = migTransport.getSentFrames().stream().filter("MIGRATE_COMMIT"::equals).count();
            assertEquals(1, commitCount);
            assertThrows(VaultV2Exception.class, client::commitMigration);
        }

        // 2. REPROVISION_COMMIT EOF -> INDETERMINATE_TRANSACTION
        MockIpcTransport reprovTransport = new MockIpcTransport();
        reprovTransport.enqueue("OK|PROTO_V2");
        reprovTransport.enqueue("OK"); // UNLOCK_RECOVERY
        reprovTransport.enqueue("OK"); // REPROVISION_PREPARE
        try (VaultV2Client client = new VaultV2Client(reprovTransport);
             SecretBuffer rk = SecretBuffer.fromCharSequence("RK-1");
             SecretBuffer pw = SecretBuffer.fromCharSequence("NewPw")) {
            client.connect();
            client.unlockWithRecoveryKey(rk);
            client.prepareReprovision(pw, pw, "/dev/ttyACM0");
            reprovTransport.failNextRead(new VaultV2Exception(IpcErrorCode.UNEXPECTED_EOF, "eof"));
            VaultV2Exception ex = assertThrows(VaultV2Exception.class, client::commitReprovision);
            assertEquals(IpcErrorCode.UNEXPECTED_EOF, ex.getErrorCode());
            assertTrue(ex.isOutcomeIndeterminate());
            assertEquals(VaultSessionState.INDETERMINATE_TRANSACTION, client.getState());
            long commitCount = reprovTransport.getSentFrames().stream().filter("REPROVISION_COMMIT"::equals).count();
            assertEquals(1, commitCount);
        }

        // 3. CHANGE_MASTER_V2 timeout -> INDETERMINATE_TRANSACTION
        MockIpcTransport cmTransport = new MockIpcTransport();
        cmTransport.enqueue("OK|PROTO_V2");
        cmTransport.enqueue("OK"); // AUTH_V2
        try (VaultV2Client client = new VaultV2Client(cmTransport);
             SecretBuffer cur = SecretBuffer.fromCharSequence("CurPw");
             SecretBuffer nxt = SecretBuffer.fromCharSequence("NxtPw")) {
            client.connect();
            client.authV2(cur);
            cmTransport.timeoutNextRead();
            VaultV2Exception ex = assertThrows(VaultV2Exception.class, () -> client.changeMasterPassword(cur, nxt));
            assertEquals(IpcErrorCode.TIMEOUT, ex.getErrorCode());
            assertTrue(ex.isOutcomeIndeterminate());
            assertEquals(VaultSessionState.INDETERMINATE_TRANSACTION, client.getState());
            long cmCount = cmTransport.getSentFrames().stream().filter(f -> f.startsWith("CHANGE_MASTER_V2|")).count();
            assertEquals(1, cmCount);
        }
    }

    @Test
    void subprocessStartFailureAndQuitLifecycle() {
        SubprocessIpcTransport badBinary = new SubprocessIpcTransport("/nonexistent/gerenciador_senhas_missing", java.util.Map.of());
        VaultV2Exception ex = assertThrows(VaultV2Exception.class, badBinary::start);
        assertEquals(IpcErrorCode.PROCESS_TERMINATED, ex.getErrorCode());
        assertFalse(badBinary.isAlive());
        badBinary.close();

        MockIpcTransport normalTransport = new MockIpcTransport();
        normalTransport.enqueue("OK|PROTO_V2");
        normalTransport.enqueue("OK"); // QUIT
        VaultV2Client client = new VaultV2Client(normalTransport);
        assertDoesNotThrow(client::connect);
        client.close();
        assertEquals(VaultSessionState.DISCONNECTED, client.getState());
        assertTrue(normalTransport.getSentFrames().contains("QUIT"));
    }

    @Test
    void asyncServiceDoesNotCancelCriticalTransactionMidFlight() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("OK|" + b64("RK-TX"));
        transport.enqueue("OK"); // MIGRATE_COMMIT

        CountDownLatch inTx = new CountDownLatch(1);
        CountDownLatch allowReply = new CountDownLatch(1);
        IpcTransport slowTxTransport = new IpcTransport() {
            @Override public void start() { transport.start(); }
            @Override public void writeLine(byte[] lineBytes) {
                transport.writeLine(lineBytes);
                if ("MIGRATE_COMMIT".equals(new String(lineBytes, StandardCharsets.UTF_8))) {
                    inTx.countDown();
                }
            }
            @Override public String readLine(long timeoutMs) throws VaultV2Exception {
                if (inTx.getCount() == 0) {
                    try { allowReply.await(2, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                }
                return transport.readLine(timeoutMs);
            }
            @Override public boolean isAlive() { return transport.isAlive(); }
            @Override public void forceTerminate() { transport.forceTerminate(); }
            @Override public void close() { transport.close(); }
        };

        try (VaultV2Client client = new VaultV2Client(slowTxTransport);
             AsyncVaultService async = new AsyncVaultService(client);
             SecretBuffer master = SecretBuffer.fromCharSequence("OldV1")) {
            client.connect();
            try (SecretBuffer rk = client.beginMigration(master, "/dev/ttyACM0", "/dev/ttyACM0")) {
                assertNotNull(rk);
            }
            CompletableFuture<Void> txFuture = async.submitVoid(client::commitMigration);
            assertTrue(inTx.await(2, TimeUnit.SECONDS));
            assertFalse(async.cancelCooperatively(txFuture));
            allowReply.countDown();
            txFuture.get(3, TimeUnit.SECONDS);
            assertEquals(VaultSessionState.LOCKED, client.getState());
        }
    }

    @Test
    void picoCandidateEventsPolicyAndHostManagement() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        String pdev = "ab".repeat(32);
        String hpub = "cd".repeat(32);
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("OK|STRICT|" + pdev);
        transport.enqueue("OK|PICOV02M");
        transport.enqueue("EVENT|WAIT_BOOTSEL|GET_KHW|10000", "EVENT|PHYS_DONE|GET_KHW", "OK");
        transport.enqueue("OK|CANDIDATE_V2|READY|5|2|2|" + pdev);
        transport.enqueue("OK|" + pdev + "|" + hpub);
        transport.enqueue("OK", "HOST|1|ADMIN|ACTIVE|11223344", "HOST|2|USER|PENDING_POP|55667788", "END");
        transport.enqueue("OK|3");
        transport.enqueue("OK");
        transport.enqueue("OK");

        List<VaultV2Client.PhysicalPresenceEvent> events = new ArrayList<>();
        try (VaultV2Client client = new VaultV2Client(transport);
             SecretBuffer master = SecretBuffer.fromCharSequence("Master")) {
            client.setPhysicalPresenceListener(events::add);
            client.connect();

            VaultV2Client.VaultHwPolicy policy = client.getVaultHwPolicy();
            assertTrue(policy.strict());
            assertEquals(pdev, policy.expectedDevPubHex());
            assertFalse(policy.legacyUpgradeRequired());

            assertEquals(VaultV2Client.ProtocolProbeResult.PICOV02M, client.probeProtocol("/dev/ttyACM0"));

            client.authV2(master);
            assertEquals(VaultSessionState.UNLOCKED_HARDWARE, client.getState());
            assertEquals(2, events.size());
            assertEquals(VaultV2Client.PhysEventKind.WAIT_BOOTSEL, events.get(0).kind());
            assertEquals(10_000L, events.get(0).timeoutMs());
            assertEquals(VaultV2Client.PhysEventKind.PHYS_DONE, events.get(1).kind());

            VaultV2Client.PicoDeviceInfo info = client.picoInfo("/dev/ttyACM0");
            assertEquals("CANDIDATE_V2", info.profile());
            assertEquals("READY", info.fwState());
            assertEquals(5L, info.rngGen());
            assertEquals(pdev, info.devPubHex());

            VaultV2Client.PicoProvisionResult prov = client.picoProvision("/dev/ttyACM0");
            assertEquals(pdev, prov.devPubHex());
            assertEquals(hpub, prov.hostPubHex());

            List<VaultV2Client.PicoHostEntry> hosts = client.picoHostList("/dev/ttyACM0");
            assertEquals(2, hosts.size());
            assertEquals("ADMIN", hosts.get(0).role());
            assertEquals("PENDING_POP", hosts.get(1).status());

            assertEquals(3L, client.picoHostAdd(hpub, "USER", "/dev/ttyACM0"));
            client.picoConfirmPop("/dev/ttyACM0");
            client.picoHostRevoke(2L, "/dev/ttyACM0");
        }
    }

    @Test
    void createVaultStrictReturnsMnemonic() throws Exception {
        MockIpcTransport transport = new MockIpcTransport();
        String pdev = "ef".repeat(32);
        String words = "word1 word2 word3";
        transport.enqueue("OK|PROTO_V2");
        transport.enqueue("EVENT|WAIT_BOOTSEL|GET_KHW|10000", "EVENT|PHYS_DONE|GET_KHW", "OK|" + b64(words));

        try (VaultV2Client client = new VaultV2Client(transport);
             SecretBuffer p1 = SecretBuffer.fromCharSequence("MasterPass!1");
             SecretBuffer p2 = SecretBuffer.fromCharSequence("MasterPass!1")) {
            client.connect();
            try (SecretBuffer rk = client.createVaultStrict(p1, p2, pdev, "/dev/ttyACM0")) {
                assertArrayEquals(words.toCharArray(), rk.copyChars());
            }
        }
    }

    @Test
    void mapsGranularPicoErrorCodes() {
        assertEquals(IpcErrorCode.PHYS_TIMEOUT, IpcErrorCode.fromBackendCode("PHYS_TIMEOUT"));
        assertEquals(IpcErrorCode.PHYS_HELD, IpcErrorCode.fromBackendCode("PHYS_HELD"));
        assertEquals(IpcErrorCode.PIN_MISMATCH, IpcErrorCode.fromBackendCode("PIN_MISMATCH"));
        assertEquals(IpcErrorCode.UNAUTH_HOST, IpcErrorCode.fromBackendCode("UNAUTH_HOST"));
        assertEquals(IpcErrorCode.POP_REQUIRED, IpcErrorCode.fromBackendCode("POP_REQUIRED"));
        assertEquals(IpcErrorCode.NOT_PROVISIONED, IpcErrorCode.fromBackendCode("NOT_PROVISIONED"));
        assertEquals(IpcErrorCode.TEST_FW_REJECTED, IpcErrorCode.fromBackendCode("TEST_FW_REJECTED"));
        assertEquals(IpcErrorCode.CRITICAL_FAIL, IpcErrorCode.fromBackendCode("CRITICAL_FAIL"));
    }
}
