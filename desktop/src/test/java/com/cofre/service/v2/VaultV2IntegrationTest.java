package com.cofre.service.v2;

import com.cofre.model.ResultadoAuditoria;
import com.cofre.security.SecretBuffer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class VaultV2IntegrationTest {

    private static Path resolveRepoRoot() {
        Path cwd = Path.of("").toAbsolutePath().normalize();
        if (cwd.resolve("core/gerenciador_senhas").toFile().canExecute()) {
            return cwd;
        }
        if (cwd.getParent() != null && cwd.getParent().resolve("core/gerenciador_senhas").toFile().canExecute()) {
            return cwd.getParent();
        }
        fail("Executável core/gerenciador_senhas não encontrado a partir de " + cwd);
        return cwd;
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static final class SimulatorHandle implements AutoCloseable {
        final Process process;
        final String ptyPath;

        SimulatorHandle(Path repoRoot, String mode) throws Exception {
            Path testsDir = repoRoot.resolve("tests");
            assertTrue(testsDir.resolve("pico_w_v2_simulator.py").toFile().exists(),
                    "Simulador não encontrado em " + testsDir);
            String pyCode = "import sys, time; sys.path.insert(0, sys.argv[1]); "
                    + "from pico_w_v2_simulator import PicoWSimulator; "
                    + "s = PicoWSimulator(mode=sys.argv[2]); "
                    + "print('SIMULADOR_INICIADO:' + s.start(), flush=True); "
                    + "time.sleep(120)";
            ProcessBuilder pb = new ProcessBuilder("python3", "-c", pyCode, testsDir.toString(), mode);
            pb.redirectErrorStream(true);
            this.process = pb.start();

            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
            String line = reader.readLine();
            assertNotNull(line, "Simulador encerrou sem informar porta PTY");
            assertTrue(line.startsWith("SIMULADOR_INICIADO:"), "Saída inesperada do simulador: " + line);
            this.ptyPath = line.substring("SIMULADOR_INICIADO:".length()).trim();
            assertTrue(new File(this.ptyPath).exists(), "Porta PTY inexistente: " + this.ptyPath);
        }

        @Override
        public void close() {
            if (process.isAlive()) {
                process.destroy();
                try {
                    if (!process.waitFor(2, TimeUnit.SECONDS)) {
                        process.destroyForcibly();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    process.destroyForcibly();
                }
            }
        }
    }

    private static List<String> runOneShotIpcV2(Path binary, Map<String, String> env, String... lines) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(binary.toString(), "--ipc-v2");
        pb.environment().putAll(env);
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process p = pb.start();
        try (BufferedWriter w = new BufferedWriter(new OutputStreamWriter(p.getOutputStream(), StandardCharsets.UTF_8))) {
            for (String l : lines) {
                w.write(l);
                w.newLine();
            }
            w.flush();
        }
        List<String> out;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            out = r.lines().toList();
        }
        assertTrue(p.waitFor(15, TimeUnit.SECONDS), "Timeout em --ipc-v2 one-shot");
        assertEquals(0, p.exitValue(), "Código de saída inesperado em --ipc-v2: " + out);
        return out;
    }

    @Test
    void fullEndToEndV1RegressionMigrationV2CrudConflictRecoveryAndReprovision(@TempDir Path tempHome) throws Exception {
        Path repoRoot = resolveRepoRoot();
        Path binary = repoRoot.resolve("core/gerenciador_senhas");

        try (SimulatorHandle simV1 = new SimulatorHandle(repoRoot, "v1_emulation");
             SimulatorHandle sim = new SimulatorHandle(repoRoot, "normal")) {
            Map<String, String> envV1 = Map.of(
                    "HOME", tempHome.toString(),
                    "PICO_SERIAL_PORT", simV1.ptyPath
            );
            Map<String, String> env = Map.of(
                    "HOME", tempHome.toString(),
                    "PICO_SERIAL_PORT", sim.ptyPath
            );

            // 1. Estado inicial EMPTY
            try (VaultV2Client client = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), env))) {
                client.connect();
                assertEquals(VaultStatus.EMPTY, client.getVaultStatus());
                assertEquals(HardwareProbeResult.V2, client.probeHardware(sim.ptyPath));
                assertEquals(HardwareProbeResult.V1, client.probeHardware(simV1.ptyPath));
                assertEquals(HardwareProbeResult.NONE, client.probeHardware("/dev/nonexistent_ttyACM99"));
            }

            // 2. Regressão V1 via --ipc-v2 one-shot (inicializa cofre V1 sintético, adiciona registro e valida LIST)
            String v1Master = "SenhaMestraV1#2026";
            ProcessBuilder initPb = new ProcessBuilder(binary.toString());
            initPb.environment().putAll(envV1);
            initPb.redirectErrorStream(true);
            Process initProc = initPb.start();
            try (BufferedWriter iw = new BufferedWriter(new OutputStreamWriter(initProc.getOutputStream(), StandardCharsets.UTF_8))) {
                iw.write(v1Master);
                iw.newLine();
                iw.write(v1Master);
                iw.newLine();
                iw.write("0");
                iw.newLine();
                iw.flush();
            }
            assertTrue(initProc.waitFor(15, TimeUnit.SECONDS), "Timeout inicializando cofre V1 sintético");

            List<String> addV1 = runOneShotIpcV2(binary, envV1, "ADD", b64(v1Master), b64("EmailV1"), b64("v1@ex.com"), b64("passV1"));
            assertTrue(addV1.stream().anyMatch(l -> l.equals("OK") || l.startsWith("OK|")), "Falha ADD V1: " + addV1);

            List<String> listV1 = runOneShotIpcV2(binary, envV1, "LIST", b64(v1Master));
            assertTrue(listV1.contains("OK"), "LIST V1 esperado OK, obtido: " + listV1);
            assertTrue(listV1.stream().anyMatch(l -> l.startsWith("ITEM|0|")), "LIST V1 sem ITEM|0: " + listV1);
            assertTrue(listV1.contains("END"));

            // 3. Migração V1 -> V2 via sessão persistente --ipc-v2 --session
            SecretBuffer recoveryKey;
            try (VaultV2Client client = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), env));
                 SecretBuffer masterBuf = SecretBuffer.fromCharSequence(v1Master)) {
                client.connect();
                assertEquals(VaultStatus.V1, client.getVaultStatus());

                recoveryKey = client.beginMigration(masterBuf, simV1.ptyPath, sim.ptyPath);
                assertEquals(VaultSessionState.MIGRATION_PENDING, client.getState());
                assertFalse(recoveryKey.isEmpty());

                client.confirmMigrationRecovery(recoveryKey);
                client.commitMigration();
                assertEquals(VaultSessionState.LOCKED, client.getState());
                assertEquals(VaultStatus.V2, client.getVaultStatus());
            }

            // 4. Autenticação V2, leitura do registro migrado, CRUD UTF-8/emoji, auditoria e LOCK
            try (VaultV2Client client = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), env));
                 SecretBuffer masterBuf = SecretBuffer.fromCharSequence(v1Master);
                 SecretBuffer itemPass = SecretBuffer.fromCharSequence("S3nha-🔑-UTF8")) {
                client.connect();
                client.authV2(masterBuf);
                assertEquals(VaultSessionState.UNLOCKED_HARDWARE, client.getState());

                List<V2Record> initial = client.listRecords();
                assertEquals(1, initial.size());
                assertEquals("EmailV1", initial.get(0).getServico());
                initial.forEach(V2Record::close);

                int id2 = client.addRecord("Portal 🔐", "usuário@domínio.com", itemPass);
                assertTrue(id2 > 0);
                client.updateRecord(id2, "Portal 🔐 v2", "usuário@domínio.com", itemPass);

                List<V2Record> updated = client.listRecords();
                assertEquals(2, updated.size());
                V2Record rec2 = updated.stream().filter(r -> r.getId() == id2).findFirst().orElseThrow();
                assertEquals("Portal 🔐 v2", rec2.getServico());
                assertArrayEquals("S3nha-🔑-UTF8".toCharArray(), rec2.getSenha().copyChars());
                updated.forEach(V2Record::close);

                ResultadoAuditoria audit = client.audit();
                assertNotNull(audit);
                assertEquals(2, audit.total);

                client.deleteRecord(id2);
                client.lock();
                assertEquals(VaultSessionState.LOCKED, client.getState());
            }

            // 5. Detecção de conflito concorrente (VAULT_CONFLICT) entre duas sessões
            try (VaultV2Client clientA = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), env));
                 VaultV2Client clientB = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), env));
                 SecretBuffer masterA = SecretBuffer.fromCharSequence(v1Master);
                 SecretBuffer masterB = SecretBuffer.fromCharSequence(v1Master);
                 SecretBuffer passA = SecretBuffer.fromCharSequence("PassA-123");
                 SecretBuffer passB = SecretBuffer.fromCharSequence("PassB-123")) {
                clientA.connect();
                clientB.connect();
                clientA.authV2(masterA);
                clientB.authV2(masterB);

                int createdByA = clientA.addRecord("SessaoA", "a", passA);
                assertTrue(createdByA > 0);

                VaultV2Exception conflict = assertThrows(VaultV2Exception.class,
                        () -> clientB.addRecord("SessaoB", "b", passB));
                assertEquals(IpcErrorCode.VAULT_CONFLICT, conflict.getErrorCode());
            }

            // 6. Recuperação emergencial Slot 1 SEM hardware disponível + Reprovisionamento
            Map<String, String> noHwEnv = Map.of(
                    "HOME", tempHome.toString(),
                    "PICO_SERIAL_PORT", "/dev/nonexistent_ttyACM99"
            );
            try (VaultV2Client recoveryClient = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), noHwEnv));
                 SecretBuffer dummyPass = SecretBuffer.fromCharSequence("blocked")) {
                recoveryClient.connect();
                recoveryClient.unlockWithRecoveryKey(recoveryKey);
                assertEquals(VaultSessionState.UNLOCKED_RECOVERY, recoveryClient.getState());

                List<V2Record> readOnlyItems = recoveryClient.listRecords();
                assertFalse(readOnlyItems.isEmpty());
                readOnlyItems.forEach(V2Record::close);

                VaultV2Exception roEx = assertThrows(VaultV2Exception.class,
                        () -> recoveryClient.addRecord("Blocked", "u", dummyPass));
                assertEquals(IpcErrorCode.INVALID_STATE, roEx.getErrorCode());

                recoveryClient.abortRecovery();
                assertEquals(VaultSessionState.LOCKED, recoveryClient.getState());
            }

            // 7. Reprovisionamento a partir de UNLOCKED_RECOVERY com novo hardware/porta + login com nova senha
            String newMaster = "NovaSenhaMestraV2!#99";
            try (VaultV2Client reprovClient = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), env));
                 SecretBuffer newBuf = SecretBuffer.fromCharSequence(newMaster);
                 SecretBuffer confBuf = SecretBuffer.fromCharSequence(newMaster)) {
                reprovClient.connect();
                reprovClient.unlockWithRecoveryKey(recoveryKey);
                assertEquals(VaultSessionState.UNLOCKED_RECOVERY, reprovClient.getState());

                reprovClient.prepareReprovision(newBuf, confBuf, sim.ptyPath);
                assertEquals(VaultSessionState.REPROVISION_PENDING, reprovClient.getState());
                reprovClient.commitReprovision();
                assertEquals(VaultSessionState.LOCKED, reprovClient.getState());
            } finally {
                recoveryKey.close();
            }

            try (VaultV2Client verifyClient = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), env));
                 SecretBuffer newBuf = SecretBuffer.fromCharSequence(newMaster)) {
                verifyClient.connect();
                verifyClient.authV2(newBuf);
                assertEquals(VaultSessionState.UNLOCKED_HARDWARE, verifyClient.getState());
                verifyClient.lock();
            }

            // 8. Encerramento abrupto do transporte não trava e detecta estado desconectado/erro
            try (VaultV2Client abruptClient = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), env))) {
                abruptClient.connect();
                abruptClient.forceTerminate();
                assertEquals(VaultSessionState.DISCONNECTED, abruptClient.getState());
            }
        }
    }

    @Test
    void cancelledMigrationWrongRecoveryKeyAndCorruptVaultDetection(@TempDir Path tempHome) throws Exception {
        Path repoRoot = resolveRepoRoot();
        Path binary = repoRoot.resolve("core/gerenciador_senhas");

        try (SimulatorHandle simV1 = new SimulatorHandle(repoRoot, "v1_emulation");
             SimulatorHandle simV2 = new SimulatorHandle(repoRoot, "normal")) {
            Map<String, String> envV1 = Map.of("HOME", tempHome.toString(), "PICO_SERIAL_PORT", simV1.ptyPath);
            Map<String, String> envV2 = Map.of("HOME", tempHome.toString(), "PICO_SERIAL_PORT", simV2.ptyPath);

            // Inicializa cofre V1 sintético
            String v1Master = "SenhaMestraV1#Cancel";
            ProcessBuilder initPb = new ProcessBuilder(binary.toString());
            initPb.environment().putAll(envV1);
            initPb.redirectErrorStream(true);
            Process initProc = initPb.start();
            try (BufferedWriter iw = new BufferedWriter(new OutputStreamWriter(initProc.getOutputStream(), StandardCharsets.UTF_8))) {
                iw.write(v1Master + "\n" + v1Master + "\n0\n");
                iw.flush();
            }
            assertTrue(initProc.waitFor(15, TimeUnit.SECONDS));
            List<String> addV1 = runOneShotIpcV2(binary, envV1, "ADD", b64(v1Master), b64("SrvV1"), b64("u1"), b64("p1"));
            assertTrue(addV1.stream().anyMatch(l -> l.equals("OK") || l.startsWith("OK|")));

            // Inicia migração, testa Recovery Key incorreta e cancela (MIGRATE_ABORT)
            try (VaultV2Client client = new VaultV2Client(new SubprocessIpcTransport(binary.toString(), envV2));
                 SecretBuffer masterBuf = SecretBuffer.fromCharSequence(v1Master);
                 SecretBuffer wrongRk = SecretBuffer.fromCharSequence("abandon ".repeat(23) + "ability")) {
                client.connect();
                assertEquals(VaultStatus.V1, client.getVaultStatus());

                try (SecretBuffer rk = client.beginMigration(masterBuf, simV1.ptyPath, simV2.ptyPath)) {
                    assertFalse(rk.isEmpty());
                }
                VaultV2Exception rkErr = assertThrows(VaultV2Exception.class,
                        () -> client.confirmMigrationRecovery(wrongRk));
                assertEquals(IpcErrorCode.RECOVERY_CONFIRMATION, rkErr.getErrorCode());

                client.abortMigration();
                assertEquals(VaultSessionState.LOCKED, client.getState());
                assertEquals(VaultStatus.V1, client.getVaultStatus());
            }

            // Cofre corrompido detectado sem sobrescrever o arquivo existente
            Path vaultFile = tempHome.resolve(".gerenciador_senhas/vault.dat");
            byte[] corruptPayload = "CORRUPT_HEADER_DATA".getBytes(StandardCharsets.UTF_8);
            Files.write(vaultFile, corruptPayload);
            VaultStartupService startup = new VaultStartupService(
                    () -> new VaultV2Client(new SubprocessIpcTransport(binary.toString(), envV2)));
            VaultStartupService.StartupCheckResult res = startup.inspectVault();
            assertNotEquals(VaultStartupService.StartupStatus.V2, res.status());
            assertNotEquals(VaultStartupService.StartupStatus.EMPTY, res.status());
            assertArrayEquals(corruptPayload, Files.readAllBytes(vaultFile));
        }
    }
}
