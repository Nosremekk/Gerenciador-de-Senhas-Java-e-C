package com.cofre.ui.v2;

import com.cofre.DashboardView;
import com.cofre.MainApp;
import com.cofre.model.Credencial;
import com.cofre.security.SecretBuffer;
import com.cofre.service.HardwareMonitor;
import com.cofre.service.VaultDashboardAdapter;
import com.cofre.service.v2.AsyncVaultService;
import com.cofre.service.v2.IpcTransport;
import com.cofre.service.v2.VaultSessionState;
import com.cofre.service.v2.VaultV2Client;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import javafx.stage.Window;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class JavaFxGuiInteractionTest {

    private static boolean fxAvailable = false;

    @BeforeAll
    static void initJavaFxToolkit() throws Exception {
        String display = System.getenv("DISPLAY");
        String wayland = System.getenv("WAYLAND_DISPLAY");
        if ((display == null || display.isBlank()) && (wayland == null || wayland.isBlank())) {
            fxAvailable = false;
            return;
        }
        CompletableFuture<Boolean> ready = new CompletableFuture<>();
        try {
            Platform.startup(() -> {
                Platform.setImplicitExit(false);
                ready.complete(true);
            });
        } catch (IllegalStateException alreadyStarted) {
            ready.complete(true);
        } catch (Throwable t) {
            ready.complete(false);
        }
        fxAvailable = ready.get(5, TimeUnit.SECONDS);
    }

    private static <T> T onFx(java.util.concurrent.Callable<T> action) throws Exception {
        CompletableFuture<T> future = new CompletableFuture<>();
        Platform.runLater(() -> {
            try {
                future.complete(action.call());
            } catch (Throwable t) {
                future.completeExceptionally(t);
            }
        });
        return future.get(5, TimeUnit.SECONDS);
    }

    private static List<Node> findAllNodes(Parent root) {
        List<Node> result = new ArrayList<>();
        for (Node n : root.getChildrenUnmodifiable()) {
            result.add(n);
            if (n instanceof Parent p) {
                result.addAll(findAllNodes(p));
            }
        }
        return result;
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static final class ScriptedTransport implements IpcTransport {
        private final Queue<String> responses = new ArrayDeque<>();
        private boolean alive;

        void addOk(String... lines) {
            for (String l : lines) {
                responses.add(l);
            }
        }

        @Override public void start() { alive = true; }
        @Override public boolean isAlive() { return alive; }
        @Override public void writeLine(byte[] lineBytes) {}
        @Override public String readLine(long timeoutMs) { return responses.poll(); }
        @Override public void forceTerminate() { alive = false; }
        @Override public void close() { alive = false; }
    }

    @Test
    void mainAppRendersAndStopsMonitoringCleanly() throws Exception {
        Assumptions.assumeTrue(fxAvailable, "Display gráfico indisponível para teste JavaFX");

        Stage stage = onFx(() -> {
            Stage s = new Stage();
            new MainApp("Aviso de teste").start(s);
            return s;
        });

        try {
            assertTrue(onFx(stage::isShowing));
            List<Node> nodes = onFx(() -> findAllNodes(stage.getScene().getRoot()));
            assertTrue(nodes.stream().anyMatch(n -> n instanceof Label l && l.getText().contains("Aviso de teste")));
            assertTrue(nodes.stream().anyMatch(n -> n instanceof Button b && b.getText().contains("Desbloquear Cofre")));
        } finally {
            onFx(() -> {
                stage.close();
                HardwareMonitor.pararMonitoramento();
                return null;
            });
        }
    }

    @Test
    void dashboardViewRendersRecoveryReadOnlyAndLocksCleanly() throws Exception {
        Assumptions.assumeTrue(fxAvailable, "Display gráfico indisponível para teste JavaFX");

        ScriptedTransport t = new ScriptedTransport();
        t.addOk(
                "OK|PROTO_V2",
                "OK", // RECOVERY_BEGIN
                "OK", "ITEM|1|" + b64("GitHub") + "|" + b64("dev@ex.com") + "|" + b64("s3nha"), "END",
                "OK", // RECOVERY_ABORT
                "OK"  // QUIT
        );
        VaultV2Client client = new VaultV2Client(t);
        client.connect();
        try (SecretBuffer rk = SecretBuffer.fromCharSequence("word ".repeat(24).trim())) {
            client.unlockWithRecoveryKey(rk);
        }
        VaultDashboardAdapter adapter = VaultDashboardAdapter.forV2(new AsyncVaultService(client));

        Stage stage = onFx(() -> {
            Stage s = new Stage();
            new DashboardView(adapter).exibir(s);
            return s;
        });

        try {
            // Aguarda carregamento assíncrono da tabela
            Thread.sleep(250);

            List<Node> nodes = onFx(() -> findAllNodes(stage.getScene().getRoot()));
            @SuppressWarnings("unchecked")
            TableView<Credencial> table = (TableView<Credencial>) nodes.stream()
                    .filter(n -> n instanceof TableView<?>)
                    .findFirst().orElseThrow();

            assertEquals(1, onFx(() -> table.getItems().size()));

            // Verifica modo somente leitura: + Nova Senha desabilitado e banner de recuperação visível
            Button btnAdd = nodes.stream()
                    .filter(n -> n instanceof Button b && b.getText().contains("Nova Senha"))
                    .map(Button.class::cast).findFirst().orElseThrow();
            assertTrue(onFx(btnAdd::isDisabled));
            assertTrue(nodes.stream().anyMatch(n -> n instanceof Label l && l.getText().contains("somente leitura")));

            // Filtra pela busca
            TextField search = nodes.stream()
                    .filter(n -> n instanceof TextField)
                    .map(TextField.class::cast).findFirst().orElseThrow();
            onFx(() -> {
                search.setText("inexistente");
                return null;
            });
            assertEquals(0, onFx(() -> table.getItems().size()));

            // Clica em Bloquear -> retorna ao MainApp e encerra sessão de recuperação
            Button btnLock = nodes.stream()
                    .filter(n -> n instanceof Button b && b.getText().contains("Bloquear"))
                    .map(Button.class::cast).findFirst().orElseThrow();
            onFx(() -> {
                btnLock.fire();
                return null;
            });
            assertEquals(VaultSessionState.DISCONNECTED, client.getState());
        } finally {
            onFx(() -> {
                stage.close();
                HardwareMonitor.pararMonitoramento();
                return null;
            });
        }
    }

    @Test
    void recoveryWizardValidatesInputAndClearsOnCancel() throws Exception {
        Assumptions.assumeTrue(fxAvailable, "Display gráfico indisponível para teste JavaFX");

        Stage owner = onFx(Stage::new);
        CompletableFuture<Void> closed = new CompletableFuture<>();
        Platform.runLater(() -> {
            RecoveryWizardDialog.show(owner, svc -> {});
            closed.complete(null);
        });

        // Aguarda janela modal abrir
        Stage modal = null;
        for (int i = 0; i < 30; i++) {
            modal = onFx(() -> Window.getWindows().stream()
                    .filter(w -> w instanceof Stage s && s != owner && s.isShowing())
                    .map(Stage.class::cast)
                    .findFirst().orElse(null));
            if (modal != null) break;
            Thread.sleep(50);
        }
        assertNotNull(modal, "Modal RecoveryWizardDialog não abriu");

        final Stage modalRef = modal;
        onFx(() -> {
            List<Node> nodes = findAllNodes(modalRef.getScene().getRoot());
            TextArea area = nodes.stream().filter(n -> n instanceof TextArea).map(TextArea.class::cast).findFirst().orElseThrow();
            Button btnUnlock = nodes.stream().filter(n -> n instanceof Button b && b.getText().contains("Desbloquear"))
                    .map(Button.class::cast).findFirst().orElseThrow();
            area.setText("apenas tres palavras");
            btnUnlock.fire();

            assertTrue(nodes.stream().anyMatch(n -> n instanceof Label l && l.getText().contains("24 palavras")));

            Button btnCancel = nodes.stream().filter(n -> n instanceof Button b && b.getText().equals("Cancelar"))
                    .map(Button.class::cast).findFirst().orElseThrow();
            btnCancel.fire();
            assertEquals("", area.getText());
            return null;
        });

        closed.get(3, TimeUnit.SECONDS);
        onFx(() -> {
            owner.close();
            return null;
        });
    }
}
