package com.cofre.ui.v2;

import com.cofre.security.SecretBuffer;
import com.cofre.service.HardwareMonitor;
import com.cofre.service.v2.AsyncVaultService;
import com.cofre.service.v2.VaultV2Client;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

/**
 * Assistente para criação direta de um novo cofre V2 vinculado ao Raspberry Pi Pico (PICOV02M:01).
 */
public final class CreateVaultV2Dialog {

    private CreateVaultV2Dialog() {
    }

    public static void show(Stage owner, Runnable onCreated) {
        Dialog<Void> dlg = new Dialog<>();
        dlg.initOwner(owner);
        dlg.setTitle("Criar Novo Cofre V2 (PICOV02M)");
        dlg.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        dlg.getDialogPane().setPrefWidth(520);

        Label lblPico = new Label("Verificando Raspberry Pi Pico...");
        Label lblStatus = new Label("");
        lblStatus.setWrapText(true);
        lblStatus.setStyle("-fx-font-weight: bold;");

        PasswordField pf1 = new PasswordField();
        pf1.setPromptText("Nova senha mestra");
        PasswordField pf2 = new PasswordField();
        pf2.setPromptText("Confirmar senha mestra");

        Button btnProvision = new Button("Provisionar Pico Virgem");
        btnProvision.setVisible(false);
        btnProvision.setManaged(false);

        Button btnCreate = new Button("Criar Cofre V2");
        btnCreate.setDisable(true);

        AsyncVaultService service = new AsyncVaultService(new VaultV2Client());
        VaultV2Client client = service.getClient();
        final String[] currentPdev = {null};

        client.setPhysicalPresenceListener(evt -> Platform.runLater(() -> {
            if (evt.kind() == VaultV2Client.PhysEventKind.WAIT_BOOTSEL) {
                lblStatus.setText("🔘 Pressione e solte o botão BOOTSEL do Pico em até "
                        + Math.max(1L, evt.timeoutMs() / 1000L) + "s...");
            } else if (evt.kind() == VaultV2Client.PhysEventKind.PHYS_DONE) {
                lblStatus.setText("✔ Confirmação física recebida — gravando cofre...");
            }
        }));

        Runnable checkPico = () -> {
            btnCreate.setDisable(true);
            btnProvision.setDisable(true);
            String port = HardwareMonitor.obterDispositivoSerial();
            service.submitFx(() -> {
                client.connect();
                return client.picoInfo(port);
            }, info -> {
                if ("READY".equals(info.fwState()) && info.devPubHex().length() == 64) {
                    currentPdev[0] = info.devPubHex();
                    lblPico.setText("Pico pronto | P_dev=" + info.devPubHex());
                    btnProvision.setVisible(false);
                    btnProvision.setManaged(false);
                    btnCreate.setDisable(false);
                } else {
                    currentPdev[0] = null;
                    lblPico.setText("Pico não provisionado (" + info.fwState() + "). Provisione antes de criar o cofre.");
                    btnProvision.setVisible(true);
                    btnProvision.setManaged(true);
                    btnProvision.setDisable(false);
                }
            }, err -> {
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                lblPico.setText("Erro ao consultar Pico: " + VaultUiErrorMapper.toUserMessage(cause));
            });
        };

        btnProvision.setOnAction(e -> {
            btnProvision.setDisable(true);
            String port = HardwareMonitor.obterDispositivoSerial();
            service.submitFx(() -> client.picoProvision(port), res -> {
                currentPdev[0] = res.devPubHex();
                lblPico.setText("Pico provisionado | P_dev=" + res.devPubHex());
                btnProvision.setVisible(false);
                btnProvision.setManaged(false);
                btnCreate.setDisable(false);
                lblStatus.setText("✔ Pico provisionado! Agora defina a senha mestra.");
            }, err -> {
                btnProvision.setDisable(false);
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                lblStatus.setText("Erro: " + VaultUiErrorMapper.toUserMessage(cause));
            });
        });

        btnCreate.setOnAction(e -> {
            String p1 = pf1.getText();
            String p2 = pf2.getText();
            if (p1 == null || p1.isEmpty() || !p1.equals(p2)) {
                lblStatus.setText("As senhas mestras não conferem ou estão vazias.");
                return;
            }
            if (currentPdev[0] == null || currentPdev[0].length() != 64) {
                lblStatus.setText("P_dev indisponível.");
                return;
            }
            btnCreate.setDisable(true);
            String port = HardwareMonitor.obterDispositivoSerial();
            SecretBuffer s1 = SecretBuffer.fromCharSequence(p1);
            SecretBuffer s2 = SecretBuffer.fromCharSequence(p2);
            pf1.clear();
            pf2.clear();
            HardwareMonitor.setPaused(true);
            service.submitFx(() -> {
                try (s1; s2) {
                    return client.createVaultStrict(s1, s2, currentPdev[0], port);
                }
            }, mnemonicBuf -> {
                HardwareMonitor.setPaused(false);
                try (mnemonicBuf) {
                    Alert wordsAlert = new Alert(Alert.AlertType.INFORMATION);
                    wordsAlert.initOwner(owner);
                    wordsAlert.setTitle("Cofre V2 Criado — Guarde sua Recovery Key");
                    wordsAlert.setHeaderText("Anote as 24 palavras BIP-39 abaixo em local seguro (offline):");
                    TextArea ta = new TextArea(new String(mnemonicBuf.copyChars()));
                    ta.setEditable(false);
                    ta.setWrapText(true);
                    ta.setPrefRowCount(4);
                    wordsAlert.getDialogPane().setContent(ta);
                    wordsAlert.showAndWait();
                    ta.clear();
                }
                dlg.close();
                if (onCreated != null) {
                    onCreated.run();
                }
            }, err -> {
                HardwareMonitor.setPaused(false);
                btnCreate.setDisable(false);
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                lblStatus.setText("Erro: " + VaultUiErrorMapper.toUserMessage(cause));
            });
        });

        VBox content = new VBox(10,
                lblPico,
                btnProvision,
                new Label("Senha Mestra:"),
                pf1,
                new Label("Confirmar Senha Mestra:"),
                pf2,
                btnCreate,
                lblStatus);
        content.setPadding(new Insets(12));
        dlg.getDialogPane().setContent(content);
        dlg.setOnShown(ev -> checkPico.run());
        dlg.setOnHidden(ev -> {
            pf1.clear();
            pf2.clear();
            service.close();
        });
        dlg.showAndWait();
    }
}
