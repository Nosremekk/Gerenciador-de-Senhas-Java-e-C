package com.cofre.ui.v2;

import com.cofre.ThemeManager;
import com.cofre.security.SecretBuffer;
import com.cofre.service.HardwareMonitor;
import com.cofre.service.v2.AsyncVaultService;
import com.cofre.service.v2.HardwareProbeResult;
import com.cofre.service.v2.VaultSessionState;
import com.cofre.service.v2.VaultV2Client;
import com.cofre.service.v2.VaultV2Exception;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextArea;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;

/**
 * Assistente de reprovisionamento do Slot 0 (substituição de Pico W,
 * redefinição de senha mestra ou conclusão pós-recuperação Slot 1).
 *
 * <p>Preserva a DEK e o Slot 1 sem recriá-los, e informa explicitamente que
 * backups históricos anteriores não têm revogação retroativa contra o dispositivo antigo.
 */
public final class ReprovisionWizardDialog {

    private ReprovisionWizardDialog() {
    }

    /**
     * @param owner Stage pai.
     * @param existingRecoveryService Sessão já autenticada em {@code UNLOCKED_RECOVERY}, ou {@code null}
     *                                para iniciar a partir de {@code LOCKED} solicitando a Recovery Key.
     * @param onReprovisioned Callback executado após {@code REPROVISION_COMMIT} (ex.: retornar ao login).
     */
    public static void show(Stage owner,
                            AsyncVaultService existingRecoveryService,
                            Runnable onReprovisioned) {
        Stage modal = new Stage();
        modal.initModality(Modality.APPLICATION_MODAL);
        if (owner != null) {
            modal.initOwner(owner);
        }
        modal.setTitle("Reprovisionamento do Pico W V2 (Slot 0)");
        modal.setResizable(false);

        boolean ownsService = (existingRecoveryService == null);
        AsyncVaultService asyncService = ownsService
                ? new AsyncVaultService(new VaultV2Client())
                : existingRecoveryService;

        Label lblTitulo = new Label("🔄 Reprovisionar Pico W e Senha Mestra");
        lblTitulo.getStyleClass().add("title-label");

        Label lblAviso = new Label(
                "• Este processo reconfigura o Slot 0 com o novo Pico W V2 e a nova senha mestra.\n"
                + "• A chave de dados (DEK) e a Recovery Key (Slot 1) são preservadas.\n"
                + "• Atenção: backups históricos do cofre gerados anteriormente ainda podem ser "
                + "decifrados pelo Pico W anterior; não há revogação retroativa de cópias antigas.");
        lblAviso.getStyleClass().add("alert-banner");
        lblAviso.setWrapText(true);
        lblAviso.setMaxWidth(480);

        TextArea txtRk = new TextArea();
        txtRk.setPromptText("24 palavras da Recovery Key (necessária para autorizar reprovisionamento)");
        txtRk.setWrapText(true);
        txtRk.setPrefRowCount(3);
        txtRk.setMaxWidth(480);

        boolean precisaRk = ownsService || asyncService.getClient().getState() != VaultSessionState.UNLOCKED_RECOVERY;
        txtRk.setVisible(precisaRk);
        txtRk.setManaged(precisaRk);

        PasswordField txtNovaSenha = new PasswordField();
        txtNovaSenha.setPromptText("Nova Senha Mestra (mínimo 8 caracteres)");
        txtNovaSenha.setMaxWidth(480);

        PasswordField txtConfirmaSenha = new PasswordField();
        txtConfirmaSenha.setPromptText("Confirme a Nova Senha Mestra");
        txtConfirmaSenha.setMaxWidth(480);

        Label lblStatus = new Label();
        lblStatus.setWrapText(true);
        lblStatus.setMaxWidth(480);

        ProgressIndicator spinner = new ProgressIndicator();
        spinner.setMaxSize(22, 22);
        spinner.setVisible(false);

        Button btnCancelar = new Button("Cancelar");
        btnCancelar.getStyleClass().add("btn-secondary");

        Button btnExecutar = new Button("Preparar e Reprovisionar");
        btnExecutar.getStyleClass().add("btn-danger");

        final boolean[] busy = {false};

        Runnable limparCampos = () -> {
            txtRk.clear();
            txtNovaSenha.clear();
            txtConfirmaSenha.clear();
        };

        btnCancelar.setOnAction(e -> {
            if (busy[0] || asyncService.getClient().getState() == VaultSessionState.TRANSACTION_IN_PROGRESS) {
                return;
            }
            limparCampos.run();
            if (ownsService) {
                asyncService.close();
            }
            modal.close();
        });

        modal.setOnCloseRequest(e -> {
            if (busy[0] || asyncService.getClient().getState() == VaultSessionState.TRANSACTION_IN_PROGRESS) {
                e.consume();
                return;
            }
            limparCampos.run();
            if (ownsService) {
                asyncService.close();
            }
        });

        btnExecutar.setOnAction(e -> {
            if (busy[0]) return;

            String rkText = precisaRk ? txtRk.getText() : null;
            if (precisaRk) {
                Bip39InputValidator.ValidationResult val = Bip39InputValidator.validate(rkText);
                if (!val.valid()) {
                    lblStatus.setText(val.errorMessage());
                    lblStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                    lblStatus.getStyleClass().add("status-disconnected");
                    return;
                }
            }

            String nova = txtNovaSenha.getText();
            String conf = txtConfirmaSenha.getText();
            if (nova == null || nova.length() < 8) {
                lblStatus.setText("A nova senha mestra deve ter pelo menos 8 caracteres.");
                lblStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                lblStatus.getStyleClass().add("status-disconnected");
                return;
            }
            if (!nova.equals(conf)) {
                lblStatus.setText("A nova senha e a confirmação não coincidem.");
                lblStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                lblStatus.getStyleClass().add("status-disconnected");
                return;
            }

            SecretBuffer rkBuf = precisaRk ? Bip39InputValidator.toNormalizedBuffer(rkText) : null;
            SecretBuffer novaBuf = SecretBuffer.fromCharSequence(nova);
            SecretBuffer confBuf = SecretBuffer.fromCharSequence(conf);
            limparCampos.run();

            busy[0] = true;
            btnExecutar.setDisable(true);
            btnCancelar.setDisable(true);
            spinner.setVisible(true);
            lblStatus.setText("Verificando Pico W V2 e gravando novo Slot 0...");
            lblStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            lblStatus.getStyleClass().add("status-pending");

            HardwareMonitor.setPaused(true);
            String porta = HardwareMonitor.obterDispositivoSerial();

            asyncService.submitFx(
                    () -> {
                        try (novaBuf; confBuf) {
                            VaultV2Client client = asyncService.getClient();
                            if (client.getState() == VaultSessionState.DISCONNECTED) {
                                client.connect();
                            }
                            if (client.probeHardware(porta) != HardwareProbeResult.V2) {
                                throw new VaultV2Exception(
                                        com.cofre.service.v2.IpcErrorCode.HW_NOT_CONNECTED,
                                        "Pico W V2 não detectado para reprovisionamento");
                            }
                            if (rkBuf != null) {
                                try (rkBuf) {
                                    if (client.getState() == VaultSessionState.LOCKED) {
                                        client.unlockWithRecoveryKey(rkBuf);
                                    }
                                }
                            }
                            client.prepareReprovision(novaBuf, confBuf, porta);
                            client.commitReprovision();
                            return null;
                        } finally {
                            if (rkBuf != null) {
                                rkBuf.close();
                            }
                        }
                    },
                    ignored -> {
                        HardwareMonitor.setPaused(false);
                        busy[0] = false;
                        spinner.setVisible(false);
                        if (ownsService) {
                            asyncService.close();
                        }
                        modal.close();
                        if (onReprovisioned != null) {
                            onReprovisioned.run();
                        }
                    },
                    err -> {
                        HardwareMonitor.setPaused(false);
                        busy[0] = false;
                        spinner.setVisible(false);
                        Throwable cause = err.getCause() != null ? err.getCause() : err;
                        if (cause instanceof VaultV2Exception ve && ve.isOutcomeIndeterminate()) {
                            if (ownsService) {
                                asyncService.close();
                            }
                            modal.close();
                            IndeterminateTransactionDialog.show(owner, "REPROVISION_COMMIT", onReprovisioned);
                        } else {
                            btnExecutar.setDisable(false);
                            btnCancelar.setDisable(false);
                            lblStatus.setText(VaultUiErrorMapper.toUserMessage(cause));
                            lblStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                            lblStatus.getStyleClass().add("status-disconnected");
                        }
                    }
            );
        });

        HBox botoes = new HBox(10, spinner, new Region(), btnCancelar, btnExecutar);
        HBox.setHgrow(botoes.getChildren().get(1), Priority.ALWAYS);
        botoes.setAlignment(Pos.CENTER_RIGHT);

        VBox layout = new VBox(12, lblTitulo, lblAviso, txtRk, txtNovaSenha, txtConfirmaSenha, lblStatus, botoes);
        layout.getStyleClass().add("card-pane");
        layout.setPadding(new Insets(22));
        layout.setMaxWidth(520);

        Scene cena = new Scene(layout, 540, precisaRk ? 470 : 380);
        ThemeManager.applyTheme(cena);
        modal.setScene(cena);
        modal.showAndWait();
    }
}
