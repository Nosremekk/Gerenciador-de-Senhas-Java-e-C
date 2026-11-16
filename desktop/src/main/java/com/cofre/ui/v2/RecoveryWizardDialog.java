package com.cofre.ui.v2;

import com.cofre.ThemeManager;
import com.cofre.security.SecretBuffer;
import com.cofre.service.v2.AsyncVaultService;
import com.cofre.service.v2.VaultV2Client;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextArea;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.util.function.Consumer;

/**
 * Assistente gráfico de recuperação emergencial BIP-39 (Slot 1).
 * Funciona sem Pico W, abre o cofre em modo somente leitura ({@code UNLOCKED_RECOVERY})
 * e limpa todos os campos sensíveis imediatamente após o uso.
 */
public final class RecoveryWizardDialog {

    private RecoveryWizardDialog() {
    }

    public static void show(Stage owner, Consumer<AsyncVaultService> onRecoveredSession) {
        Stage modal = new Stage();
        modal.initModality(Modality.APPLICATION_MODAL);
        if (owner != null) {
            modal.initOwner(owner);
        }
        modal.setTitle("Recuperação Emergencial (24 Palavras BIP-39)");
        modal.setResizable(false);

        Label lblTitulo = new Label("🆘 Recuperação Emergencial (Slot 1)");
        lblTitulo.getStyleClass().add("title-label");

        Label lblInfo = new Label(
                "Desbloqueie o cofre V2 em modo somente leitura usando sua frase de recuperação de 24 palavras.\n"
                + "• Funciona mesmo sem o Pico W conectado.\n"
                + "• Após o acesso emergencial, será necessário reprovisionar um Pico W para voltar a gravar alterações.");
        lblInfo.setWrapText(true);
        lblInfo.setMaxWidth(460);

        TextArea txtPalavras = new TextArea();
        txtPalavras.setPromptText("Digite as 24 palavras separadas por espaço (ex.: word1 word2 ... word24)");
        txtPalavras.setWrapText(true);
        txtPalavras.setPrefRowCount(4);
        txtPalavras.setMaxWidth(460);

        Label lblStatus = new Label();
        lblStatus.getStyleClass().add("status-disconnected");
        lblStatus.setWrapText(true);
        lblStatus.setMaxWidth(460);

        ProgressIndicator spinner = new ProgressIndicator();
        spinner.setMaxSize(22, 22);
        spinner.setVisible(false);

        Button btnDesbloquear = new Button("Desbloquear em Modo Leitura");
        btnDesbloquear.getStyleClass().add("btn-primary");

        Button btnCancelar = new Button("Cancelar");
        btnCancelar.getStyleClass().add("btn-secondary");

        final boolean[] emAndamento = {false};

        Runnable limparFormulario = () -> {
            txtPalavras.clear();
            txtPalavras.setText("");
        };

        btnCancelar.setOnAction(e -> {
            if (!emAndamento[0]) {
                limparFormulario.run();
                modal.close();
            }
        });

        modal.setOnCloseRequest(e -> {
            if (emAndamento[0]) {
                e.consume();
            } else {
                limparFormulario.run();
            }
        });

        btnDesbloquear.setOnAction(e -> {
            if (emAndamento[0]) return;

            String texto = txtPalavras.getText();
            Bip39InputValidator.ValidationResult val = Bip39InputValidator.validate(texto);
            if (!val.valid()) {
                lblStatus.setText(val.errorMessage());
                lblStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                lblStatus.getStyleClass().add("status-disconnected");
                return;
            }

            SecretBuffer rkBuffer = Bip39InputValidator.toNormalizedBuffer(texto);
            limparFormulario.run();

            emAndamento[0] = true;
            btnDesbloquear.setDisable(true);
            btnCancelar.setDisable(true);
            txtPalavras.setDisable(true);
            spinner.setVisible(true);
            lblStatus.setText("Derivando chave de recuperação (Slot 1)...");
            lblStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            lblStatus.getStyleClass().add("status-pending");

            AsyncVaultService asyncService = new AsyncVaultService(new VaultV2Client());
            asyncService.submitFx(
                    () -> {
                        try (rkBuffer) {
                            asyncService.getClient().connect();
                            asyncService.getClient().unlockWithRecoveryKey(rkBuffer);
                            return asyncService;
                        }
                    },
                    service -> {
                        emAndamento[0] = false;
                        modal.close();
                        if (onRecoveredSession != null) {
                            onRecoveredSession.accept(service);
                        }
                    },
                    err -> {
                        emAndamento[0] = false;
                        asyncService.close();
                        spinner.setVisible(false);
                        btnDesbloquear.setDisable(false);
                        btnCancelar.setDisable(false);
                        txtPalavras.setDisable(false);
                        lblStatus.setText(VaultUiErrorMapper.toUserMessage(err.getCause() != null ? err.getCause() : err));
                        lblStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                        lblStatus.getStyleClass().add("status-disconnected");
                        txtPalavras.requestFocus();
                    }
            );
        });

        HBox botoes = new HBox(10, spinner, btnCancelar, btnDesbloquear);
        botoes.setAlignment(Pos.CENTER_RIGHT);

        VBox layout = new VBox(12, lblTitulo, lblInfo, txtPalavras, lblStatus, botoes);
        layout.getStyleClass().add("card-pane");
        layout.setPadding(new Insets(22));
        layout.setMaxWidth(500);

        Scene cena = new Scene(layout, 520, 360);
        ThemeManager.applyTheme(cena);
        modal.setScene(cena);
        modal.setOnHidden(e -> limparFormulario.run());
        modal.showAndWait();
    }
}
