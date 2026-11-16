package com.cofre.ui.v2;

import com.cofre.ThemeManager;
import com.cofre.service.v2.VaultStartupService;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;

/**
 * Diálogo dedicado ao estado {@code INDETERMINATE_TRANSACTION} (Seção 8).
 * Não afirma sucesso nem falha definitiva, não realiza retentativa automática
 * e permite consultar o estado persistido do cofre de forma segura.
 */
public final class IndeterminateTransactionDialog {

    private IndeterminateTransactionDialog() {
    }

    public static void show(Stage owner, String operationName, Runnable onReconciled) {
        Stage modal = new Stage();
        modal.initModality(Modality.APPLICATION_MODAL);
        if (owner != null) {
            modal.initOwner(owner);
        }
        modal.setTitle("Resultado Transacional Indeterminado");
        modal.setResizable(false);

        Label lblTitulo = new Label("⚠️ Estado da Transação Indeterminado");
        lblTitulo.getStyleClass().add("title-label");

        Label lblDescricao = new Label(
                "A operação '" + operationName + "' não recebeu confirmação final devido a "
                + "timeout, EOF ou encerramento inesperado.\n\n"
                + "• Não assumimos sucesso nem falha definitiva.\n"
                + "• Nenhuma retentativa automática será executada.\n"
                + "• Consulte o estado persistido do cofre para reconciliar.");
        lblDescricao.setWrapText(true);
        lblDescricao.setMaxWidth(420);

        Label lblResultado = new Label("Aguardando consulta ao estado persistido...");
        lblResultado.getStyleClass().add("status-pending");
        lblResultado.setWrapText(true);
        lblResultado.setMaxWidth(420);

        ProgressIndicator spinner = new ProgressIndicator();
        spinner.setMaxSize(22, 22);
        spinner.setVisible(false);

        Button btnConsultar = new Button("Consultar Estado Persistido");
        btnConsultar.getStyleClass().add("btn-primary");

        Button btnFechar = new Button("Fechar");
        btnFechar.getStyleClass().add("btn-secondary");
        btnFechar.setOnAction(e -> modal.close());

        btnConsultar.setOnAction(e -> {
            btnConsultar.setDisable(true);
            spinner.setVisible(true);
            lblResultado.setText("Consultando VAULT_STATUS no backend...");
            lblResultado.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            lblResultado.getStyleClass().add("status-pending");

            Thread t = new Thread(() -> {
                VaultStartupService.StartupCheckResult res = new VaultStartupService().inspectVault();
                Platform.runLater(() -> {
                    spinner.setVisible(false);
                    btnConsultar.setDisable(false);
                    lblResultado.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                    switch (res.status()) {
                        case V2 -> {
                            lblResultado.setText("Estado persistido observado: Cofre V2 presente. "
                                    + "Verifique se suas credenciais esperadas desbloqueiam o cofre.");
                            lblResultado.getStyleClass().add("status-connected");
                            if (onReconciled != null) onReconciled.run();
                        }
                        case V1 -> {
                            lblResultado.setText("Estado persistido observado: Cofre V1 ainda ativo. "
                                    + "A substituição para V2 não foi concluída.");
                            lblResultado.getStyleClass().add("status-pending");
                            if (onReconciled != null) onReconciled.run();
                        }
                        case EMPTY -> {
                            lblResultado.setText("Estado persistido observado: Nenhum cofre ativo encontrado.");
                            lblResultado.getStyleClass().add("status-disconnected");
                        }
                        case CORRUPT_OR_INVALID -> {
                            lblResultado.setText("Estado persistido observado: Cofre inválido ou inconsistente. "
                                    + "Nenhuma gravação automática será feita.");
                            lblResultado.getStyleClass().add("status-disconnected");
                        }
                        case BACKEND_UNAVAILABLE -> {
                            lblResultado.setText("Não foi possível consultar o backend; estado permanece indeterminado.");
                            lblResultado.getStyleClass().add("status-disconnected");
                        }
                    }
                });
            }, "v2-indeterminate-reconcile");
            t.setDaemon(true);
            t.start();
        });

        HBox botoes = new HBox(10, spinner, btnConsultar, btnFechar);
        botoes.setAlignment(Pos.CENTER_RIGHT);

        VBox layout = new VBox(14, lblTitulo, lblDescricao, lblResultado, botoes);
        layout.getStyleClass().add("card-pane");
        layout.setPadding(new Insets(22));
        layout.setMaxWidth(460);

        Scene cena = new Scene(layout, 480, 320);
        ThemeManager.applyTheme(cena);
        modal.setScene(cena);
        modal.showAndWait();
    }
}
