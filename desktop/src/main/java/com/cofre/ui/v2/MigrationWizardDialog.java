package com.cofre.ui.v2;

import com.cofre.ThemeManager;
import com.cofre.security.SecretBuffer;
import com.cofre.service.HardwareMonitor;
import com.cofre.service.v2.AsyncVaultService;
import com.cofre.service.v2.HardwareProbeResult;
import com.cofre.service.v2.VaultSessionState;
import com.cofre.service.v2.VaultStartupService;
import com.cofre.service.v2.VaultStatus;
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
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.util.Arrays;

/**
 * Assistente guiado de 7 etapas para migração transacional V1 → V2.
 */
public final class MigrationWizardDialog {

    private MigrationWizardDialog() {
    }

    public static void show(Stage owner, Runnable onMigrationCompleted) {
        Stage modal = new Stage();
        modal.initModality(Modality.APPLICATION_MODAL);
        if (owner != null) {
            modal.initOwner(owner);
        }
        modal.setTitle("Assistente de Migração V1 → V2");
        modal.setResizable(false);

        AsyncVaultService asyncService = new AsyncVaultService(new VaultV2Client());
        final SecretBuffer[] generatedRk = {null};
        final boolean[] busy = {false};

        Label lblEtapa = new Label("Etapa 1 de 7 — Apresentação");
        lblEtapa.getStyleClass().add("subtitle-label");

        Label lblTitulo = new Label("Migração do Cofre V1 para V2");
        lblTitulo.getStyleClass().add("title-label");

        StackPane conteudo = new StackPane();
        conteudo.setPrefHeight(260);

        Label lblFeedback = new Label();
        lblFeedback.setWrapText(true);
        lblFeedback.setMaxWidth(520);

        ProgressIndicator spinner = new ProgressIndicator();
        spinner.setMaxSize(22, 22);
        spinner.setVisible(false);

        Button btnCancelar = new Button("Cancelar");
        btnCancelar.getStyleClass().add("btn-secondary");

        Button btnVoltar = new Button("Voltar");
        btnVoltar.getStyleClass().add("btn-secondary");
        btnVoltar.setVisible(false);
        btnVoltar.setManaged(false);

        Button btnAvancar = new Button("Continuar");
        btnAvancar.getStyleClass().add("btn-primary");

        // --- Etapa 1: Apresentação ---
        Label txtApresentacao = new Label(
                "A migração converte seu cofre legado V1 para o formato V2 com criptografia autenticada XChaCha20-Poly1305 e chave de dados independente (DEK).\n\n"
                + "• Exige um Raspberry Pi Pico W com firmware V2 conectado.\n"
                + "• Gera uma Recovery Key BIP-39 de 24 palavras para recuperação emergencial sem hardware.\n"
                + "• Seus backups V1 existentes são preservados intactos.\n"
                + "• Após a substituição transacional, o cofre ativo passa a ser V2 de forma prática e irreversível.");
        txtApresentacao.setWrapText(true);
        txtApresentacao.setMaxWidth(520);
        VBox step1 = new VBox(10, txtApresentacao);

        // --- Etapa 2: Pré-verificações e Senha Mestra V1 ---
        Label lblCheckVault = new Label("• Cofre V1: aguardando verificação");
        Label lblCheckHw = new Label("• Pico W V2: aguardando verificação");
        PasswordField txtSenhaV1 = new PasswordField();
        txtSenhaV1.setPromptText("Digite a senha mestra do cofre V1");
        txtSenhaV1.setMaxWidth(360);
        Button btnReverificar = new Button("Reverificar Pré-requisitos");
        btnReverificar.getStyleClass().add("btn-secondary");
        VBox step2 = new VBox(10, lblCheckVault, lblCheckHw, btnReverificar,
                new Label("Senha mestra V1 para autorização e leitura:"), txtSenhaV1);

        // --- Etapa 4: Exibição da Recovery Key ---
        Label lblRkAviso = new Label(
                "Anote estas 24 palavras em papel (offline) em ordem exata.\n"
                + "Por segurança, o aplicativo NÃO salva em disco, NÃO registra em logs e NÃO copia automaticamente.");
        lblRkAviso.setWrapText(true);
        lblRkAviso.setMaxWidth(520);
        TextArea txtRkExibicao = new TextArea();
        txtRkExibicao.setEditable(false);
        txtRkExibicao.setWrapText(true);
        txtRkExibicao.setPrefRowCount(4);
        txtRkExibicao.setStyle("-fx-font-family: monospace; -fx-font-size: 13px;");
        VBox step4 = new VBox(10, lblRkAviso, txtRkExibicao);

        // --- Etapa 5: Confirmação criptográfica (MIGRATE_CONFIRM_RECOVERY) ---
        Label lblConfInfo = new Label(
                "Digite novamente as 24 palavras da Recovery Key para validação criptográfica pelo backend (MIGRATE_CONFIRM_RECOVERY):");
        lblConfInfo.setWrapText(true);
        lblConfInfo.setMaxWidth(520);
        TextArea txtRkConfirmacao = new TextArea();
        txtRkConfirmacao.setPromptText("Digite as 24 palavras separadas por espaço...");
        txtRkConfirmacao.setWrapText(true);
        txtRkConfirmacao.setPrefRowCount(4);
        VBox step5 = new VBox(10, lblConfInfo, txtRkConfirmacao);

        // --- Etapa 6: Confirmação final e Commit ---
        Label lblResumo = new Label(
                "Resumo da Migração:\n"
                + "• Cofre V1 validado e Recovery Key BIP-39 confirmada.\n"
                + "• O backend gravará o novo cofre V2 em arquivo temporário, executará fsync e publicará atomicamente via journal.\n"
                + "• Backups V1 anteriores permanecem preservados.\n\n"
                + "Deseja executar a migração agora?");
        lblResumo.setWrapText(true);
        lblResumo.setMaxWidth(520);
        VBox step6 = new VBox(10, lblResumo);

        // --- Etapa 7: Resultado ---
        Label lblResultadoFinal = new Label();
        lblResultadoFinal.setWrapText(true);
        lblResultadoFinal.setMaxWidth(520);
        VBox step7 = new VBox(10, lblResultadoFinal);

        conteudo.getChildren().setAll(step1);

        final int[] step = {1};

        Runnable wipeLocalSecrets = () -> {
            txtSenhaV1.clear();
            txtRkExibicao.clear();
            txtRkConfirmacao.clear();
            if (generatedRk[0] != null) {
                generatedRk[0].close();
                generatedRk[0] = null;
            }
        };

        Runnable executarPreChecks = () -> {
            if (busy[0]) return;
            busy[0] = true;
            btnAvancar.setDisable(true);
            btnReverificar.setDisable(true);
            spinner.setVisible(true);
            lblFeedback.setText("Verificando cofre V1 e Pico W V2...");
            lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            lblFeedback.getStyleClass().add("status-pending");

            HardwareMonitor.setPaused(true);
            asyncService.submitFx(
                    () -> {
                        VaultV2Client client = asyncService.getClient();
                        if (client.getState() == VaultSessionState.DISCONNECTED) {
                            client.connect();
                        }
                        VaultStatus vs = client.getVaultStatus();
                        HardwareProbeResult hw = client.probeHardware(HardwareMonitor.obterDispositivoSerial());
                        return new Object[]{vs, hw};
                    },
                    res -> {
                        HardwareMonitor.setPaused(false);
                        busy[0] = false;
                        spinner.setVisible(false);
                        btnReverificar.setDisable(false);

                        VaultStatus vs = (VaultStatus) res[0];
                        HardwareProbeResult hw = (HardwareProbeResult) res[1];

                        boolean v1Ok = (vs == VaultStatus.V1);
                        boolean hwOk = (hw == HardwareProbeResult.V2);

                        lblCheckVault.setText(v1Ok ? "● Cofre V1 válido pronto para migração" : "○ Cofre atual não é V1 (" + vs + ")");
                        lblCheckHw.setText(hwOk ? "● Pico W V2 pronto (" + HardwareMonitor.obterDispositivoSerial() + ")" : "○ Pico W V2 indisponível (" + hw + ")");

                        if (v1Ok && hwOk) {
                            btnAvancar.setDisable(false);
                            lblFeedback.setText("Pré-requisitos atendidos. Informe a senha mestra V1 para preparar.");
                            lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                            lblFeedback.getStyleClass().add("status-connected");
                        } else {
                            btnAvancar.setDisable(true);
                            lblFeedback.setText("Conecte um Pico W V2 e garanta um cofre V1 ativo antes de prosseguir.");
                            lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                            lblFeedback.getStyleClass().add("status-disconnected");
                        }
                    },
                    err -> {
                        HardwareMonitor.setPaused(false);
                        busy[0] = false;
                        spinner.setVisible(false);
                        btnReverificar.setDisable(false);
                        btnAvancar.setDisable(true);
                        lblFeedback.setText(VaultUiErrorMapper.toUserMessage(err.getCause() != null ? err.getCause() : err));
                        lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                        lblFeedback.getStyleClass().add("status-disconnected");
                    }
            );
        };

        btnReverificar.setOnAction(e -> executarPreChecks.run());

        Runnable fecharCancelando = () -> {
            if (busy[0] || asyncService.getClient().getState() == VaultSessionState.TRANSACTION_IN_PROGRESS) {
                return;
            }
            wipeLocalSecrets.run();
            if (asyncService.getClient().getState() == VaultSessionState.MIGRATION_PENDING) {
                asyncService.submitVoid(() -> {
                    asyncService.getClient().abortMigration();
                }).whenComplete((v, err) -> asyncService.close());
            } else {
                asyncService.close();
            }
            modal.close();
        };

        btnCancelar.setOnAction(e -> fecharCancelando.run());
        modal.setOnCloseRequest(e -> {
            if (busy[0] || asyncService.getClient().getState() == VaultSessionState.TRANSACTION_IN_PROGRESS) {
                e.consume();
                return;
            }
            fecharCancelando.run();
        });

        btnVoltar.setOnAction(e -> {
            if (busy[0]) return;
            lblFeedback.setText("");
            if (step[0] == 2) {
                step[0] = 1;
                lblEtapa.setText("Etapa 1 de 7 — Apresentação");
                btnAvancar.setText("Continuar");
                btnAvancar.setDisable(false);
                btnVoltar.setVisible(false);
                btnVoltar.setManaged(false);
                conteudo.getChildren().setAll(step1);
            } else if (step[0] == 5 && generatedRk[0] != null && !generatedRk[0].isWiped()) {
                txtRkConfirmacao.clear();
                char[] chars = generatedRk[0].copyChars();
                try {
                    txtRkExibicao.setText(new String(chars));
                } finally {
                    Arrays.fill(chars, '\0');
                }
                step[0] = 4;
                lblEtapa.setText("Etapa 4 de 7 — Anote sua Recovery Key");
                btnAvancar.setText("Já Anotei, Confirmar");
                btnVoltar.setVisible(false);
                btnVoltar.setManaged(false);
                conteudo.getChildren().setAll(step4);
            }
        });

        btnAvancar.setOnAction(e -> {
            if (busy[0]) return;
            lblFeedback.setText("");

            switch (step[0]) {
                case 1 -> {
                    step[0] = 2;
                    lblEtapa.setText("Etapa 2 de 7 — Pré-verificações");
                    btnAvancar.setText("Preparar Migração");
                    btnAvancar.setDisable(true);
                    btnVoltar.setVisible(true);
                    btnVoltar.setManaged(true);
                    conteudo.getChildren().setAll(step2);
                    executarPreChecks.run();
                }
                case 2 -> {
                    String pw = txtSenhaV1.getText();
                    if (pw == null || pw.isEmpty()) {
                        lblFeedback.setText("Informe a senha mestra V1.");
                        lblFeedback.getStyleClass().add("status-disconnected");
                        return;
                    }
                    SecretBuffer pwBuf = SecretBuffer.fromCharSequence(pw);
                    txtSenhaV1.clear();

                    step[0] = 3;
                    lblEtapa.setText("Etapa 3 de 7 — Preparando Migração");
                    busy[0] = true;
                    btnAvancar.setDisable(true);
                    btnCancelar.setDisable(true);
                    spinner.setVisible(true);
                    lblFeedback.setText("Executando MIGRATE_BEGIN e derivando chaves no Pico W V2...");
                    lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                    lblFeedback.getStyleClass().add("status-pending");

                    HardwareMonitor.setPaused(true);
                    String porta = HardwareMonitor.obterDispositivoSerial();
                    asyncService.submitFx(
                            () -> {
                                try (pwBuf) {
                                    return asyncService.getClient().beginMigration(pwBuf, porta, porta);
                                }
                            },
                            rk -> {
                                HardwareMonitor.setPaused(false);
                                busy[0] = false;
                                spinner.setVisible(false);
                                btnCancelar.setDisable(false);
                                btnAvancar.setDisable(false);
                                generatedRk[0] = rk;

                                char[] chars = rk.copyChars();
                                try {
                                    txtRkExibicao.setText(new String(chars));
                                } finally {
                                    Arrays.fill(chars, '\0');
                                }
                                step[0] = 4;
                                lblEtapa.setText("Etapa 4 de 7 — Anote sua Recovery Key");
                                btnAvancar.setText("Já Anotei, Confirmar");
                                lblFeedback.setText("");
                                conteudo.getChildren().setAll(step4);
                            },
                            err -> {
                                HardwareMonitor.setPaused(false);
                                busy[0] = false;
                                spinner.setVisible(false);
                                btnCancelar.setDisable(false);
                                btnAvancar.setDisable(false);
                                step[0] = 2;
                                lblEtapa.setText("Etapa 2 de 7 — Pré-verificações");
                                btnAvancar.setText("Preparar Migração");
                                lblFeedback.setText(VaultUiErrorMapper.toUserMessage(err.getCause() != null ? err.getCause() : err));
                                lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                                lblFeedback.getStyleClass().add("status-disconnected");
                            }
                    );
                }
                case 4 -> {
                    txtRkExibicao.clear();
                    step[0] = 5;
                    lblEtapa.setText("Etapa 5 de 7 — Confirmação da Recovery Key");
                    btnAvancar.setText("Validar Palavras");
                    btnVoltar.setVisible(true);
                    btnVoltar.setManaged(true);
                    conteudo.getChildren().setAll(step5);
                    txtRkConfirmacao.requestFocus();
                }
                case 5 -> {
                    String conf = txtRkConfirmacao.getText();
                    Bip39InputValidator.ValidationResult val = Bip39InputValidator.validate(conf);
                    if (!val.valid()) {
                        lblFeedback.setText(val.errorMessage());
                        lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                        lblFeedback.getStyleClass().add("status-disconnected");
                        return;
                    }
                    SecretBuffer confBuf = Bip39InputValidator.toNormalizedBuffer(conf);
                    txtRkConfirmacao.clear();

                    busy[0] = true;
                    btnAvancar.setDisable(true);
                    btnCancelar.setDisable(true);
                    spinner.setVisible(true);
                    lblFeedback.setText("Confirmando Recovery Key no backend...");

                    asyncService.submitFx(
                            () -> {
                                try (confBuf) {
                                    asyncService.getClient().confirmMigrationRecovery(confBuf);
                                    return null;
                                }
                            },
                            ignored -> {
                                busy[0] = false;
                                spinner.setVisible(false);
                                btnCancelar.setDisable(false);
                                btnAvancar.setDisable(false);
                                if (generatedRk[0] != null) {
                                    generatedRk[0].close();
                                    generatedRk[0] = null;
                                }
                                step[0] = 6;
                                lblEtapa.setText("Etapa 6 de 7 — Confirmar Migração");
                                btnAvancar.setText("Executar Migração (MIGRATE_COMMIT)");
                                btnVoltar.setVisible(false);
                                btnVoltar.setManaged(false);
                                lblFeedback.setText("");
                                conteudo.getChildren().setAll(step6);
                            },
                            err -> {
                                busy[0] = false;
                                spinner.setVisible(false);
                                btnCancelar.setDisable(false);
                                btnAvancar.setDisable(false);
                                lblFeedback.setText(VaultUiErrorMapper.toUserMessage(err.getCause() != null ? err.getCause() : err));
                                lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                                lblFeedback.getStyleClass().add("status-disconnected");
                                txtRkConfirmacao.requestFocus();
                            }
                    );
                }
                case 6 -> {
                    busy[0] = true;
                    btnAvancar.setDisable(true);
                    btnCancelar.setDisable(true);
                    spinner.setVisible(true);
                    lblFeedback.setText("Executando transação atômica MIGRATE_COMMIT...");
                    lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                    lblFeedback.getStyleClass().add("status-pending");

                    HardwareMonitor.setPaused(true);
                    asyncService.submitFx(
                            () -> {
                                asyncService.getClient().commitMigration();
                                return asyncService.getClient().getVaultStatus();
                            },
                            vaultStatusAfter -> {
                                HardwareMonitor.setPaused(false);
                                busy[0] = false;
                                spinner.setVisible(false);
                                asyncService.close();
                                step[0] = 7;
                                lblEtapa.setText("Etapa 7 de 7 — Resultado");
                                btnCancelar.setVisible(false);
                                btnCancelar.setManaged(false);
                                btnAvancar.setDisable(false);
                                btnAvancar.setText("Concluir");

                                if (vaultStatusAfter == VaultStatus.V2) {
                                    lblResultadoFinal.setText(
                                            "✅ Migração concluída e verificada com sucesso!\n\n"
                                            + "• O cofre ativo agora está no formato V2.\n"
                                            + "• Seus backups V1 anteriores foram preservados.\n"
                                            + "• Autentique-se novamente usando seu Pico W V2.");
                                    lblFeedback.setText("");
                                } else {
                                    lblResultadoFinal.setText(
                                            "⚠️ A transação retornou, mas a verificação persistida reportou: "
                                            + vaultStatusAfter + ".");
                                }
                                conteudo.getChildren().setAll(step7);
                            },
                            err -> {
                                HardwareMonitor.setPaused(false);
                                busy[0] = false;
                                spinner.setVisible(false);
                                Throwable cause = err.getCause() != null ? err.getCause() : err;
                                if (cause instanceof VaultV2Exception ve && ve.isOutcomeIndeterminate()) {
                                    asyncService.close();
                                    modal.close();
                                    IndeterminateTransactionDialog.show(owner, "MIGRATE_COMMIT", onMigrationCompleted);
                                } else {
                                    btnCancelar.setDisable(false);
                                    btnAvancar.setDisable(false);
                                    lblFeedback.setText(VaultUiErrorMapper.toUserMessage(cause));
                                    lblFeedback.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                                    lblFeedback.getStyleClass().add("status-disconnected");
                                }
                            }
                    );
                }
                case 7 -> {
                    wipeLocalSecrets.run();
                    modal.close();
                    if (onMigrationCompleted != null) {
                        onMigrationCompleted.run();
                    }
                }
            }
        });

        HBox botoes = new HBox(10, spinner, new Region(), btnCancelar, btnVoltar, btnAvancar);
        HBox.setHgrow(botoes.getChildren().get(1), Priority.ALWAYS);
        botoes.setAlignment(Pos.CENTER_RIGHT);

        VBox layout = new VBox(12, lblEtapa, lblTitulo, conteudo, lblFeedback, botoes);
        layout.getStyleClass().add("card-pane");
        layout.setPadding(new Insets(22));
        layout.setMaxWidth(560);

        Scene cena = new Scene(layout, 580, 440);
        ThemeManager.applyTheme(cena);
        modal.setScene(cena);
        modal.showAndWait();
    }
}
