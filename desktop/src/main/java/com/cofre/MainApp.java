package com.cofre;

import com.cofre.security.SecretBuffer;
import com.cofre.service.BackendService;
import com.cofre.service.HardwareMonitor;
import com.cofre.service.VaultDashboardAdapter;
import com.cofre.service.v2.AsyncVaultService;
import com.cofre.service.v2.VaultStartupService;
import com.cofre.service.v2.VaultV2Client;
import com.cofre.ui.v2.CreateVaultV2Dialog;
import com.cofre.ui.v2.HardwareStatusFormatter;
import com.cofre.ui.v2.MigrationWizardDialog;
import com.cofre.ui.v2.RecoveryWizardDialog;
import com.cofre.ui.v2.ReprovisionWizardDialog;
import com.cofre.ui.v2.VaultUiErrorMapper;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.value.ChangeListener;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import javafx.scene.image.Image;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.ArcType;
import javafx.stage.Stage;

public class MainApp extends Application {

    private final String mensagemAviso;
    private static ChangeListener<HardwareMonitor.HardwareState> listenerHardware;
    private volatile VaultStartupService.StartupStatus vaultStatusAtual = null;
    private boolean autenticadoEmAndamento = false;
    private AsyncVaultService activeAuthService = null;

    public MainApp() {
        this(null);
    }

    public MainApp(String mensagemAviso) {
        this.mensagemAviso = mensagemAviso;
    }

    private static Image gerarIconeJanela() {
        Canvas canvas = new Canvas(64, 64);
        GraphicsContext gc = canvas.getGraphicsContext2D();
        gc.setFill(Color.web("#1e1e2e"));
        gc.fillRoundRect(0, 0, 64, 64, 16, 16);
        gc.setFill(Color.web("#89b4fa"));
        gc.fillRoundRect(14, 26, 36, 26, 8, 8);
        gc.setStroke(Color.web("#eed49f"));
        gc.setLineWidth(5);
        gc.strokeArc(21, 12, 22, 24, 0, 180, ArcType.OPEN);
        gc.setFill(Color.web("#181926"));
        gc.fillOval(30, 36, 4, 4);
        WritableImage img = new WritableImage(64, 64);
        canvas.snapshot(null, img);
        return img;
    }

    @Override
    public void start(Stage palco) {
        palco.setTitle("Cofre de Senhas - Hardware 2FA");
        palco.setMinWidth(420);
        palco.setMinHeight(460);

        if (palco.getIcons().isEmpty()) {
            palco.getIcons().add(gerarIconeJanela());
        }

        HardwareMonitor.iniciarMonitoramento();

        Button btnTema = ThemeManager.criarBotaoAlternarTema();

        HBox barraTopo = new HBox(new Region(), btnTema);
        HBox.setHgrow(barraTopo.getChildren().get(0), Priority.ALWAYS);
        barraTopo.setAlignment(Pos.CENTER_RIGHT);

        Label labelIcone = new Label("🔒");
        labelIcone.setStyle("-fx-font-size: 40px;");

        Label labelTitulo = new Label("Cofre de Senhas");
        labelTitulo.getStyleClass().add("title-label");

        Label labelSubtitulo = new Label("Autenticação Física de Dois Fatores (HSM)");
        labelSubtitulo.getStyleClass().add("subtitle-label");

        Label labelStatusPico = new Label();
        labelStatusPico.getStyleClass().add("status-pill");

        Label labelStatusCofre = new Label("⏳ Identificando formato do cofre...");
        labelStatusCofre.getStyleClass().add("status-pending");
        labelStatusCofre.setWrapText(true);
        labelStatusCofre.setMaxWidth(340);

        ProgressIndicator spinnerAuth = new ProgressIndicator();
        spinnerAuth.setMaxSize(22, 22);
        spinnerAuth.setVisible(false);
        spinnerAuth.setManaged(false);

        PasswordField campoSenhaOculta = new PasswordField();
        campoSenhaOculta.setPromptText("Digite a senha mestra");
        campoSenhaOculta.setMaxWidth(280);

        TextField campoSenhaVisivel = new TextField();
        campoSenhaVisivel.setPromptText("Digite a senha mestra");
        campoSenhaVisivel.setMaxWidth(280);
        campoSenhaVisivel.setManaged(false);
        campoSenhaVisivel.setVisible(false);

        campoSenhaOculta.textProperty().bindBidirectional(campoSenhaVisivel.textProperty());

        Button btnToggleVerSenha = new Button("👁️");
        btnToggleVerSenha.getStyleClass().add("btn-secondary");
        btnToggleVerSenha.setStyle("-fx-padding: 7px 10px;");

        btnToggleVerSenha.setOnAction(e -> {
            boolean estaVisivel = campoSenhaVisivel.isVisible();
            if (estaVisivel) {
                campoSenhaVisivel.setVisible(false);
                campoSenhaVisivel.setManaged(false);
                campoSenhaOculta.setVisible(true);
                campoSenhaOculta.setManaged(true);
                btnToggleVerSenha.setText("👁️");
                campoSenhaOculta.requestFocus();
                String txt = campoSenhaOculta.getText();
                campoSenhaOculta.positionCaret(txt != null ? txt.length() : 0);
            } else {
                campoSenhaOculta.setVisible(false);
                campoSenhaOculta.setManaged(false);
                campoSenhaVisivel.setVisible(true);
                campoSenhaVisivel.setManaged(true);
                btnToggleVerSenha.setText("🙈");
                campoSenhaVisivel.requestFocus();
                String txt = campoSenhaVisivel.getText();
                campoSenhaVisivel.positionCaret(txt != null ? txt.length() : 0);
            }
        });

        StackPane containerCampos = new StackPane(campoSenhaOculta, campoSenhaVisivel);
        HBox boxSenha = new HBox(6, containerCampos, btnToggleVerSenha);
        boxSenha.setAlignment(Pos.CENTER);

        Button botaoEntrar = new Button("Desbloquear Cofre");
        botaoEntrar.getStyleClass().add("btn-primary");
        botaoEntrar.setMaxWidth(320);
        botaoEntrar.setDisable(true);

        Button botaoRecuperacao = new Button("🆘 Recuperação Emergencial (24 palavras)");
        botaoRecuperacao.getStyleClass().add("btn-secondary");
        botaoRecuperacao.setMaxWidth(320);
        botaoRecuperacao.setVisible(false);
        botaoRecuperacao.setManaged(false);

        Button botaoReprovisionar = new Button("🔄 Reprovisionar Pico W");
        botaoReprovisionar.getStyleClass().add("btn-secondary");
        botaoReprovisionar.setMaxWidth(320);
        botaoReprovisionar.setVisible(false);
        botaoReprovisionar.setManaged(false);

        Button botaoMigrarV2 = new Button("⬆️ Migrar Cofre V1 → V2");
        botaoMigrarV2.getStyleClass().add("btn-warning");
        botaoMigrarV2.setMaxWidth(320);
        botaoMigrarV2.setVisible(false);
        botaoMigrarV2.setManaged(false);

        Button botaoCriarCofreV2 = new Button("✨ Criar Novo Cofre V2 (PICOV02M)");
        botaoCriarCofreV2.getStyleClass().add("btn-primary");
        botaoCriarCofreV2.setMaxWidth(320);
        botaoCriarCofreV2.setVisible(false);
        botaoCriarCofreV2.setManaged(false);

        Button botaoReidentificar = new Button("🔁 Tentar Identificar Novamente");
        botaoReidentificar.getStyleClass().add("btn-secondary");
        botaoReidentificar.setMaxWidth(320);
        botaoReidentificar.setVisible(false);
        botaoReidentificar.setManaged(false);

        Runnable atualizarBotoesPorEstado = () -> {
            if (autenticadoEmAndamento) {
                botaoEntrar.setDisable(true);
                return;
            }
            VaultStartupService.StartupStatus st = vaultStatusAtual;
            HardwareMonitor.HardwareState hw = HardwareMonitor.getHardwareState();
            if (st == VaultStartupService.StartupStatus.V2) {
                botaoEntrar.setDisable(hw != HardwareMonitor.HardwareState.V2_READY);
            } else if (st == VaultStartupService.StartupStatus.V1) {
                botaoEntrar.setDisable(!HardwareMonitor.isConectado());
            } else {
                botaoEntrar.setDisable(true);
            }
        };

        Runnable atualizarStatusHardware = () -> {
            HardwareStatusFormatter.StatusView view = HardwareStatusFormatter.format(
                    HardwareMonitor.getHardwareState(), HardwareMonitor.obterDispositivoSerial());
            labelStatusPico.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            labelStatusPico.setText(view.text());
            labelStatusPico.getStyleClass().add(view.styleClass());
            atualizarBotoesPorEstado.run();
        };

        if (listenerHardware != null) {
            HardwareMonitor.hardwareStateProperty().removeListener(listenerHardware);
        }
        listenerHardware = (obs, antigo, novo) -> atualizarStatusHardware.run();
        HardwareMonitor.hardwareStateProperty().addListener(listenerHardware);
        atualizarStatusHardware.run();

        Runnable limparCamposSenha = () -> {
            campoSenhaOculta.clear();
            campoSenhaVisivel.clear();
        };

        Runnable removerListenerHardware = () -> {
            if (listenerHardware != null) {
                HardwareMonitor.hardwareStateProperty().removeListener(listenerHardware);
                listenerHardware = null;
            }
        };

        Runnable consultarStatusInicial = () -> {
            vaultStatusAtual = null;
            atualizarBotoesPorEstado.run();
            botaoReidentificar.setVisible(false);
            botaoReidentificar.setManaged(false);
            labelStatusCofre.setText("⏳ Identificando formato do cofre...");
            labelStatusCofre.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            labelStatusCofre.getStyleClass().add("status-pending");

            Thread t = new Thread(() -> {
                VaultStartupService.StartupCheckResult res = new VaultStartupService().inspectVault();
                Platform.runLater(() -> {
                    vaultStatusAtual = res.status();
                    labelStatusCofre.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");

                    boolean isV1 = (res.status() == VaultStartupService.StartupStatus.V1);
                    boolean isV2 = (res.status() == VaultStartupService.StartupStatus.V2);
                    boolean isEmpty = (res.status() == VaultStartupService.StartupStatus.EMPTY);
                    boolean podeLogar = isV1 || isV2;

                    boxSenha.setVisible(podeLogar);
                    boxSenha.setManaged(podeLogar);
                    botaoEntrar.setVisible(podeLogar);
                    botaoEntrar.setManaged(podeLogar);

                    botaoCriarCofreV2.setVisible(isEmpty);
                    botaoCriarCofreV2.setManaged(isEmpty);

                    botaoMigrarV2.setVisible(isV1);
                    botaoMigrarV2.setManaged(isV1);

                    botaoRecuperacao.setVisible(isV2);
                    botaoRecuperacao.setManaged(isV2);
                    botaoReprovisionar.setVisible(isV2);
                    botaoReprovisionar.setManaged(isV2);

                    boolean erroBackend = (res.status() == VaultStartupService.StartupStatus.BACKEND_UNAVAILABLE);
                    botaoReidentificar.setVisible(erroBackend);
                    botaoReidentificar.setManaged(erroBackend);

                    labelStatusCofre.setText(res.message());
                    if (isV2) {
                        labelStatusCofre.getStyleClass().add("status-connected");
                    } else if (isV1 || res.status() == VaultStartupService.StartupStatus.EMPTY) {
                        labelStatusCofre.getStyleClass().add("status-pending");
                    } else {
                        labelStatusCofre.getStyleClass().add("status-disconnected");
                    }
                    atualizarBotoesPorEstado.run();
                });
            }, "vault-startup-check");
            t.setDaemon(true);
            t.start();
        };

        botaoReidentificar.setOnAction(e -> consultarStatusInicial.run());

        botaoRecuperacao.setOnAction(e -> {
            limparCamposSenha.run();
            RecoveryWizardDialog.show(palco, recoveredService -> {
                removerListenerHardware.run();
                new DashboardView(VaultDashboardAdapter.forV2(recoveredService)).exibir(palco);
            });
        });

        botaoReprovisionar.setOnAction(e -> {
            limparCamposSenha.run();
            ReprovisionWizardDialog.show(palco, null, consultarStatusInicial);
        });

        botaoMigrarV2.setOnAction(e -> {
            limparCamposSenha.run();
            MigrationWizardDialog.show(palco, consultarStatusInicial);
        });

        botaoCriarCofreV2.setOnAction(e -> {
            limparCamposSenha.run();
            CreateVaultV2Dialog.show(palco, consultarStatusInicial);
        });

        Runnable acaoAutenticar = () -> {
            if (autenticadoEmAndamento) return;
            VaultStartupService.StartupStatus st = vaultStatusAtual;
            if (st != VaultStartupService.StartupStatus.V1 && st != VaultStartupService.StartupStatus.V2) {
                return;
            }

            if (st == VaultStartupService.StartupStatus.V1 && !HardwareMonitor.isConectado()) {
                labelStatusPico.setText("Conecte o Pico W antes de autenticar!");
                labelStatusPico.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                labelStatusPico.getStyleClass().add("status-disconnected");
                return;
            }
            if (st == VaultStartupService.StartupStatus.V2
                    && HardwareMonitor.getHardwareState() != HardwareMonitor.HardwareState.V2_READY) {
                labelStatusPico.setText("Conecte um Pico W com firmware V2 para autenticar.");
                labelStatusPico.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                labelStatusPico.getStyleClass().add("status-disconnected");
                return;
            }

            String senhaDigitada = campoSenhaOculta.getText();
            if (senhaDigitada == null || senhaDigitada.isEmpty()) return;

            autenticadoEmAndamento = true;
            botaoEntrar.setDisable(true);
            botaoRecuperacao.setDisable(true);
            botaoReprovisionar.setDisable(true);
            botaoMigrarV2.setDisable(true);
            campoSenhaOculta.setDisable(true);
            campoSenhaVisivel.setDisable(true);
            btnToggleVerSenha.setDisable(true);
            spinnerAuth.setVisible(true);
            spinnerAuth.setManaged(true);

            labelStatusPico.setText(st == VaultStartupService.StartupStatus.V2
                    ? "⏳ Autenticando com Pico W V2..."
                    : "⏳ Aperte o botão no Pico W...");
            labelStatusPico.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            labelStatusPico.getStyleClass().add("status-pending");

            HardwareMonitor.setPaused(true);

            if (st == VaultStartupService.StartupStatus.V1) {
                limparCamposSenha.run();
                new Thread(() -> {
                    boolean sucesso = BackendService.autenticar(senhaDigitada);
                    Platform.runLater(() -> {
                        HardwareMonitor.setPaused(false);
                        autenticadoEmAndamento = false;
                        spinnerAuth.setVisible(false);
                        spinnerAuth.setManaged(false);
                        campoSenhaOculta.setDisable(false);
                        campoSenhaVisivel.setDisable(false);
                        btnToggleVerSenha.setDisable(false);
                        botaoRecuperacao.setDisable(false);
                        botaoReprovisionar.setDisable(false);
                        botaoMigrarV2.setDisable(false);

                        if (sucesso) {
                            removerListenerHardware.run();
                            new DashboardView(senhaDigitada).exibir(palco);
                        } else {
                            atualizarBotoesPorEstado.run();
                            labelStatusPico.setText("Falha na autenticação ou tempo esgotado!");
                            labelStatusPico.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                            labelStatusPico.getStyleClass().add("status-disconnected");
                            if (campoSenhaOculta.isVisible()) campoSenhaOculta.requestFocus();
                            else campoSenhaVisivel.requestFocus();
                        }
                    });
                }, "v1-auth-thread").start();
            } else {
                SecretBuffer senhaBuf = SecretBuffer.fromCharSequence(senhaDigitada);
                limparCamposSenha.run();
                AsyncVaultService asyncService = new AsyncVaultService(new VaultV2Client());
                activeAuthService = asyncService;
                asyncService.getClient().setPhysicalPresenceListener(evt -> Platform.runLater(() -> {
                    if (evt.kind() == VaultV2Client.PhysEventKind.WAIT_BOOTSEL) {
                        labelStatusPico.setText("🔘 Pressione e solte o botão BOOTSEL do Pico em até "
                                + Math.max(1L, evt.timeoutMs() / 1000L) + "s...");
                        labelStatusPico.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                        labelStatusPico.getStyleClass().add("status-pending");
                    } else if (evt.kind() == VaultV2Client.PhysEventKind.PHYS_DONE) {
                        labelStatusPico.setText("◐ Confirmação física recebida — concluindo autenticação...");
                    }
                }));
                asyncService.submitFx(
                        () -> {
                            try (senhaBuf) {
                                asyncService.getClient().connect();
                                asyncService.getClient().authV2(senhaBuf);
                                return asyncService;
                            }
                        },
                        service -> {
                            HardwareMonitor.setPaused(false);
                            autenticadoEmAndamento = false;
                            activeAuthService = null;
                            removerListenerHardware.run();
                            new DashboardView(VaultDashboardAdapter.forV2(service)).exibir(palco);
                        },
                        err -> {
                            HardwareMonitor.setPaused(false);
                            autenticadoEmAndamento = false;
                            activeAuthService = null;
                            asyncService.close();
                            spinnerAuth.setVisible(false);
                            spinnerAuth.setManaged(false);
                            campoSenhaOculta.setDisable(false);
                            campoSenhaVisivel.setDisable(false);
                            btnToggleVerSenha.setDisable(false);
                            botaoRecuperacao.setDisable(false);
                            botaoReprovisionar.setDisable(false);
                            botaoMigrarV2.setDisable(false);
                            atualizarBotoesPorEstado.run();

                            Throwable cause = err.getCause() != null ? err.getCause() : err;
                            labelStatusPico.setText(VaultUiErrorMapper.toUserMessage(cause));
                            labelStatusPico.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                            labelStatusPico.getStyleClass().add("status-disconnected");
                            if (campoSenhaOculta.isVisible()) campoSenhaOculta.requestFocus();
                            else campoSenhaVisivel.requestFocus();
                        }
                );
            }
        };

        botaoEntrar.setOnAction(e -> acaoAutenticar.run());
        campoSenhaOculta.setOnAction(e -> acaoAutenticar.run());
        campoSenhaVisivel.setOnAction(e -> acaoAutenticar.run());

        VBox cartaoCentral = new VBox(12,
                labelIcone, labelTitulo, labelSubtitulo, labelStatusCofre, labelStatusPico,
                boxSenha, spinnerAuth, botaoEntrar, botaoCriarCofreV2,
                botaoRecuperacao, botaoReprovisionar, botaoMigrarV2, botaoReidentificar);
        cartaoCentral.getStyleClass().add("card-pane");
        cartaoCentral.setAlignment(Pos.CENTER);
        cartaoCentral.setMaxWidth(400);

        if (mensagemAviso != null && !mensagemAviso.isBlank()) {
            Label labelAviso = new Label("⚠️ " + mensagemAviso);
            labelAviso.getStyleClass().add("alert-banner");
            labelAviso.setWrapText(true);
            labelAviso.setMaxWidth(340);
            cartaoCentral.getChildren().add(3, labelAviso);
        }

        VBox layoutGeral = new VBox(10, barraTopo, cartaoCentral);
        layoutGeral.setAlignment(Pos.CENTER);
        layoutGeral.setPadding(new Insets(20));

        Scene cena = new Scene(layoutGeral, 480, 560);
        ThemeManager.applyTheme(cena);

        palco.setScene(cena);
        palco.setOnCloseRequest(e -> {
            limparCamposSenha.run();
            removerListenerHardware.run();
            if (activeAuthService != null) {
                activeAuthService.close();
                activeAuthService = null;
            }
            HardwareMonitor.pararMonitoramento();
        });
        palco.show();

        consultarStatusInicial.run();
    }

    public static void aplicarCss(Scene cena) {
        ThemeManager.applyTheme(cena);
    }

    public static void main(String[] args) {
        launch(args);
    }
}
