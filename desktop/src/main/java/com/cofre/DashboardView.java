package com.cofre;

import com.cofre.model.Credencial;
import com.cofre.model.ResultadoAuditoria;
import com.cofre.security.SecretBuffer;
import com.cofre.service.HardwareMonitor;
import com.cofre.service.VaultDashboardAdapter;
import com.cofre.service.v2.IpcErrorCode;
import com.cofre.service.v2.VaultV2Exception;
import com.cofre.ui.v2.HardwareStatusFormatter;
import com.cofre.ui.v2.IndeterminateTransactionDialog;
import com.cofre.ui.v2.ReprovisionWizardDialog;
import com.cofre.ui.v2.VaultUiErrorMapper;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.beans.value.ChangeListener;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.StageStyle;
import javafx.util.Duration;

import java.io.File;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

public class DashboardView {

    private final ObservableList<Credencial> dados = FXCollections.observableArrayList();
    private final VaultDashboardAdapter adapter;
    private final SecureRandom random = new SecureRandom();

    private final BooleanProperty mostrarSenhas = new SimpleBooleanProperty(false);

    private static final int TEMPO_INATIVIDADE_SEG = 120;
    private Timeline timerInatividade;

    private static final int TEMPO_CLIPBOARD_SEG = 30;
    private Timeline timerClipboard;
    private String ultimaSenhaCopiada = null;

    private ChangeListener<HardwareMonitor.HardwareState> listenerHardware;
    private final List<Stage> childModals = new ArrayList<>();
    private boolean bloqueando = false;

    public DashboardView(String senhaMestra) {
        this(VaultDashboardAdapter.forV1(senhaMestra));
    }

    public DashboardView(VaultDashboardAdapter adapter) {
        this.adapter = adapter;
    }

    public void exibir(Stage palco) {
        palco.setTitle("Cofre de Senhas - Painel");
        palco.setMinWidth(750);
        palco.setMinHeight(420);

        TextField campoBusca = new TextField();
        campoBusca.setPromptText("🔍 Buscar serviço ou usuário...");

        Button btnToggleVisibilidade = new Button("👁️ Mostrar Senhas");
        btnToggleVisibilidade.getStyleClass().add("btn-secondary");

        Button btnTema = ThemeManager.criarBotaoAlternarTema();

        TableView<Credencial> tabela = new TableView<>();
        tabela.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        tabela.setPlaceholder(new Label("Nenhuma credencial cadastrada"));

        TableColumn<Credencial, Integer> colId = new TableColumn<>("ID");
        colId.setCellValueFactory(cell -> cell.getValue().idProperty().asObject());
        colId.setMinWidth(45);
        colId.setPrefWidth(55);
        colId.setMaxWidth(70);

        TableColumn<Credencial, String> colServico = new TableColumn<>("Serviço");
        colServico.setCellValueFactory(cell -> cell.getValue().servicoProperty());

        TableColumn<Credencial, String> colUsuario = new TableColumn<>("Usuário");
        colUsuario.setCellValueFactory(cell -> cell.getValue().usuarioProperty());

        TableColumn<Credencial, String> colSenha = new TableColumn<>("Senha");
        colSenha.setCellValueFactory(cell -> cell.getValue().senhaProperty());

        colSenha.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean vazio) {
                super.updateItem(item, vazio);
                if (vazio || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    setText(mostrarSenhas.get() ? item : "••••••••••••");
                }
            }
        });

        mostrarSenhas.addListener((obs, oldVal, newVal) -> tabela.refresh());

        btnToggleVisibilidade.setOnAction(e -> {
            boolean novoEstado = !mostrarSenhas.get();
            mostrarSenhas.set(novoEstado);
            btnToggleVisibilidade.setText(novoEstado ? "🙈 Ocultar Senhas" : "👁️ Mostrar Senhas");
        });

        tabela.getColumns().addAll(colId, colServico, colUsuario, colSenha);

        FilteredList<Credencial> dadosFiltrados = new FilteredList<>(dados, p -> true);
        campoBusca.textProperty().addListener((obs, antigo, novo) -> {
            dadosFiltrados.setPredicate(cred -> {
                if (novo == null || novo.isBlank()) return true;
                String filtro = novo.toLowerCase();
                String s = cred.getServico();
                String u = cred.getUsuario();
                return (s != null && s.toLowerCase().contains(filtro)) ||
                        (u != null && u.toLowerCase().contains(filtro));
            });
        });

        SortedList<Credencial> dadosOrdenados = new SortedList<>(dadosFiltrados);
        dadosOrdenados.comparatorProperty().bind(tabela.comparatorProperty());
        tabela.setItems(dadosOrdenados);

        Label labelStatus = new Label("Carregando...");
        labelStatus.getStyleClass().add("status-info");

        Label labelPicoStatus = new Label();
        labelPicoStatus.getStyleClass().add("status-pill");
        Runnable atualizarStatusPico = () -> {
            if (adapter.isReadOnly()) {
                labelPicoStatus.setText("🆘 Modo Recuperação (Somente Leitura)");
                labelPicoStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                labelPicoStatus.getStyleClass().add("status-pending");
                return;
            }
            HardwareStatusFormatter.StatusView view = HardwareStatusFormatter.format(
                    HardwareMonitor.getHardwareState(), HardwareMonitor.obterDispositivoSerial());
            labelPicoStatus.setText(view.text());
            labelPicoStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            labelPicoStatus.getStyleClass().add(view.styleClass());
        };
        atualizarStatusPico.run();

        listenerHardware = (obs, antigo, novo) -> {
            atualizarStatusPico.run();
            boolean conectado = HardwareMonitor.isConectado();
            if (!adapter.isReadOnly() && !conectado) {
                Platform.runLater(() -> bloquearCofre(palco, "Chave física desconectada! Cofre bloqueado por segurança."));
            }
        };
        HardwareMonitor.hardwareStateProperty().addListener(listenerHardware);

        Button btnCopiar = new Button("Copiar");
        btnCopiar.getStyleClass().add("btn-primary");
        btnCopiar.setOnAction(e -> {
            Credencial selecionada = tabela.getSelectionModel().getSelectedItem();
            if (selecionada != null) {
                copiarComLimpezaAutomatica(selecionada.getSenha(), labelStatus);
            }
        });

        Button btnEditar = new Button("Editar");
        btnEditar.getStyleClass().add("btn-warning");
        btnEditar.setOnAction(e -> {
            Credencial selecionada = tabela.getSelectionModel().getSelectedItem();
            if (selecionada != null) {
                abrirModalFormulario(palco, labelStatus, selecionada);
            }
        });

        Button btnExcluir = new Button("Excluir");
        btnExcluir.getStyleClass().add("btn-danger");
        btnExcluir.setOnAction(e -> {
            Credencial selecionada = tabela.getSelectionModel().getSelectedItem();
            if (selecionada != null) {
                Alert confirmacao = new Alert(Alert.AlertType.CONFIRMATION);
                confirmacao.setTitle("Excluir Credencial");
                confirmacao.setHeaderText("Excluir credencial de \"" + selecionada.getServico() + "\"?");
                confirmacao.setContentText("Esta ação é irreversível e exigirá confirmação no Pico W.");
                ThemeManager.applyTheme(confirmacao.getDialogPane().getScene());

                confirmacao.showAndWait().ifPresent(resposta -> {
                    if (resposta == ButtonType.OK) {
                        HardwareMonitor.setPaused(true);
                        Stage dialogFeedback = exibirFeedbackHardware(palco, "Excluindo credencial no cofre...");
                        adapter.deleteRecord(selecionada.getId()).whenComplete((ok, err) -> Platform.runLater(() -> {
                            HardwareMonitor.setPaused(false);
                            dialogFeedback.close();
                            if (err != null) {
                                Throwable cause = err.getCause() != null ? err.getCause() : err;
                                if (cause instanceof VaultV2Exception ve && ve.getErrorCode() == IpcErrorCode.VAULT_CONFLICT) {
                                    tratarConflitoCofre(palco, labelStatus, null);
                                } else {
                                    labelStatus.setText(VaultUiErrorMapper.toUserMessage(cause));
                                    labelStatus.getStyleClass().removeAll("status-connected", "status-disconnected");
                                    labelStatus.getStyleClass().add("status-disconnected");
                                }
                            } else if (Boolean.TRUE.equals(ok)) {
                                recarregarTabela(labelStatus);
                            } else {
                                labelStatus.setText("Falha ao excluir credencial.");
                                labelStatus.getStyleClass().removeAll("status-connected", "status-disconnected");
                                labelStatus.getStyleClass().add("status-disconnected");
                            }
                        }));
                    }
                });
            }
        });

        btnCopiar.disableProperty().bind(tabela.getSelectionModel().selectedItemProperty().isNull());
        btnEditar.disableProperty().bind(tabela.getSelectionModel().selectedItemProperty().isNull()
                .or(new SimpleBooleanProperty(adapter.isReadOnly())));
        btnExcluir.disableProperty().bind(tabela.getSelectionModel().selectedItemProperty().isNull()
                .or(new SimpleBooleanProperty(adapter.isReadOnly())));

        tabela.setOnKeyPressed(event -> {
            if (event.getCode() == KeyCode.DELETE || event.getCode() == KeyCode.BACK_SPACE) {
                if (!btnExcluir.isDisabled()) btnExcluir.fire();
            } else if (event.getCode() == KeyCode.ENTER) {
                if (!btnEditar.isDisabled()) btnEditar.fire();
            }
        });

        tabela.setRowFactory(tv -> {
            TableRow<Credencial> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && (!row.isEmpty())) {
                    abrirModalFormulario(palco, labelStatus, row.getItem());
                }
            });

            ContextMenu contextMenu = new ContextMenu();
            MenuItem itemCopiar = new MenuItem("📋 Copiar Senha");
            itemCopiar.setOnAction(ev -> {
                if (!row.isEmpty()) {
                    copiarComLimpezaAutomatica(row.getItem().getSenha(), labelStatus);
                }
            });
            MenuItem itemEditar = new MenuItem("✏️ Editar");
            itemEditar.setOnAction(ev -> {
                if (!row.isEmpty()) {
                    abrirModalFormulario(palco, labelStatus, row.getItem());
                }
            });
            MenuItem itemExcluir = new MenuItem("🗑️ Excluir");
            itemExcluir.setOnAction(ev -> {
                if (!row.isEmpty()) {
                    tabela.getSelectionModel().select(row.getItem());
                    btnExcluir.fire();
                }
            });
            contextMenu.getItems().addAll(itemCopiar, itemEditar, new SeparatorMenuItem(), itemExcluir);

            row.contextMenuProperty().bind(
                    javafx.beans.binding.Bindings.when(row.emptyProperty())
                            .then((ContextMenu) null)
                            .otherwise(contextMenu)
            );

            return row;
        });

        Button btnAdicionar = new Button("+ Nova Senha");
        btnAdicionar.getStyleClass().add("btn-success");
        btnAdicionar.setDisable(adapter.isReadOnly());
        btnAdicionar.setOnAction(e -> abrirModalFormulario(palco, labelStatus, null));

        Button btnAuditoria = new Button("🛡️ Auditoria");
        btnAuditoria.getStyleClass().add("btn-warning");
        btnAuditoria.setOnAction(e -> abrirModalAuditoria(palco));

        MenuButton btnConfiguracoes = new MenuButton("⚙️ Opções");
        btnConfiguracoes.getStyleClass().add("btn-secondary");

        MenuItem itemTrocarSenha = new MenuItem("🔑 Alterar Senha Mestra...");
        itemTrocarSenha.setDisable(adapter.isReadOnly());
        itemTrocarSenha.setOnAction(e -> abrirModalAlterarSenha(palco, labelStatus));

        MenuItem itemReprovisionar = new MenuItem("🔄 Reprovisionar Pico W (Slot 0)...");
        itemReprovisionar.setVisible(adapter.isV2());
        itemReprovisionar.setOnAction(e -> ReprovisionWizardDialog.show(
                palco,
                adapter.isReadOnly() ? adapter.getV2Service() : null,
                () -> bloquearCofre(palco, "Reprovisionamento concluído! Autentique-se com o novo Pico W.")));

        MenuItem itemGerenciarPico = new MenuItem("🛡 Gerenciar Pico (Noise IK / Hosts)...");
        itemGerenciarPico.setVisible(adapter.isV2());
        itemGerenciarPico.setOnAction(e -> com.cofre.ui.v2.PicoManagerDialog.show(
                palco,
                adapter.getV2Service(),
                () -> bloquearCofre(palco, "Cofre migrado para PICOV02M! Autentique-se novamente.")));

        MenuItem itemAlternarTema = new MenuItem("🌓 Alternar Tema Claro / Escuro");
        itemAlternarTema.setOnAction(e -> ThemeManager.toggleTheme());

        MenuItem itemCsv = new MenuItem(adapter.supportsExportAndBackup()
                ? "📄 Exportar para CSV..."
                : "📄 Exportar para CSV (Indisponível no V2)");
        itemCsv.setDisable(!adapter.supportsExportAndBackup());
        itemCsv.setOnAction(e -> {
            if (!adapter.supportsExportAndBackup()) return;
            FileChooser fc = new FileChooser();
            fc.setTitle("Salvar exportação CSV");
            fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Arquivo CSV (*.csv)", "*.csv"));
            fc.setInitialFileName("senhas_exportadas.csv");
            File file = fc.showSaveDialog(palco);
            if (file != null) {
                HardwareMonitor.setPaused(true);
                Stage dialogFeedback = exibirFeedbackHardware(palco, "Validando token no Pico W...");
                adapter.exportCsvV1(file.getAbsolutePath()).whenComplete((ok, err) -> Platform.runLater(() -> {
                    HardwareMonitor.setPaused(false);
                    dialogFeedback.close();
                    boolean sucesso = Boolean.TRUE.equals(ok) && err == null;
                    labelStatus.setText(sucesso ? "CSV gerado com sucesso!" : "Erro ao exportar CSV.");
                    labelStatus.getStyleClass().removeAll("status-connected", "status-disconnected");
                    labelStatus.getStyleClass().add(sucesso ? "status-connected" : "status-disconnected");
                }));
            }
        });

        MenuItem itemBackup = new MenuItem(adapter.supportsExportAndBackup()
                ? "💾 Criar Backup Criptografado..."
                : "💾 Backup V1 (Indisponível no V2)");
        itemBackup.setDisable(!adapter.supportsExportAndBackup());
        itemBackup.setOnAction(e -> {
            if (!adapter.supportsExportAndBackup()) return;
            DirectoryChooser dc = new DirectoryChooser();
            dc.setTitle("Selecionar pasta para backup seguro");
            File dir = dc.showDialog(palco);
            if (dir != null) {
                HardwareMonitor.setPaused(true);
                Stage dialogFeedback = exibirFeedbackHardware(palco, "Validando token no Pico W...");
                adapter.exportBackupV1(dir.getAbsolutePath()).whenComplete((ok, err) -> Platform.runLater(() -> {
                    HardwareMonitor.setPaused(false);
                    dialogFeedback.close();
                    boolean sucesso = Boolean.TRUE.equals(ok) && err == null;
                    labelStatus.setText(sucesso ? "Backup (.dat, .txt, .bin) concluído!" : "Falha no backup.");
                    labelStatus.getStyleClass().removeAll("status-connected", "status-disconnected");
                    labelStatus.getStyleClass().add(sucesso ? "status-connected" : "status-disconnected");
                }));
            }
        });

        btnConfiguracoes.getItems().addAll(itemTrocarSenha, itemReprovisionar, itemGerenciarPico, itemAlternarTema,
                new SeparatorMenuItem(), itemCsv, itemBackup);

        Button btnBloquearManual = new Button("🔒 Bloquear");
        btnBloquearManual.getStyleClass().add("btn-danger");
        btnBloquearManual.setOnAction(e -> bloquearCofre(palco, null));

        HBox barraTopo = new HBox(10, campoBusca, btnToggleVisibilidade, btnTema);
        HBox.setHgrow(campoBusca, Priority.ALWAYS);
        barraTopo.setAlignment(Pos.CENTER_LEFT);

        HBox barraAcoes = new HBox(8, labelStatus, new Region(), labelPicoStatus, btnAuditoria, btnConfiguracoes, btnCopiar, btnEditar, btnExcluir, btnAdicionar, btnBloquearManual);
        HBox.setHgrow(barraAcoes.getChildren().get(1), Priority.ALWAYS);
        barraAcoes.setAlignment(Pos.CENTER_LEFT);

        VBox layout = new VBox(14);
        layout.getChildren().add(barraTopo);
        if (adapter.isReadOnly()) {
            Label lblModoLeitura = new Label(
                    "🆘 Sessão aberta em modo de recuperação (Slot 1 — somente leitura). "
                    + "Para voltar a editar ou adicionar credenciais, reprovisione um Pico W V2.");
            lblModoLeitura.setWrapText(true);
            Button btnReprovBanner = new Button("🔄 Reprovisionar Pico W");
            btnReprovBanner.getStyleClass().add("btn-primary");
            btnReprovBanner.setOnAction(e -> ReprovisionWizardDialog.show(
                    palco,
                    adapter.getV2Service(),
                    () -> bloquearCofre(palco, "Reprovisionamento concluído! Autentique-se com o novo Pico W.")));
            HBox bannerRecuperacao = new HBox(12, lblModoLeitura, new Region(), btnReprovBanner);
            HBox.setHgrow(bannerRecuperacao.getChildren().get(1), Priority.ALWAYS);
            bannerRecuperacao.getStyleClass().add("alert-banner");
            bannerRecuperacao.setAlignment(Pos.CENTER_LEFT);
            layout.getChildren().add(bannerRecuperacao);
        }
        layout.getChildren().addAll(tabela, barraAcoes);
        layout.setPadding(new Insets(18));
        VBox.setVgrow(tabela, Priority.ALWAYS);

        Scene cena = new Scene(layout, 960, 560);
        ThemeManager.applyTheme(cena);

        iniciarTimerInatividade(palco, cena);

        palco.setScene(cena);
        palco.setOnCloseRequest(e -> {
            if (timerInatividade != null) timerInatividade.stop();
            if (timerClipboard != null) timerClipboard.stop();
            if (listenerHardware != null) {
                HardwareMonitor.hardwareStateProperty().removeListener(listenerHardware);
            }
            dados.clear();
            adapter.lockAndClose();
            HardwareMonitor.pararMonitoramento();
        });
        palco.show();

        recarregarTabela(labelStatus);
    }

    private void vincularInatividade(Scene cena) {
        if (cena == null) return;
        Runnable reset = () -> {
            if (timerInatividade != null) {
                timerInatividade.stop();
                timerInatividade.play();
            }
        };
        cena.addEventFilter(MouseEvent.ANY, e -> reset.run());
        cena.addEventFilter(KeyEvent.ANY, e -> reset.run());
    }

    private Stage exibirFeedbackHardware(Stage palcoPai, String mensagem) {
        Stage stageFeedback = new Stage(StageStyle.TRANSPARENT);
        stageFeedback.initModality(Modality.APPLICATION_MODAL);
        stageFeedback.initOwner(palcoPai);

        Label icone = new Label("📟");
        icone.setStyle("-fx-font-size: 26px;");

        Label label = new Label(mensagem);
        label.getStyleClass().add("status-info");
        label.setStyle("-fx-font-weight: bold; -fx-font-size: 13px;");

        ProgressIndicator progress = new ProgressIndicator();
        progress.setMaxSize(24, 24);

        HBox box = new HBox(14, icone, progress, label);
        box.setAlignment(Pos.CENTER);
        box.setPadding(new Insets(20, 26, 20, 26));
        box.getStyleClass().add("hardware-modal");

        Scene scene = new Scene(box);
        scene.setFill(Color.TRANSPARENT);
        ThemeManager.applyTheme(scene);
        vincularInatividade(scene);

        stageFeedback.setScene(scene);
        stageFeedback.show();
        return stageFeedback;
    }

    private void abrirModalAlterarSenha(Stage palcoPai, Label statusDashboard) {
        Stage modal = new Stage();
        modal.initModality(Modality.WINDOW_MODAL);
        modal.initOwner(palcoPai);
        modal.setTitle("Alterar Senha Mestra");
        modal.setResizable(false);

        PasswordField txtAtual = new PasswordField();
        txtAtual.setPromptText("Senha Mestra Atual");

        PasswordField txtNova = new PasswordField();
        txtNova.setPromptText("Nova Senha Mestra");

        PasswordField txtConfirma = new PasswordField();
        txtConfirma.setPromptText("Confirme a Nova Senha Mestra");

        Label lblErro = new Label();
        lblErro.getStyleClass().add("status-disconnected");

        Button btnConfirmar = new Button("Re-encriptar Cofre");
        btnConfirmar.getStyleClass().add("btn-danger");
        btnConfirmar.setMaxWidth(Double.MAX_VALUE);

        txtAtual.setOnAction(e -> txtNova.requestFocus());
        txtNova.setOnAction(e -> txtConfirma.requestFocus());
        txtConfirma.setOnAction(e -> btnConfirmar.fire());

        btnConfirmar.setOnAction(e -> {
            String atual = txtAtual.getText();
            String nova = txtNova.getText();
            String confirma = txtConfirma.getText();

            if (atual.isEmpty() || nova.isEmpty() || confirma.isEmpty()) {
                lblErro.setText("Preencha todos os campos.");
                return;
            }

            if (!nova.equals(confirma)) {
                lblErro.setText("A nova senha e a confirmação não coincidem.");
                return;
            }

            if (nova.length() < 8) {
                lblErro.setText("A nova senha deve ter pelo menos 8 caracteres.");
                return;
            }

            SecretBuffer atualBuf = SecretBuffer.fromCharSequence(atual);
            SecretBuffer novaBuf = SecretBuffer.fromCharSequence(nova);
            txtAtual.clear();
            txtNova.clear();
            txtConfirma.clear();

            HardwareMonitor.setPaused(true);
            Stage feedback = exibirFeedbackHardware(modal, "Recalculando chaves no Pico W...");
            btnConfirmar.setDisable(true);

            adapter.changeMasterPassword(atualBuf, novaBuf).whenComplete((sucesso, err) -> Platform.runLater(() -> {
                HardwareMonitor.setPaused(false);
                feedback.close();
                if (err != null) {
                    Throwable cause = err.getCause() != null ? err.getCause() : err;
                    if (cause instanceof VaultV2Exception ve && ve.isOutcomeIndeterminate()) {
                        modal.close();
                        IndeterminateTransactionDialog.show(palcoPai, "CHANGE_MASTER_V2",
                                () -> bloquearCofre(palcoPai, "Verifique suas credenciais após reconciliação."));
                    } else {
                        btnConfirmar.setDisable(false);
                        lblErro.setText(VaultUiErrorMapper.toUserMessage(cause));
                    }
                } else if (Boolean.TRUE.equals(sucesso)) {
                    modal.close();
                    statusDashboard.setText("Senha mestra alterada com sucesso!");
                    statusDashboard.getStyleClass().removeAll("status-connected", "status-disconnected");
                    statusDashboard.getStyleClass().add("status-connected");
                } else {
                    btnConfirmar.setDisable(false);
                    lblErro.setText("Falha: senha atual incorreta ou erro no token.");
                }
            }));
        });

        Label titulo = new Label("🔑 Alteração de Senha Mestra");
        titulo.getStyleClass().add("title-label");

        VBox layout = new VBox(12, titulo, txtAtual, txtNova, txtConfirma, lblErro, btnConfirmar);
        layout.getStyleClass().add("card-pane");
        layout.setPadding(new Insets(20));
        layout.setAlignment(Pos.CENTER);

        Scene cena = new Scene(layout, 400, 300);
        ThemeManager.applyTheme(cena);
        vincularInatividade(cena);
        modal.setScene(cena);
        childModals.add(modal);
        modal.setOnHidden(e -> {
            txtAtual.clear();
            txtNova.clear();
            txtConfirma.clear();
            childModals.remove(modal);
        });
        modal.show();
        Platform.runLater(txtAtual::requestFocus);
    }

    private void copiarComLimpezaAutomatica(String senha, Label labelStatus) {
        ClipboardContent content = new ClipboardContent();
        content.putString(senha);
        Clipboard.getSystemClipboard().setContent(content);
        ultimaSenhaCopiada = senha;

        if (timerClipboard != null) {
            timerClipboard.stop();
        }

        final int[] contagem = {TEMPO_CLIPBOARD_SEG};
        labelStatus.setText(String.format("Senha copiada! Limpando clipboard em %ds...", TEMPO_CLIPBOARD_SEG));
        labelStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
        labelStatus.getStyleClass().add("status-connected");

        timerClipboard = new Timeline(new KeyFrame(Duration.seconds(1), evt -> {
            contagem[0]--;
            if (contagem[0] > 0) {
                labelStatus.setText(String.format("Senha copiada! Limpando clipboard em %ds...", contagem[0]));
            } else {
                Clipboard clip = Clipboard.getSystemClipboard();
                if (clip.hasString() && ultimaSenhaCopiada != null && ultimaSenhaCopiada.equals(clip.getString())) {
                    clip.clear();
                }
                ultimaSenhaCopiada = null;
                labelStatus.setText("Área de transferência limpa por segurança.");
                labelStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                labelStatus.getStyleClass().add("status-pending");
            }
        }));
        timerClipboard.setCycleCount(TEMPO_CLIPBOARD_SEG);
        timerClipboard.play();
    }

    private void iniciarTimerInatividade(Stage palco, Scene cena) {
        timerInatividade = new Timeline(new KeyFrame(Duration.seconds(TEMPO_INATIVIDADE_SEG), evt -> {
            bloquearCofre(palco, "Sessão bloqueada por inatividade.");
        }));
        timerInatividade.setCycleCount(1);
        timerInatividade.play();

        vincularInatividade(cena);
    }

    private void bloquearCofre(Stage palco, String motivo) {
        if (bloqueando) return;
        bloqueando = true;
        if (timerInatividade != null) timerInatividade.stop();
        if (timerClipboard != null) timerClipboard.stop();

        for (Stage m : new ArrayList<>(childModals)) {
            if (m.isShowing()) {
                m.close();
            }
        }
        childModals.clear();

        if (ultimaSenhaCopiada != null) {
            Clipboard clip = Clipboard.getSystemClipboard();
            if (clip.hasString() && ultimaSenhaCopiada.equals(clip.getString())) {
                clip.clear();
            }
            ultimaSenhaCopiada = null;
        }

        if (listenerHardware != null) {
            HardwareMonitor.hardwareStateProperty().removeListener(listenerHardware);
        }

        dados.clear();
        adapter.lockAndClose();
        new MainApp(motivo).start(palco);
    }

    private void recarregarTabela(Label labelStatus) {
        adapter.listRecords().whenComplete((lista, err) -> Platform.runLater(() -> {
            if (err != null) {
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                labelStatus.setText(VaultUiErrorMapper.toUserMessage(cause));
                labelStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
                labelStatus.getStyleClass().add("status-disconnected");
                return;
            }
            dados.setAll(lista);
            labelStatus.setText(lista.size() + " credenciais no cofre");
            labelStatus.getStyleClass().removeAll("status-connected", "status-disconnected", "status-pending");
            labelStatus.getStyleClass().add("status-info");
        }));
    }

    private void tratarConflitoCofre(Stage owner, Label statusDashboard, Stage modalToClose) {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        alert.initOwner(owner);
        alert.setTitle("Conflito de Versão no Cofre (VAULT_CONFLICT)");
        alert.setHeaderText("O cofre foi modificado por outra sessão.");
        alert.setContentText("Suas alterações locais não foram gravadas para evitar sobrescrita.\n"
                + "Deseja descartar a edição atual e recarregar os dados mais recentes do cofre?");
        ButtonType btnRecarregar = new ButtonType("Recarregar do Cofre");
        ButtonType btnCancelar = new ButtonType("Manter Edição", ButtonBar.ButtonData.CANCEL_CLOSE);
        alert.getButtonTypes().setAll(btnRecarregar, btnCancelar);
        ThemeManager.applyTheme(alert.getDialogPane().getScene());
        alert.showAndWait().ifPresent(choice -> {
            if (choice == btnRecarregar) {
                if (modalToClose != null) {
                    modalToClose.close();
                }
                recarregarTabela(statusDashboard);
            }
        });
    }

    private void abrirModalFormulario(Stage palcoPai, Label statusDashboard, Credencial credencialExistente) {
        Stage modal = new Stage();
        modal.initModality(Modality.WINDOW_MODAL);
        modal.initOwner(palcoPai);
        boolean isEdicao = (credencialExistente != null);
        modal.setTitle(isEdicao ? "Editar Credencial" : "Nova Credencial");
        modal.setResizable(false);

        Label lblTituloModal = new Label(isEdicao ? "✏️ Editar Credencial" : "➕ Nova Credencial");
        lblTituloModal.getStyleClass().add("title-label");

        TextField txtServico = new TextField(isEdicao ? credencialExistente.getServico() : "");
        txtServico.setPromptText("Serviço (ex: GitHub, Google)");

        TextField txtUsuario = new TextField(isEdicao ? credencialExistente.getUsuario() : "");
        txtUsuario.setPromptText("Usuário / E-mail");

        PasswordField txtSenhaOculta = new PasswordField();
        txtSenhaOculta.setPromptText("Senha");

        TextField txtSenhaVisivel = new TextField();
        txtSenhaVisivel.setPromptText("Senha");
        txtSenhaVisivel.setManaged(false);
        txtSenhaVisivel.setVisible(false);

        txtSenhaOculta.textProperty().bindBidirectional(txtSenhaVisivel.textProperty());

        if (isEdicao) {
            txtSenhaOculta.setText(credencialExistente.getSenha());
        }

        Button btnToggleOlho = new Button("👁️");
        btnToggleOlho.getStyleClass().add("btn-secondary");
        btnToggleOlho.setStyle("-fx-padding: 7px 10px;");
        btnToggleOlho.setOnAction(e -> {
            boolean visivel = txtSenhaVisivel.isVisible();
            if (visivel) {
                txtSenhaVisivel.setVisible(false);
                txtSenhaVisivel.setManaged(false);
                txtSenhaOculta.setVisible(true);
                txtSenhaOculta.setManaged(true);
                btnToggleOlho.setText("👁️");
                txtSenhaOculta.requestFocus();
                txtSenhaOculta.positionCaret(txtSenhaOculta.getText().length());
            } else {
                txtSenhaOculta.setVisible(false);
                txtSenhaOculta.setManaged(false);
                txtSenhaVisivel.setVisible(true);
                txtSenhaVisivel.setManaged(true);
                btnToggleOlho.setText("🙈");
                txtSenhaVisivel.requestFocus();
                txtSenhaVisivel.positionCaret(txtSenhaVisivel.getText().length());
            }
        });

        StackPane stackSenha = new StackPane(txtSenhaOculta, txtSenhaVisivel);
        HBox.setHgrow(stackSenha, Priority.ALWAYS);
        HBox boxLinhaSenha = new HBox(6, stackSenha, btnToggleOlho);
        boxLinhaSenha.setAlignment(Pos.CENTER);

        Label lblTamanho = new Label("Comprimento: 16");
        lblTamanho.getStyleClass().add("subtitle-label");

        Slider sliderTamanho = new Slider(8, 64, 16);
        sliderTamanho.setBlockIncrement(1);
        sliderTamanho.valueProperty().addListener((obs, antigo, novo) ->
                lblTamanho.setText("Comprimento: " + novo.intValue())
        );

        Button btnGerar = new Button("🎲 Gerar");
        btnGerar.getStyleClass().add("btn-primary");
        btnGerar.setOnAction(e -> {
            String gerada = gerarSenhaAleatoria((int) sliderTamanho.getValue());
            txtSenhaOculta.setText(gerada);
            if (!txtSenhaVisivel.isVisible()) {
                btnToggleOlho.fire();
            }
        });

        HBox boxSliderLinha = new HBox(8, lblTamanho, sliderTamanho, btnGerar);
        boxSliderLinha.setAlignment(Pos.CENTER);

        VBox boxGerador = new VBox(8, boxSliderLinha);
        boxGerador.getStyleClass().add("box-elevated");
        boxGerador.setAlignment(Pos.CENTER);

        Label lblErroValidacao = new Label();
        lblErroValidacao.getStyleClass().add("status-disconnected");
        lblErroValidacao.setVisible(false);

        Button btnSalvar = new Button(isEdicao ? "Atualizar Registro" : "Salvar Registro");
        btnSalvar.getStyleClass().add("btn-success");
        btnSalvar.setMaxWidth(Double.MAX_VALUE);

        txtServico.setOnAction(e -> txtUsuario.requestFocus());
        txtUsuario.setOnAction(e -> {
            if (txtSenhaVisivel.isVisible()) {
                txtSenhaVisivel.requestFocus();
            } else {
                txtSenhaOculta.requestFocus();
            }
        });
        txtSenhaOculta.setOnAction(e -> btnSalvar.fire());
        txtSenhaVisivel.setOnAction(e -> btnSalvar.fire());

        btnSalvar.setOnAction(e -> {
            String s = txtServico.getText().trim();
            String u = txtUsuario.getText().trim();
            String p = txtSenhaOculta.getText();

            if (s.isEmpty() || u.isEmpty() || p.isEmpty()) {
                lblErroValidacao.setText("Todos os campos devem ser preenchidos.");
                lblErroValidacao.setVisible(true);
                return;
            }

            SecretBuffer senhaBuf = SecretBuffer.fromCharSequence(p);
            lblErroValidacao.setVisible(false);
            btnSalvar.setDisable(true);
            HardwareMonitor.setPaused(true);
            Stage feedback = exibirFeedbackHardware(modal, "Gravando no cofre...");

            var op = isEdicao
                    ? adapter.updateRecord(credencialExistente.getId(), s, u, senhaBuf)
                    : adapter.addRecord(s, u, senhaBuf);

            op.whenComplete((ok, err) -> Platform.runLater(() -> {
                HardwareMonitor.setPaused(false);
                feedback.close();
                if (err != null) {
                    btnSalvar.setDisable(false);
                    Throwable cause = err.getCause() != null ? err.getCause() : err;
                    if (cause instanceof VaultV2Exception ve && ve.getErrorCode() == IpcErrorCode.VAULT_CONFLICT) {
                        tratarConflitoCofre(modal, statusDashboard, modal);
                    } else {
                        lblErroValidacao.setText(VaultUiErrorMapper.toUserMessage(cause));
                        lblErroValidacao.setVisible(true);
                    }
                } else if (Boolean.TRUE.equals(ok)) {
                    txtSenhaOculta.clear();
                    txtSenhaVisivel.clear();
                    modal.close();
                    recarregarTabela(statusDashboard);
                } else {
                    btnSalvar.setDisable(false);
                    lblErroValidacao.setText("Erro ao salvar no cofre (verifique o token).");
                    lblErroValidacao.setVisible(true);
                }
            }));
        });

        VBox layoutModal = new VBox(12, lblTituloModal, txtServico, txtUsuario, boxLinhaSenha, boxGerador, lblErroValidacao, btnSalvar);
        layoutModal.getStyleClass().add("card-pane");
        layoutModal.setPadding(new Insets(20));
        layoutModal.setAlignment(Pos.CENTER);

        Scene cenaModal = new Scene(layoutModal, 420, 390);
        ThemeManager.applyTheme(cenaModal);
        vincularInatividade(cenaModal);

        modal.setScene(cenaModal);
        childModals.add(modal);
        modal.setOnHidden(e -> {
            txtSenhaOculta.clear();
            txtSenhaVisivel.clear();
            childModals.remove(modal);
        });
        modal.show();
        Platform.runLater(txtServico::requestFocus);
    }

    private void abrirModalAuditoria(Stage palcoPai) {
        Stage modal = new Stage();
        modal.initModality(Modality.WINDOW_MODAL);
        modal.initOwner(palcoPai);
        modal.setTitle("Auditoria de Segurança do Cofre");
        modal.setResizable(false);

        Label lblTitulo = new Label("🛡️ Auditoria de Segurança");
        lblTitulo.getStyleClass().add("title-label");

        Label lblStatus = new Label("Processando registros...");
        lblStatus.getStyleClass().add("status-info");

        ProgressBar barraScore = new ProgressBar(0);
        barraScore.setMaxWidth(Double.MAX_VALUE);

        VBox relatorio = new VBox(8);
        relatorio.getStyleClass().add("box-elevated");

        Button btnFechar = new Button("Fechar");
        btnFechar.getStyleClass().add("btn-secondary");
        btnFechar.setOnAction(e -> modal.close());

        VBox layout = new VBox(14, lblTitulo, barraScore, lblStatus, relatorio, btnFechar);
        layout.getStyleClass().add("card-pane");
        layout.setPadding(new Insets(22));
        layout.setAlignment(Pos.CENTER);

        HardwareMonitor.setPaused(true);
        Stage feedback = exibirFeedbackHardware(palcoPai, "Auditando credenciais...");
        adapter.audit().whenComplete((res, err) -> Platform.runLater(() -> {
            HardwareMonitor.setPaused(false);
            feedback.close();
            if (err != null) {
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                lblStatus.setText(VaultUiErrorMapper.toUserMessage(cause));
                return;
            }
            if (res == null || res.total == 0) {
                lblStatus.setText("Nenhum registro disponível para auditar.");
                return;
            }

            double score = res.getScoreSeguranca();
            barraScore.setProgress(score);
            lblStatus.setText(String.format("Índice Geral de Segurança: %.0f%%", score * 100));

            Label lblTotal = new Label("• Total de credenciais analisadas: " + res.total);
            Label lblMF = new Label("• Senhas muito fortes: " + res.muitoFortes);
            lblMF.getStyleClass().add("status-connected");
            Label lblF = new Label("• Senhas fortes: " + res.fortes);
            Label lblM = new Label("• Senhas médias: " + res.medias);
            lblM.getStyleClass().add("status-pending");
            Label lblFracas = new Label("• Senhas fracas: " + res.fracas);
            lblFracas.getStyleClass().add("status-disconnected");
            Label lblRepetidas = new Label("• Senhas duplicadas / repetidas: " + res.repetidas);
            lblRepetidas.getStyleClass().add("status-disconnected");

            relatorio.getChildren().addAll(lblTotal, lblMF, lblF, lblM, lblFracas, lblRepetidas);
        }));

        Scene cena = new Scene(layout, 420, 360);
        ThemeManager.applyTheme(cena);
        vincularInatividade(cena);
        modal.setScene(cena);
        modal.show();
    }

    private String gerarSenhaAleatoria(int tamanho) {
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{}";
        StringBuilder sb = new StringBuilder(tamanho);
        for (int i = 0; i < tamanho; i++) {
            sb.append(chars.charAt(random.nextInt(chars.length())));
        }
        return sb.toString();
    }
}
