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
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import java.util.List;

/**
 * Diálogo operacional para gerenciar o Raspberry Pi Pico (PICOV02M:01):
 * status, fingerprint P_dev, provisionamento inicial, atualização de cofre legado e allowlist multi-host.
 */
public final class PicoManagerDialog {

    private PicoManagerDialog() {
    }

    public static void show(Stage owner, AsyncVaultService service, Runnable onVaultUpgraded) {
        if (service == null) {
            return;
        }
        Dialog<Void> dialog = new Dialog<>();
        dialog.initOwner(owner);
        dialog.setTitle("Gerenciar Raspberry Pi Pico (Noise IK)");
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        dialog.getDialogPane().setPrefWidth(620);

        Label lblPolicy = new Label("Política do cofre: verificando...");
        Label lblPico = new Label("Dispositivo: verificando...");
        Label lblBootsel = new Label("");
        lblBootsel.setStyle("-fx-font-weight: bold; -fx-text-fill: #c77d00;");

        ListView<String> hostList = new ListView<>();
        hostList.setPrefHeight(160);

        Button btnRefresh = new Button("Atualizar Estado");
        Button btnProvision = new Button("Provisionar Pico");
        Button btnConfirmPop = new Button("Confirmar Posse (POP)");
        Button btnUpgrade = new Button("Migrar Cofre para PICOV02M");

        TextField txtHostPub = new TextField();
        txtHostPub.setPromptText("Chave pública X25519 do novo host (64 hex)");
        ComboBox<String> cmbRole = new ComboBox<>();
        cmbRole.getItems().addAll("USER", "ADMIN");
        cmbRole.setValue("USER");
        Button btnAddHost = new Button("Adicionar Host");
        Button btnRevokeHost = new Button("Revogar Selecionado");

        Runnable setBusy = () -> {
            btnRefresh.setDisable(true);
            btnProvision.setDisable(true);
            btnConfirmPop.setDisable(true);
            btnUpgrade.setDisable(true);
            btnAddHost.setDisable(true);
            btnRevokeHost.setDisable(true);
        };
        Runnable setIdle = () -> {
            btnRefresh.setDisable(false);
            btnProvision.setDisable(false);
            btnConfirmPop.setDisable(false);
            btnAddHost.setDisable(false);
            btnRevokeHost.setDisable(false);
        };

        VaultV2Client client = service.getClient();
        client.setPhysicalPresenceListener(evt -> Platform.runLater(() -> {
            if (evt.kind() == VaultV2Client.PhysEventKind.WAIT_BOOTSEL) {
                lblBootsel.setText("🔘 Pressione e solte BOOTSEL no Pico em até "
                        + Math.max(1L, evt.timeoutMs() / 1000L) + "s (" + evt.operation() + ")...");
            } else if (evt.kind() == VaultV2Client.PhysEventKind.PHYS_DONE) {
                lblBootsel.setText("✔ Confirmação física recebida.");
            } else {
                lblBootsel.setText("⚠ Evento físico: " + evt.kind().name());
            }
        }));

        Runnable refreshAction = () -> {
            setBusy.run();
            lblBootsel.setText("");
            String port = HardwareMonitor.obterDispositivoSerial();
            service.submitFx(() -> {
                VaultV2Client.VaultHwPolicy policy = client.getVaultHwPolicy();
                VaultV2Client.PicoDeviceInfo info = client.picoInfo(port);
                List<VaultV2Client.PicoHostEntry> hosts = "READY".equals(info.fwState())
                        ? client.picoHostList(port)
                        : List.of();
                return new Object[]{policy, info, hosts};
            }, res -> {
                setIdle.run();
                VaultV2Client.VaultHwPolicy policy = (VaultV2Client.VaultHwPolicy) res[0];
                VaultV2Client.PicoDeviceInfo info = (VaultV2Client.PicoDeviceInfo) res[1];
                @SuppressWarnings("unchecked")
                List<VaultV2Client.PicoHostEntry> hosts = (List<VaultV2Client.PicoHostEntry>) res[2];

                if (policy.strict()) {
                    lblPolicy.setText("Política do cofre: PICOV02M Estrito | P_dev=" + policy.expectedDevPubHex());
                    btnUpgrade.setDisable(true);
                } else if (policy.legacyUpgradeRequired()) {
                    lblPolicy.setText("Política do cofre: V2 Legado (atualização para PICOV02M disponível)");
                    btnUpgrade.setDisable(!"READY".equals(info.fwState()));
                } else {
                    lblPolicy.setText("Política do cofre: N/A");
                    btnUpgrade.setDisable(true);
                }

                String pdev = info.devPubHex().isBlank() ? "(não provisionado)" : info.devPubHex();
                lblPico.setText(String.format("Pico: %s | Estado=%s | RNG=%d | Hosts=%d | P_dev=%s",
                        info.profile(), info.fwState(), info.rngGen(), info.hosts(), pdev));
                btnProvision.setDisable(!"UNPROVISIONED".equals(info.fwState()));

                hostList.getItems().clear();
                for (VaultV2Client.PicoHostEntry h : hosts) {
                    hostList.getItems().add(String.format("#%d | %s | %s | pub=%s...",
                            h.hostId(), h.role(), h.status(), h.pubPrefixHex()));
                }
            }, err -> {
                setIdle.run();
                btnUpgrade.setDisable(true);
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                lblPico.setText("Erro: " + VaultUiErrorMapper.toUserMessage(cause));
            });
        };

        btnRefresh.setOnAction(e -> refreshAction.run());

        btnProvision.setOnAction(e -> {
            setBusy.run();
            String port = HardwareMonitor.obterDispositivoSerial();
            service.submitFx(() -> client.picoProvision(port), res -> {
                lblBootsel.setText("✔ Pico provisionado! P_dev=" + res.devPubHex());
                refreshAction.run();
            }, err -> {
                setIdle.run();
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                showAlert(owner, Alert.AlertType.ERROR, VaultUiErrorMapper.toUserMessage(cause));
            });
        });

        btnConfirmPop.setOnAction(e -> {
            setBusy.run();
            String port = HardwareMonitor.obterDispositivoSerial();
            service.submitFx(() -> {
                client.picoConfirmPop(port);
                return null;
            }, ok -> {
                lblBootsel.setText("✔ Prova de posse confirmada.");
                refreshAction.run();
            }, err -> {
                setIdle.run();
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                showAlert(owner, Alert.AlertType.ERROR, VaultUiErrorMapper.toUserMessage(cause));
            });
        });

        btnAddHost.setOnAction(e -> {
            String pubHex = txtHostPub.getText() != null ? txtHostPub.getText().trim() : "";
            String role = cmbRole.getValue();
            setBusy.run();
            String port = HardwareMonitor.obterDispositivoSerial();
            service.submitFx(() -> client.picoHostAdd(pubHex, role, port), newId -> {
                txtHostPub.clear();
                lblBootsel.setText("✔ Host #" + newId + " adicionado como PENDING_POP.");
                refreshAction.run();
            }, err -> {
                setIdle.run();
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                showAlert(owner, Alert.AlertType.ERROR, VaultUiErrorMapper.toUserMessage(cause));
            });
        });

        btnRevokeHost.setOnAction(e -> {
            String sel = hostList.getSelectionModel().getSelectedItem();
            if (sel == null || !sel.startsWith("#")) {
                return;
            }
            long id = Long.parseLong(sel.substring(1, sel.indexOf(' ')));
            setBusy.run();
            String port = HardwareMonitor.obterDispositivoSerial();
            service.submitFx(() -> {
                client.picoHostRevoke(id, port);
                return null;
            }, ok -> {
                lblBootsel.setText("✔ Host #" + id + " revogado.");
                refreshAction.run();
            }, err -> {
                setIdle.run();
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                showAlert(owner, Alert.AlertType.ERROR, VaultUiErrorMapper.toUserMessage(cause));
            });
        });

        btnUpgrade.setOnAction(e -> {
            Dialog<ButtonType> pwDlg = new Dialog<>();
            pwDlg.initOwner(owner);
            pwDlg.setTitle("Migrar Cofre para PICOV02M");
            pwDlg.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
            PasswordField pf1 = new PasswordField();
            pf1.setPromptText("Senha mestra");
            PasswordField pf2 = new PasswordField();
            pf2.setPromptText("Confirmar senha mestra");
            VBox box = new VBox(8, new Label("Confirme a senha mestra para vincular P_dev ao cofre:"), pf1, pf2);
            box.setPadding(new Insets(10));
            pwDlg.getDialogPane().setContent(box);
            if (pwDlg.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
                return;
            }
            setBusy.run();
            String port = HardwareMonitor.obterDispositivoSerial();
            SecretBuffer s1 = SecretBuffer.fromCharSequence(pf1.getText());
            SecretBuffer s2 = SecretBuffer.fromCharSequence(pf2.getText());
            pf1.clear();
            pf2.clear();
            service.submitFx(() -> {
                try (s1; s2) {
                    VaultV2Client.PicoDeviceInfo info = client.picoInfo(port);
                    client.upgradeHwStrict(s1, s2, info.devPubHex(), port);
                    return null;
                }
            }, ok -> {
                dialog.close();
                if (onVaultUpgraded != null) {
                    onVaultUpgraded.run();
                }
            }, err -> {
                setIdle.run();
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                showAlert(owner, Alert.AlertType.ERROR, VaultUiErrorMapper.toUserMessage(cause));
            });
        });

        HBox topBtns = new HBox(8, btnRefresh, btnProvision, btnConfirmPop, btnUpgrade);
        HBox addRow = new HBox(8, txtHostPub, cmbRole, btnAddHost, btnRevokeHost);
        HBox.setHgrow(txtHostPub, Priority.ALWAYS);

        VBox root = new VBox(10,
                lblPolicy,
                lblPico,
                lblBootsel,
                topBtns,
                new Label("Hosts autorizados no Pico:"),
                hostList,
                addRow
        );
        root.setPadding(new Insets(12));
        dialog.getDialogPane().setContent(root);
        dialog.setOnShown(ev -> refreshAction.run());
        dialog.showAndWait();
    }

    private static void showAlert(Stage owner, Alert.AlertType type, String msg) {
        Alert alert = new Alert(type, msg, ButtonType.OK);
        alert.initOwner(owner);
        alert.showAndWait();
    }
}
