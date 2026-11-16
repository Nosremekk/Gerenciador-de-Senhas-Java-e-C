package com.cofre.service;

import com.cofre.model.Credencial;
import com.cofre.model.ResultadoAuditoria;
import com.cofre.security.SecretBuffer;
import com.cofre.service.v2.AsyncVaultService;
import com.cofre.service.v2.V2Record;
import com.cofre.service.v2.VaultSessionState;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * Abstração única para o {@code DashboardView}, isolando as operações
 * do cofre V1 legado ({@link BackendService}) e do cofre V2 ({@link AsyncVaultService}).
 */
public final class VaultDashboardAdapter {

    private final boolean v2;
    private String v1MasterPassword;
    private final AsyncVaultService v2Service;

    private VaultDashboardAdapter(boolean v2, String v1MasterPassword, AsyncVaultService v2Service) {
        this.v2 = v2;
        this.v1MasterPassword = v1MasterPassword;
        this.v2Service = v2Service;
    }

    public static VaultDashboardAdapter forV1(String masterPassword) {
        return new VaultDashboardAdapter(false, Objects.requireNonNull(masterPassword), null);
    }

    public static VaultDashboardAdapter forV2(AsyncVaultService v2Service) {
        return new VaultDashboardAdapter(true, null, Objects.requireNonNull(v2Service));
    }

    public boolean isV2() {
        return v2;
    }

    public boolean isReadOnly() {
        return v2 && v2Service.getClient().getState() == VaultSessionState.UNLOCKED_RECOVERY;
    }

    public boolean supportsExportAndBackup() {
        return !v2;
    }

    public AsyncVaultService getV2Service() {
        return v2Service;
    }

    public CompletableFuture<List<Credencial>> listRecords() {
        if (!v2) {
            return CompletableFuture.supplyAsync(() -> BackendService.carregarCredenciais(v1MasterPassword));
        }
        return v2Service.submit(() -> {
            List<V2Record> raw = v2Service.getClient().listRecords();
            List<Credencial> mapped = new ArrayList<>(raw.size());
            for (V2Record rec : raw) {
                try (rec) {
                    char[] chars = rec.getSenha().copyChars();
                    try {
                        mapped.add(new Credencial(rec.getId(), rec.getServico(), rec.getUsuario(), new String(chars)));
                    } finally {
                        Arrays.fill(chars, '\0');
                    }
                }
            }
            return mapped;
        });
    }

    public CompletableFuture<Boolean> addRecord(String servico, String usuario, SecretBuffer senha) {
        if (!v2) {
            char[] chars = senha.copyChars();
            String s = new String(chars);
            Arrays.fill(chars, '\0');
            return CompletableFuture.supplyAsync(() -> {
                try {
                    return BackendService.adicionarCredencial(v1MasterPassword, servico, usuario, s);
                } finally {
                    senha.close();
                }
            });
        }
        return v2Service.submit(() -> {
            try (senha) {
                v2Service.getClient().addRecord(servico, usuario, senha);
                return true;
            }
        });
    }

    public CompletableFuture<Boolean> updateRecord(int id, String servico, String usuario, SecretBuffer senha) {
        if (!v2) {
            char[] chars = senha.copyChars();
            String s = new String(chars);
            Arrays.fill(chars, '\0');
            return CompletableFuture.supplyAsync(() -> {
                try {
                    return BackendService.editarCredencial(v1MasterPassword, id, servico, usuario, s);
                } finally {
                    senha.close();
                }
            });
        }
        return v2Service.submit(() -> {
            try (senha) {
                v2Service.getClient().updateRecord(id, servico, usuario, senha);
                return true;
            }
        });
    }

    public CompletableFuture<Boolean> deleteRecord(int id) {
        if (!v2) {
            return CompletableFuture.supplyAsync(() -> BackendService.deletarCredencial(v1MasterPassword, id));
        }
        return v2Service.submit(() -> {
            v2Service.getClient().deleteRecord(id);
            return true;
        });
    }

    public CompletableFuture<ResultadoAuditoria> audit() {
        if (!v2) {
            return CompletableFuture.supplyAsync(() -> BackendService.executarAuditoria(v1MasterPassword));
        }
        return v2Service.submit(() -> v2Service.getClient().audit());
    }

    public CompletableFuture<Boolean> changeMasterPassword(SecretBuffer currentPw, SecretBuffer newPw) {
        if (!v2) {
            char[] curChars = currentPw.copyChars();
            char[] newChars = newPw.copyChars();
            String cur = new String(curChars);
            String nxt = new String(newChars);
            Arrays.fill(curChars, '\0');
            Arrays.fill(newChars, '\0');
            return CompletableFuture.supplyAsync(() -> {
                try {
                    boolean ok = BackendService.alterarSenhaMestra(cur, nxt);
                    if (ok) {
                        this.v1MasterPassword = nxt;
                    }
                    return ok;
                } finally {
                    currentPw.close();
                    newPw.close();
                }
            });
        }
        return v2Service.submit(() -> {
            try (currentPw; newPw) {
                v2Service.getClient().changeMasterPassword(currentPw, newPw);
                return true;
            }
        });
    }

    public CompletableFuture<Boolean> exportCsvV1(String path) {
        if (v2) {
            return CompletableFuture.completedFuture(false);
        }
        return CompletableFuture.supplyAsync(() -> BackendService.exportarCsv(v1MasterPassword, path));
    }

    public CompletableFuture<Boolean> exportBackupV1(String dirPath) {
        if (v2) {
            return CompletableFuture.completedFuture(false);
        }
        return CompletableFuture.supplyAsync(() -> BackendService.exportarBackup(v1MasterPassword, dirPath));
    }

    public void lockAndClose() {
        v1MasterPassword = null;
        if (v2 && v2Service != null) {
            try {
                VaultSessionState st = v2Service.getClient().getState();
                if (st == VaultSessionState.UNLOCKED_HARDWARE) {
                    v2Service.submitVoid(() -> v2Service.getClient().lock()).get(2, TimeUnit.SECONDS);
                } else if (st == VaultSessionState.UNLOCKED_RECOVERY || st == VaultSessionState.REPROVISION_PENDING) {
                    v2Service.submitVoid(() -> v2Service.getClient().abortRecovery()).get(2, TimeUnit.SECONDS);
                }
            } catch (Exception ignored) {
                // Best-effort lock before closing subprocess
            } finally {
                v2Service.close();
            }
        }
    }
}
