package com.cofre.service.v2;

import javafx.application.Platform;

import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Executor assíncrono para operações do {@link VaultV2Client} fora da JavaFX Application Thread.
 *
 * <p>Serializa operações em um único worker daemon para evitar concorrência sobre o canal
 * serial/pipe do subprocesso, suporta cancelamento cooperativo em operações não-transacionais
 * e entrega callbacks opcionalmente via {@code Platform.runLater}.
 */
public final class AsyncVaultService implements AutoCloseable {

    private final VaultV2Client client;
    private final ExecutorService worker;

    public AsyncVaultService(VaultV2Client client) {
        this.client = Objects.requireNonNull(client, "VaultV2Client não pode ser nulo");
        this.worker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "vault-v2-async-worker");
            t.setDaemon(true);
            return t;
        });
    }

    public VaultV2Client getClient() {
        return client;
    }

    public <T> CompletableFuture<T> submit(Callable<T> task) {
        Objects.requireNonNull(task, "Task não pode ser nula");
        CompletableFuture<T> future = new CompletableFuture<>();
        worker.submit(() -> {
            if (future.isCancelled()) {
                return;
            }
            try {
                T result = task.call();
                future.complete(result);
            } catch (Throwable t) {
                future.completeExceptionally(t);
            }
        });
        return future;
    }

    public CompletableFuture<Void> submitVoid(CheckedRunnable task) {
        return submit(() -> {
            task.run();
            return null;
        });
    }

    /**
     * Executa uma tarefa assíncrona e entrega o resultado na JavaFX Application Thread
     * (ou no thread atual caso o toolkit JavaFX não esteja inicializado em testes).
     */
    public <T> CompletableFuture<T> submitFx(Callable<T> task,
                                             Consumer<T> onSuccess,
                                             Consumer<Throwable> onError) {
        CompletableFuture<T> future = submit(task);
        future.whenComplete((res, err) -> {
            Runnable delivery = () -> {
                if (err != null) {
                    if (onError != null) {
                        onError.accept(err);
                    }
                } else if (onSuccess != null) {
                    onSuccess.accept(res);
                }
            };
            deliverOnFxIfAvailable(delivery);
        });
        return future;
    }

    /**
     * Cancelamento cooperativo seguro: só força término do subprocesso se NÃO houver
     * operação transacional em andamento. Caso contrário, aguarda ou consulta {@code VAULT_STATUS}.
     */
    public boolean cancelCooperatively(CompletableFuture<?> future) {
        if (future == null) {
            return false;
        }
        if (client.getState() == VaultSessionState.TRANSACTION_IN_PROGRESS) {
            return false;
        }
        return future.cancel(true);
    }

    private static void deliverOnFxIfAvailable(Runnable action) {
        try {
            if (Platform.isFxApplicationThread()) {
                action.run();
            } else {
                Platform.runLater(action);
            }
        } catch (IllegalStateException toolkitNotInitialized) {
            action.run();
        }
    }

    @Override
    public void close() {
        if (client.getState() == VaultSessionState.TRANSACTION_IN_PROGRESS) {
            worker.shutdown();
            try {
                worker.awaitTermination(VaultV2Client.DEFAULT_TX_TIMEOUT_MS + 2_000L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        worker.shutdownNow();
        client.close();
    }

    @FunctionalInterface
    public interface CheckedRunnable {
        void run() throws Exception;
    }
}
