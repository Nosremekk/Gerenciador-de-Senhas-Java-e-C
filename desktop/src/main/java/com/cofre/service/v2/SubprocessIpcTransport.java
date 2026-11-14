package com.cofre.service.v2;

import com.cofre.service.BackendService;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Transporte real via subprocesso {@code gerenciador_senhas --ipc-v2 --session}.
 *
 * <p>Garante:
 * <ul>
 *   <li>Drenagem assíncrona e limitada de {@code stderr} (evita deadlock por buffer cheio e não mistura com {@code stdout}).</li>
 *   <li>Leitura limitada de {@code stdout} com timeout cooperativo e detecção de EOF inesperado.</li>
 *   <li>Nenhum segredo passado em argumentos de processo ({@code argv}).</li>
 *   <li>Encerramento determinístico sem processos órfãos.</li>
 * </ul>
 */
public final class SubprocessIpcTransport implements IpcTransport {

    public static final int MAX_RESPONSE_LINE_BYTES = 16384;
    private static final int MAX_STDERR_BYTES = 4096;

    private final String binaryPath;
    private final Map<String, String> envOverrides;

    private Process process;
    private BufferedOutputStream stdinStream;
    private BufferedInputStream stdoutStream;
    private ExecutorService readerExecutor;
    private Thread stderrDrainer;
    private volatile boolean started;

    public SubprocessIpcTransport() {
        this(BackendService.obterCaminhoBinario(), Collections.emptyMap());
    }

    public SubprocessIpcTransport(String binaryPath, Map<String, String> envOverrides) {
        if (binaryPath == null || binaryPath.isBlank()) {
            throw new IllegalArgumentException("Caminho do binário não pode ser vazio");
        }
        this.binaryPath = binaryPath;
        this.envOverrides = envOverrides != null ? Map.copyOf(envOverrides) : Collections.emptyMap();
    }

    @Override
    public synchronized void start() throws VaultV2Exception {
        if (started && isAlive()) {
            return;
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(binaryPath, "--ipc-v2", "--session");
            pb.redirectErrorStream(false);
            if (!envOverrides.isEmpty()) {
                pb.environment().putAll(envOverrides);
            }

            this.process = pb.start();
            this.stdinStream = new BufferedOutputStream(process.getOutputStream());
            this.stdoutStream = new BufferedInputStream(process.getInputStream());
            this.readerExecutor = Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "ipc-v2-stdout-reader");
                t.setDaemon(true);
                return t;
            });

            startStderrDrainer(process.getErrorStream());
            this.started = true;
        } catch (IOException e) {
            closeResources();
            throw new VaultV2Exception(IpcErrorCode.PROCESS_TERMINATED,
                    "Não foi possível iniciar o processo backend nativo", e);
        }
    }

    private void startStderrDrainer(InputStream errStream) {
        this.stderrDrainer = new Thread(() -> {
            byte[] buf = new byte[256];
            int total = 0;
            try {
                while (true) {
                    int n = errStream.read(buf);
                    if (n < 0) {
                        break;
                    }
                    total += n;
                    if (total > MAX_STDERR_BYTES) {
                        // Continua drenando sem acumular em memória para não bloquear o subprocesso
                        total = MAX_STDERR_BYTES;
                    }
                }
            } catch (IOException ignored) {
                // Stream fechado no encerramento do subprocesso
            }
        }, "ipc-v2-stderr-drainer");
        this.stderrDrainer.setDaemon(true);
        this.stderrDrainer.start();
    }

    @Override
    public synchronized void writeLine(byte[] lineBytes) throws VaultV2Exception {
        if (!started || process == null || !process.isAlive()) {
            throw new VaultV2Exception(IpcErrorCode.PROCESS_TERMINATED, "Sessão IPC não está ativa");
        }
        if (lineBytes == null) {
            throw new VaultV2Exception(IpcErrorCode.INVALID_INPUT, "Linha de comando nula");
        }
        try {
            stdinStream.write(lineBytes);
            stdinStream.write('\n');
            stdinStream.flush();
        } catch (IOException e) {
            throw new VaultV2Exception(IpcErrorCode.PROCESS_TERMINATED,
                    "Falha ao enviar comando para o backend nativo", e);
        }
    }

    @Override
    public String readLine(long timeoutMs) throws VaultV2Exception {
        ExecutorService exec;
        BufferedInputStream in;
        synchronized (this) {
            if (!started || process == null || readerExecutor == null || stdoutStream == null) {
                throw new VaultV2Exception(IpcErrorCode.PROCESS_TERMINATED, "Sessão IPC encerrada");
            }
            exec = this.readerExecutor;
            in = this.stdoutStream;
        }

        Future<String> future = exec.submit(() -> readBoundedLine(in));
        try {
            return future.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new VaultV2Exception(IpcErrorCode.TIMEOUT,
                    "Tempo limite excedido aguardando resposta do backend");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            future.cancel(true);
            throw new VaultV2Exception(IpcErrorCode.TIMEOUT, "Leitura IPC interrompida");
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof VaultV2Exception ve) {
                throw ve;
            }
            throw new VaultV2Exception(IpcErrorCode.PROCESS_TERMINATED,
                    "Erro de comunicação ao ler resposta do backend", cause);
        }
    }

    private static final class WipeableByteArrayOutputStream extends ByteArrayOutputStream {
        WipeableByteArrayOutputStream(int size) {
            super(size);
        }

        void wipe() {
            if (buf != null) {
                Arrays.fill(buf, (byte) 0);
            }
        }
    }

    private String readBoundedLine(BufferedInputStream in) throws VaultV2Exception {
        byte[] raw = null;
        WipeableByteArrayOutputStream baos = new WipeableByteArrayOutputStream(256);
        try {
            while (true) {
                int b = in.read();
                if (b < 0) {
                    if (baos.size() == 0) {
                        throw new VaultV2Exception(IpcErrorCode.UNEXPECTED_EOF,
                                "Backend encerrou a conexão inesperadamente (EOF)");
                    }
                    throw new VaultV2Exception(IpcErrorCode.UNEXPECTED_EOF,
                            "Resposta truncada por EOF inesperado do backend");
                }
                if (b == '\n') {
                    break;
                }
                if (b == '\0') {
                    throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE,
                            "Resposta do backend contém byte nulo proibido");
                }
                if (baos.size() >= MAX_RESPONSE_LINE_BYTES) {
                    throw new VaultV2Exception(IpcErrorCode.MALFORMED_RESPONSE,
                            "Resposta do backend excedeu o limite máximo permitido");
                }
                baos.write(b);
            }
            raw = baos.toByteArray();
            int len = raw.length;
            if (len > 0 && raw[len - 1] == '\r') {
                len--;
            }
            return new String(raw, 0, len, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new VaultV2Exception(IpcErrorCode.PROCESS_TERMINATED,
                    "Falha de leitura na fronteira IPC", e);
        } finally {
            if (raw != null) {
                Arrays.fill(raw, (byte) 0);
            }
            baos.wipe();
        }
    }

    @Override
    public synchronized boolean isAlive() {
        return started && process != null && process.isAlive();
    }

    @Override
    public synchronized void forceTerminate() {
        if (process != null && process.isAlive()) {
            process.destroyForcibly();
            try {
                process.waitFor(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        closeResources();
    }

    @Override
    public synchronized void close() {
        if (process != null && process.isAlive()) {
            try {
                if (stdinStream != null) {
                    stdinStream.close();
                }
            } catch (IOException ignored) {
            }
            try {
                if (!process.waitFor(2, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                    process.waitFor(2, TimeUnit.SECONDS);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
        }
        closeResources();
    }

    private void closeResources() {
        started = false;
        if (stdinStream != null) {
            try {
                stdinStream.close();
            } catch (IOException ignored) {
            }
            stdinStream = null;
        }
        if (stdoutStream != null) {
            try {
                stdoutStream.close();
            } catch (IOException ignored) {
            }
            stdoutStream = null;
        }
        if (readerExecutor != null) {
            readerExecutor.shutdownNow();
            readerExecutor = null;
        }
        if (stderrDrainer != null) {
            stderrDrainer.interrupt();
            stderrDrainer = null;
        }
        process = null;
    }
}
