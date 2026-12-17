package com.cofre.service;

import com.cofre.model.Credencial;
import com.cofre.model.ResultadoAuditoria;
import com.cofre.service.v2.HardwareProbeResult;
import com.cofre.service.v2.VaultStatus;
import com.cofre.service.v2.VaultV2Exception;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;

public class BackendService {

    private static final Object LOCK = new Object();
    private static final int TIMEOUT_PADRAO_SEGUNDOS = 15;
    private static final int TIMEOUT_RAPIDO_SEGUNDOS = 10;
    private static final int TIMEOUT_ROTACAO_SEGUNDOS = 30;

    public static String obterCaminhoBinario() {
        String[] devCaminhos = {
                "core/gerenciador_senhas",
                "../core/gerenciador_senhas"
        };
        for (String c : devCaminhos) {
            File f = new File(c);
            if (f.canExecute()) {
                return f.getAbsolutePath();
            }
        }

        String local = System.getProperty("user.home") + "/.local/bin/gerenciador_senhas";
        if (new File(local).canExecute()) {
            return local;
        }

        String[] caminhos = {
                "/usr/local/bin/gerenciador_senhas",
                "/usr/bin/gerenciador_senhas"
        };
        for (String c : caminhos) {
            File f = new File(c);
            if (f.canExecute()) {
                return f.getAbsolutePath();
            }
        }

        // Caso nenhum caminho seguro explícito exista, lança erro em vez de confiar cegamente em PATH
        throw new IllegalStateException("Executável 'gerenciador_senhas' não encontrado nos caminhos seguros autorizados (~/.local/bin, /usr/local/bin, /usr/bin ou core/).");
    }

    private static boolean verificarPicoConectado() {
        return HardwareMonitor.isConectado();
    }

    private static String b64(String texto) {
        if (texto == null) return "";
        return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodificarB64(String b64) {
        if (b64 == null || b64.isBlank()) return "";
        try {
            return new String(Base64.getDecoder().decode(b64.trim()), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static void enviarLinhasStdin(Process p, String... linhas) throws IOException {
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(p.getOutputStream(), StandardCharsets.UTF_8))) {
            for (String linha : linhas) {
                writer.write(linha);
                writer.newLine();
            }
            writer.flush();
        }
    }

    private static boolean executarComandoIpcSimples(String comando, String... linhasPayload) {
        return executarComandoIpcSimplesComTimeout(comando, TIMEOUT_PADRAO_SEGUNDOS, linhasPayload);
    }

    private static boolean executarComandoIpcSimplesComTimeout(String comando, int timeoutSegundos, String... linhasPayload) {
        synchronized (LOCK) {
            Process p = null;
            try {
                ProcessBuilder pb = new ProcessBuilder(obterCaminhoBinario(), "--ipc-v2");
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                p = pb.start();

                String[] todasLinhas = new String[linhasPayload.length + 1];
                todasLinhas[0] = comando;
                System.arraycopy(linhasPayload, 0, todasLinhas, 1, linhasPayload.length);

                enviarLinhasStdin(p, todasLinhas);

                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String resposta = reader.readLine();
                    boolean terminado = p.waitFor(timeoutSegundos, TimeUnit.SECONDS);
                    if (!terminado) {
                        p.destroyForcibly();
                        return false;
                    }
                    return (resposta != null && resposta.startsWith("OK") && p.exitValue() == 0);
                }
            } catch (Exception e) {
                if (p != null && p.isAlive()) {
                    p.destroyForcibly();
                }
                return false;
            }
        }
    }

    public static boolean autenticar(String senhaMestra) {
        if (!verificarPicoConectado()) return false;
        return executarComandoIpcSimplesComTimeout("AUTH", TIMEOUT_RAPIDO_SEGUNDOS, b64(senhaMestra));
    }

    public static List<Credencial> carregarCredenciais(String senhaMestra) {
        List<Credencial> lista = new ArrayList<>();
        if (!verificarPicoConectado()) return lista;

        synchronized (LOCK) {
            Process p = null;
            try {
                ProcessBuilder pb = new ProcessBuilder(obterCaminhoBinario(), "--ipc-v2");
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                p = pb.start();

                enviarLinhasStdin(p, "LIST", b64(senhaMestra));

                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String header = reader.readLine();
                    if (header == null || !header.startsWith("OK")) {
                        p.waitFor(TIMEOUT_RAPIDO_SEGUNDOS, TimeUnit.SECONDS);
                        return lista;
                    }

                    String linha;
                    while ((linha = reader.readLine()) != null) {
                        if (linha.equals("END")) break;
                        if (linha.startsWith("ITEM|")) {
                            String[] partes = linha.split("\\|", 5);
                            if (partes.length == 5) {
                                try {
                                    int id = Integer.parseInt(partes[1].trim());
                                    String servico = decodificarB64(partes[2]);
                                    String usuario = decodificarB64(partes[3]);
                                    String senha = decodificarB64(partes[4]);
                                    lista.add(new Credencial(id, servico, usuario, senha));
                                } catch (NumberFormatException ignored) {
                                }
                            }
                        }
                    }
                }

                boolean terminado = p.waitFor(TIMEOUT_RAPIDO_SEGUNDOS, TimeUnit.SECONDS);
                if (!terminado) {
                    p.destroyForcibly();
                }
            } catch (Exception e) {
                if (p != null && p.isAlive()) {
                    p.destroyForcibly();
                }
            }
        }
        return lista;
    }

    public static boolean adicionarCredencial(String senhaMestra, String servico, String usuario, String senha) {
        if (!verificarPicoConectado()) return false;
        return executarComandoIpcSimples("ADD", b64(senhaMestra), b64(servico), b64(usuario), b64(senha));
    }

    public static boolean deletarCredencial(String senhaMestra, int id) {
        if (!verificarPicoConectado()) return false;
        return executarComandoIpcSimplesComTimeout("DELETE", TIMEOUT_RAPIDO_SEGUNDOS, b64(senhaMestra), String.valueOf(id));
    }

    public static boolean editarCredencial(String senhaMestra, int id, String servico, String usuario, String senha) {
        if (!verificarPicoConectado()) return false;
        return executarComandoIpcSimples("EDIT", b64(senhaMestra), String.valueOf(id), b64(servico), b64(usuario), b64(senha));
    }

    public static ResultadoAuditoria executarAuditoria(String senhaMestra) {
        if (!verificarPicoConectado()) return null;

        synchronized (LOCK) {
            Process p = null;
            try {
                ProcessBuilder pb = new ProcessBuilder(obterCaminhoBinario(), "--ipc-v2");
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                p = pb.start();

                enviarLinhasStdin(p, "AUDIT", b64(senhaMestra));

                ResultadoAuditoria res = null;
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String header = reader.readLine();
                    if (header != null && header.startsWith("OK")) {
                        String linha;
                        while ((linha = reader.readLine()) != null) {
                            if (linha.startsWith("AUDIT|")) {
                                String[] f = linha.split("\\|");
                                if (f.length >= 7) {
                                    try {
                                        res = new ResultadoAuditoria(
                                                Integer.parseInt(f[1].trim()),
                                                Integer.parseInt(f[2].trim()),
                                                Integer.parseInt(f[3].trim()),
                                                Integer.parseInt(f[4].trim()),
                                                Integer.parseInt(f[5].trim()),
                                                Integer.parseInt(f[6].trim())
                                        );
                                        break;
                                    } catch (NumberFormatException ignored) {
                                    }
                                }
                            }
                        }
                    }
                }

                boolean terminado = p.waitFor(TIMEOUT_PADRAO_SEGUNDOS, TimeUnit.SECONDS);
                if (!terminado) {
                    p.destroyForcibly();
                }
                return res;
            } catch (Exception e) {
                if (p != null && p.isAlive()) {
                    p.destroyForcibly();
                }
                return null;
            }
        }
    }

    public static boolean exportarCsv(String senhaMestra, String caminhoArquivo) {
        if (!verificarPicoConectado()) return false;
        return executarComandoIpcSimples("EXPORT_CSV", b64(senhaMestra), b64(caminhoArquivo));
    }

    public static boolean exportarBackup(String senhaMestra, String pastaDestino) {
        if (!verificarPicoConectado()) return false;
        return executarComandoIpcSimples("BACKUP", b64(senhaMestra), b64(pastaDestino));
    }

    public static boolean alterarSenhaMestra(String senhaAtual, String novaSenha) {
        if (!verificarPicoConectado()) return false;
        return executarComandoIpcSimplesComTimeout("CHANGE_MASTER", TIMEOUT_ROTACAO_SEGUNDOS, b64(senhaAtual), b64(novaSenha));
    }

    /**
     * Sonda o hardware via protocolo {@code --ipc-v2} ({@code PROBE_HW}) sem manter sessão aberta.
     * Retorna {@code null} se o processo falhar ou expirar antes de responder.
     */
    public static HardwareProbeResult sondarHardware(String portaOpcional) {
        String comando = (portaOpcional != null && !portaOpcional.isBlank())
                ? "PROBE_HW|" + b64(portaOpcional.trim())
                : "PROBE_HW";
        String linha = executarComandoUnicoComResposta(comando, 3);
        if (linha == null || !linha.startsWith("OK|")) {
            return null;
        }
        try {
            return HardwareProbeResult.fromToken(linha.substring(3).trim());
        } catch (VaultV2Exception | IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Consulta o formato atual do cofre via protocolo {@code --ipc-v2} ({@code VAULT_STATUS}).
     * Retorna {@code null} se não for possível obter resposta válida.
     */
    public static VaultStatus consultarEstadoCofre() {
        String linha = executarComandoUnicoComResposta("VAULT_STATUS", 5);
        if (linha == null || !linha.startsWith("OK|")) {
            return null;
        }
        try {
            return VaultStatus.fromToken(linha.substring(3).trim());
        } catch (VaultV2Exception | IllegalArgumentException e) {
            return null;
        }
    }

    private static String executarComandoUnicoComResposta(String comandoUnico, int timeoutSegundos) {
        synchronized (LOCK) {
            Process p = null;
            Thread drainStderr = null;
            try {
                ProcessBuilder pb = new ProcessBuilder(obterCaminhoBinario(), "--ipc-v2");
                p = pb.start();

                final InputStream errStream = p.getErrorStream();
                drainStderr = new Thread(() -> {
                    byte[] buf = new byte[512];
                    int total = 0;
                    try {
                        int n;
                        while ((n = errStream.read(buf)) != -1) {
                            total += n;
                            if (total > 4096) {
                                // Continua drenando sem acumular em memória para evitar deadlock de pipe
                                total = 4096;
                            }
                        }
                    } catch (IOException ignored) {
                    }
                }, "ipc-oneshot-stderr-drain");
                drainStderr.setDaemon(true);
                drainStderr.start();

                enviarLinhasStdin(p, comandoUnico);

                String primeiraLinha = null;
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    primeiraLinha = reader.readLine();
                }

                boolean terminado = p.waitFor(timeoutSegundos, TimeUnit.SECONDS);
                if (!terminado) {
                    p.destroyForcibly();
                    return null;
                }
                return primeiraLinha;
            } catch (Exception e) {
                if (p != null && p.isAlive()) {
                    p.destroyForcibly();
                }
                return null;
            } finally {
                if (drainStderr != null) {
                    drainStderr.interrupt();
                }
            }
        }
    }
}
