package com.cofre.service.v2;

/**
 * Abstração de transporte linha-a-linha para o protocolo {@code --ipc-v2 --session}.
 * Permite alternar entre o subprocesso nativo real e dublês em testes unitários.
 */
public interface IpcTransport extends AutoCloseable {

    void start() throws VaultV2Exception;

    /**
     * Escreve uma linha completa (sem incluir '\n' final; o transporte acrescenta '\n' e faz flush).
     * O array fornecido contém apenas bytes ASCII/UTF-8 da linha de protocolo e pode ser zerado pelo chamador após o retorno.
     */
    void writeLine(byte[] lineBytes) throws VaultV2Exception;

    /**
     * Lê a próxima linha de resposta dentro do timeout especificado.
     * Lança {@link VaultV2Exception} em caso de timeout, EOF inesperado, resposta malformada ou término do processo.
     */
    String readLine(long timeoutMs) throws VaultV2Exception;

    boolean isAlive();

    void forceTerminate();

    @Override
    void close();
}
