package com.cofre.ui.v2;

import com.cofre.service.v2.IpcErrorCode;
import com.cofre.service.v2.VaultV2Exception;

/**
 * Converte {@link VaultV2Exception} em mensagens compreensíveis para o usuário
 * sem expor segredos, caminhos internos sensíveis ou detalhes criptográficos.
 */
public final class VaultUiErrorMapper {

    private VaultUiErrorMapper() {
    }

    public static String toUserMessage(Throwable t) {
        if (t instanceof VaultV2Exception ve) {
            IpcErrorCode code = ve.getErrorCode();
            if (ve.isOutcomeIndeterminate()) {
                return "A resposta da transação não foi confirmada (" + code.name()
                        + "). Consulte o estado persistido do cofre antes de tentar novamente.";
            }
            return switch (code) {
                case AUTH_FAILED -> "Credenciais inválidas ou autenticação recusada pelo Pico W.";
                case HW_NOT_CONNECTED -> "Pico W V2 indisponível ou não conectado.";
                case HW_VERSION_MISMATCH, DOWNGRADE_REJECTED -> "O hardware conectado é incompatível com esta operação.";
                case HW_FAILED, HW_TIMEOUT -> "Falha ou tempo esgotado na comunicação com o Pico W.";
                case VAULT_NOT_FOUND -> "Nenhum arquivo de cofre encontrado.";
                case VAULT_LOCKED -> "O cofre está bloqueado em uso por outro processo.";
                case VAULT_CONFLICT -> "O cofre foi modificado por outra sessão. Recarregue antes de salvar.";
                case READ_ONLY -> "Sessão em modo somente leitura (recuperação). Edições não são permitidas.";
                case VAULT_CORRUPT -> "O arquivo do cofre está inválido ou corrompido.";
                case INVALID_STATE -> "Operação não permitida no estado atual da sessão.";
                case INVALID_INPUT -> "Os dados informados são inválidos ou excedem o limite permitido.";
                case RECOVERY_CONFIRMATION -> "As palavras de confirmação da Recovery Key não conferem.";
                case ALREADY_MIGRATED -> "Este cofre já foi migrado para o formato V2.";
                case TIMEOUT -> "Tempo limite excedido aguardando resposta do backend ou do Pico W.";
                case UNEXPECTED_EOF, PROCESS_TERMINATED -> "Conexão com o backend nativo foi encerrada inesperadamente.";
                case MALFORMED_RESPONSE -> "Resposta inválida recebida do backend.";
                case TRANSACTIONAL_ERROR -> "Erro transacional ao acessar ou gravar o cofre.";
                case CAPACITY_EXCEEDED -> "Capacidade máxima do cofre atingida.";
                default -> "Falha na operação (" + code.name() + ").";
            };
        }
        return "Erro inesperado durante a operação.";
    }
}
