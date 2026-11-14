#ifndef IPC_V2_H
#define IPC_V2_H

/**
 * @brief Executa o modo IPC V2 one-shot (compatibilidade V1 + consultas VAULT_STATUS / PROBE_HW).
 * @return 0 em sucesso, 1 em erro.
 */
int ipc_v2_run_oneshot(void);

/**
 * @brief Executa o modo IPC V2 persistente (--ipc-v2 --session) com máquina de estados em RAM.
 * @return 0 em encerramento limpo/EOF, 1 em erro fatal de inicialização.
 */
int ipc_v2_run_session(void);

#endif /* IPC_V2_H */
