#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sodium.h>
#include "registro.h"
#include "arquivo.h"
#include "autenticacao.h"
#include "operacoes.h"
#include "auditoria.h"

static void bloquear_sessao(BancoDeDados *banco)
{
    printf("\n\nSessao bloqueada por inatividade. Memoria limpa.\n");

    sodium_memzero(chave_mestra, sizeof(chave_mestra));
    banco_liberar(banco);

    while (!autenticar())
    {
        if (feof(stdin))
        {
            printf("\nFim de entrada detectado. Encerrando aplicacao.\n");
            exit(0);
        }
        printf("Falha na re-autenticacao. Tente novamente.\n");
    }

    banco_inicializar(banco);
    carregar_banco(banco);
    printf("\nSessao restaurada com sucesso!\n");
}

static int ler_senha_stdin(char *destino, size_t tamanho_max)
{
    if (fgets(destino, tamanho_max, stdin) == NULL)
    {
        return 0;
    }
    destino[strcspn(destino, "\r\n")] = '\0';
    return (strlen(destino) > 0);
}

static int ler_campo_base64_stdin(char *destino, size_t max_destino)
{
    char linha_b64[2048];
    if (fgets(linha_b64, sizeof(linha_b64), stdin) == NULL)
    {
        return 0;
    }
    linha_b64[strcspn(linha_b64, "\r\n")] = '\0';
    size_t len_b64 = strlen(linha_b64);
    if (len_b64 == 0)
    {
        destino[0] = '\0';
        return 1;
    }
    size_t bin_len = 0;
    if (sodium_base642bin((unsigned char *)destino, max_destino - 1,
                          linha_b64, len_b64,
                          NULL, &bin_len, NULL,
                          sodium_base64_VARIANT_ORIGINAL) != 0)
    {
        sodium_memzero(linha_b64, sizeof(linha_b64));
        return 0;
    }
    destino[bin_len] = '\0';
    sodium_memzero(linha_b64, sizeof(linha_b64));
    return 1;
}

static void imprimir_campo_base64(const char *campo)
{
    if (campo == NULL || campo[0] == '\0')
    {
        return;
    }
    size_t len = strlen(campo);
    size_t max_b64 = sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_ORIGINAL);
    char *b64 = malloc(max_b64);
    if (b64 != NULL)
    {
        sodium_bin2base64(b64, max_b64, (const unsigned char *)campo, len, sodium_base64_VARIANT_ORIGINAL);
        printf("%s", b64);
        sodium_memzero(b64, max_b64);
        free(b64);
    }
}

static int executar_ipc_v2(void)
{
    char comando[64] = {0};
    if (fgets(comando, sizeof(comando), stdin) == NULL)
    {
        printf("ERR|PROTO_ERROR|Falha ao ler comando IPC\n");
        return 1;
    }
    comando[strcspn(comando, "\r\n")] = '\0';

    if (strcmp(comando, "AUTH") == 0)
    {
        char senha_mestra[128] = {0};
        if (!ler_campo_base64_stdin(senha_mestra, sizeof(senha_mestra)) ||
            !autenticar_com_senha(senha_mestra))
        {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));
        sodium_memzero(chave_mestra, sizeof(chave_mestra));
        printf("OK\n");
        return 0;
    }

    if (strcmp(comando, "LIST") == 0)
    {
        char senha_mestra[128] = {0};
        if (!ler_campo_base64_stdin(senha_mestra, sizeof(senha_mestra)) ||
            !autenticar_com_senha(senha_mestra))
        {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1)
        {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        printf("OK\n");
        for (size_t i = 0; i < banco.tamanho; i++)
        {
            if (banco.itens[i].ativo)
            {
                printf("ITEM|%d|", banco.itens[i].id);
                imprimir_campo_base64(banco.itens[i].servico);
                printf("|");
                imprimir_campo_base64(banco.itens[i].user);
                printf("|");
                imprimir_campo_base64(banco.itens[i].senha);
                printf("\n");
            }
        }
        printf("END\n");

        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));
        return 0;
    }

    if (strcmp(comando, "ADD") == 0)
    {
        char senha_mestra[128] = {0};
        char servico[sizeof(((Registro*)0)->servico)] = {0};
        char user[sizeof(((Registro*)0)->user)] = {0};
        char senha[sizeof(((Registro*)0)->senha)] = {0};

        if (!ler_campo_base64_stdin(senha_mestra, sizeof(senha_mestra)) ||
            !ler_campo_base64_stdin(servico, sizeof(servico)) ||
            !ler_campo_base64_stdin(user, sizeof(user)) ||
            !ler_campo_base64_stdin(senha, sizeof(senha)) ||
            !autenticar_com_senha(senha_mestra))
        {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            sodium_memzero(senha, sizeof(senha));
            printf("ERR|AUTH_FAILED|Falha de autenticacao ou leitura de dados\n");
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1)
        {
            sodium_memzero(senha, sizeof(senha));
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int id_livre = retorna_id(&banco);
        if (!banco_garantir_capacidade(&banco, (size_t)id_livre + 1))
        {
            banco_liberar(&banco);
            cofre_liberar_lock(lock_fd);
            sodium_memzero(senha, sizeof(senha));
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|CAPACITY_EXCEEDED|Limite maximo do cofre atingido\n");
            return 1;
        }

        Registro *novo = &banco.itens[id_livre];
        novo->id = id_livre;
        snprintf(novo->servico, sizeof(novo->servico), "%s", servico);
        snprintf(novo->user, sizeof(novo->user), "%s", user);
        snprintf(novo->senha, sizeof(novo->senha), "%s", senha);
        novo->ativo = 1;

        if ((size_t)id_livre >= banco.tamanho)
        {
            banco.tamanho = (size_t)id_livre + 1;
        }

        int ok = salvar_banco(&banco);

        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(senha, sizeof(senha));
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!ok)
        {
            printf("ERR|SAVE_FAILED|Erro ao salvar cofre em disco\n");
            return 1;
        }
        printf("OK\n");
        return 0;
    }

    if (strcmp(comando, "EDIT") == 0)
    {
        char senha_mestra[128] = {0};
        char id_str[32] = {0};
        char servico[sizeof(((Registro*)0)->servico)] = {0};
        char user[sizeof(((Registro*)0)->user)] = {0};
        char senha[sizeof(((Registro*)0)->senha)] = {0};

        if (!ler_campo_base64_stdin(senha_mestra, sizeof(senha_mestra)) ||
            fgets(id_str, sizeof(id_str), stdin) == NULL ||
            !ler_campo_base64_stdin(servico, sizeof(servico)) ||
            !ler_campo_base64_stdin(user, sizeof(user)) ||
            !ler_campo_base64_stdin(senha, sizeof(senha)) ||
            !autenticar_com_senha(senha_mestra))
        {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            sodium_memzero(senha, sizeof(senha));
            printf("ERR|AUTH_FAILED|Falha de autenticacao ou leitura de dados\n");
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int id_alvo = atoi(id_str);
        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1)
        {
            sodium_memzero(senha, sizeof(senha));
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int encontrado = 0;
        for (size_t i = 0; i < banco.tamanho; i++)
        {
            if (banco.itens[i].id == id_alvo && banco.itens[i].ativo)
            {
                snprintf(banco.itens[i].servico, sizeof(banco.itens[i].servico), "%s", servico);
                snprintf(banco.itens[i].user, sizeof(banco.itens[i].user), "%s", user);
                snprintf(banco.itens[i].senha, sizeof(banco.itens[i].senha), "%s", senha);
                encontrado = 1;
                break;
            }
        }

        int ok = 0;
        if (encontrado)
        {
            ok = salvar_banco(&banco);
        }

        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(senha, sizeof(senha));
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!encontrado)
        {
            printf("ERR|NOT_FOUND|Registro nao encontrado\n");
            return 1;
        }
        if (!ok)
        {
            printf("ERR|SAVE_FAILED|Erro ao atualizar cofre em disco\n");
            return 1;
        }
        printf("OK\n");
        return 0;
    }

    if (strcmp(comando, "DELETE") == 0)
    {
        char senha_mestra[128] = {0};
        char id_str[32] = {0};

        if (!ler_campo_base64_stdin(senha_mestra, sizeof(senha_mestra)) ||
            fgets(id_str, sizeof(id_str), stdin) == NULL ||
            !autenticar_com_senha(senha_mestra))
        {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int id_alvo = atoi(id_str);
        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1)
        {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int encontrado = 0;
        for (size_t i = 0; i < banco.tamanho; i++)
        {
            if (banco.itens[i].id == id_alvo && banco.itens[i].ativo)
            {
                banco.itens[i].ativo = 0;
                sodium_memzero(banco.itens[i].senha, sizeof(banco.itens[i].senha));
                encontrado = 1;
                break;
            }
        }

        int ok = 0;
        if (encontrado)
        {
            ok = salvar_banco(&banco);
        }

        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!encontrado)
        {
            printf("ERR|NOT_FOUND|Registro nao encontrado\n");
            return 1;
        }
        if (!ok)
        {
            printf("ERR|SAVE_FAILED|Erro ao salvar cofre em disco\n");
            return 1;
        }
        printf("OK\n");
        return 0;
    }

    if (strcmp(comando, "AUDIT") == 0)
    {
        char senha_mestra[128] = {0};
        if (!ler_campo_base64_stdin(senha_mestra, sizeof(senha_mestra)) ||
            !autenticar_com_senha(senha_mestra))
        {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1)
        {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int total_ativos = 0;
        int fracas = 0;
        int medias = 0;
        int fortes = 0;
        int muito_fortes = 0;
        int repetidas = 0;

        for (size_t i = 0; i < banco.tamanho; i++)
        {
            if (!banco.itens[i].ativo) continue;
            total_ativos++;

            AnaliseSenha a = auditar_senha_individual(banco.itens[i].senha);
            if (a.pontuacao == 1) fracas++;
            else if (a.pontuacao == 2) medias++;
            else if (a.pontuacao == 3) fortes++;
            else muito_fortes++;

            for (size_t j = i + 1; j < banco.tamanho; j++)
            {
                if (banco.itens[j].ativo && strcmp(banco.itens[i].senha, banco.itens[j].senha) == 0)
                {
                    repetidas++;
                    break;
                }
            }
        }

        printf("OK\n");
        printf("AUDIT|%d|%d|%d|%d|%d|%d\n", total_ativos, fracas, medias, fortes, muito_fortes, repetidas);

        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));
        return 0;
    }

    if (strcmp(comando, "EXPORT_CSV") == 0)
    {
        char senha_mestra[128] = {0};
        char caminho_csv[1024] = {0};
        if (!ler_campo_base64_stdin(senha_mestra, sizeof(senha_mestra)) ||
            !ler_campo_base64_stdin(caminho_csv, sizeof(caminho_csv)) ||
            !autenticar_com_senha(senha_mestra))
        {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1)
        {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int ok = exportar_banco_csv(&banco, caminho_csv);

        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!ok)
        {
            printf("ERR|EXPORT_FAILED|Erro ao gerar CSV\n");
            return 1;
        }
        printf("OK\n");
        return 0;
    }

    if (strcmp(comando, "BACKUP") == 0)
    {
        char senha_mestra[128] = {0};
        char pasta_destino[1024] = {0};
        if (!ler_campo_base64_stdin(senha_mestra, sizeof(senha_mestra)) ||
            !ler_campo_base64_stdin(pasta_destino, sizeof(pasta_destino)) ||
            !autenticar_com_senha(senha_mestra))
        {
            sodium_memzero(senha_mestra, sizeof(senha_mestra));
            printf("ERR|AUTH_FAILED|Autenticacao recusada\n");
            return 1;
        }
        sodium_memzero(senha_mestra, sizeof(senha_mestra));

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1)
        {
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            return 1;
        }

        int ok = exportar_backup_criptografado(pasta_destino);

        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!ok)
        {
            printf("ERR|BACKUP_FAILED|Erro ao criar backup\n");
            return 1;
        }
        printf("OK\n");
        return 0;
    }

    if (strcmp(comando, "CHANGE_MASTER") == 0)
    {
        char senha_antiga[128] = {0};
        char nova_senha[128] = {0};
        if (!ler_campo_base64_stdin(senha_antiga, sizeof(senha_antiga)) ||
            !ler_campo_base64_stdin(nova_senha, sizeof(nova_senha)))
        {
            sodium_memzero(senha_antiga, sizeof(senha_antiga));
            sodium_memzero(nova_senha, sizeof(nova_senha));
            printf("ERR|PROTO_ERROR|Falha ao ler dados de nova senha\n");
            return 1;
        }

        int lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1)
        {
            sodium_memzero(senha_antiga, sizeof(senha_antiga));
            sodium_memzero(nova_senha, sizeof(nova_senha));
            printf("ERR|VAULT_LOCKED|Cofre em uso por outro processo\n");
            return 1;
        }

        BancoDeDados banco;
        banco_inicializar(&banco);
        carregar_banco(&banco);

        int ok = alterar_senha_mestra_direto(&banco, senha_antiga, nova_senha);

        sodium_memzero(senha_antiga, sizeof(senha_antiga));
        sodium_memzero(nova_senha, sizeof(nova_senha));
        banco_liberar(&banco);
        cofre_liberar_lock(lock_fd);
        sodium_memzero(chave_mestra, sizeof(chave_mestra));

        if (!ok)
        {
            printf("ERR|CHANGE_FAILED|Falha ao alterar senha mestra\n");
            return 1;
        }
        printf("OK\n");
        return 0;
    }

    printf("ERR|UNKNOWN_CMD|Comando nao reconhecido\n");
    return 1;
}

int main(int argc, char *argv[])
{
    /* Aplica umask estrito para garantir 0700/0600 em qualquer recurso criado */
    umask(0077);

    if (sodium_init() < 0)
    {
        fprintf(stderr, "Erro ao iniciar a biblioteca de seguranca.\n");
        return 1;
    }

    /* MODO HEADLESS / MÁQUINA */
    if (argc > 1)
    {
        if (strcmp(argv[1], "--ipc-v2") == 0)
        {
            return executar_ipc_v2();
        }

        /* Descontinuação de comandos inseguros via argv */
        if (strcmp(argv[1], "--add") == 0 || strcmp(argv[1], "--edit") == 0)
        {
            fprintf(stderr, "ERRO DE SEGURANCA: O envio de credenciais por argumentos (argv) foi desativado. Utilize o protocolo IPC V2 (--ipc-v2).\n");
            return 1;
        }
        char senha_mestra_in[128] = {0};

        if (strcmp(argv[1], "--auth") == 0)
        {
            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !autenticar_com_senha(senha_mestra_in))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                return 1;
            }
            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return 0;
        }

        if (strcmp(argv[1], "--list") == 0)
        {
            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !autenticar_com_senha(senha_mestra_in))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                return 1;
            }
            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));

            BancoDeDados banco;
            banco_inicializar(&banco);
            carregar_banco(&banco);

            for (size_t i = 0; i < banco.tamanho; i++)
            {
                if (banco.itens[i].ativo)
                {
                    printf("%d|%s|%s|%s\n",
                           banco.itens[i].id,
                           banco.itens[i].servico,
                           banco.itens[i].user,
                           banco.itens[i].senha);
                }
            }

            banco_liberar(&banco);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return 0;
        }

        if (strcmp(argv[1], "--add") == 0 && argc >= 5)
        {
            /* argv[2] = servico, argv[3] = usuario, argv[4] = senha do servico */
            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !autenticar_com_senha(senha_mestra_in))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                return 1;
            }
            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));

            BancoDeDados banco;
            banco_inicializar(&banco);
            carregar_banco(&banco);

            int id_livre = retorna_id(&banco);
            if (!banco_garantir_capacidade(&banco, (size_t)id_livre + 1))
            {
                banco_liberar(&banco);
                sodium_memzero(chave_mestra, sizeof(chave_mestra));
                return 1;
            }

            Registro *novo = &banco.itens[id_livre];
            novo->id = id_livre;
            strncpy(novo->servico, argv[2], sizeof(novo->servico) - 1);
            novo->servico[sizeof(novo->servico) - 1] = '\0';

            strncpy(novo->user, argv[3], sizeof(novo->user) - 1);
            novo->user[sizeof(novo->user) - 1] = '\0';

            strncpy(novo->senha, argv[4], sizeof(novo->senha) - 1);
            novo->senha[sizeof(novo->senha) - 1] = '\0';

            novo->ativo = 1;
            if ((size_t)id_livre >= banco.tamanho)
            {
                banco.tamanho = (size_t)id_livre + 1;
            }

            salvar_banco(&banco);

            banco_liberar(&banco);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return 0;
        }

        if (strcmp(argv[1], "--delete") == 0 && argc >= 3)
        {
            /* argv[2] = id */
            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !autenticar_com_senha(senha_mestra_in))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                return 1;
            }
            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));

            BancoDeDados banco;
            banco_inicializar(&banco);
            carregar_banco(&banco);

            int id_alvo = atoi(argv[2]);
            for (size_t i = 0; i < banco.tamanho; i++)
            {
                if (banco.itens[i].id == id_alvo)
                {
                    banco.itens[i].ativo = 0;
                    break;
                }
            }

            salvar_banco(&banco);
            banco_liberar(&banco);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return 0;
        }

        if (strcmp(argv[1], "--edit") == 0 && argc >= 6)
        {
            /* argv[2] = id, argv[3] = servico, argv[4] = usuario, argv[5] = nova senha */
            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !autenticar_com_senha(senha_mestra_in))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                return 1;
            }
            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));

            BancoDeDados banco;
            banco_inicializar(&banco);
            carregar_banco(&banco);

            int id_alvo = atoi(argv[2]);
            for (size_t i = 0; i < banco.tamanho; i++)
            {
                if (banco.itens[i].id == id_alvo && banco.itens[i].ativo)
                {
                    strncpy(banco.itens[i].servico, argv[3], sizeof(banco.itens[i].servico) - 1);
                    banco.itens[i].servico[sizeof(banco.itens[i].servico) - 1] = '\0';

                    strncpy(banco.itens[i].user, argv[4], sizeof(banco.itens[i].user) - 1);
                    banco.itens[i].user[sizeof(banco.itens[i].user) - 1] = '\0';

                    strncpy(banco.itens[i].senha, argv[5], sizeof(banco.itens[i].senha) - 1);
                    banco.itens[i].senha[sizeof(banco.itens[i].senha) - 1] = '\0';
                    break;
                }
            }

            salvar_banco(&banco);
            banco_liberar(&banco);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return 0;
        }

        if (strcmp(argv[1], "--audit") == 0)
        {
            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !autenticar_com_senha(senha_mestra_in))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                return 1;
            }
            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));

            BancoDeDados banco;
            banco_inicializar(&banco);
            carregar_banco(&banco);

            int total_ativos = 0;
            int fracas = 0;
            int medias = 0;
            int fortes = 0;
            int muito_fortes = 0;
            int repetidas = 0;

            for (size_t i = 0; i < banco.tamanho; i++)
            {
                if (!banco.itens[i].ativo) continue;
                total_ativos++;

                AnaliseSenha a = auditar_senha_individual(banco.itens[i].senha);
                if (a.pontuacao == 1) fracas++;
                else if (a.pontuacao == 2) medias++;
                else if (a.pontuacao == 3) fortes++;
                else muito_fortes++;

                for (size_t j = i + 1; j < banco.tamanho; j++)
                {
                    if (banco.itens[j].ativo && strcmp(banco.itens[i].senha, banco.itens[j].senha) == 0)
                    {
                        repetidas++;
                        break;
                    }
                }
            }

            printf("AUDIT|%d|%d|%d|%d|%d|%d\n", total_ativos, fracas, medias, fortes, muito_fortes, repetidas);

            banco_liberar(&banco);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return 0;
        }

        if (strcmp(argv[1], "--export-csv") == 0 && argc >= 3)
        {
            /* argv[2] = caminho_csv */
            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !autenticar_com_senha(senha_mestra_in))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                return 1;
            }
            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));

            BancoDeDados banco;
            banco_inicializar(&banco);
            carregar_banco(&banco);

            int ok = exportar_banco_csv(&banco, argv[2]);

            banco_liberar(&banco);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return ok ? 0 : 1;
        }

        if (strcmp(argv[1], "--backup") == 0 && argc >= 3)
        {
            /* argv[2] = pasta_destino */
            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !autenticar_com_senha(senha_mestra_in))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                return 1;
            }
            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));

            int ok = exportar_backup_criptografado(argv[2]);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return ok ? 0 : 1;
        }

        if (strcmp(argv[1], "--change-master") == 0)
        {
            /* Lê senha antiga na 1ª linha e nova senha na 2ª linha via stdin */
            char nova_senha_in[128] = {0};

            if (!ler_senha_stdin(senha_mestra_in, sizeof(senha_mestra_in)) ||
                !ler_senha_stdin(nova_senha_in, sizeof(nova_senha_in)))
            {
                sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
                sodium_memzero(nova_senha_in, sizeof(nova_senha_in));
                return 1;
            }

            BancoDeDados banco;
            banco_inicializar(&banco);
            carregar_banco(&banco);

            int ok = alterar_senha_mestra_direto(&banco, senha_mestra_in, nova_senha_in);

            sodium_memzero(senha_mestra_in, sizeof(senha_mestra_in));
            sodium_memzero(nova_senha_in, sizeof(nova_senha_in));

            banco_liberar(&banco);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            return ok ? 0 : 1;
        }

        fprintf(stderr, "Uso headless incorreto.\n");
        return 1;
    }

    /* MODO INTERATIVO (Terminal puro) */
    if (!autenticar())
    {
        return 1;
    }

    printf("Bem vindo ao gerenciador de senhas!\n");

    BancoDeDados banco;
    banco_inicializar(&banco);
    carregar_banco(&banco);

    while (1)
    {
        printf("\n");
        printf("1 - Adicionar senha\n");
        printf("2 - Listar senhas\n");
        printf("3 - Modificar registro\n");
        printf("4 - Deletar registro\n");
        printf("5 - Procurar por senha\n");
        printf("6 - Auditar seguranca do banco\n");
        printf("7 - Alterar senha mestra\n");
        printf("8 - Exportar / Backup do banco\n");
        printf("9 - Sair do servico\n");

        int op = 0;
        int status = ler_opcao_menu(&op);

        if (status == -1)
        {
            bloquear_sessao(&banco);
            continue;
        }

        if (feof(stdin))
        {
            banco_liberar(&banco);
            sodium_memzero(chave_mestra, sizeof(chave_mestra));
            printf("\nFim de entrada. Saindo da aplicacao.\n");
            return 0;
        }

        if (status == 0)
        {
            printf("Opcao invalida. Tente novamente.\n");
            continue;
        }

        switch (op)
        {
            case 1: adicionar_registro(&banco); break;
            case 2: listar_registros(&banco); break;
            case 3: modificar_registro(&banco); break;
            case 4: deletar_registro(&banco); break;
            case 5: pesquisar_registro(&banco); break;
            case 6: executar_auditoria_banco(&banco); break;
            case 7: alterar_senha_mestra(&banco); break;
            case 8: exportar_dados_menu(&banco); break;
            case 9:
                banco_liberar(&banco);
                sodium_memzero(chave_mestra, sizeof(chave_mestra));
                printf("Saindo da aplicacao.\n");
                return 0;
            default:
                printf("Comando invalido. Tente novamente.\n");
                break;
        }
    }
}