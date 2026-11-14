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
#include "transacao.h"
#include "ipc_v2.h"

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


int main(int argc, char *argv[])
{
    /* Aplica umask estrito para garantir 0700/0600 em qualquer recurso criado */
    umask(0077);

    if (sodium_init() < 0)
    {
        fprintf(stderr, "Erro ao iniciar a biblioteca de seguranca.\n");
        return 1;
    }

    /* Recupera transações de rotação anteriores se houver journal pendente */
    if (!transacao_recuperar_se_necessario())
    {
        fprintf(stderr, "ERRO CRITICO (VULN-03): Nao foi possivel restaurar a consistencia do cofre de forma segura. Operacao abortada.\n");
        return 1;
    }

    /* MODO HEADLESS / MÁQUINA */
    if (argc > 1)
    {
        if (strcmp(argv[1], "--ipc-v2") == 0)
        {
            if (argc == 3 && strcmp(argv[2], "--session") == 0)
            {
                return ipc_v2_run_session();
            }
            if (argc > 2)
            {
                printf("ERR|PROTO_ERROR|Argumentos invalidos para --ipc-v2\n");
                return 1;
            }
            return ipc_v2_run_oneshot();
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