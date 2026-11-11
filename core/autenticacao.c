#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sodium.h>
#include "autenticacao.h"
#include "arquivo.h"
#include "util.h"
#include "hardware.h"

#define MAX_TENTATIVAS 3

unsigned char chave_mestra[crypto_secretbox_KEYBYTES];

static int carregar_salt(unsigned char salt[crypto_pwhash_SALTBYTES])
{
    char caminho[1024];
    if (!obter_caminho_dados(caminho, sizeof(caminho), "salt.bin"))
    {
        return 0;
    }

    FILE *f = fopen(caminho, "rb");
    if (f == NULL)
    {
        return 0;
    }

    size_t lidos = fread(salt, 1, crypto_pwhash_SALTBYTES, f);
    fclose(f);

    return (lidos == crypto_pwhash_SALTBYTES);
}

static int salvar_arquivo_atomico(const char *nome_final, const void *dados, size_t tamanho, int binario)
{
    char caminho_final[1024];
    char caminho_tmp[1024];
    char nome_tmp[256];

    snprintf(nome_tmp, sizeof(nome_tmp), "%s.tmp", nome_final);

    if (!obter_caminho_dados(caminho_final, sizeof(caminho_final), nome_final) ||
        !obter_caminho_dados(caminho_tmp, sizeof(caminho_tmp), nome_tmp))
    {
        return 0;
    }

    int fd = open(caminho_tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd == -1)
    {
        return 0;
    }
    fchmod(fd, 0600);

    FILE *f = fdopen(fd, binario ? "wb" : "w");
    if (f == NULL)
    {
        close(fd);
        unlink(caminho_tmp);
        return 0;
    }

    int ok = 1;
    size_t escritos = fwrite(dados, 1, tamanho, f);
    if (escritos != tamanho) ok = 0;
    if (fflush(f) != 0) ok = 0;
    if (fsync(fd) != 0) ok = 0;
    if (fclose(f) != 0) ok = 0;

    if (!ok)
    {
        unlink(caminho_tmp);
        return 0;
    }

    if (rename(caminho_tmp, caminho_final) != 0)
    {
        unlink(caminho_tmp);
        return 0;
    }

    /* Sincronização do diretório pai */
    const char *home = getenv("HOME");
    if (home != NULL)
    {
        char pasta[1024];
        snprintf(pasta, sizeof(pasta), "%s/%s", home, PASTA_CONFIG);
        int dir_fd = open(pasta, O_RDONLY | O_DIRECTORY);
        if (dir_fd != -1)
        {
            fsync(dir_fd);
            close(dir_fd);
        }
    }

    return 1;
}

static int criar_e_salvar_salt(unsigned char salt[crypto_pwhash_SALTBYTES])
{
    randombytes_buf(salt, crypto_pwhash_SALTBYTES);
    return salvar_arquivo_atomico("salt.bin", salt, crypto_pwhash_SALTBYTES, 1);
}

static int derivar_chave(const char *senha, const unsigned char salt[crypto_pwhash_SALTBYTES], unsigned char out_chave[crypto_secretbox_KEYBYTES])
{
    unsigned char chave_software[crypto_secretbox_KEYBYTES];
    unsigned char resposta_hardware[HARDWARE_RESPOSTA_BYTES];

    if (crypto_pwhash(chave_software,
                      crypto_secretbox_KEYBYTES,
                      senha,
                      strlen(senha),
                      salt,
                      crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_DEFAULT) != 0)
    {
        return 0;
    }

    fprintf(stderr, "A comunicar com a chave de hardware (Raspberry Pi Pico W)...\n");
    if (!hardware_obter_chave(salt, crypto_pwhash_SALTBYTES, resposta_hardware))
    {
        sodium_memzero(chave_software, sizeof(chave_software));
        const char *porta = getenv("PICO_SERIAL_PORT");
        fprintf(stderr, "Falha na comunicacao com a chave fisica em %s.\n", porta ? porta : "/dev/ttyACM0");
        return 0;
    }

    for (size_t i = 0; i < crypto_secretbox_KEYBYTES; i++)
    {
        out_chave[i] = chave_software[i] ^ resposta_hardware[i];
    }

    sodium_memzero(chave_software, sizeof(chave_software));
    sodium_memzero(resposta_hardware, sizeof(resposta_hardware));

    return 1;
}

int autenticar_com_senha(const char *senha_digitada)
{
    if (senha_digitada == NULL || strlen(senha_digitada) == 0)
    {
        return 0;
    }

    char caminho_senha[1024];
    if (!obter_caminho_dados(caminho_senha, sizeof(caminho_senha), "senha_mestra.txt"))
    {
        return 0;
    }

    FILE *arquivo = fopen(caminho_senha, "r");
    if (arquivo == NULL)
    {
        return 0;
    }

    char hash_armazenada[crypto_pwhash_STRBYTES];
    if (fgets(hash_armazenada, sizeof(hash_armazenada), arquivo) == NULL)
    {
        fclose(arquivo);
        return 0;
    }
    hash_armazenada[strcspn(hash_armazenada, "\r\n")] = '\0';
    fclose(arquivo);

    unsigned char salt[crypto_pwhash_SALTBYTES];
    if (!carregar_salt(salt))
    {
        return 0;
    }

    if (crypto_pwhash_str_verify(hash_armazenada, senha_digitada, strlen(senha_digitada)) != 0)
    {
        return 0;
    }

    if (!derivar_chave(senha_digitada, salt, chave_mestra))
    {
        return 0;
    }

    return 1;
}

int autenticar(void)
{
    char caminho_senha[1024];
    if (!obter_caminho_dados(caminho_senha, sizeof(caminho_senha), "senha_mestra.txt"))
    {
        return 0;
    }

    FILE *arquivo;
    char hash_armazenada[crypto_pwhash_STRBYTES];
    char temp_senha[128];
    unsigned char salt[crypto_pwhash_SALTBYTES];

    arquivo = fopen(caminho_senha, "r");
    if (arquivo != NULL)
    {
        if (fgets(hash_armazenada, sizeof(hash_armazenada), arquivo) == NULL)
        {
            fclose(arquivo);
            printf("Erro ao ler arquivo de senha mestra.\n");
            return 0;
        }
        hash_armazenada[strcspn(hash_armazenada, "\r\n")] = '\0';
        fclose(arquivo);

        if (!carregar_salt(salt))
        {
            printf("Erro critico: 'senha_mestra.txt' existe, mas 'salt.bin' esta ausente ou corrompido.\n");
            return 0;
        }

        int tentativas = 0;
        unsigned int delay_segundos = 1;

        while (tentativas < MAX_TENTATIVAS)
        {
            ler_senha_oculta("Digite a senha mestra: ", temp_senha, sizeof(temp_senha));

            if (crypto_pwhash_str_verify(hash_armazenada, temp_senha, strlen(temp_senha)) == 0)
            {
                if (!derivar_chave(temp_senha, salt, chave_mestra))
                {
                    sodium_memzero(temp_senha, sizeof(temp_senha));
                    printf("Erro ao derivar chave de criptografia.\n");
                    return 0;
                }
                sodium_memzero(temp_senha, sizeof(temp_senha));
                printf("Senha mestra correta e token de hardware validado! Acesso liberado.\n");
                return 1;
            }

            sodium_memzero(temp_senha, sizeof(temp_senha));
            tentativas++;

            if (tentativas < MAX_TENTATIVAS)
            {
                printf("Senha incorreta. Tentativas restantes: %d\n", MAX_TENTATIVAS - tentativas);
                printf("Aguarde %u segundo(s)...\n", delay_segundos);
                sleep(delay_segundos);
                delay_segundos *= 2;
            }
        }

        printf("\nLimite de %d tentativas excedido. Acesso bloqueado por seguranca.\n", MAX_TENTATIVAS);
        return 0;
    }

    printf("Nenhuma configuracao existente encontrada. Iniciando primeiro acesso.\n");
    ler_senha_oculta("Crie uma senha mestra: ", temp_senha, sizeof(temp_senha));

    if (!criar_e_salvar_salt(salt))
    {
        sodium_memzero(temp_senha, sizeof(temp_senha));
        printf("Erro ao criar arquivo 'salt.bin'.\n");
        return 0;
    }

    if (crypto_pwhash_str(
            hash_armazenada,
            temp_senha,
            strlen(temp_senha),
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
    {
        sodium_memzero(temp_senha, sizeof(temp_senha));
        printf("Erro ao gerar hash de seguranca da senha.\n");
        return 0;
    }

    if (!derivar_chave(temp_senha, salt, chave_mestra))
    {
        sodium_memzero(temp_senha, sizeof(temp_senha));
        printf("Erro ao derivar chave de criptografia.\n");
        return 0;
    }

    sodium_memzero(temp_senha, sizeof(temp_senha));

    char hash_linha[crypto_pwhash_STRBYTES + 2];
    snprintf(hash_linha, sizeof(hash_linha), "%s\n", hash_armazenada);

    if (!salvar_arquivo_atomico("senha_mestra.txt", hash_linha, strlen(hash_linha), 0))
    {
        printf("Erro ao salvar 'senha_mestra.txt'.\n");
        return 0;
    }

    printf("Senha mestra e token de hardware configurados com sucesso! Acesso liberado.\n");
    return 1;
}

int alterar_senha_mestra(BancoDeDados *banco)
{
    char caminho_senha[1024];
    char caminho_salt[1024];
    if (!obter_caminho_dados(caminho_senha, sizeof(caminho_senha), "senha_mestra.txt") ||
        !obter_caminho_dados(caminho_salt, sizeof(caminho_salt), "salt.bin"))
    {
        return 0;
    }

    char senha_atual[128];
    char nova_senha[128];
    char confirma_senha[128];
    char hash_atual[crypto_pwhash_STRBYTES];
    char nova_hash[crypto_pwhash_STRBYTES];
    unsigned char novo_salt[crypto_pwhash_SALTBYTES];
    unsigned char nova_chave[crypto_secretbox_KEYBYTES];

    FILE *arquivo = fopen(caminho_senha, "r");
    if (arquivo == NULL)
    {
        printf("Erro ao abrir 'senha_mestra.txt'.\n");
        return 0;
    }

    if (fgets(hash_atual, sizeof(hash_atual), arquivo) == NULL)
    {
        fclose(arquivo);
        printf("Erro ao ler hash atual.\n");
        return 0;
    }
    hash_atual[strcspn(hash_atual, "\r\n")] = '\0';
    fclose(arquivo);

    ler_senha_oculta("Digite a senha mestra atual: ", senha_atual, sizeof(senha_atual));

    if (crypto_pwhash_str_verify(hash_atual, senha_atual, strlen(senha_atual)) != 0)
    {
        sodium_memzero(senha_atual, sizeof(senha_atual));
        printf("Senha mestra atual incorreta.\n");
        return 0;
    }
    sodium_memzero(senha_atual, sizeof(senha_atual));

    ler_senha_oculta("Digite a nova senha mestra: ", nova_senha, sizeof(nova_senha));
    ler_senha_oculta("Confirme a nova senha mestra: ", confirma_senha, sizeof(confirma_senha));

    if (strcmp(nova_senha, confirma_senha) != 0)
    {
        sodium_memzero(nova_senha, sizeof(nova_senha));
        sodium_memzero(confirma_senha, sizeof(confirma_senha));
        printf("As senhas digitadas nao coincidem.\n");
        return 0;
    }
    sodium_memzero(confirma_senha, sizeof(confirma_senha));

    randombytes_buf(novo_salt, sizeof(novo_salt));

    if (crypto_pwhash_str(
            nova_hash,
            nova_senha,
            strlen(nova_senha),
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
    {
        sodium_memzero(nova_senha, sizeof(nova_senha));
        printf("Erro ao gerar novo hash de seguranca.\n");
        return 0;
    }

    if (!derivar_chave(nova_senha, novo_salt, nova_chave))
    {
        sodium_memzero(nova_senha, sizeof(nova_senha));
        printf("Erro ao derivar nova chave criptografica.\n");
        return 0;
    }
    sodium_memzero(nova_senha, sizeof(nova_senha));

    unsigned char chave_antiga[crypto_secretbox_KEYBYTES];
    memcpy(chave_antiga, chave_mestra, sizeof(chave_antiga));

    memcpy(chave_mestra, nova_chave, sizeof(chave_mestra));
    sodium_memzero(nova_chave, sizeof(nova_chave));

    if (!salvar_banco(banco))
    {
        memcpy(chave_mestra, chave_antiga, sizeof(chave_mestra));
        sodium_memzero(chave_antiga, sizeof(chave_antiga));
        printf("Erro ao regravar o banco com a nova chave. Operacao cancelada.\n");
        return 0;
    }
    sodium_memzero(chave_antiga, sizeof(chave_antiga));

    char nova_hash_linha[crypto_pwhash_STRBYTES + 2];
    snprintf(nova_hash_linha, sizeof(nova_hash_linha), "%s\n", nova_hash);

    salvar_arquivo_atomico("salt.bin", novo_salt, sizeof(novo_salt), 1);
    salvar_arquivo_atomico("senha_mestra.txt", nova_hash_linha, strlen(nova_hash_linha), 0);

    printf("Senha mestra alterada e banco re-encriptado com sucesso!\n");
    return 1;
}

int alterar_senha_mestra_direto(BancoDeDados *banco, const char *senha_antiga, const char *nova_senha)
{
    if (senha_antiga == NULL || nova_senha == NULL || strlen(nova_senha) == 0)
    {
        return 0;
    }

    if (!autenticar_com_senha(senha_antiga))
    {
        return 0;
    }

    char nova_hash[crypto_pwhash_STRBYTES];
    unsigned char novo_salt[crypto_pwhash_SALTBYTES];
    unsigned char nova_chave[crypto_secretbox_KEYBYTES];

    randombytes_buf(novo_salt, sizeof(novo_salt));

    if (crypto_pwhash_str(
            nova_hash,
            nova_senha,
            strlen(nova_senha),
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
    {
        return 0;
    }

    if (!derivar_chave(nova_senha, novo_salt, nova_chave))
    {
        return 0;
    }

    unsigned char chave_antiga[crypto_secretbox_KEYBYTES];
    memcpy(chave_antiga, chave_mestra, sizeof(chave_antiga));

    memcpy(chave_mestra, nova_chave, sizeof(chave_mestra));
    sodium_memzero(nova_chave, sizeof(nova_chave));

    if (!salvar_banco(banco))
    {
        memcpy(chave_mestra, chave_antiga, sizeof(chave_mestra));
        sodium_memzero(chave_antiga, sizeof(chave_antiga));
        return 0;
    }
    sodium_memzero(chave_antiga, sizeof(chave_antiga));

    char nova_hash_linha[crypto_pwhash_STRBYTES + 2];
    snprintf(nova_hash_linha, sizeof(nova_hash_linha), "%s\n", nova_hash);

    salvar_arquivo_atomico("salt.bin", novo_salt, sizeof(novo_salt), 1);
    salvar_arquivo_atomico("senha_mestra.txt", nova_hash_linha, strlen(nova_hash_linha), 0);

    return 1;
}