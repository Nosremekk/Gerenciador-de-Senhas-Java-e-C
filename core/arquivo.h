#ifndef ARQUIVO_H
#define ARQUIVO_H

#include "registro.h"

#define PASTA_CONFIG ".gerenciador_senhas"

int obter_caminho_dados(char *destino, size_t tamanho, const char *nome_arquivo);
int carregar_banco(BancoDeDados *banco);
int salvar_banco(const BancoDeDados *banco);
int carregar_banco_com_chave(BancoDeDados *banco, const char *nome_arquivo, const unsigned char chave[crypto_secretbox_KEYBYTES]);
int salvar_banco_com_chave(const BancoDeDados *banco, const char *nome_arquivo, const unsigned char chave[crypto_secretbox_KEYBYTES]);
int exportar_banco_csv(const BancoDeDados *banco, const char *caminho_saida);
int exportar_backup_criptografado(const char *pasta_destino);
int cofre_adquirir_lock(void);
void cofre_liberar_lock(int lock_fd);

#endif