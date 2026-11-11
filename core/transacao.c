#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/statvfs.h>
#include <sys/file.h>
#include <time.h>
#include <sodium.h>

#include "transacao.h"
#include "arquivo.h"
#include "autenticacao.h"

#define NOME_JOURNAL      "rotation.journal"
#define NOME_JOURNAL_TMP  "rotation.journal.tmp"

#define NOME_SALT         "salt.bin"
#define NOME_SALT_NEW     "salt.bin.new"
#define NOME_SALT_OLD     "salt.bin.old"

#define NOME_HASH         "senha_mestra.txt"
#define NOME_HASH_NEW     "senha_mestra.txt.new"
#define NOME_HASH_OLD     "senha_mestra.txt.old"

#define NOME_BANCO        "senhas.dat"
#define NOME_BANCO_NEW    "senhas.dat.new"
#define NOME_BANCO_OLD    "senhas.dat.old"

/* Gancho de injeção de falhas para testes automatizados */
static void verificar_ponto_falha(int ponto)
{
    const char *env = getenv("VAULT_TEST_FAULT_POINT");
    if (env != NULL && atoi(env) == ponto)
    {
        /* Simula interrupção forçada abrupta (equivalente a SIGKILL / queda total de energia) */
        _exit(137);
    }
}

static uint32_t calcular_crc32(const void *dados, size_t tamanho)
{
    const uint8_t *p = (const uint8_t *)dados;
    uint32_t crc = 0xFFFFFFFF;
    for (size_t i = 0; i < tamanho; i++)
    {
        crc ^= p[i];
        for (int j = 0; j < 8; j++)
        {
            crc = (crc >> 1) ^ (0xEDB88320 & -(crc & 1));
        }
    }
    return ~crc;
}

int transacao_fsync_diretorio_config(void)
{
    const char *home = getenv("HOME");
    if (home == NULL)
    {
        return 0;
    }

    char pasta[1024];
    if (snprintf(pasta, sizeof(pasta), "%s/%s", home, PASTA_CONFIG) >= (int)sizeof(pasta))
    {
        return 0;
    }

    int dir_fd = open(pasta, O_RDONLY | O_DIRECTORY);
    if (dir_fd == -1)
    {
        return 0;
    }

    int res = fsync(dir_fd);
    close(dir_fd);
    return (res == 0) ? 1 : 0;
}

int transacao_calcular_sha256_arquivo(const char *caminho, uint8_t sha256_out[crypto_hash_sha256_BYTES], uint32_t *tamanho_out)
{
    if (caminho == NULL || sha256_out == NULL)
    {
        return 0;
    }

    FILE *f = fopen(caminho, "rb");
    if (f == NULL)
    {
        return 0;
    }

    crypto_hash_sha256_state state;
    crypto_hash_sha256_init(&state);

    unsigned char buffer[4096];
    size_t lidos;
    uint32_t total = 0;

    while ((lidos = fread(buffer, 1, sizeof(buffer), f)) > 0)
    {
        crypto_hash_sha256_update(&state, buffer, lidos);
        total += (uint32_t)lidos;
    }

    if (ferror(f))
    {
        fclose(f);
        return 0;
    }

    fclose(f);
    crypto_hash_sha256_final(&state, sha256_out);

    if (tamanho_out != NULL)
    {
        *tamanho_out = total;
    }
    return 1;
}

static int verificar_espaco_disco(uint32_t tamanho_banco)
{
    const char *home = getenv("HOME");
    if (home == NULL) return 0;

    char pasta[1024];
    if (snprintf(pasta, sizeof(pasta), "%s/%s", home, PASTA_CONFIG) >= (int)sizeof(pasta))
    {
        return 0;
    }

    struct statvfs st;
    if (statvfs(pasta, &st) != 0)
    {
        return 0;
    }

    unsigned long long livre = (unsigned long long)st.f_bavail * st.f_frsize;
    unsigned long long necessario = (3ULL * (unsigned long long)tamanho_banco) + (4ULL * 1024 * 1024);

    if (livre < necessario)
    {
        fprintf(stderr, "ERRO ENOSPC: Espaco em disco insuficiente para rotacao transacional segura.\n");
        return 0;
    }
    return 1;
}

static int escrever_arquivo_seguro(const char *nome_arquivo, const void *dados, size_t tamanho)
{
    char caminho[1024];
    if (!obter_caminho_dados(caminho, sizeof(caminho), nome_arquivo))
    {
        return 0;
    }

    int fd = open(caminho, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd == -1)
    {
        return 0;
    }
    fchmod(fd, 0600);

    const uint8_t *p = (const uint8_t *)dados;
    size_t restante = tamanho;

    while (restante > 0)
    {
        ssize_t esc = write(fd, p, restante);
        if (esc <= 0)
        {
            if (esc < 0 && errno == EINTR) continue;
            close(fd);
            unlink(caminho);
            return 0;
        }
        p += esc;
        restante -= (size_t)esc;
    }

    if (fsync(fd) != 0)
    {
        close(fd);
        unlink(caminho);
        return 0;
    }

    if (close(fd) != 0)
    {
        unlink(caminho);
        return 0;
    }

    return 1;
}

static int gravar_journal(RotationJournal *journal)
{
    journal->crc32 = calcular_crc32(journal, offsetof(RotationJournal, crc32));

    char caminho_tmp[1024];
    char caminho_final[1024];

    if (!obter_caminho_dados(caminho_tmp, sizeof(caminho_tmp), NOME_JOURNAL_TMP) ||
        !obter_caminho_dados(caminho_final, sizeof(caminho_final), NOME_JOURNAL))
    {
        return 0;
    }

    if (!escrever_arquivo_seguro(NOME_JOURNAL_TMP, journal, sizeof(RotationJournal)))
    {
        return 0;
    }

    if (rename(caminho_tmp, caminho_final) != 0)
    {
        unlink(caminho_tmp);
        return 0;
    }

    if (!transacao_fsync_diretorio_config())
    {
        return 0;
    }

    return 1;
}

static int ler_journal(RotationJournal *out_journal)
{
    char caminho[1024];
    if (!obter_caminho_dados(caminho, sizeof(caminho), NOME_JOURNAL))
    {
        return 0;
    }

    int fd = open(caminho, O_RDONLY);
    if (fd == -1)
    {
        return 0;
    }

    RotationJournal j;
    ssize_t n = read(fd, &j, sizeof(j));
    close(fd);

    if (n != (ssize_t)sizeof(j))
    {
        return -1; /* Truncado */
    }

    if (j.magic != ROTATION_JOURNAL_MAGIC || j.version != ROTATION_JOURNAL_VERSION)
    {
        return -2; /* Magic ou versão inválida */
    }

    uint32_t crc_calc = calcular_crc32(&j, offsetof(RotationJournal, crc32));
    if (crc_calc != j.crc32)
    {
        return -3; /* CRC inválido */
    }

    *out_journal = j;
    return 1; /* Válido */
}

static int calcular_manifesto_arquivos(const char *n_salt, const char *n_hash, const char *n_banco, VaultGenerationManifest *manifesto)
{
    char p_salt[1024], p_hash[1024], p_banco[1024];
    if (!obter_caminho_dados(p_salt, sizeof(p_salt), n_salt) ||
        !obter_caminho_dados(p_hash, sizeof(p_hash), n_hash) ||
        !obter_caminho_dados(p_banco, sizeof(p_banco), n_banco))
    {
        return 0;
    }

    if (!transacao_calcular_sha256_arquivo(p_salt, manifesto->salt_sha256, NULL) ||
        !transacao_calcular_sha256_arquivo(p_hash, manifesto->hash_sha256, NULL) ||
        !transacao_calcular_sha256_arquivo(p_banco, manifesto->banco_sha256, &manifesto->tamanho_banco))
    {
        return 0;
    }
    return 1;
}

static int arquivos_conferem_com_manifesto(const char *n_salt, const char *n_hash, const char *n_banco, const VaultGenerationManifest *m)
{
    VaultGenerationManifest disco;
    if (!calcular_manifesto_arquivos(n_salt, n_hash, n_banco, &disco))
    {
        return 0;
    }

    if (memcmp(disco.salt_sha256, m->salt_sha256, sizeof(disco.salt_sha256)) != 0 ||
        memcmp(disco.hash_sha256, m->hash_sha256, sizeof(disco.hash_sha256)) != 0 ||
        memcmp(disco.banco_sha256, m->banco_sha256, sizeof(disco.banco_sha256)) != 0 ||
        disco.tamanho_banco != m->tamanho_banco)
    {
        return 0;
    }
    return 1;
}

static void remover_arquivo_se_existir(const char *nome)
{
    char caminho[1024];
    if (obter_caminho_dados(caminho, sizeof(caminho), nome))
    {
        unlink(caminho);
    }
}

static int renomear_arquivo_se_existir(const char *origem, const char *destino)
{
    char c_origem[1024];
    char c_destino[1024];

    if (!obter_caminho_dados(c_origem, sizeof(c_origem), origem) ||
        !obter_caminho_dados(c_destino, sizeof(c_destino), destino))
    {
        return 0;
    }

    if (access(c_origem, F_OK) == 0)
    {
        if (rename(c_origem, c_destino) != 0)
        {
            return 0;
        }
    }
    return 1;
}

/* -------------------------------------------------------------
 * RECUPERAÇÃO AUTOMÁTICA IDEMPOTENTE
 * ------------------------------------------------------------- */
int transacao_recuperar_se_necessario(void)
{
    char caminho_journal[1024];
    if (!obter_caminho_dados(caminho_journal, sizeof(caminho_journal), NOME_JOURNAL))
    {
        return 0;
    }

    if (access(caminho_journal, F_OK) != 0)
    {
        /* Sem journal ativo. Limpa apenas arquivos parciais .tmp residuais se existirem */
        remover_arquivo_se_existir(NOME_JOURNAL_TMP);
        remover_arquivo_se_existir("senhas.tmp");
        return 1;
    }

    int lock_fd = cofre_adquirir_lock();
    if (lock_fd == -1)
    {
        fprintf(stderr, "ERRO: Nao foi possivel adquirir lock para recuperacao do cofre.\n");
        return 0;
    }

    RotationJournal journal;
    int status_journal = ler_journal(&journal);

    if (status_journal <= 0)
    {
        /* REGRA: NUNCA excluir journal corrompido! Não adivinhar quando houver ambiguidade. */
        fprintf(stderr, "ERRO CRITICO DE RECUPERACAO (VULN-03): O journal 'rotation.journal' esta corrompido ou truncado (codigo: %d).\n"
                        "Nenhum arquivo foi excluido. Operacao abortada para prevencao de perda de dados.\n", status_journal);
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    verificar_ponto_falha(8); /* Ponto de falha durante a rotina de recuperação */

    if (journal.estado == TX_STATE_PREPARING || journal.estado == TX_STATE_STAGED)
    {
        /* Interrupção ANTES do commit. A geração canônica deve ser a anterior (Gen A). */
        if (!arquivos_conferem_com_manifesto(NOME_SALT, NOME_HASH, NOME_BANCO, &journal.gen_antiga))
        {
            /* Ambiguidade grave: Gen A não confere integralmente com os arquivos canônicos */
            fprintf(stderr, "ERRO CRITICO DE RECUPERACAO: O cofre esta em estado ambiguo durante rollback de pre-commit.\n"
                            "Os arquivos canonicos nao correspondem ao manifesto da geracao anterior.\n"
                            "Nenhum dado foi excluido para preservar dados recuperaveis.\n");
            cofre_liberar_lock(lock_fd);
            return 0;
        }

        /* Rollback seguro: descartar .new e journal */
        remover_arquivo_se_existir(NOME_SALT_NEW);
        remover_arquivo_se_existir(NOME_HASH_NEW);
        remover_arquivo_se_existir(NOME_BANCO_NEW);
        transacao_fsync_diretorio_config();

        remover_arquivo_se_existir(NOME_JOURNAL);
        transacao_fsync_diretorio_config();

        fprintf(stderr, "Aviso de Seguranca: Transacao de rotacao incompleta revertida com sucesso (Rollback). Cofre original preservado.\n");
        cofre_liberar_lock(lock_fd);
        return 1;
    }
    else if (journal.estado == TX_STATE_COMMITTED)
    {
        /* Interrupção APÓS o commit (ponto de não-retorno atingido). Gen B deve tornar-se a canônica. */
        
        /* 1. Mover .new para canônicos caso ainda não tenham sido movidos */
        renomear_arquivo_se_existir(NOME_SALT_NEW, NOME_SALT);
        renomear_arquivo_se_existir(NOME_HASH_NEW, NOME_HASH);
        renomear_arquivo_se_existir(NOME_BANCO_NEW, NOME_BANCO);
        transacao_fsync_diretorio_config();

        /* 2. Validar se os arquivos canônicos agora conferem com Gen B */
        if (!arquivos_conferem_com_manifesto(NOME_SALT, NOME_HASH, NOME_BANCO, &journal.gen_nova))
        {
            fprintf(stderr, "ERRO CRITICO DE RECUPERACAO: Falha ao consolidar roll-forward da nova geracao.\n"
                            "Os arquivos nao conferem com o manifesto confirmado de Gen B. Preservando arquivos.\n");
            cofre_liberar_lock(lock_fd);
            return 0;
        }

        /* 3. Limpar resíduos .old e journal */
        remover_arquivo_se_existir(NOME_SALT_OLD);
        remover_arquivo_se_existir(NOME_HASH_OLD);
        remover_arquivo_se_existir(NOME_BANCO_OLD);
        transacao_fsync_diretorio_config();

        remover_arquivo_se_existir(NOME_JOURNAL);
        transacao_fsync_diretorio_config();

        fprintf(stderr, "Aviso de Seguranca: Transacao confirmada consolidada com sucesso (Roll-Forward). Novo cofre ativo.\n");
        cofre_liberar_lock(lock_fd);
        return 1;
    }
    else if (journal.estado == TX_STATE_FINALIZED)
    {
        /* Limpeza final pendente */
        remover_arquivo_se_existir(NOME_SALT_OLD);
        remover_arquivo_se_existir(NOME_HASH_OLD);
        remover_arquivo_se_existir(NOME_BANCO_OLD);
        transacao_fsync_diretorio_config();

        remover_arquivo_se_existir(NOME_JOURNAL);
        transacao_fsync_diretorio_config();

        cofre_liberar_lock(lock_fd);
        return 1;
    }

    fprintf(stderr, "ERRO CRITICO DE RECUPERACAO: Estado de transacao desconhecido (%u).\n", journal.estado);
    cofre_liberar_lock(lock_fd);
    return 0;
}

/* -------------------------------------------------------------
 * ROTAÇÃO TRANSACIONAL COMPLETA
 * ------------------------------------------------------------- */
int transacao_rotacionar_senha_mestra(BancoDeDados *banco, const char *senha_antiga, const char *nova_senha)
{
    if (banco == NULL || senha_antiga == NULL || nova_senha == NULL || strlen(nova_senha) == 0)
    {
        return 0;
    }

    /* 1. Autenticação estrita da senha antiga */
    if (!autenticar_com_senha(senha_antiga))
    {
        return 0;
    }

    /* Se o banco fornecido ainda não tiver dados carregados em memória, carrega agora */
    if (banco->itens == NULL || banco->tamanho == 0)
    {
        carregar_banco(banco);
    }

    /* 2. Aquisição de lock exclusivo */
    int lock_fd = cofre_adquirir_lock();
    if (lock_fd == -1)
    {
        fprintf(stderr, "ERRO: Nao foi possivel obter bloqueio exclusivo do cofre para rotacao.\n");
        return 0;
    }

    /* 3. Recuperação preliminar se houver transações órfãs */
    char caminho_journal[1024];
    if (obter_caminho_dados(caminho_journal, sizeof(caminho_journal), NOME_JOURNAL) && access(caminho_journal, F_OK) == 0)
    {
        cofre_liberar_lock(lock_fd);
        if (!transacao_recuperar_se_necessario())
        {
            return 0;
        }
        lock_fd = cofre_adquirir_lock();
        if (lock_fd == -1) return 0;
    }

    /* 4. Cálculo do manifesto da geração antiga (Gen A) */
    VaultGenerationManifest manifesto_antigo;
    if (!calcular_manifesto_arquivos(NOME_SALT, NOME_HASH, NOME_BANCO, &manifesto_antigo))
    {
        fprintf(stderr, "ERRO: Falha ao auditar manifesto dos arquivos canonicos atuais.\n");
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    /* 5. Verificação de espaço em disco (statvfs) */
    if (!verificar_espaco_disco(manifesto_antigo.tamanho_banco))
    {
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    verificar_ponto_falha(1); /* Ponto 1: Antes de iniciar a preparação do journal */

    /* 6. Geração de novo salt e derivação de nova chave e hash */
    unsigned char novo_salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(novo_salt, sizeof(novo_salt));

    char nova_hash[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(nova_hash, nova_senha, strlen(nova_senha),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
    {
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    unsigned char nova_chave[crypto_secretbox_KEYBYTES];
    if (!autenticacao_derivar_chave(nova_senha, novo_salt, nova_chave))
    {
        sodium_memzero(nova_hash, sizeof(nova_hash));
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    /* 7. Criação do journal em estado PREPARING */
    RotationJournal journal;
    memset(&journal, 0, sizeof(journal));
    journal.magic = ROTATION_JOURNAL_MAGIC;
    journal.version = ROTATION_JOURNAL_VERSION;
    journal.estado = TX_STATE_PREPARING;
    randombytes_buf(&journal.transaction_id, sizeof(journal.transaction_id));
    journal.timestamp_epoch = (uint64_t)time(NULL);
    journal.gen_antiga = manifesto_antigo;

    if (!gravar_journal(&journal))
    {
        sodium_memzero(nova_chave, sizeof(nova_chave));
        sodium_memzero(nova_hash, sizeof(nova_hash));
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    /* 8. Gravação dos arquivos .new da Geração B */
    verificar_ponto_falha(2); /* Ponto 2: Durante a escrita dos arquivos .new */

    if (!escrever_arquivo_seguro(NOME_SALT_NEW, novo_salt, sizeof(novo_salt)))
    {
        remover_arquivo_se_existir(NOME_SALT_NEW);
        remover_arquivo_se_existir(NOME_JOURNAL);
        transacao_fsync_diretorio_config();
        sodium_memzero(nova_chave, sizeof(nova_chave));
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    char nova_hash_linha[crypto_pwhash_STRBYTES + 2];
    snprintf(nova_hash_linha, sizeof(nova_hash_linha), "%s\n", nova_hash);
    sodium_memzero(nova_hash, sizeof(nova_hash));

    if (!escrever_arquivo_seguro(NOME_HASH_NEW, nova_hash_linha, strlen(nova_hash_linha)))
    {
        remover_arquivo_se_existir(NOME_SALT_NEW);
        remover_arquivo_se_existir(NOME_HASH_NEW);
        remover_arquivo_se_existir(NOME_JOURNAL);
        transacao_fsync_diretorio_config();
        sodium_memzero(nova_chave, sizeof(nova_chave));
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    if (!salvar_banco_com_chave(banco, NOME_BANCO_NEW, nova_chave))
    {
        remover_arquivo_se_existir(NOME_SALT_NEW);
        remover_arquivo_se_existir(NOME_HASH_NEW);
        remover_arquivo_se_existir(NOME_BANCO_NEW);
        remover_arquivo_se_existir(NOME_JOURNAL);
        transacao_fsync_diretorio_config();
        sodium_memzero(nova_chave, sizeof(nova_chave));
        cofre_liberar_lock(lock_fd);
        return 0;
    }

    transacao_fsync_diretorio_config();
    verificar_ponto_falha(3); /* Ponto 3: Após .new fsync'ed, antes da validação criptográfica */

    /* 9. Validação Criptográfica Completa Pré-Commit de Gen B */
    char p_hash_new[1024];
    obter_caminho_dados(p_hash_new, sizeof(p_hash_new), NOME_HASH_NEW);
    FILE *fh = fopen(p_hash_new, "r");
    if (fh == NULL)
    {
        goto falha_pre_commit;
    }
    char hash_lida[crypto_pwhash_STRBYTES + 4];
    if (fgets(hash_lida, sizeof(hash_lida), fh) == NULL)
    {
        fclose(fh);
        goto falha_pre_commit;
    }
    fclose(fh);
    hash_lida[strcspn(hash_lida, "\r\n")] = '\0';
    if (crypto_pwhash_str_verify(hash_lida, nova_senha, strlen(nova_senha)) != 0)
    {
        goto falha_pre_commit;
    }

    BancoDeDados banco_valida;
    banco_inicializar(&banco_valida);
    if (!carregar_banco_com_chave(&banco_valida, NOME_BANCO_NEW, nova_chave))
    {
        banco_liberar(&banco_valida);
        goto falha_pre_commit;
    }
    if (banco_valida.tamanho != banco->tamanho)
    {
        banco_liberar(&banco_valida);
        goto falha_pre_commit;
    }
    banco_liberar(&banco_valida);

    /* 10. Atualização do journal para STAGED com manifesto de Gen B */
    VaultGenerationManifest manifesto_novo;
    if (!calcular_manifesto_arquivos(NOME_SALT_NEW, NOME_HASH_NEW, NOME_BANCO_NEW, &manifesto_novo))
    {
        goto falha_pre_commit;
    }
    journal.estado = TX_STATE_STAGED;
    journal.gen_nova = manifesto_novo;

    if (!gravar_journal(&journal))
    {
        goto falha_pre_commit;
    }

    verificar_ponto_falha(4); /* Ponto 4: Estado STAGED, antes de registrar COMMITTED */

    /* 11. PONTO DE NÃO-RETORNO: Gravar COMMITTED no journal */
    journal.estado = TX_STATE_COMMITTED;
    if (!gravar_journal(&journal))
    {
        goto falha_pre_commit;
    }

    verificar_ponto_falha(5); /* Ponto 5: Imediatamente após COMMITTED fsync'ed, antes de alterar canônicos */

    /* 12. Substituição dos arquivos canônicos */
    /* Passo 12.1: Mover canônicos para .old */
    renomear_arquivo_se_existir(NOME_SALT, NOME_SALT_OLD);
    renomear_arquivo_se_existir(NOME_HASH, NOME_HASH_OLD);
    renomear_arquivo_se_existir(NOME_BANCO, NOME_BANCO_OLD);
    transacao_fsync_diretorio_config();

    verificar_ponto_falha(6); /* Ponto 6: Entre renomeações */

    /* Passo 12.2: Mover .new para canônicos */
    renomear_arquivo_se_existir(NOME_SALT_NEW, NOME_SALT);
    renomear_arquivo_se_existir(NOME_HASH_NEW, NOME_HASH);
    renomear_arquivo_se_existir(NOME_BANCO_NEW, NOME_BANCO);
    transacao_fsync_diretorio_config();

    /* Atualiza chave mestra em memória da sessão atual */
    memcpy(chave_mestra, nova_chave, sizeof(chave_mestra));
    sodium_memzero(nova_chave, sizeof(nova_chave));

    verificar_ponto_falha(7); /* Ponto 7: Canônicos ativos, antes de limpar .old */

    /* 13. Limpeza final e conclusão da transação */
    journal.estado = TX_STATE_FINALIZED;
    gravar_journal(&journal);

    remover_arquivo_se_existir(NOME_SALT_OLD);
    remover_arquivo_se_existir(NOME_HASH_OLD);
    remover_arquivo_se_existir(NOME_BANCO_OLD);
    transacao_fsync_diretorio_config();

    remover_arquivo_se_existir(NOME_JOURNAL);
    transacao_fsync_diretorio_config();

    cofre_liberar_lock(lock_fd);
    return 1;

falha_pre_commit:
    remover_arquivo_se_existir(NOME_SALT_NEW);
    remover_arquivo_se_existir(NOME_HASH_NEW);
    remover_arquivo_se_existir(NOME_BANCO_NEW);
    transacao_fsync_diretorio_config();

    remover_arquivo_se_existir(NOME_JOURNAL);
    transacao_fsync_diretorio_config();

    sodium_memzero(nova_chave, sizeof(nova_chave));
    cofre_liberar_lock(lock_fd);
    return 0;
}
