#!/usr/bin/env python3
"""
Suíte de Testes de Injeção de Falhas Reais (SIGKILL) e Concorrência na Recuperação V2
===================================================================================
Testa interrupções forçadas do processo em nível de sistema operacional (kill -9)
em cada um dos 8 pontos transacionais de reprovisionamento.
"""

import os
import sys
import glob
import signal
import tempfile
import subprocess

HELPER_BIN = os.path.abspath(os.path.join(os.path.dirname(__file__), "helper_crash_reprovision"))
OLD_PWD = "SenhaOriginal123!"
NEW_PWD = "NovaSenhaForte2026!"

def run_cmd(args, env=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run(args, capture_output=True, text=True, env=e)

def test_real_crash_points():
    print("=" * 70)
    print(" [1/3] TESTE DE QUEDA REAL DO PROCESSO (SIGKILL) NOS 8 PONTOS")
    print("=" * 70)

    point_descriptions = {
        1: "Ponto 1: Antes da criacao do arquivo temporario",
        2: "Ponto 2: Apos a criacao do arquivo temporario",
        3: "Ponto 3: Durante a escrita de dados no temporario",
        4: "Ponto 4: Apos a escrita completa de dados",
        5: "Ponto 5: Apos fsync() dos blocos",
        6: "Ponto 6: Antes da substituicao atomica via rename()",
        7: "Ponto 7: Apos a substituicao atomica via rename()",
        8: "Ponto 8: Durante a verificacao final pos-rename"
    }

    for pt in range(1, 9):
        with tempfile.TemporaryDirectory() as tmpdir:
            vault_path = os.path.join(tmpdir, "vault.dat")
            mnem_path = os.path.join(tmpdir, "mnemonic.txt")

            # 1. Cria cofre inicial
            res_init = run_cmd([HELPER_BIN, "create_vault", vault_path, OLD_PWD, mnem_path])
            assert res_init.returncode == 0, f"Falha ao criar cofre para ponto {pt}: {res_init.stderr}"

            with open(mnem_path, "r") as mf:
                mnemonic = mf.read().strip()

            # 2. Executa reprovisionamento com SIGKILL forçado no ponto pt
            proc = subprocess.Popen(
                [HELPER_BIN, "reprovision", vault_path, mnemonic, NEW_PWD, str(pt)],
                env=dict(os.environ, REPROVISION_CRASH_MODE="SIGKILL"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            stdout, stderr = proc.communicate()

            # Processo DEVE ter morrido por SIGKILL (-9)
            assert proc.returncode == -signal.SIGKILL or proc.returncode == 137, (
                f"Ponto {pt}: Processo deveria ter morrido por SIGKILL, mas retornou {proc.returncode}"
            )

            # 3. Verificações de Integridade e Durabilidade Pós-Queda
            if pt <= 6:
                # Pontos 1 a 6: rename NÃO ocorreu. O cofre canônico DEVE ser o original.
                res_ver = run_cmd([HELPER_BIN, "verify_vault", vault_path, mnemonic, "old", OLD_PWD])
                assert res_ver.returncode == 0, (
                    f"Ponto {pt} ({point_descriptions[pt]}): Cofre original foi corrompido pós-queda!"
                )
                print(f"  ✔ Ponto {pt} ({point_descriptions[pt]}): Queda abrupta (SIGKILL) tratada com sucesso; cofre original 100% íntegro.")
            else:
                # Pontos 7 a 8: rename JÁ ocorreu. O cofre canônico DEVE ser a nova geração.
                res_ver = run_cmd([HELPER_BIN, "verify_vault", vault_path, mnemonic, "new", NEW_PWD])
                assert res_ver.returncode == 0, (
                    f"Ponto {pt} ({point_descriptions[pt]}): Nova geração do cofre corrompida pós-queda!"
                )
                old_backup = vault_path + ".old"
                assert os.path.exists(old_backup), f"Ponto {pt}: Backup .old deveria ter sido preservado"
                print(f"  ✔ Ponto {pt} ({point_descriptions[pt]}): Queda pós-rename consolidou a nova geração de forma durável e preservou .old.")

def test_concurrency_protection():
    print("\n" + "=" * 70)
    print(" [2/3] TESTE DE PROTEÇÃO CONTRA OPERAÇÕES CONCORRENTES")
    print("=" * 70)

    with tempfile.TemporaryDirectory() as tmpdir:
        vault_path = os.path.join(tmpdir, "vault.dat")
        mnem_path = os.path.join(tmpdir, "mnemonic.txt")
        lock_path = vault_path + ".lock"

        res_init = run_cmd([HELPER_BIN, "create_vault", vault_path, OLD_PWD, mnem_path])
        assert res_init.returncode == 0

        with open(mnem_path, "r") as mf:
            mnemonic = mf.read().strip()

        # Simula processo concorrente segurando o lock exclusivo
        import fcntl
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        # Tenta executar reprovisionamento enquanto outro processo detém o lock
        res_conc = run_cmd([HELPER_BIN, "reprovision", vault_path, mnemonic, NEW_PWD, "0"])

        # Deve ser sumariamente rejeitado com erro de concorrência (código 16 = RECOVERY_V2_ERR_CONCURRENCY)
        assert res_conc.returncode == 16, f"Esperado erro de concorrência (16), obtido {res_conc.returncode}"
        print("  ✔ Concorrência bloqueada: processo secundário recusou commit enquanto lock estava retido.")

        # Libera o lock
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)

        # Agora a operação normal DEVE conseguir adquirir o lock e concluir
        res_ok = run_cmd([HELPER_BIN, "reprovision", vault_path, mnemonic, NEW_PWD, "0"])
        assert res_ok.returncode == 0, f"Deveria ter concluído após liberação do lock: {res_ok.stderr}"
        print("  ✔ Commit pós-liberação do lock concluiu com êxito.")

def test_deterministic_recovery_after_crash():
    print("\n" + "=" * 70)
    print(" [3/3] TESTE DE RECUPERAÇÃO DETERMINÍSTICA APÓS MÚLTIPLAS INTERRUPÇÕES")
    print("=" * 70)

    with tempfile.TemporaryDirectory() as tmpdir:
        vault_path = os.path.join(tmpdir, "vault.dat")
        mnem_path = os.path.join(tmpdir, "mnemonic.txt")

        res_init = run_cmd([HELPER_BIN, "create_vault", vault_path, OLD_PWD, mnem_path])
        assert res_init.returncode == 0
        with open(mnem_path, "r") as mf:
            mnemonic = mf.read().strip()

        # Derruba 3 vezes seguidas em pontos distintos
        for pt in [2, 4, 6]:
            proc = subprocess.Popen(
                [HELPER_BIN, "reprovision", vault_path, mnemonic, NEW_PWD, str(pt)],
                env=dict(os.environ, REPROVISION_CRASH_MODE="SIGKILL")
            )
            proc.communicate()
            assert proc.returncode in (-signal.SIGKILL, 137)

        # Após 3 quedas seguidas, executa sessão limpa sem interrupção
        res_clean = run_cmd([HELPER_BIN, "reprovision", vault_path, mnemonic, NEW_PWD, "0"])
        assert res_clean.returncode == 0, f"Recuperação pós-múltiplas quedas falhou: {res_clean.stderr}"

        # Verifica se o cofre resultante é a nova geração
        res_ver = run_cmd([HELPER_BIN, "verify_vault", vault_path, mnemonic, "new", NEW_PWD])
        assert res_ver.returncode == 0, "Cofre resultante inválido pós-recuperação determinística"
        print("  ✔ Idempotência e recuperação determinística comprovadas sob múltiplas quedas consecutivas.")

def main():
    if not os.path.exists(HELPER_BIN):
        print(f"Erro: {HELPER_BIN} não encontrado. Execute 'make -C core crash_helper'.", file=sys.stderr)
        sys.exit(1)

    test_real_crash_points()
    test_concurrency_protection()
    test_deterministic_recovery_after_crash()

    print("\n" + "=" * 70)
    print("🎉 TODOS OS TESTES DE FALHA REAL, SIGKILL E CONCORRÊNCIA PASSARAM!")
    print("=" * 70)

if __name__ == "__main__":
    main()
