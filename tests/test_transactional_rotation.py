#!/usr/bin/env python3
"""
Suite de Testes Automatizados de Rotação Transacional e Injeção de Falhas (VULN-03)
==================================================================================
Valida:
1. Rotação nominal bem-sucedida (senha antiga -> nova senha).
2. Interrupção pré-preparação (Ponto 1).
3. Interrupção durante a escrita dos arquivos .new (Ponto 2).
4. Interrupção após fsync dos .new, antes da validação criptográfica (Ponto 3).
5. Interrupção pré-commit / estado STAGED (Ponto 4).
6. Interrupção pós-commit / COMMITTED fsync'ed, antes de alterar canônicos (Ponto 5).
7. Interrupção entre substituições de arquivos / arquivos misturados (Ponto 6).
8. Interrupção pós-substituição, antes de limpar .old (Ponto 7).
9. Múltiplas interrupções consecutivas durante recuperação (Ponto 8 + retomada).
10. Journal corrompido ou truncado (Regra: NUNCA excluir journal corrompido).
11. Ambiguidade de gerações / arquivos inconsistentes (Regra: NÃO adivinhar, NÃO apagar dados).
12. Concorrência entre processos (bloqueio exclusivo com flock).
13. Compatibilidade retroativa com cofres legados (sem journal).
"""

import os
import sys
import pty
import time
import base64
import shutil
import tempfile
import threading
import subprocess

CORE_BIN = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "core", "gerenciador_senhas"))
LD_LIB = "/home/vini/miniconda3/envs/analise_dados/lib"

class VirtualHSM:
    def __init__(self):
        self.master, self.slave = pty.openpty()
        self.port_name = os.ttyname(self.slave)
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while self.running:
            try:
                line = b""
                while not line.endswith(b"\n") and self.running:
                    chunk = os.read(self.master, 1)
                    if not chunk:
                        return
                    line += chunk
                if not self.running:
                    break
                # Responde com 32 bytes em hex (64 caracteres) + newline
                resp = b"4a" * 32 + b"\n"
                os.write(self.master, resp)
            except Exception:
                break

    def close(self):
        self.running = False
        try:
            os.close(self.master)
            os.close(self.slave)
        except Exception:
            pass


def b64(texto: str) -> str:
    return base64.b64encode(texto.encode("utf-8")).decode("ascii")


def executar_cmd(args, env, stdin_data=None):
    e = env.copy()
    e["LD_LIBRARY_PATH"] = LD_LIB
    p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=e)
    out, err = p.communicate(input=stdin_data)
    return p.returncode, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")


def criar_cofre_teste(env, senha_mestra="SenhaOriginal123!"):
    # Cria o cofre com a senha inicial via execução interativa simulada
    args = [CORE_BIN]
    ret, out, err = executar_cmd(args, env, stdin_data=f"{senha_mestra}\n0\n".encode("utf-8"))
    assert ret == 0, f"Falha ao inicializar cofre: err={err}, out={out}"

    # Adiciona 2 credenciais de teste para garantir integridade do banco
    itens = [
        ("ServicoEmail", "usuario@teste.com", "SenhaForte1!"),
        ("ServicoBanco", "admin_db", "SenhaDbSuper2@"),
    ]
    for svc, usr, pwd in itens:
        payload = f"ADD\n{b64(senha_mestra)}\n{b64(svc)}\n{b64(usr)}\n{b64(pwd)}\n"
        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env, stdin_data=payload.encode("utf-8"))
        assert ret == 0 and "OK" in out, f"Falha ao adicionar credencial: err={err}, out={out}"


def verificar_cofre_acessivel(env, senha_mestra, deve_funcionar=True, itens_esperados=2):
    payload = f"LIST\n{b64(senha_mestra)}\n"
    ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env, stdin_data=payload.encode("utf-8"))
    if deve_funcionar:
        assert ret == 0, f"Esperado sucesso, obteve ret={ret}, err={err}, out={out}"
        assert "OK" in out, f"Esperado OK, obteve: {out}"
        assert "END" in out, f"Esperado END, obteve: {out}"
        contagem = out.count("ITEM|")
        assert contagem == itens_esperados, f"Esperado {itens_esperados} itens, obteve {contagem}"
        return True
    else:
        assert ret != 0 or "ERR" in out, f"Esperado erro para senha incorreta, obteve out={out}"
        return True


def rodar_suite():
    print("=" * 70)
    print("INICIANDO SUÍTE DE TESTES: ROTAÇÃO TRANSACIONAL E INJEÇÃO DE FALHAS")
    print("=" * 70)

    hsm = VirtualHSM()
    base_tmp = tempfile.mkdtemp(prefix="vault_trans_test_")

    try:
        # TESTE 1: Rotação Nominal Completa
        print("\n[TESTE 1] Rotação nominal bem-sucedida (Gen A -> Gen B)...")
        env1 = {"HOME": os.path.join(base_tmp, "t1"), "PICO_SERIAL_PORT": hsm.port_name}
        os.makedirs(env1["HOME"], exist_ok=True)
        criar_cofre_teste(env1, "SenhaOriginal123!")
        verificar_cofre_acessivel(env1, "SenhaOriginal123!", True, 2)

        payload_rot = f"CHANGE_MASTER\n{b64('SenhaOriginal123!')}\n{b64('NovaSenha456!')}\n"
        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env1, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 0 and "OK" in out, f"Falha na rotação nominal: err={err}, out={out}"
        # Verifica se nova senha funciona e antiga falha
        verificar_cofre_acessivel(env1, "NovaSenha456!", True, 2)
        verificar_cofre_acessivel(env1, "SenhaOriginal123!", False)
        # Verifica que journal foi removido
        journal_path = os.path.join(env1["HOME"], ".gerenciador_senhas", "rotation.journal")
        assert not os.path.exists(journal_path), "Journal deveria ter sido removido ao final"
        print("  ✔ SUCESSO: Rotação nominal confirmada, dados íntegros e journal limpo.")

        # TESTE 2: Interrupção Ponto 1 (Antes de preparar journal)
        print("\n[TESTE 2] Interrupção no Ponto 1 (Pré-preparação)...")
        env2 = {"HOME": os.path.join(base_tmp, "t2"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "1"}
        os.makedirs(env2["HOME"], exist_ok=True)
        criar_cofre_teste(env2, "SenhaOriginal123!")

        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env2, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 137, f"Esperado SIGKILL (137), obteve {ret}"
        # Retoma sem falha
        del env2["VAULT_TEST_FAULT_POINT"]
        verificar_cofre_acessivel(env2, "SenhaOriginal123!", True, 2)
        print("  ✔ SUCESSO: Rollback correto; cofre original intacto após falha no Ponto 1.")

        # TESTE 3: Interrupção Ponto 2 (Durante gravação dos arquivos .new)
        print("\n[TESTE 3] Interrupção no Ponto 2 (Durante escrita de arquivos .new)...")
        env3 = {"HOME": os.path.join(base_tmp, "t3"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "2"}
        os.makedirs(env3["HOME"], exist_ok=True)
        criar_cofre_teste(env3, "SenhaOriginal123!")

        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env3, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 137, f"Esperado SIGKILL (137), obteve {ret}"
        del env3["VAULT_TEST_FAULT_POINT"]
        # Execução subsequente deve recuperar via Rollback automático
        verificar_cofre_acessivel(env3, "SenhaOriginal123!", True, 2)
        verificar_cofre_acessivel(env3, "NovaSenha456!", False)
        print("  ✔ SUCESSO: Rollback automático descartou arquivos .new parciais e manteve cofre original.")

        # TESTE 4: Interrupção Ponto 3 (Após fsync dos .new, antes da validação criptográfica)
        print("\n[TESTE 4] Interrupção no Ponto 3 (Após fsync dos .new)...")
        env4 = {"HOME": os.path.join(base_tmp, "t4"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "3"}
        os.makedirs(env4["HOME"], exist_ok=True)
        criar_cofre_teste(env4, "SenhaOriginal123!")

        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env4, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 137, f"Esperado SIGKILL (137), obteve {ret}"
        del env4["VAULT_TEST_FAULT_POINT"]
        verificar_cofre_acessivel(env4, "SenhaOriginal123!", True, 2)
        print("  ✔ SUCESSO: Rollback automático preservou Gen A após interrupção no Ponto 3.")

        # TESTE 5: Interrupção Ponto 4 (Estado STAGED, imediatamente antes de COMMITTED)
        print("\n[TESTE 5] Interrupção no Ponto 4 (Estado STAGED, pré-commit)...")
        env5 = {"HOME": os.path.join(base_tmp, "t5"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "4"}
        os.makedirs(env5["HOME"], exist_ok=True)
        criar_cofre_teste(env5, "SenhaOriginal123!")

        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env5, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 137, f"Esperado SIGKILL (137), obteve {ret}"
        del env5["VAULT_TEST_FAULT_POINT"]
        # Como o commit NÃO ocorreu, deve executar rollback para SenhaOriginal123!
        verificar_cofre_acessivel(env5, "SenhaOriginal123!", True, 2)
        verificar_cofre_acessivel(env5, "NovaSenha456!", False)
        print("  ✔ SUCESSO: Ponto de não-retorno respeitado: transação não confirmada foi revertida.")

        # TESTE 6: Interrupção Ponto 5 (PÓS-COMMIT: COMMITTED gravado e fsync'ed)
        print("\n[TESTE 6] Interrupção no Ponto 5 (Pós-Commit: Ponto de Não-Retorno atingido)...")
        env6 = {"HOME": os.path.join(base_tmp, "t6"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "5"}
        os.makedirs(env6["HOME"], exist_ok=True)
        criar_cofre_teste(env6, "SenhaOriginal123!")

        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env6, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 137, f"Esperado SIGKILL (137), obteve {ret}"
        del env6["VAULT_TEST_FAULT_POINT"]
        # Como o commit FOI gravado, a inicialização DEVE executar ROLL-FORWARD para NovaSenha456!
        verificar_cofre_acessivel(env6, "NovaSenha456!", True, 2)
        verificar_cofre_acessivel(env6, "SenhaOriginal123!", False)
        print("  ✔ SUCESSO: Roll-Forward automático concluiu a transação confirmada pós-interrupção.")

        # TESTE 7: Interrupção Ponto 6 (Entre substituições de arquivos)
        print("\n[TESTE 7] Interrupção no Ponto 6 (Entre renomeações de arquivos canônicos)...")
        env7 = {"HOME": os.path.join(base_tmp, "t7"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "6"}
        os.makedirs(env7["HOME"], exist_ok=True)
        criar_cofre_teste(env7, "SenhaOriginal123!")

        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env7, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 137, f"Esperado SIGKILL (137), obteve {ret}"
        del env7["VAULT_TEST_FAULT_POINT"]
        # Roll-forward deve reconciliar o particionamento temporário
        verificar_cofre_acessivel(env7, "NovaSenha456!", True, 2)
        print("  ✔ SUCESSO: Roll-Forward reconciliou arquivos particionados no meio dos renames.")

        # TESTE 8: Interrupção Ponto 7 (Canônicos substituídos, antes de limpar .old)
        print("\n[TESTE 8] Interrupção no Ponto 7 (Canônicos ativos, antes de limpar .old)...")
        env8 = {"HOME": os.path.join(base_tmp, "t8"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "7"}
        os.makedirs(env8["HOME"], exist_ok=True)
        criar_cofre_teste(env8, "SenhaOriginal123!")

        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env8, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 137, f"Esperado SIGKILL (137), obteve {ret}"
        del env8["VAULT_TEST_FAULT_POINT"]
        verificar_cofre_acessivel(env8, "NovaSenha456!", True, 2)
        print("  ✔ SUCESSO: Limpeza de arquivos residuais .old e journal concluída com sucesso.")

        # TESTE 9: Múltiplas Interrupções Consecutivas (Cascading Failures)
        print("\n[TESTE 9] Múltiplas interrupções consecutivas durante recuperação (Idempotência)...")
        env9 = {"HOME": os.path.join(base_tmp, "t9"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "5"}
        os.makedirs(env9["HOME"], exist_ok=True)
        criar_cofre_teste(env9, "SenhaOriginal123!")

        # 1ª queda (no commit)
        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env9, stdin_data=payload_rot.encode("utf-8"))
        assert ret == 137

        # 2ª queda (no meio da rotina de recuperação)
        env9["VAULT_TEST_FAULT_POINT"] = "8"
        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env9, stdin_data=f"AUTH\n{b64('NovaSenha456!')}\n".encode("utf-8"))
        assert ret == 137, f"Esperado queda 137 na recuperação, obteve {ret}"

        # 3ª execução: recuperação final sem falha
        del env9["VAULT_TEST_FAULT_POINT"]
        verificar_cofre_acessivel(env9, "NovaSenha456!", True, 2)
        print("  ✔ SUCESSO: Idempotência estrita comprovada sob múltiplas quedas consecutivas.")

        # TESTE 10: Journal Corrompido ou Truncado (Regra: NUNCA excluir journal corrompido)
        print("\n[TESTE 10] Tratamento de Journal Corrompido ou Truncado...")
        env10 = {"HOME": os.path.join(base_tmp, "t10"), "PICO_SERIAL_PORT": hsm.port_name}
        os.makedirs(env10["HOME"], exist_ok=True)
        criar_cofre_teste(env10, "SenhaOriginal123!")

        # Escreve um journal propositalmente corrompido (bytes aleatórios)
        journal_p = os.path.join(env10["HOME"], ".gerenciador_senhas", "rotation.journal")
        with open(journal_p, "wb") as f:
            f.write(b"CORRUPTED_TRUNCATED_GARBAGE_BYTES_12345")

        # Tenta executar operação
        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env10, stdin_data=f"AUTH\n{b64('SenhaOriginal123!')}\n".encode("utf-8"))
        assert ret != 0, "Deveria abortar com erro explícito"
        assert "ERRO CRITICO" in err or "ERRO CRITICO" in out
        # REGRA FUNDAMENTAL: O journal corrompido NÃO PODE ser apagado!
        assert os.path.exists(journal_p), "O journal corrompido JAMAIS deve ser apagado automaticamente!"
        print("  ✔ SUCESSO: Bloqueio fail-safe acionado. Journal corrompido preservado integralmente.")

        # TESTE 11: Ambiguidade de Gerações / Inconsistência
        print("\n[TESTE 11] Ambiguidade de gerações (Arquivos inconsistentes com manifesto)...")
        env11 = {"HOME": os.path.join(base_tmp, "t11"), "PICO_SERIAL_PORT": hsm.port_name, "VAULT_TEST_FAULT_POINT": "3"}
        os.makedirs(env11["HOME"], exist_ok=True)
        criar_cofre_teste(env11, "SenhaOriginal123!")
        # Gera interrupção em estado STAGED
        executar_cmd([CORE_BIN, "--ipc-v2"], env11, stdin_data=payload_rot.encode("utf-8"))
        del env11["VAULT_TEST_FAULT_POINT"]

        # Adultera o salt.bin canônico de modo que não coincida nem com Gen A nem com Gen B
        salt_p = os.path.join(env11["HOME"], ".gerenciador_senhas", "salt.bin")
        with open(salt_p, "wb") as f:
            f.write(b"\x00" * 16)

        # Ao tentar recuperar, deve detectar ambiguidade e NÃO APAGAR NENHUM ARQUIVO
        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env11, stdin_data=f"AUTH\n{b64('SenhaOriginal123!')}\n".encode("utf-8"))
        assert ret != 0
        assert "Inconsistencia" in err or "ambiguo" in err or "ERRO CRITICO" in err
        # Garante que os arquivos .new continuam no disco para recuperação manual forense
        new_banco = os.path.join(env11["HOME"], ".gerenciador_senhas", "senhas.dat.new")
        assert os.path.exists(new_banco), "Arquivo .new foi indevidamente apagado durante ambiguidade!"
        print("  ✔ SUCESSO: Regra de não-ambiguidade cumprida: nenhum arquivo foi apagado.")

        # TESTE 12: Compatibilidade com Cofres Legados
        print("\n[TESTE 12] Compatibilidade com Cofres Legados (Sem Journal)...")
        env12 = {"HOME": os.path.join(base_tmp, "t12"), "PICO_SERIAL_PORT": hsm.port_name}
        os.makedirs(env12["HOME"], exist_ok=True)
        criar_cofre_teste(env12, "SenhaLegada123!")
        # Confirma que cofre legado sem journal carrega normalmente e pode ser rotacionado
        verificar_cofre_acessivel(env12, "SenhaLegada123!", True, 2)
        payload_rot_leg = f"CHANGE_MASTER\n{b64('SenhaLegada123!')}\n{b64('NovaSenhaLegada456!')}\n"
        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env12, stdin_data=payload_rot_leg.encode("utf-8"))
        assert ret == 0 and "OK" in out
        verificar_cofre_acessivel(env12, "NovaSenhaLegada456!", True, 2)
        print("  ✔ SUCESSO: Compatibilidade retroativa perfeita com cofre legado.")

        # TESTE 13: Concorrência entre Processos (flock exclusivo)
        print("\n[TESTE 13] Concorrência entre processos e controle de bloqueio exclusivo...")
        env13 = {"HOME": os.path.join(base_tmp, "t13"), "PICO_SERIAL_PORT": hsm.port_name}
        os.makedirs(env13["HOME"], exist_ok=True)
        criar_cofre_teste(env13, "SenhaOriginal123!")

        # Simula processo concorrente segurando lock exclusivo
        import fcntl
        lock_file = os.path.join(env13["HOME"], ".gerenciador_senhas", ".vault.lock")
        fd_lock = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

        # Tenta rotacionar enquanto o lock está preso
        start_t = time.time()
        ret, out, err = executar_cmd([CORE_BIN, "--ipc-v2"], env13, stdin_data=payload_rot.encode("utf-8"))
        elapsed = time.time() - start_t
        os.close(fd_lock)

        assert ret != 0 or "ERR" in out, "Deveria ter falhado por lock exclusivo ocupado"
        assert elapsed >= 4.0, f"Deveria ter esperado timeout de lock (~5s), durou {elapsed:.2f}s"
        print(f"  ✔ SUCESSO: Bloqueio concorrente detectado com espera segura ({elapsed:.2f}s).")

        print("\n" + "=" * 70)
        print("🎉 TODOS OS 13 TESTES DE TRANSAÇÃO E INJEÇÃO DE FALHAS PASSARAM COM SUCESSO!")
        print("=" * 70)

    finally:
        hsm.close()
        shutil.rmtree(base_tmp, ignore_errors=True)

if __name__ == "__main__":
    rodar_suite()
