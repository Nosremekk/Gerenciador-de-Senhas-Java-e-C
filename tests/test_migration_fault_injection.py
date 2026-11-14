#!/usr/bin/env python3
# ==============================================================================
# Testes de Injeção de Falhas Reais (SIGKILL) e Recuperação Transacional (FASE 3.9.1)
# ==============================================================================

import os
import sys
import time
import pty
import select
import shutil
import tempfile
import threading
import subprocess
import hashlib

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
MONOREPO_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
HELPER_BIN = os.path.join(MONOREPO_ROOT, "tests", "helper_crash_migration")
ENV = os.environ.copy()
ENV["LD_LIBRARY_PATH"] = "/home/vini/miniconda3/envs/analise_dados/lib"


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= (byte << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


class SimV1Thread(threading.Thread):
    def __init__(self, master_fd):
        super().__init__(daemon=True)
        self.master_fd = master_fd
        self.secret = b"\x42" * 32
        self.running = True

    def run(self):
        while self.running:
            r, _, _ = select.select([self.master_fd], [], [], 0.05)
            if not r:
                continue
            try:
                line = os.read(self.master_fd, 256).decode("ascii", errors="ignore").strip()
            except OSError:
                break
            if len(line) < 32:
                continue
            salt = bytes.fromhex(line[:32])
            resp = hashlib.sha256(self.secret + salt).hexdigest() + "\n"
            try:
                os.write(self.master_fd, resp.encode("ascii"))
            except OSError:
                break


class SimV2Thread(threading.Thread):
    def __init__(self, master_fd):
        super().__init__(daemon=True)
        self.master_fd = master_fd
        self.running = True

    def run(self):
        while self.running:
            r, _, _ = select.select([self.master_fd], [], [], 0.05)
            if not r:
                continue
            try:
                frame = os.read(self.master_fd, 512).decode("ascii", errors="ignore").strip()
            except OSError:
                break

            seq = "0001"
            parts = frame.split(":")
            if len(parts) >= 2 and len(parts[1]) == 4:
                seq = parts[1]

            if "HELLO" in frame:
                body = f"PICOV02:{seq}:LIVENESS:{'aa'*32};{'bb'*32}:"
                crc = crc16_ccitt(body.encode("ascii"))
                resp = f"{body}{crc:04X}\n"
                try:
                    os.write(self.master_fd, resp.encode("ascii"))
                except OSError:
                    break
            elif "DERIVE" in frame:
                body = f"PICOV02:{seq}:KEY:{'77'*32};{'88'*32}:"
                crc = crc16_ccitt(body.encode("ascii"))
                resp = f"{body}{crc:04X}\n"
                try:
                    os.write(self.master_fd, resp.encode("ascii"))
                except OSError:
                    break


def run_helper(args):
    cmd = [HELPER_BIN] + args
    return subprocess.run(cmd, capture_output=True, text=True, env=ENV)


def test_crash_points():
    print("======================================================================")
    print(" [1/3] TESTE DE QUEDA REAL DO PROCESSO (SIGKILL) NOS 8 PONTOS")
    print("======================================================================")

    point_desc = {
        1: "Ponto 1: Antes da criação de vault.dat.new",
        2: "Ponto 2: Após a criação de vault.dat.new",
        3: "Ponto 3: Durante a escrita de vault.dat.new",
        4: "Ponto 4: Após a escrita de vault.dat.new, pré-smoke test",
        5: "Ponto 5: Após smoke test, pré-criação do backup V1",
        6: "Ponto 6: Após backup V1 verificado, pré-commit do journal",
        7: "Ponto 7: Pós-Commit no journal (Ponto de Não-Retorno), pré-rename",
        8: "Ponto 8: Pós-Rename de vault.dat, pré-finalização"
    }

    for point in range(1, 9):
        test_dir = tempfile.mkdtemp(prefix=f"mig_crash_pt{point}_")
        pwd = "SenhaTransacional123!"

        m1, s1 = pty.openpty()
        m2, s2 = pty.openpty()
        p1_name = os.ttyname(s1)
        p2_name = os.ttyname(s2)

        t1 = SimV1Thread(m1)
        t2 = SimV2Thread(m2)
        t1.start()
        t2.start()

        try:
            # 1. Cria cofre V1
            res = run_helper(["create_v1", test_dir, pwd])
            assert res.returncode == 0, f"Falha ao criar V1: {res.stderr}"

            # 2. Executa com injeção de crash (SIGKILL = returncode -9 ou 137)
            res_mig = run_helper(["migrate", test_dir, pwd, p1_name, p2_name, str(point)])
            assert res_mig.returncode in (-9, 137), f"Esperava SIGKILL no ponto {point}, obteve {res_mig.returncode}"

            # 3. Executa rotina de recuperação
            res_rec = run_helper(["recover", test_dir])
            assert res_rec.returncode == 0, f"Falha na recuperação: {res_rec.stderr}"

            if point <= 6:
                # Pré-Commit -> Rollback esperado (V1 100% preservado)
                assert not os.path.exists(os.path.join(test_dir, "vault.dat.new")), "vault.dat.new deveria ter sido removido no rollback"
                res_v1 = run_helper(["verify_v1", test_dir])
                assert res_v1.returncode == 0, "Cofre V1 original corrompido pós-rollback"
                res_stat = run_helper(["status", test_dir])
                assert res_stat.stdout.strip() == "1", f"Esperava status 1 (V1), obteve {res_stat.stdout.strip()}"
                print(f"  ✔ Ponto {point} ({point_desc[point]}): Rollback determinístico validado com sucesso. V1 original 100% íntegro.")
            else:
                # Pós-Commit -> Roll-Forward esperado (V2 consolidado)
                assert os.path.exists(os.path.join(test_dir, "vault.dat")), "vault.dat deveria ter sido consolidado no roll-forward"
                res_v2 = run_helper(["verify_v2", test_dir])
                assert res_v2.returncode == 0, "Cofre V2 corrompido pós-rollforward"
                res_stat = run_helper(["status", test_dir])
                assert res_stat.stdout.strip() == "2", f"Esperava status 2 (V2), obteve {res_stat.stdout.strip()}"
                print(f"  ✔ Ponto {point} ({point_desc[point]}): Roll-forward pós-commit consolidou o cofre V2 com sucesso total.")

        finally:
            t1.running = False
            t2.running = False
            os.close(m1)
            os.close(s1)
            os.close(m2)
            os.close(s2)
            shutil.rmtree(test_dir, ignore_errors=True)


def test_concurrency_lock():
    print("\n======================================================================")
    print(" [2/3] TESTE DE PROTEÇÃO CONTRA MIGRAÇÕES CONCORRENTES")
    print("======================================================================")
    test_dir = tempfile.mkdtemp(prefix="mig_conc_")
    pwd = "SenhaConc123!"

    m1, s1 = pty.openpty()
    m2, s2 = pty.openpty()
    p1_name = os.ttyname(s1)
    p2_name = os.ttyname(s2)

    t1 = SimV1Thread(m1)
    t2 = SimV2Thread(m2)
    t1.start()
    t2.start()

    try:
        run_helper(["create_v1", test_dir, pwd])
        lock_file = os.path.join(test_dir, "migration.lock")
        fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        # Processo secundário tenta migrar
        res = run_helper(["migrate", test_dir, pwd, p1_name, p2_name, "0"])
        # Código de erro -2 = MIGRATION_ERR_CONCURRENCY (unsigned byte 254)
        assert res.returncode in (-2, 254), f"Esperava MIGRATION_ERR_CONCURRENCY (-2), obteve {res.returncode}"
        print("  ✔ Concorrência bloqueada: processo secundário recusou migração enquanto lock estava retido.")

        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

        # Agora com o lock liberado, migração completa normalmente
        res_ok = run_helper(["migrate", test_dir, pwd, p1_name, p2_name, "0"])
        assert res_ok.returncode == 0, f"Falha na migração após liberação do lock: {res_ok.stderr}"
        print("  ✔ Migração pós-liberação do lock concluiu com êxito.")

    finally:
        t1.running = False
        t2.running = False
        os.close(m1)
        os.close(s1)
        os.close(m2)
        os.close(s2)
        shutil.rmtree(test_dir, ignore_errors=True)


def test_idempotent_recovery():
    print("\n======================================================================")
    print(" [3/3] TESTE DE RECUPERAÇÃO DETERMINÍSTICA APÓS MÚLTIPLAS INTERRUPÇÕES")
    print("======================================================================")
    test_dir = tempfile.mkdtemp(prefix="mig_idemp_")
    pwd = "SenhaIdempotente123!"

    m1, s1 = pty.openpty()
    m2, s2 = pty.openpty()
    p1_name = os.ttyname(s1)
    p2_name = os.ttyname(s2)

    t1 = SimV1Thread(m1)
    t2 = SimV2Thread(m2)
    t1.start()
    t2.start()

    try:
        run_helper(["create_v1", test_dir, pwd])

        # Simula 3 quedas consecutivas antes do commit
        for crash_pt in [2, 3, 5]:
            run_helper(["migrate", test_dir, pwd, p1_name, p2_name, str(crash_pt)])
            run_helper(["recover", test_dir])
            assert run_helper(["verify_v1", test_dir]).returncode == 0

        # Agora deixa concluir com sucesso
        res_ok = run_helper(["migrate", test_dir, pwd, p1_name, p2_name, "0"])
        assert res_ok.returncode == 0, f"Falha na migração final: {res_ok.stderr}"
        assert run_helper(["verify_v2", test_dir]).returncode == 0
        print("  ✔ Idempotência e integridade comprovadas sob múltiplas quedas consecutivas.")

    finally:
        t1.running = False
        t2.running = False
        os.close(m1)
        os.close(s1)
        os.close(m2)
        os.close(s2)
        shutil.rmtree(test_dir, ignore_errors=True)


def main():
    test_crash_points()
    test_concurrency_lock()
    test_idempotent_recovery()
    print("\n======================================================================")
    print("🎉 TODOS OS TESTES DE FALHA REAL, SIGKILL E CONCORRÊNCIA PASSARAM!")
    print("======================================================================")


if __name__ == "__main__":
    main()
