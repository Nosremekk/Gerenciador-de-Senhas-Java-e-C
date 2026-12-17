#!/usr/bin/env python3
"""
Suite de testes automatizados para o Backend C V2 Unificado e Protocolo IPC Seguro (--ipc-v2 / --session).
Utiliza exclusivamente diretórios temporários isolados e hardware simulado via PTY.
"""

import base64
import fcntl
import os
import subprocess
import sys
import tempfile
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
BIN_PATH = os.path.join(ROOT_DIR, "core", "gerenciador_senhas")

sys.path.insert(0, SCRIPT_DIR)
from pico_w_v2_simulator import PicoWSimulator


def b64(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def unb64(s: str) -> str:
    return base64.b64decode(s.encode("ascii")).decode("utf-8")


def run_oneshot(env, lines):
    payload = "\n".join(lines) + "\n"
    res = subprocess.run(
        [BIN_PATH, "--ipc-v2"],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )
    for secret in ("SenhaMestraV1!123", "NovaMestraV2!456", "Sec123!@#", "Senh@F0rte!99", "NovaSenh@F0rte!99"):
        assert secret not in res.stderr, f"Segredo vazado no stderr: {res.stderr!r}"
    return res.returncode, res.stdout.strip().splitlines()


class SessionClient:
    def __init__(self, env):
        self.proc = subprocess.Popen(
            [BIN_PATH, "--ipc-v2", "--session"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            bufsize=1,
        )

    def cmd(self, line: str):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline()
        assert resp != "", "EOF inesperado do backend"
        return resp.rstrip("\r\n")

    def cmd_multiline(self, line: str, end_marker: str = "END"):
        first = self.cmd(line)
        if not first.startswith("OK"):
            return [first]
        lines = [first]
        while True:
            nxt = self.proc.stdout.readline().rstrip("\r\n")
            lines.append(nxt)
            if nxt == end_marker or nxt.startswith("AUDIT|"):
                break
        return lines

    def close(self, forbidden_secrets=()):
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()
        rc = self.proc.wait(timeout=5)
        err = self.proc.stderr.read()
        if rc != 0:
            print(f"[DEBUG close rc={rc}] stderr:\n{err}", file=sys.stderr)
        for secret in forbidden_secrets:
            if secret:
                assert secret not in err, f"Segredo vazado no stderr: {err!r}"
        return rc


def create_synthetic_v1_vault(env, master_pw: str):
    """Cria um cofre V1 sintético no diretório isolado usando o próprio fluxo V1."""
    vault_dir = os.path.join(env["HOME"], ".gerenciador_senhas")
    os.makedirs(vault_dir, mode=0o700, exist_ok=True)
    # Inicializa cofre V1 via modo interativo mínimo (criar senha + sair)
    init_input = f"{master_pw}\n{master_pw}\n7\n"
    res = subprocess.run(
        [BIN_PATH],
        input=init_input,
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )
    assert res.returncode == 0, f"Falha ao criar cofre V1 sintetico: {res.stdout} {res.stderr}"


def test_all():
    assert os.path.exists(BIN_PATH), f"Binario nao encontrado: {BIN_PATH}"

    with tempfile.TemporaryDirectory(prefix="cofre_ipc_v2_test_") as tmp_home:
        env = os.environ.copy()
        env["HOME"] = tmp_home

        # 1. Estado inicial EMPTY & PROBE_HW NONE
        env["PICO_SERIAL_PORT"] = "/tmp/nonexistent_pico_port_999"
        rc, out = run_oneshot(env, ["VAULT_STATUS"])
        assert rc == 0 and out == ["OK|EMPTY"], out
        rc, out = run_oneshot(env, ["PROBE_HW"])
        assert rc == 0 and out == ["OK|NONE"], out

        # 2. Simulador V1 + Criação e Compatibilidade IPC V1 (--ipc-v2 one-shot)
        sim_v1 = PicoWSimulator(mode="v1_emulation")
        port_v1 = sim_v1.start()
        try:
            env["PICO_SERIAL_PORT"] = port_v1
            rc, out = run_oneshot(env, ["PROBE_HW"])
            assert rc == 0 and out == ["OK|V1"], out

            create_synthetic_v1_vault(env, "SenhaMestraV1!123")

            rc, out = run_oneshot(env, ["AUTH", b64("SenhaMestraV1!123")])
            assert rc == 0 and out == ["OK"], out

            rc, out = run_oneshot(env, ["ADD", b64("SenhaMestraV1!123"), b64("GitHub"), b64("vini@test"), b64("Sec123!@#")])
            assert rc == 0 and out == ["OK"], out

            rc, out = run_oneshot(env, ["VAULT_STATUS"])
            assert rc == 0 and out == ["OK|V1"], out

            rc, out = run_oneshot(env, ["LIST", b64("SenhaMestraV1!123")])
            assert rc == 0 and out[0] == "OK" and len(out) == 3, out
            assert unb64(out[1].split("|")[2]) == "GitHub"
        finally:
            sim_v1.stop()

        # 3. Sessão Persistente: Protocolo, Limites, Máquina de Estados e Migração V1 -> V2
        sim_v1 = PicoWSimulator(mode="v1_emulation")
        sim_v2 = PicoWSimulator(master_key=b"\xaa" * 32, mode="normal")
        port_v1 = sim_v1.start()
        port_v2 = sim_v2.start()

        recovery_words = None
        try:
            env["PICO_SERIAL_PORT"] = port_v2
            cli = SessionClient(env)
            assert cli.cmd("PING") == "OK|PROTO_V2"
            assert cli.cmd("PROBE_HW") == "OK|V2"
            assert cli.cmd("VAULT_STATUS") == "OK|V1"

            # Rejeição de estado inválido e mensagens malformadas / gigantes
            assert cli.cmd("LIST_V2").startswith("ERR|INVALID_STATE|")
            assert cli.cmd(f"ADD_V2|{b64('a')}|{b64('b')}|{b64('c')}").startswith("ERR|INVALID_STATE|")
            assert cli.cmd("ADD_V2|!bad!|b|c").startswith("ERR|INVALID_INPUT|")
            assert cli.cmd("CMD_INEXISTENTE").startswith("ERR|PROTO_ERROR|")
            assert cli.cmd("A" * 4500).startswith("ERR|MSG_TOO_LARGE|")

            # Migração via IPC com confirmação zero-disk
            resp = cli.cmd(f"MIGRATE_BEGIN|{b64('SenhaMestraV1!123')}|{b64(port_v1)}|{b64(port_v2)}")
            assert resp.startswith("OK|"), resp
            recovery_words = unb64(resp.split("|", 1)[1])
            assert len(recovery_words.split()) == 24

            assert cli.cmd(f"MIGRATE_CONFIRM_RECOVERY|{b64('wrong words here')}").startswith("ERR|RECOVERY_CONFIRMATION|")
            r_conf = cli.cmd(f"MIGRATE_CONFIRM_RECOVERY|{b64(recovery_words)}")
            assert r_conf == "OK", r_conf
            assert cli.cmd("MIGRATE_COMMIT") == "OK"
            assert cli.cmd("VAULT_STATUS") == "OK|V2"

            # 4. Autenticação V2 e CRUD V2
            r_bad_auth = cli.cmd(f"AUTH_V2|{b64('SenhaErrada')}")
            assert r_bad_auth == "ERR|AUTH_FAILED|Falha na autenticacao V2", r_bad_auth
            assert cli.cmd(f"AUTH_V2|{b64('SenhaMestraV1!123')}") == "OK"

            items = cli.cmd_multiline("LIST_V2")
            assert items[0] == "OK" and items[-1] == "END" and len(items) == 3, items
            assert unb64(items[1].split("|")[2]) == "GitHub"

            # UTF-8 válido vs inválido / controle
            add_resp = cli.cmd(f"ADD_V2|{b64('Café ☕')}|{b64('usuário@dom')}|{b64('Senh@F0rte!99')}")
            assert add_resp.startswith("OK|"), add_resp
            new_id = int(add_resp.split("|")[1])

            assert cli.cmd(f"ADD_V2|{b64('Bad\nService')}|{b64('u')}|{b64('p')}").startswith("ERR|INVALID_INPUT|")

            assert cli.cmd(f"UPDATE_V2|{new_id}|{b64('Café Atualizado')}|{b64('usuário@dom')}|{b64('NovaSenh@F0rte!99')}") == "OK"
            audit_lines = cli.cmd_multiline("AUDIT_V2")
            assert audit_lines[0] == "OK" and audit_lines[1].startswith("AUDIT|2|"), audit_lines

            assert cli.cmd(f"DELETE_V2|{new_id}") == "OK"
            assert cli.cmd("CHANGE_MASTER_V2|" + b64("SenhaMestraV1!123") + "|" + b64("NovaMestraV2!456")) == "OK"
            assert cli.cmd("LOCK_V2") == "OK"

            # Senha antiga falha, nova funciona
            r_old = cli.cmd(f"AUTH_V2|{b64('SenhaMestraV1!123')}")
            assert r_old.startswith("ERR|AUTH_FAILED|"), r_old
            assert cli.cmd(f"AUTH_V2|{b64('NovaMestraV2!456')}") == "OK"

            assert cli.cmd("QUIT") == "OK"
            assert cli.close() == 0
        finally:
            sim_v1.stop()
            sim_v2.stop()

        # 5. Hardware errado deve falhar AUTH_V2
        sim_wrong = PicoWSimulator(master_key=b"\xbb" * 32, mode="normal")
        env["PICO_SERIAL_PORT"] = sim_wrong.start()
        try:
            cli = SessionClient(env)
            assert cli.cmd(f"AUTH_V2|{b64('NovaMestraV2!456')}").startswith("ERR|AUTH_FAILED|")
            assert cli.close() == 0
        finally:
            sim_wrong.stop()

        # 6. Recuperação Emergencial (Slot 1, SEM hardware) + Reprovisionamento
        env["PICO_SERIAL_PORT"] = "/tmp/nonexistent_pico_port_999"
        cli = SessionClient(env)
        assert cli.cmd(f"RECOVERY_BEGIN|{b64(recovery_words)}") == "OK"
        items = cli.cmd_multiline("LIST_V2")
        assert items[0] == "OK" and len(items) == 3, items
        assert cli.cmd(f"ADD_V2|{b64('X')}|{b64('Y')}|{b64('Z')}").startswith("ERR|READ_ONLY|")

        sim_new = PicoWSimulator(master_key=b"\xcc" * 32, mode="normal")
        port_new = sim_new.start()
        try:
            assert cli.cmd(f"REPROVISION_PREPARE|{b64('NovaMestraV2!456')}|{b64('NovaMestraV2!456')}|{b64(port_new)}") == "OK"
            assert cli.cmd("REPROVISION_COMMIT") == "OK"
            assert cli.close() == 0

            env["PICO_SERIAL_PORT"] = port_new
            cli2 = SessionClient(env)
            assert cli2.cmd(f"AUTH_V2|{b64('NovaMestraV2!456')}") == "OK"
            # Teste de EOF inesperado enquanto desbloqueado (deve encerrar limpo sem erro)
            assert cli2.close() == 0
        finally:
            sim_new.stop()

        # 7. Teste de concorrência (.vault.lock ocupado)
        lock_path = os.path.join(tmp_home, ".gerenciador_senhas", ".vault.lock")
        with open(lock_path, "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                sim_new2 = PicoWSimulator(master_key=b"\xcc" * 32, mode="normal")
                env["PICO_SERIAL_PORT"] = sim_new2.start()
                try:
                    cli = SessionClient(env)
                    # Timeout de lock é ~5s, então deve retornar ERR|VAULT_LOCKED
                    resp = cli.cmd(f"AUTH_V2|{b64('NovaMestraV2!456')}")
                    assert resp.startswith("ERR|VAULT_LOCKED|"), resp
                    assert cli.close() == 0
                finally:
                    sim_new2.stop()
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

        # 8. Testes Adversariais de Enquadramento, NUL bytes, Limites Maximos e Estados
        sim_adv = PicoWSimulator(master_key=b"\xcc" * 32, mode="normal")
        env["PICO_SERIAL_PORT"] = sim_adv.start()
        try:
            cli = SessionClient(env)
            # NUL byte bruto dentro de linha gigante nao pode contrabandear segundo comando
            assert cli.cmd("PING\x00" + ("A" * 4500) + "|PING").startswith("ERR|MSG_TOO_LARGE|")
            assert cli.cmd("PING\x00EXTRA").startswith("ERR|PROTO_ERROR|")
            assert cli.cmd("PING") == "OK|PROTO_V2"

            # Mensagem truncada e estados proibidos
            assert cli.cmd("ADD_V2|YWJj").startswith("ERR|PROTO_ERROR|")
            assert cli.cmd("REPROVISION_COMMIT").startswith("ERR|INVALID_STATE|")
            assert cli.cmd("MIGRATE_COMMIT").startswith("ERR|INVALID_STATE|")
            assert cli.cmd(f"MIGRATE_BEGIN|{b64('NovaMestraV2!456')}").startswith("ERR|ALREADY_MIGRATED|")

            assert cli.cmd(f"AUTH_V2|{b64('NovaMestraV2!456')}") == "OK"
            # Base64 contendo NUL embutido deve ser rejeitado
            assert cli.cmd(f"ADD_V2|{b64('abc\x00def')}|{b64('u')}|{b64('p')}").startswith("ERR|INVALID_INPUT|")
            # Tamanho maximo exato (49, 49, 511) deve passar; 512 deve falhar
            max_srv = "S" * 49
            max_usr = "U" * 49
            max_pwd = "P" * 511
            r_max = cli.cmd(f"ADD_V2|{b64(max_srv)}|{b64(max_usr)}|{b64(max_pwd)}")
            assert r_max.startswith("OK|"), r_max
            assert cli.cmd(f"ADD_V2|{b64('X')}|{b64('Y')}|{b64('P' * 512)}").startswith("ERR|INVALID_INPUT|")

            # LOCK_V2 bloqueia CRUD subsequente
            assert cli.cmd("LOCK_V2") == "OK"
            assert cli.cmd(f"ADD_V2|{b64('A')}|{b64('B')}|{b64('C')}").startswith("ERR|INVALID_STATE|")
            assert cli.cmd("QUIT") == "OK"
            assert cli.close() == 0

            # 9. Protecao contra Lost Update (Processo A vs Processo B)
            cli_a = SessionClient(env)
            cli_b = SessionClient(env)
            assert cli_a.cmd(f"AUTH_V2|{b64('NovaMestraV2!456')}") == "OK"
            assert cli_b.cmd(f"AUTH_V2|{b64('NovaMestraV2!456')}") == "OK"

            r_a = cli_a.cmd(f"ADD_V2|{b64('FromA')}|{b64('userA')}|{b64('PassA!123')}")
            assert r_a.startswith("OK|"), r_a

            r_b = cli_b.cmd(f"ADD_V2|{b64('FromB')}|{b64('userB')}|{b64('PassB!123')}")
            assert r_b.startswith("ERR|VAULT_CONFLICT|"), r_b

            assert cli_a.close() == 0
            assert cli_b.close() == 0

            cli_chk = SessionClient(env)
            assert cli_chk.cmd(f"AUTH_V2|{b64('NovaMestraV2!456')}") == "OK"
            items = cli_chk.cmd_multiline("LIST_V2")
            services = [unb64(line.split("|")[2]) for line in items if line.startswith("ITEM|")]
            assert "FromA" in services and "FromB" not in services, services
            assert cli_chk.close() == 0
        finally:
            sim_adv.stop()

        # 10. Fase 3.10.4.1.3-D: VAULT_HW_POLICY, PROBE_PROTO, HW_CLIENT_CONFIG e PICO_INFO
        sim_leg = PicoWSimulator(master_key=b"\xcc" * 32, mode="normal")
        env["PICO_SERIAL_PORT"] = sim_leg.start()
        try:
            cli_d = SessionClient(env)
            assert cli_d.cmd("VAULT_HW_POLICY") == "OK|LEGACY_UPGRADE_REQUIRED"
            assert cli_d.cmd("PROBE_PROTO") == "OK|PICOV02_LEGACY"
            id_dir = os.path.join(tmp_home, "pico_hosts_ipc")
            assert cli_d.cmd(f"HW_CLIENT_CONFIG|{b64(id_dir)}|{b64('default')}") == "OK"
            assert cli_d.close() == 0
        finally:
            sim_leg.stop()

        # Mini responder PICOV02M:01 apenas para PROBE_PROTO e PICO_INFO via PTY
        import pty, threading
        mfd, sfd = pty.openpty()
        sname = os.ttyname(sfd)
        stop_ev = threading.Event()
        fake_pub = bytes.fromhex("11" * 32)
        def _cand_info_srv():
            buf = b""
            while not stop_ev.is_set():
                r, _, _ = __import__("select").select([mfd], [], [], 0.05)
                if not r:
                    continue
                chunk = os.read(mfd, 512)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    s = line.decode("ascii", errors="ignore").strip()
                    if s == "INFO":
                        pay = b"CANDIDATE_V2|STATE=READY|RNG_GEN=2|CFG_GEN=1|HOSTS=1|RATCHET_US=15000|LED=1|BOOTSEL=1"
                        os.write(mfd, f"PICOV02M:01:INFO:{len(pay):04x}:{pay.hex()}\n".encode("ascii"))
                    elif s == "PUBKEY":
                        os.write(mfd, f"PICOV02M:01:PUBKEY:0020:{fake_pub.hex()}\n".encode("ascii"))
        t_srv = threading.Thread(target=_cand_info_srv, daemon=True)
        t_srv.start()
        try:
            cli_m = SessionClient(env)
            assert cli_m.cmd(f"PROBE_PROTO|{b64(sname)}") == "OK|PICOV02M"
            pinfo = cli_m.cmd(f"PICO_INFO|{b64(sname)}")
            assert pinfo == f"OK|CANDIDATE_V2|READY|2|1|1|{fake_pub.hex()}", pinfo
            assert cli_m.close() == 0
        finally:
            stop_ev.set()
            t_srv.join(timeout=1.0)
            os.close(sfd)
            os.close(mfd)

    print("[SUCESSO] Todos os testes de integracao IPC V2 (--ipc-v2 e --session) passaram!")


if __name__ == "__main__":
    test_all()
