#!/usr/bin/env python3
"""
Experimentos de Autenticação Mútua (Noise IK / Noise KK) + Simulador de Confirmação Física.
Testa todos os cenários das Seções 9 e 20 com chaves exclusivamente sintéticas.
"""

import os
import pty
import select
import subprocess
import threading
import time

from dissononce.cipher.chachapoly import ChaChaPolyCipher
from dissononce.dh.x25519.x25519 import X25519DH
from dissononce.hash.sha256 import SHA256Hash
from dissononce.processing.handshakepatterns.interactive.IK import IKHandshakePattern
from dissononce.processing.handshakepatterns.interactive.KK import KKHandshakePattern
from dissononce.processing.impl.cipherstate import CipherState
from dissononce.processing.impl.handshakestate import HandshakeState
from dissononce.processing.impl.symmetricstate import SymmetricState

MAGIC = "PICOV02M"
VER = "01"
PROLOGUE = b"PICOV02M_MUTUAL_V1"
SYNTH_KHW = bytes.fromhex("22" * 32)
HOST_BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "host_ik_kk_exp")


class PhysicalPresenceSimulator:
    """Simula política de confirmação física de uso único no dispositivo."""

    def __init__(self):
        self.pending = False
        self.confirmed = False
        self.stuck_held = False
        self.early_press = False
        self.expire_at = 0.0
        self.lock = threading.Lock()

    def press_early(self):
        with self.lock:
            # Pressionado antes de existir solicitação ativa: deve ser ignorado!
            if not self.pending:
                self.early_press = True

    def hold_stuck_button(self):
        with self.lock:
            self.stuck_held = True

    def release_button(self):
        with self.lock:
            self.stuck_held = False

    def request_and_wait(self, auto_confirm_delay=None, timeout_s=0.35) -> bool:
        with self.lock:
            if self.pending or self.stuck_held:
                return False
            self.pending = True
            self.confirmed = False
            self.early_press = False
            self.expire_at = time.monotonic() + timeout_s

        if auto_confirm_delay is not None:
            def _press():
                time.sleep(auto_confirm_delay)
                with self.lock:
                    if self.pending and not self.stuck_held and time.monotonic() <= self.expire_at:
                        self.confirmed = True
            threading.Thread(target=_press, daemon=True).start()

        while time.monotonic() <= self.expire_at:
            with self.lock:
                if self.stuck_held:
                    self.pending = False
                    self.confirmed = False
                    return False
                if self.confirmed:
                    # Uso único: consome e reseta imediatamente
                    self.pending = False
                    self.confirmed = False
                    return True
            time.sleep(0.01)

        with self.lock:
            self.pending = False
            self.confirmed = False
        return False


def format_frame(ftype: str, payload: bytes) -> bytes:
    return f"{MAGIC}:{VER}:{ftype}:{len(payload):04x}:{payload.hex()}\n".encode("ascii")


def parse_frame(line: bytes):
    parts = line.decode("ascii").strip().split(":")
    if len(parts) != 5 or parts[0] != MAGIC or parts[1] != VER:
        raise ValueError("bad frame")
    return parts[2], bytes.fromhex(parts[4])


class MutualPtyResponder:
    def __init__(self, pattern_name: str, dev_s_pair, allowlist_pubs: set,
                 phys: PhysicalPresenceSimulator = None, press_delay=0.03,
                 replay_bank=None, replay_mode=False):
        self.pattern_name = pattern_name
        self.dev_s_pair = dev_s_pair
        self.allowlist_pubs = allowlist_pubs
        self.phys = phys
        self.press_delay = press_delay
        self.replay_bank = replay_bank if replay_bank is not None else {}
        self.replay_mode = replay_mode
        self.master_fd, self.slave_fd = pty.openpty()
        self.slave_name = os.ttyname(self.slave_fd)
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()
        return self.slave_name

    def stop(self):
        self._stop = True
        for fd in (self.master_fd, self.slave_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self.master_fd = None
        self.slave_fd = None
        self._thread.join(timeout=1.0)

    def _readline(self):
        buf = bytearray()
        while not self._stop and self.master_fd is not None:
            r, _, _ = select.select([self.master_fd], [], [], 0.2)
            if not r:
                continue
            ch = os.read(self.master_fd, 1)
            if not ch:
                return None
            if ch == b"\n":
                return bytes(buf)
            buf.extend(ch)
        return None

    def _write(self, data: bytes):
        if self.master_fd is not None:
            os.write(self.master_fd, data)

    def _run(self):
        try:
            line1 = self._readline()
            if not line1:
                return
            ftype, msg1 = parse_frame(line1)
            if ftype != "MSG1":
                return

            if self.replay_mode and "msg2" in self.replay_bank:
                self._write(self.replay_bank["msg2"])
                return

            dh = X25519DH()
            if self.pattern_name == "IK":
                hs = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh)
                hs.initialize(IKHandshakePattern(), False, PROLOGUE, s=self.dev_s_pair)
                hs.read_message(msg1, bytearray())
                # Em Noise IK, hs.rs contém a chave estática do iniciador após MSG1
                if hs.rs is None or hs.rs.data not in self.allowlist_pubs:
                    self._write(format_frame("ERR", b"UNAUTH_HOST"))
                    return
            else:  # KK: responder exige conhecer previamente rs; testa cada host autorizado
                matched_hs = None
                for pub_bytes in self.allowlist_pubs:
                    cand = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh)
                    cand.initialize(KKHandshakePattern(), False, PROLOGUE, s=self.dev_s_pair,
                                    rs=dh.create_public(pub_bytes))
                    try:
                        cand.read_message(msg1, bytearray())
                        matched_hs = cand
                        break
                    except Exception:
                        continue
                if matched_hs is None:
                    self._write(format_frame("ERR", b"UNAUTH_HOST"))
                    return
                hs = matched_hs

            msg2_buf = bytearray()
            cs_recv, cs_send = hs.write_message(b"", msg2_buf)
            frame2 = format_frame("MSG2", bytes(msg2_buf))
            self.replay_bank["msg2"] = frame2
            self._write(frame2)

            line2 = self._readline()
            if not line2:
                return
            ftype2, tr_req = parse_frame(line2)
            if ftype2 != "TR_REQ":
                return
            pt = cs_recv.decrypt_with_ad(b"", tr_req)
            if pt != b"GET_KHW":
                return

            if self.phys is not None:
                if not self.phys.request_and_wait(auto_confirm_delay=self.press_delay, timeout_s=0.30):
                    self._write(format_frame("ERR", b"PHYS_DENIED"))
                    return

            self._write(format_frame("TR_RESP", cs_send.encrypt_with_ad(b"", SYNTH_KHW)))
        except Exception:
            try:
                self._write(format_frame("ERR", b"HANDSHAKE_FAIL"))
            except Exception:
                pass


def run_client(pattern: str, pty_path: str, host_priv: bytes, dev_pub: bytes, timeout_ms: int = 800):
    return subprocess.run(
        [HOST_BIN, pattern, pty_path, host_priv.hex(), dev_pub.hex(), str(timeout_ms)],
        capture_output=True, text=True, timeout=5
    )


def main():
    dh = X25519DH()
    dev_s = dh.generate_keypair()
    fake_dev_s = dh.generate_keypair()
    host1_s = dh.generate_keypair()
    host2_s = dh.generate_keypair()
    unauth_s = dh.generate_keypair()
    allowlist = {host1_s.public.data, host2_s.public.data}
    replay_bank = {}

    for pat in ("IK", "KK"):
        # 1. Host 1 autorizado
        sim = MutualPtyResponder(pat, dev_s, allowlist, replay_bank=replay_bank)
        res = run_client(pat, sim.start(), host1_s.private.data, dev_s.public.data)
        sim.stop()
        assert res.returncode == 0 and f"OK_KHW:{SYNTH_KHW.hex()}" in res.stdout
        print(f"[OK] {pat}: Host 1 autorizado")

        # 2. Segundo host autorizado
        sim = MutualPtyResponder(pat, dev_s, allowlist)
        res = run_client(pat, sim.start(), host2_s.private.data, dev_s.public.data)
        sim.stop()
        assert res.returncode == 0
        print(f"[OK] {pat}: Segundo host autorizado")

        # 3. Host não autorizado
        sim = MutualPtyResponder(pat, dev_s, allowlist)
        res = run_client(pat, sim.start(), unauth_s.private.data, dev_s.public.data)
        sim.stop()
        assert res.returncode != 0
        print(f"[OK] {pat}: Host não autorizado rejeitado (rc={res.returncode})")

        # 4. Chave privada incorreta / substituída
        sim = MutualPtyResponder(pat, dev_s, allowlist)
        res = run_client(pat, sim.start(), unauth_s.private.data, fake_dev_s.public.data)
        sim.stop()
        assert res.returncode != 0
        print(f"[OK] {pat}: Chave pública substituída / privada incorreta rejeitada")

        # 5. Dispositivo falso
        sim = MutualPtyResponder(pat, fake_dev_s, allowlist)
        res = run_client(pat, sim.start(), host1_s.private.data, dev_s.public.data)
        sim.stop()
        assert res.returncode != 0
        print(f"[OK] {pat}: Dispositivo falso rejeitado")

        # 6. Replay
        sim = MutualPtyResponder(pat, dev_s, allowlist, replay_bank=replay_bank, replay_mode=True)
        res = run_client(pat, sim.start(), host1_s.private.data, dev_s.public.data)
        sim.stop()
        assert res.returncode != 0
        print(f"[OK] {pat}: Replay rejeitado")

        # 7. Revogação simulada (remove host1 da allowlist)
        revoked_allowlist = {host2_s.public.data}
        sim = MutualPtyResponder(pat, dev_s, revoked_allowlist)
        res = run_client(pat, sim.start(), host1_s.private.data, dev_s.public.data)
        sim.stop()
        assert res.returncode != 0
        print(f"[OK] {pat}: Host revogado rejeitado")

    # 8. Testes de Confirmação Física Simulada (com Noise IK)
    phys = PhysicalPresenceSimulator()

    # Confirmação válida
    sim = MutualPtyResponder("IK", dev_s, allowlist, phys=phys, press_delay=0.03)
    res = run_client("IK", sim.start(), host1_s.private.data, dev_s.public.data)
    sim.stop()
    assert res.returncode == 0
    print("[OK] Confirmação física válida autorizou 1 operação")

    # Reutilização da confirmação anterior (sem pressionar novamente) -> falha por timeout
    sim = MutualPtyResponder("IK", dev_s, allowlist, phys=phys, press_delay=None)
    res = run_client("IK", sim.start(), host1_s.private.data, dev_s.public.data, timeout_ms=800)
    sim.stop()
    assert res.returncode != 0
    print("[OK] Tentativa de reutilização / ausência de confirmação rejeitada")

    # Confirmação antecipada (antes da requisição)
    phys.press_early()
    sim = MutualPtyResponder("IK", dev_s, allowlist, phys=phys, press_delay=None)
    res = run_client("IK", sim.start(), host1_s.private.data, dev_s.public.data, timeout_ms=800)
    sim.stop()
    assert res.returncode != 0
    print("[OK] Confirmação antecipada ignorada / rejeitada")

    # Pressionamento contínuo (botão preso)
    phys.hold_stuck_button()
    sim = MutualPtyResponder("IK", dev_s, allowlist, phys=phys, press_delay=0.03)
    res = run_client("IK", sim.start(), host1_s.private.data, dev_s.public.data, timeout_ms=800)
    sim.stop()
    phys.release_button()
    assert res.returncode != 0
    print("[OK] Pressionamento contínuo (botão preso) rejeitado")

    # Solicitações simultâneas: segunda deve ser rejeitada
    results = []
    sim1 = MutualPtyResponder("IK", dev_s, allowlist, phys=phys, press_delay=0.12)
    sim2 = MutualPtyResponder("IK", dev_s, allowlist, phys=phys, press_delay=0.12)
    p1, p2 = sim1.start(), sim2.start()
    t1 = threading.Thread(target=lambda: results.append(("1", run_client("IK", p1, host1_s.private.data, dev_s.public.data).returncode)))
    t2 = threading.Thread(target=lambda: results.append(("2", run_client("IK", p2, host1_s.private.data, dev_s.public.data).returncode)))
    t1.start(); time.sleep(0.03); t2.start()
    t1.join(); t2.join()
    sim1.stop(); sim2.stop()
    rcs = sorted(rc for _, rc in results)
    assert rcs[0] == 0 and rcs[1] != 0, f"Esperado 1 sucesso e 1 rejeição simultânea: {results}"
    print("[OK] Solicitações simultâneas: apenas 1 autorizada, segunda rejeitada")

    print("SUCESSO_TOTAL_IK_KK_PHYSICAL")


if __name__ == "__main__":
    main()
