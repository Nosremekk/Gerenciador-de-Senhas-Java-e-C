#!/usr/bin/env python3
"""
Suíte de validação independente e adversarial para Noise_NK_25519_ChaChaPoly_SHA256:
- Vetores oficiais Noise (dissononce)
- Interoperabilidade cruzada bidirecional (Noise-C <-> dissononce)
- 16 testes adversariais sobre PTY e stdio
"""

import binascii
import os
import pty
import select
import subprocess
import sys
import threading
import time

from dissononce.cipher.chachapoly import ChaChaPolyCipher
from dissononce.dh.x25519.private import PrivateKey
from dissononce.dh.x25519.x25519 import X25519DH
from dissononce.hash.sha256 import SHA256Hash
from dissononce.processing.handshakepatterns.interactive.NK import NKHandshakePattern
from dissononce.processing.impl.cipherstate import CipherState
from dissononce.processing.impl.handshakestate import HandshakeState
from dissononce.processing.impl.symmetricstate import SymmetricState

PROTO_MAGIC = "PICOV02N"
PROTO_VER = "01"
PROLOGUE = b"PICOV02N_EXP_V1"
SYNTH_KHW = bytes.fromhex("11" * 32)
HOST_BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "host_nk_client")


def new_dissononce_nk(role_initiator: bool, rs_pub=None, s_pair=None, prologue=PROLOGUE):
    dh = X25519DH()
    cipher = ChaChaPolyCipher()
    hsh = SHA256Hash()
    hs = HandshakeState(SymmetricState(CipherState(cipher), hsh), dh)
    hs.initialize(NKHandshakePattern(), role_initiator, prologue, s=s_pair, rs=rs_pub)
    return hs


def format_frame(ftype: str, payload: bytes, ver: str = PROTO_VER) -> bytes:
    return f"{PROTO_MAGIC}:{ver}:{ftype}:{len(payload):04x}:{payload.hex()}\n".encode("ascii")


def parse_frame(line: bytes):
    s = line.decode("ascii").strip()
    parts = s.split(":")
    if len(parts) != 5 or parts[0] != PROTO_MAGIC or parts[1] != PROTO_VER:
        raise ValueError(f"Bad frame: {s}")
    ftype = parts[2]
    dlen = int(parts[3], 16)
    raw = bytes.fromhex(parts[4])
    if len(raw) != dlen:
        raise ValueError("Length mismatch")
    return ftype, raw


class PtyDissononceResponder:
    def __init__(self, s_pair, mode="normal", synth_khw=SYNTH_KHW, replay_bank=None):
        self.s_pair = s_pair
        self.mode = mode
        self.synth_khw = synth_khw
        self.replay_bank = replay_bank if replay_bank is not None else {}
        self.captured_frames = []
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
        self.captured_frames.append(data)
        if self.master_fd is not None:
            os.write(self.master_fd, data)

    def _run(self):
        try:
            hs = new_dissononce_nk(False, s_pair=self.s_pair)
            line1 = self._readline()
            if not line1:
                return
            self.captured_frames.append(line1)
            ftype, msg1 = parse_frame(line1)
            assert ftype == "MSG1"

            if self.mode == "timeout":
                time.sleep(1.5)
                return
            if self.mode == "disconnect":
                os.close(self.master_fd)
                self.master_fd = None
                return
            if self.mode == "oversized":
                self._write(b"PICOV02N:01:MSG2:0100:" + b"aa" * 300 + b"\n")
                return
            if self.mode == "bad_version":
                self._write(format_frame("MSG2", b"\x00" * 48, ver="99"))
                return
            if self.mode == "truncate":
                self._write(b"PICOV02N:01:MSG2:0030:abcd")
                return
            if self.mode == "reorder":
                self._write(format_frame("TR_RESP", b"\x00" * 48))
                return
            if self.mode == "zero_ephemeral":
                self._write(format_frame("MSG2", b"\x00" * 48))
                return
            if self.mode == "full_replay" and "msg2" in self.replay_bank:
                self._write(self.replay_bank["msg2"])
                self._readline()
                self._write(self.replay_bank["tr_resp"])
                return
            if self.mode == "partial_replay" and "msg2" in self.replay_bank:
                self._write(self.replay_bank["msg2"])
                return

            if self.mode == "mitm":
                # MITM gera outra chave estática falsa
                fake_s = X25519DH().generate_keypair()
                hs = new_dissononce_nk(False, s_pair=fake_s)
                try:
                    hs.read_message(msg1, bytearray())
                except Exception:
                    self._write(format_frame("MSG2", os.urandom(48)))
                    return

            hs.read_message(msg1, bytearray())
            msg2_buf = bytearray()
            cs_recv, cs_send = hs.write_message(b"", msg2_buf)
            msg2_bytes = bytes(msg2_buf)

            if self.mode == "corrupt_tag_msg2":
                corrupted = bytearray(msg2_bytes)
                corrupted[-1] ^= 0x01
                self._write(format_frame("MSG2", bytes(corrupted)))
                return
            if self.mode == "duplicate_msg2":
                f = format_frame("MSG2", msg2_bytes)
                self._write(f)
                self._write(f)
                return

            frame2 = format_frame("MSG2", msg2_bytes)
            self.replay_bank["msg2"] = frame2
            self._write(frame2)

            line2 = self._readline()
            if not line2:
                return
            self.captured_frames.append(line2)
            ftype2, tr_req = parse_frame(line2)
            assert ftype2 == "TR_REQ"
            pt = cs_recv.decrypt_with_ad(b"", tr_req)
            assert pt == b"GET_KHW"

            ct_resp = cs_send.encrypt_with_ad(b"", self.synth_khw)
            if self.mode == "corrupt_ct_tr":
                b = bytearray(ct_resp)
                b[0] ^= 0x80
                ct_resp = bytes(b)
            elif self.mode == "corrupt_tag_tr":
                b = bytearray(ct_resp)
                b[-1] ^= 0x01
                ct_resp = bytes(b)

            frame_resp = format_frame("TR_RESP", ct_resp)
            self.replay_bank["tr_resp"] = frame_resp
            self._write(frame_resp)
        except Exception:
            pass


def run_host_initiator(pty_path: str, rs_pub: bytes, timeout_ms: int = 1000, fail_rng: bool = False):
    cmd = [HOST_BIN, "--initiator-pty", pty_path, rs_pub.hex(), str(timeout_ms)]
    if fail_rng:
        cmd.append("--fail-rng")
    return subprocess.run(cmd, capture_output=True, text=True, timeout=5)


def test_dissononce_official_vector():
    # Vetor Noise_NK_25519_ChaChaPoly_SHA256 de cacophony.txt
    dh = X25519DH()
    rs_priv = bytes.fromhex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")
    rs_pair = dh.generate_keypair(PrivateKey(rs_priv))
    assert rs_pair.public.data.hex() == "31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62"
    e_i_priv = bytes.fromhex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a")
    e_r_priv = bytes.fromhex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b")

    class DeterministicX25519(X25519DH):
        def __init__(self, fixed_priv):
            super().__init__()
            self._fixed = fixed_priv
        def generate_keypair(self, privatekey=None):
            return super().generate_keypair(privatekey or PrivateKey(self._fixed))

    dh_i = DeterministicX25519(e_i_priv)
    dh_r = DeterministicX25519(e_r_priv)
    hs_i = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh_i)
    hs_r = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh_r)
    prologue = bytes.fromhex("4a6f686e2047616c74")
    hs_i.initialize(NKHandshakePattern(), True, prologue, rs=rs_pair.public)
    hs_r.initialize(NKHandshakePattern(), False, prologue, s=rs_pair)

    m1 = bytearray()
    hs_i.write_message(bytes.fromhex("4c756477696720766f6e204d69736573"), m1)
    expected_m1 = "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79448134d00711fdb390a0d178fa008f6d47d2891e5ea18ae136c3b4c23ac384efb0"
    assert m1.hex() == expected_m1, f"M1 mismatch: {m1.hex()}"

    out1 = bytearray()
    hs_r.read_message(bytes(m1), out1)
    assert out1.hex() == "4c756477696720766f6e204d69736573"

    m2 = bytearray()
    cs_r_recv, cs_r_send = hs_r.write_message(bytes.fromhex("4d757272617920526f746862617264"), m2)
    expected_m2 = "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088438ea16e3701bc0d77744f117bee22451c9afa7f4cdbbcff00c04a8ee0913c88"
    assert m2.hex() == expected_m2, f"M2 mismatch: {m2.hex()}"

    out2 = bytearray()
    cs_i_send, cs_i_recv = hs_i.read_message(bytes(m2), out2)
    assert out2.hex() == "4d757272617920526f746862617264"
    assert hs_i.symmetricstate.get_handshake_hash() == hs_r.symmetricstate.get_handshake_hash()
    print("[OK] Vetor oficial cacophony Noise_NK_25519_ChaChaPoly_SHA256 validado em dissononce")


def test_reverse_interop_dissononce_to_noisec():
    dh = X25519DH()
    s_pair = dh.generate_keypair()
    proc = subprocess.Popen(
        [HOST_BIN, "--responder-stdio", s_pair.private.data.hex(), SYNTH_KHW.hex()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        hs = new_dissononce_nk(True, rs_pub=s_pair.public)
        m1 = bytearray()
        hs.write_message(b"", m1)
        proc.stdin.write(format_frame("MSG1", bytes(m1)))
        proc.stdin.flush()

        line2 = proc.stdout.readline()
        ftype, m2 = parse_frame(line2)
        assert ftype == "MSG2"
        cs_send, cs_recv = hs.read_message(m2, bytearray())

        ct_req = cs_send.encrypt_with_ad(b"", b"GET_KHW")
        proc.stdin.write(format_frame("TR_REQ", ct_req))
        proc.stdin.flush()

        line3 = proc.stdout.readline()
        ftype3, tr_resp = parse_frame(line3)
        assert ftype3 == "TR_RESP"
        khw = cs_recv.decrypt_with_ad(b"", tr_resp)
        assert khw == SYNTH_KHW
        proc.wait(timeout=3)
        assert proc.returncode == 0
        print("[OK] Interoperabilidade reversa (dissononce iniciador -> Noise-C respondedor)")
    finally:
        if proc.poll() is None:
            proc.kill()


def main():
    test_dissononce_official_vector()
    test_reverse_interop_dissononce_to_noisec()

    dh = X25519DH()
    s_pair = dh.generate_keypair()
    wrong_pair = dh.generate_keypair()
    replay_bank = {}

    # 1. Captura passiva (2 sessões legítimas)
    captures = []
    for _ in range(2):
        sim = PtyDissononceResponder(s_pair, mode="normal", replay_bank=replay_bank)
        port = sim.start()
        res = run_host_initiator(port, s_pair.public.data)
        sim.stop()
        assert res.returncode == 0, f"Falha sessão normal: {res.stderr}"
        assert f"OK_KHW:{SYNTH_KHW.hex()}" in res.stdout
        captures.append(b"".join(sim.captured_frames))
        assert SYNTH_KHW.hex().encode("ascii") not in captures[-1]
    assert captures[0] != captures[1]
    print("[OK] 1. Captura passiva (sem K_hw em claro e sessões distintas)")

    # 2..15 Cenários adversariais no PTY
    scenarios = [
        ("2. MITM ativo", "mitm", s_pair.public.data, 1000, False),
        ("3. Dispositivo falso", "normal", wrong_pair.public.data, 1000, False),
        ("4. Chave pública substituída", "normal", wrong_pair.public.data, 1000, False),
        ("5. Replay completo", "full_replay", s_pair.public.data, 1000, False),
        ("6. Replay parcial", "partial_replay", s_pair.public.data, 1000, False),
        ("7. Corrupção de ciphertext", "corrupt_ct_tr", s_pair.public.data, 1000, False),
        ("8. Corrupção de tag (MSG2)", "corrupt_tag_msg2", s_pair.public.data, 1000, False),
        ("8b. Corrupção de tag (TR_RESP)", "corrupt_tag_tr", s_pair.public.data, 1000, False),
        ("9. Mensagem truncada", "truncate", s_pair.public.data, 300, False),
        ("10. Mensagem duplicada", "duplicate_msg2", s_pair.public.data, 500, False),
        ("11. Reordenação", "reorder", s_pair.public.data, 500, False),
        ("12. Timeout", "timeout", s_pair.public.data, 200, False),
        ("13. Desconexão", "disconnect", s_pair.public.data, 500, False),
        ("14. Mensagem excessivamente grande", "oversized", s_pair.public.data, 500, False),
        ("15a. Versão incompatível", "bad_version", s_pair.public.data, 500, False),
        ("15b. Efêmera/nonce nulo", "zero_ephemeral", s_pair.public.data, 500, False),
        ("16. Falha de aleatoriedade", "normal", s_pair.public.data, 500, True),
    ]

    for label, mode, pub, tmo, fail_rng in scenarios:
        sim = PtyDissononceResponder(s_pair, mode=mode, replay_bank=replay_bank)
        port = sim.start()
        res = run_host_initiator(port, pub, timeout_ms=tmo, fail_rng=fail_rng)
        sim.stop()
        assert res.returncode != 0, f"{label} deveria ter falhado!"
        assert "OK_KHW:" not in res.stdout
        print(f"[OK] {label} rejeitado (rc={res.returncode})")

    print("SUCESSO_TOTAL_NOISE_NK_SUITE")


if __name__ == "__main__":
    main()
