#!/usr/bin/env python3
"""
FASE 3.10.4.1.1-R4 — Conformidade estrita Noise_IK_25519_ChaChaPoly_SHA256,
interoperabilidade bidirecional (Noise-C <-> dissononce), testes de autorização
e máquina de estados de confirmação física vinculada à sessão e operação.
"""

import hashlib
import os
import subprocess
import sys
import threading
import time

from dissononce.cipher.chachapoly import ChaChaPolyCipher
from dissononce.dh.x25519.private import PrivateKey
from dissononce.dh.x25519.x25519 import X25519DH
from dissononce.hash.sha256 import SHA256Hash
from dissononce.processing.handshakepatterns.interactive.IK import IKHandshakePattern
from dissononce.processing.impl.cipherstate import CipherState
from dissononce.processing.impl.handshakestate import HandshakeState
from dissononce.processing.impl.symmetricstate import SymmetricState

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_auth_and_physical_confirm import (
    HOST_BIN,
    PROLOGUE,
    SYNTH_KHW,
    MutualPtyResponder,
    PhysicalPresenceSimulator,
    format_frame,
    parse_frame,
    run_client,
)


def test_official_noise_ik_vector():
    # Vetor oficial Noise_IK_25519_ChaChaPoly_SHA256 de cacophony.txt (linhas 11492-11527)
    init_s_priv = bytes.fromhex("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1")
    init_e_priv = bytes.fromhex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a")
    resp_s_priv = bytes.fromhex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")
    resp_e_priv = bytes.fromhex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b")
    expected_rs_pub = "31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62"
    prologue = bytes.fromhex("4a6f686e2047616c74")

    class DetX25519(X25519DH):
        def __init__(self, e_priv):
            super().__init__()
            self._e_priv = e_priv
        def generate_keypair(self, privatekey=None):
            return super().generate_keypair(privatekey or PrivateKey(self._e_priv))

    dh_i = DetX25519(init_e_priv)
    dh_r = DetX25519(resp_e_priv)
    init_s = dh_i.generate_keypair(PrivateKey(init_s_priv))
    resp_s = dh_r.generate_keypair(PrivateKey(resp_s_priv))
    assert resp_s.public.data.hex() == expected_rs_pub

    hs_i = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh_i)
    hs_r = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh_r)
    hs_i.initialize(IKHandshakePattern(), True, prologue, s=init_s, rs=resp_s.public)
    hs_r.initialize(IKHandshakePattern(), False, prologue, s=resp_s)

    p1 = bytes.fromhex("4c756477696720766f6e204d69736573")
    c1_exp = "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944718da798efbcd91528520204f904b9bd6c7413dccdc214d951e15253e39987f18146e8cd0873654207148333479d4d16c289f0294b29960a72f48e0b7bba2e89083169825e59642148d492020664ccf7"
    m1 = bytearray()
    hs_i.write_message(p1, m1)
    assert m1.hex() == c1_exp

    out1 = bytearray()
    hs_r.read_message(bytes(m1), out1)
    assert bytes(out1) == p1
    assert hs_r.rs.data == init_s.public.data

    p2 = bytes.fromhex("4d757272617920526f746862617264")
    c2_exp = "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088435361e70b2ed446e6c9ec387d1d6b3b840f194e373979d241b203c4acafccf5"
    m2 = bytearray()
    cs_r_recv, cs_r_send = hs_r.write_message(p2, m2)
    assert m2.hex() == c2_exp

    out2 = bytearray()
    cs_i_send, cs_i_recv = hs_i.read_message(bytes(m2), out2)
    assert bytes(out2) == p2
    assert hs_i.symmetricstate.get_handshake_hash() == hs_r.symmetricstate.get_handshake_hash()

    # Transporte cifrado pós-split
    p3 = bytes.fromhex("462e20412e20486179656b")
    c3_exp = "050e9f3c8fac16b68dbce8f8c4bfbf6617c897f9ada4aa29aa19c8"
    ct3 = cs_i_send.encrypt_with_ad(b"", p3)
    assert ct3.hex() == c3_exp
    assert cs_r_recv.decrypt_with_ad(b"", ct3) == p3
    print("[OK] Vetor oficial cacophony Noise_IK_25519_ChaChaPoly_SHA256 validado byte-a-byte")


def test_reverse_interop_ik_dissononce_to_noisec():
    dh = X25519DH()
    dev_s = dh.generate_keypair()
    host_s = dh.generate_keypair()
    other_s = dh.generate_keypair()

    # 1. Host autorizado
    proc = subprocess.Popen(
        [HOST_BIN, "--responder-ik-stdio", dev_s.private.data.hex(), host_s.public.data.hex(), SYNTH_KHW.hex()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        hs = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh)
        hs.initialize(IKHandshakePattern(), True, PROLOGUE, s=host_s, rs=dev_s.public)
        m1 = bytearray()
        hs.write_message(b"", m1)
        proc.stdin.write(format_frame("MSG1", bytes(m1)))
        proc.stdin.flush()

        ftype, m2 = parse_frame(proc.stdout.readline())
        assert ftype == "MSG2"
        cs_send, cs_recv = hs.read_message(m2, bytearray())
        proc.stdin.write(format_frame("TR_REQ", cs_send.encrypt_with_ad(b"", b"GET_KHW")))
        proc.stdin.flush()

        ftype3, tr = parse_frame(proc.stdout.readline())
        assert ftype3 == "TR_RESP"
        assert cs_recv.decrypt_with_ad(b"", tr) == SYNTH_KHW
        proc.wait(timeout=3)
        assert proc.returncode == 0
        print("[OK] Interop reversa IK (dissononce iniciador -> Noise-C respondedor)")
    finally:
        if proc.poll() is None:
            proc.kill()

    # 2. Host não autorizado tentando se passar pelo servidor Noise-C
    proc2 = subprocess.Popen(
        [HOST_BIN, "--responder-ik-stdio", dev_s.private.data.hex(), host_s.public.data.hex(), SYNTH_KHW.hex()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        hs2 = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh)
        hs2.initialize(IKHandshakePattern(), True, PROLOGUE, s=other_s, rs=dev_s.public)
        m1 = bytearray()
        hs2.write_message(b"", m1)
        proc2.stdin.write(format_frame("MSG1", bytes(m1)))
        proc2.stdin.flush()
        ftype, payload = parse_frame(proc2.stdout.readline())
        assert ftype == "ERR" and payload == b"UNAUTH_HOST"
        proc2.wait(timeout=3)
        assert proc2.returncode != 0
        print("[OK] Interop reversa IK rejeitou host não autorizado na allowlist")
    finally:
        if proc2.poll() is None:
            proc2.kill()


def test_bound_session_and_operation_state_machine():
    # Garante que autorização física vinculada a (sessao_id, op_hash) não serve para outra sessão/operação
    class BoundPhysicalPolicy:
        def __init__(self):
            self.state = "IDLE"
            self.bound_session = None
            self.bound_op = None
        def authenticate_host(self, sess_id):
            self.state = "HOST_AUTHENTICATED"
            self.bound_session = sess_id
            self.bound_op = None
        def request_op(self, sess_id, op_name, confirm_press=True):
            if self.state != "HOST_AUTHENTICATED" or sess_id != self.bound_session:
                return False
            self.state = "WAIT_PHYSICAL_CONFIRMATION"
            self.bound_op = hashlib.sha256(f"{sess_id}:{op_name}".encode()).digest()
            if not confirm_press:
                self.state = "ERROR"
                return False
            self.state = "AUTHORIZED_ONCE"
            return True
        def execute_op(self, sess_id, op_name):
            expected = hashlib.sha256(f"{sess_id}:{op_name}".encode()).digest()
            if self.state != "AUTHORIZED_ONCE" or sess_id != self.bound_session or expected != self.bound_op:
                self.state = "ERROR"
                return False
            self.state = "OPERATION_EXECUTED"
            self.bound_op = None
            return True

    pol = BoundPhysicalPolicy()
    pol.authenticate_host("sess-A")
    assert pol.request_op("sess-A", "GET_KHW", confirm_press=True)
    # Tentativa de alterar operação após confirmação física
    assert not pol.execute_op("sess-A", "PAIR_NEW_HOST")

    pol2 = BoundPhysicalPolicy()
    pol2.authenticate_host("sess-A")
    assert pol2.request_op("sess-A", "GET_KHW", confirm_press=True)
    # Tentativa de usar confirmação em outra sessão
    assert not pol2.execute_op("sess-B", "GET_KHW")

    pol3 = BoundPhysicalPolicy()
    pol3.authenticate_host("sess-A")
    assert pol3.request_op("sess-A", "GET_KHW", confirm_press=True)
    assert pol3.execute_op("sess-A", "GET_KHW")
    # Reuso da mesma confirmação
    assert not pol3.execute_op("sess-A", "GET_KHW")
    print("[OK] Máquina de estados vincula confirmação física à sessão e operação específicas")


def main():
    test_official_noise_ik_vector()
    test_reverse_interop_ik_dissononce_to_noisec()
    test_bound_session_and_operation_state_machine()
    print("SUCESSO_NOISE_IK_R4")


if __name__ == "__main__":
    main()
