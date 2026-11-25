#!/usr/bin/env python3
"""Harness temporário USB CDC para validar o firmware candidato RP2040 (Fase 3.10.4.1.2-B)."""

import argparse
import hashlib
import os
import select
import termios
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from dissononce.cipher.chachapoly import ChaChaPolyCipher
from dissononce.dh.x25519.x25519 import KeyPair, PrivateKey, PublicKey, X25519DH
from dissononce.hash.sha256 import SHA256Hash
from dissononce.processing.handshakepatterns.interactive.IK import IKHandshakePattern
from dissononce.processing.impl.handshakestate import HandshakeState
from dissononce.processing.impl.symmetricstate import SymmetricState
from dissononce.processing.impl.cipherstate import CipherState

MAGIC = "PICOV02M"
VER = "01"
PROLOGUE = b"PICOV02M_MUTUAL_V1"


def format_frame(ftype: str, payload: bytes) -> bytes:
    return f"{MAGIC}:{VER}:{ftype}:{len(payload):04x}:{payload.hex()}\n".encode("ascii")


def parse_frame(line: str) -> tuple[str, bytes]:
    parts = line.strip().split(":", 4)
    if len(parts) != 5 or parts[0] != MAGIC or parts[1] != VER:
        raise ValueError(f"Frame inválido: {line!r}")
    ftype = parts[2]
    exp_len = int(parts[3], 16)
    raw = bytes.fromhex(parts[4])
    if len(raw) != exp_len:
        raise ValueError(f"Tamanho inválido: esperado {exp_len}, obtido {len(raw)}")
    return ftype, raw


class PicoLink:
    def __init__(self, port: str):
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(self.fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        termios.tcflush(self.fd, termios.TCIOFLUSH)
        self.buf = bytearray()

    def send_raw(self, data: bytes) -> None:
        total = 0
        while total < len(data):
            _, w, _ = select.select([], [self.fd], [], 2.0)
            if not w:
                raise TimeoutError("Timeout ao escrever na USB CDC")
            total += os.write(self.fd, data[total:])

    def send_cmd(self, cmd: str) -> None:
        self.send_raw((cmd + "\n").encode("ascii"))

    def read_line(self, timeout_s: float = 5.0) -> str:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            nl = self.buf.find(b"\n")
            if nl >= 0:
                raw = bytes(self.buf[: nl + 1])
                del self.buf[: nl + 1]
                line = raw.decode("ascii", errors="replace").strip()
                if line:
                    return line
                continue
            rem = max(0.05, deadline - time.monotonic())
            r, _, _ = select.select([self.fd], [], [], rem)
            if r:
                chunk = os.read(self.fd, 1024)
                if chunk:
                    self.buf.extend(chunk)
        raise TimeoutError(f"Timeout aguardando linha após {timeout_s}s")

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def ensure_keypair(path: Path) -> tuple[bytes, bytes]:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        priv = bytes.fromhex(path.read_text().strip())
        k = X25519PrivateKey.from_private_bytes(priv)
    else:
        k = X25519PrivateKey.generate()
        priv = k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        path.write_text(priv.hex() + "\n")
    pub = k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, pub


def get_dev_pubkey(link: PicoLink) -> bytes:
    link.send_cmd("PUBKEY")
    ftype, pay = parse_frame(link.read_line(3.0))
    if ftype != "PUBKEY" or len(pay) != 32:
        raise RuntimeError(f"Resposta PUBKEY inesperada: {ftype} {pay!r}")
    return pay


def noise_ik_session(
    link: PicoLink,
    host_priv: bytes,
    dev_pub: bytes,
    op_str: str,
    wait_s: float = 5.0,
) -> tuple[str, bytes]:
    dh = X25519DH()
    cipher = ChaChaPolyCipher()
    hs = HandshakeState(
        SymmetricState(CipherState(cipher), SHA256Hash()),
        dh,
    )
    local_kp = KeyPair(PublicKey(X25519PrivateKey.from_private_bytes(host_priv).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)), PrivateKey(host_priv))
    hs.initialize(
        IKHandshakePattern(),
        True,
        PROLOGUE,
        s=local_kp,
        rs=PublicKey(dev_pub),
    )

    msg1 = bytearray()
    hs.write_message(b"", msg1)
    t0 = time.monotonic()
    link.send_raw(format_frame("MSG1", bytes(msg1)))

    ftype, pay = parse_frame(link.read_line(4.0))
    if ftype == "ERR":
        return "ERR", pay
    if ftype != "MSG2":
        raise RuntimeError(f"Esperado MSG2, obtido {ftype}")

    send_c, recv_c = hs.read_message(pay, bytearray())
    t_hs = (time.monotonic() - t0) * 1000.0

    ct_req = send_c.encrypt_with_ad(b"", op_str.encode("ascii"))
    t1 = time.monotonic()
    link.send_raw(format_frame("TR_REQ", ct_req))

    ftype2, pay2 = parse_frame(link.read_line(wait_s))
    t_op = (time.monotonic() - t1) * 1000.0
    if ftype2 == "ERR":
        print(f"[INFO] handshake={t_hs:.2f}ms op_wait={t_op:.2f}ms")
        return "ERR", pay2
    if ftype2 != "TR_RESP":
        raise RuntimeError(f"Esperado TR_RESP, obtido {ftype2}")

    plain = recv_c.decrypt_with_ad(b"", pay2)
    print(f"[INFO] handshake={t_hs:.2f}ms op_wait={t_op:.2f}ms")
    return "TR_RESP", plain


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default="/dev/ttyACM0")
    ap.add_argument("--key-dir", default="/tmp/pico_cand_keys")
    sub = ap.add_subparsers(dest="cmd", required=True)

    for simple in ["info", "pubkey", "selftest", "bench", "factory-reset"]:
        sub.add_parser(simple)

    p_kg = sub.add_parser("keygen")
    p_kg.add_argument("--name", required=True)

    sub.add_parser("provision")

    p_add = sub.add_parser("host-add")
    p_add.add_argument("--role", choices=["admin", "user"], required=True)
    p_add.add_argument("--pub-hex", required=True)

    p_pop = sub.add_parser("confirm-pop")
    p_pop.add_argument("--name", required=True)

    p_list = sub.add_parser("host-list")
    p_list.add_argument("--name", default="admin1")

    p_rev = sub.add_parser("host-revoke")
    p_rev.add_argument("--id", type=int, required=True)

    p_auth = sub.add_parser("auth-ok")
    p_auth.add_argument("--name", default="admin1")

    sub.add_parser("auth-unknown")

    p_arev = sub.add_parser("auth-revoked")
    p_arev.add_argument("--name", required=True)

    p_to = sub.add_parser("test-timeout")
    p_to.add_argument("--name", default="admin1")

    args = ap.parse_args()
    kdir = Path(args.key_dir)

    if args.cmd == "keygen":
        _, pub = ensure_keypair(kdir / f"{args.name}.key")
        print(f"[KEYGEN] name={args.name} pub={pub.hex()}")
        return

    link = PicoLink(args.port)
    try:
        if args.cmd in ("info", "pubkey", "selftest", "bench"):
            link.send_cmd(args.cmd.upper())
            tmo = 10.0 if args.cmd in ("selftest", "bench") else 3.0
            ftype, pay = parse_frame(link.read_line(tmo))
            if args.cmd == "pubkey":
                print(f"[{ftype}] {pay.hex()}")
            else:
                print(f"[{ftype}] {pay.decode('ascii', errors='replace')}")
            return

        if args.cmd == "provision":
            _, adm_pub = ensure_keypair(kdir / "admin1.key")
            seed = os.urandom(32)
            print("[AÇÃO] Pressione e solte o botão BOOTSEL do Pico em até 10s para confirmar PROVISION...")
            link.send_cmd(f"PROVISION:{seed.hex()}{adm_pub.hex()}")
            ftype, pay = parse_frame(link.read_line(13.0))
            print(f"[{ftype}] {pay.decode('ascii', errors='replace')}")
            return

        if args.cmd == "factory-reset":
            print("[AÇÃO] FACTORY_RESET reforçado: execute 2 ciclos completos de BOOTSEL (pressionar+soltar, aguardar 3 piscadas, pressionar+soltar novamente)...")
            link.send_cmd("FACTORY_RESET")
            ftype, pay = parse_frame(link.read_line(20.0))
            print(f"[{ftype}] {pay.decode('ascii', errors='replace')}")
            return

        dev_pub = get_dev_pubkey(link)
        print(f"[DEV_PUB] {dev_pub.hex()}")

        if args.cmd == "host-add":
            priv, _ = ensure_keypair(kdir / "admin1.key")
            role_num = "1" if args.role == "admin" else "2"
            print("[AÇÃO] Pressione e solte BOOTSEL em até 10s para confirmar HOST_ADD...")
            rt, rp = noise_ik_session(link, priv, dev_pub, f"HOST_ADD:{role_num}:{args.pub_hex}", wait_s=13.0)
            print(f"[{rt}] {rp.decode('ascii', errors='replace')}")
        elif args.cmd == "confirm-pop":
            priv, _ = ensure_keypair(kdir / f"{args.name}.key")
            rt, rp = noise_ik_session(link, priv, dev_pub, "CONFIRM_POP", wait_s=5.0)
            print(f"[{rt}] {rp.decode('ascii', errors='replace')}")
        elif args.cmd == "host-list":
            priv, _ = ensure_keypair(kdir / f"{args.name}.key")
            rt, rp = noise_ik_session(link, priv, dev_pub, "HOST_LIST", wait_s=5.0)
            print(f"[{rt}] {rp.decode('ascii', errors='replace')}")
        elif args.cmd == "host-revoke":
            priv, _ = ensure_keypair(kdir / "admin1.key")
            print("[AÇÃO] Pressione e solte BOOTSEL em até 10s para confirmar HOST_REVOKE...")
            rt, rp = noise_ik_session(link, priv, dev_pub, f"HOST_REVOKE:{args.id}", wait_s=13.0)
            print(f"[{rt}] {rp.decode('ascii', errors='replace')}")
        elif args.cmd == "auth-ok":
            priv, _ = ensure_keypair(kdir / f"{args.name}.key")
            print("[AÇÃO] Pressione e solte BOOTSEL em até 10s para confirmar GET_KHW...")
            rt, rp = noise_ik_session(link, priv, dev_pub, "GET_KHW", wait_s=13.0)
            if rt == "TR_RESP":
                print(f"[OK] K_hw sintético recebido ({len(rp)} bytes), sha256_prefix={hashlib.sha256(rp).hexdigest()[:16]}")
            else:
                print(f"[{rt}] {rp.decode('ascii', errors='replace')}")
        elif args.cmd == "auth-unknown":
            k = X25519PrivateKey.generate()
            priv = k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            rt, rp = noise_ik_session(link, priv, dev_pub, "HOST_LIST", wait_s=5.0)
            print(f"[{rt}] {rp.decode('ascii', errors='replace')}")
        elif args.cmd == "auth-revoked":
            priv, _ = ensure_keypair(kdir / f"{args.name}.key")
            rt, rp = noise_ik_session(link, priv, dev_pub, "HOST_LIST", wait_s=5.0)
            print(f"[{rt}] {rp.decode('ascii', errors='replace')}")
        elif args.cmd == "test-timeout":
            priv, _ = ensure_keypair(kdir / f"{args.name}.key")
            print("[AÇÃO] NÃO pressione BOOTSEL — aguardando timeout de 10s...")
            rt, rp = noise_ik_session(link, priv, dev_pub, "GET_KHW", wait_s=14.0)
            print(f"[{rt}] {rp.decode('ascii', errors='replace')}")
    finally:
        link.close()


if __name__ == "__main__":
    main()
