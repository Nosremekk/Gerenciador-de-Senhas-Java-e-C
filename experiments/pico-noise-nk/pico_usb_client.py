#!/usr/bin/env python3
"""
FASE 3.10.4.1.1-R5.2 — Harness Experimental USB CDC (Noise_IK + BOOTSEL + DRBG)
Uso exclusivo com dados SINTÉTICOS para validação do firmware experimental RP2040.
Não integra com o backend de produção nem acessa cofres reais.
"""

import argparse
import glob
import os
import select
import subprocess
import sys
import termios
import time

from dissononce.cipher.chachapoly import ChaChaPolyCipher
from dissononce.dh.x25519.private import PrivateKey
from dissononce.dh.x25519.public import PublicKey
from dissononce.dh.x25519.x25519 import X25519DH
from dissononce.hash.sha256 import SHA256Hash
from dissononce.processing.handshakepatterns.interactive.IK import IKHandshakePattern
from dissononce.processing.impl.cipherstate import CipherState
from dissononce.processing.impl.handshakestate import HandshakeState
from dissononce.processing.impl.symmetricstate import SymmetricState

PROLOGUE = b"PICOV02M_MUTUAL_V1"
SYNTH_DEV_PUB = bytes.fromhex("31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62")
SYNTH_HOST1_PRIV = bytes([0x11] * 32)
SYNTH_HOST2_PRIV = bytes([0x22] * 32)
SYNTH_UNAUTH_PRIV = bytes([0x99] * 32)
SYNTH_KHW = bytes([0x33] * 32)


def format_frame(ftype: str, payload: bytes) -> bytes:
    return f"PICOV02M:01:{ftype}:{len(payload):04x}:{payload.hex()}\n".encode("ascii")


def parse_frame(raw: bytes):
    line = raw.decode("ascii", errors="replace").strip()
    parts = line.split(":", 4)
    if len(parts) != 5 or parts[0] != "PICOV02M" or parts[1] != "01":
        raise ValueError(f"Frame inválido: {line!r}")
    ftype = parts[2]
    elen = int(parts[3], 16)
    payload = bytes.fromhex(parts[4])
    if len(payload) != elen:
        raise ValueError(f"Tamanho inconsistente: {len(payload)} != {elen}")
    return ftype, payload


class SerialLink:
    def __init__(self, port: str):
        self.port = port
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

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def write_line(self, data: bytes):
        total = 0
        while total < len(data):
            _, w, _ = select.select([], [self.fd], [], 2.0)
            if not w:
                raise TimeoutError("Timeout ao escrever na USB CDC")
            total += os.write(self.fd, data[total:])

    def read_line(self, timeout_s: float = 5.0) -> bytes:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            nl = self.buf.find(b"\n")
            if nl >= 0:
                line = bytes(self.buf[: nl + 1])
                del self.buf[: nl + 1]
                if line.strip():
                    return line
                continue
            rem = max(0.05, deadline - time.monotonic())
            r, _, _ = select.select([self.fd], [], [], rem)
            if r:
                chunk = os.read(self.fd, 1024)
                if not chunk:
                    raise EOFError("USB CDC desconectada")
                self.buf.extend(chunk)
        raise TimeoutError(f"Timeout aguardando resposta ({timeout_s}s)")


def cmd_list_ports():
    ports = sorted(glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*"))
    print("Portas seriais:", ports if ports else "nenhuma")
    res = subprocess.run(["lsusb"], capture_output=True, text=True, check=False)
    for line in res.stdout.splitlines():
        if any(k in line.lower() for k in ("2e8a", "pico", "raspberry")):
            print("USB:", line)


def cmd_info(link: SerialLink):
    link.write_line(b"INFO\n")
    ftype, pay = parse_frame(link.read_line(3.0))
    print(f"[{ftype}] {pay.decode('ascii', errors='replace')}")
    return pay.decode("ascii", errors="replace")


def cmd_pubkey(link: SerialLink) -> bytes:
    link.write_line(b"PUBKEY\n")
    ftype, pay = parse_frame(link.read_line(3.0))
    if ftype == "ERR":
        raise RuntimeError(f"PUBKEY falhou: {pay.decode('ascii', errors='replace')}")
    assert ftype == "PUBKEY" and len(pay) == 32
    print(f"[PUBKEY] {pay.hex()}")
    return pay


def cmd_selftest(link: SerialLink):
    link.write_line(b"SELFTEST\n")
    ftype, pay = parse_frame(link.read_line(10.0))
    txt = pay.decode("ascii", errors="replace")
    print(f"[{ftype}] {txt}")
    assert ftype == "SELFTEST" and txt.startswith("PASS;"), f"Falha no autoteste RP2040: {txt}"


def cmd_bench(link: SerialLink):
    link.write_line(b"BENCH\n")
    ftype, pay = parse_frame(link.read_line(10.0))
    print(f"[{ftype}] {pay.decode('ascii', errors='replace')}")


def cmd_provision(link: SerialLink):
    dh = X25519DH()
    host1 = dh.generate_keypair(PrivateKey(SYNTH_HOST1_PRIV))
    # Seed CSPRNG de 32B e chave estática experimental de 32B via os.urandom (sem logar segredos!)
    init_state = os.urandom(32)
    dev_priv = os.urandom(32)
    payload_hex = (init_state + dev_priv + host1.public.data).hex()
    # Limpa referências locais após montar comando
    del init_state, dev_priv

    print("[AÇÃO] Pressione e solte o botão BOOTSEL do Pico em até 10s para confirmar PROVISION...")
    link.write_line(f"PROVISION:{payload_hex}\n".encode("ascii"))
    del payload_hex
    ftype, pay = parse_frame(link.read_line(13.0))
    if ftype != "PROVISION" or pay != b"OK":
        raise RuntimeError(f"Provisionamento falhou: {ftype} {pay!r}")
    print("[OK] Provisionamento experimental concluído com CSPRNG do host")
    cmd_pubkey(link)


def cmd_reset_exp(link: SerialLink):
    print("[AÇÃO] Pressione e solte o botão BOOTSEL do Pico em até 10s para confirmar RESET_EXP...")
    link.write_line(b"RESET_EXP\n")
    ftype, pay = parse_frame(link.read_line(13.0))
    if ftype != "RESET_EXP" or pay != b"OK":
        raise RuntimeError(f"Reset falhou: {ftype} {pay!r}")
    print("[OK] Estado persistente experimental apagado")


def resolve_dev_pub(link: SerialLink, dev_pub_hex: str | None) -> bytes:
    if dev_pub_hex:
        return bytes.fromhex(dev_pub_hex)
    try:
        return cmd_pubkey(link)
    except Exception:
        return SYNTH_DEV_PUB


def run_noise_ik(link: SerialLink, host_priv: bytes, dev_pub: bytes, wait_timeout_s: float = 12.0, op: bytes = b"GET_KHW"):
    dh = X25519DH()
    host_s = dh.generate_keypair(PrivateKey(host_priv))
    dev_rs = PublicKey(dev_pub)

    hs = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh)
    hs.initialize(IKHandshakePattern(), True, PROLOGUE, s=host_s, rs=dev_rs)

    t0 = time.perf_counter()
    m1 = bytearray()
    hs.write_message(b"", m1)
    link.write_line(format_frame("MSG1", bytes(m1)))

    ftype, payload = parse_frame(link.read_line(3.0))
    if ftype == "ERR":
        return ftype, payload, (time.perf_counter() - t0) * 1000.0
    assert ftype == "MSG2", f"Esperado MSG2, recebido {ftype}"

    cs_send, cs_recv = hs.read_message(payload, bytearray())
    hs_ms = (time.perf_counter() - t0) * 1000.0

    ct_req = cs_send.encrypt_with_ad(b"", op)
    link.write_line(format_frame("TR_REQ", ct_req))

    t1 = time.perf_counter()
    ftype3, payload3 = parse_frame(link.read_line(wait_timeout_s))
    wait_ms = (time.perf_counter() - t1) * 1000.0
    if ftype3 == "ERR":
        return ftype3, payload3, hs_ms
    assert ftype3 == "TR_RESP", f"Esperado TR_RESP, recebido {ftype3}"
    pt = cs_recv.decrypt_with_ad(b"", payload3)
    return "OK", pt, (hs_ms, wait_ms)


def cmd_check_nonrepeat(link: SerialLink, dev_pub: bytes, count: int = 3):
    dh = X25519DH()
    host_s = dh.generate_keypair(PrivateKey(SYNTH_HOST1_PRIV))
    dev_rs = PublicKey(dev_pub)
    ephem_pubs = []

    for i in range(count):
        hs = HandshakeState(SymmetricState(CipherState(ChaChaPolyCipher()), SHA256Hash()), dh)
        hs.initialize(IKHandshakePattern(), True, PROLOGUE, s=host_s, rs=dev_rs)
        m1 = bytearray()
        hs.write_message(b"", m1)
        link.write_line(format_frame("MSG1", bytes(m1)))
        ftype, payload = parse_frame(link.read_line(3.0))
        assert ftype == "MSG2", (ftype, payload)
        ephem_pubs.append(payload[:32].hex())
        hs.read_message(payload, bytearray())
        # Deixa expirar TR_REQ (3s) enviando frame inválido para encerrar sessão limpa
        link.write_line(b"ABORT_REQ\n")
        f_err, p_err = parse_frame(link.read_line(3.0))
        assert f_err == "ERR" and p_err == b"BAD_REQ", (f_err, p_err)
        print(f"[OK] Handshake {i + 1}: e_pub={ephem_pubs[-1][:16]}...")

    assert len(set(ephem_pubs)) == count, "Chave efêmera repetida detectada!"
    print(f"[OK] {count} handshakes com efêmeras distintas verificados")


def cmd_test_usb_errors(link: SerialLink):
    link.write_line(b"GARBAGE_FRAME\n")
    f, p = parse_frame(link.read_line(3.0))
    assert f == "ERR" and p == b"BAD_FRAME", (f, p)
    print("[OK] Frame malformado rejeitado:", p.decode())

    link.write_line(b"PICOV02M:99:MSG1:0001:00\n")
    f, p = parse_frame(link.read_line(3.0))
    assert f == "ERR" and p == b"BAD_FRAME", (f, p)
    print("[OK] Versão incompatível rejeitada:", p.decode())

    link.write_line(b"A" * 600 + b"\n")
    f, p = parse_frame(link.read_line(3.0))
    assert f == "ERR" and p == b"BAD_FRAME", (f, p)
    print("[OK] Frame excessivo rejeitado:", p.decode())

    cmd_info(link)
    print("[OK] Recuperação após erro confirmada")


def main():
    ap = argparse.ArgumentParser(description="Harness experimental USB CDC Pico")
    ap.add_argument("cmd", choices=[
        "list-ports", "info", "pubkey", "selftest", "bench",
        "provision", "reset-exp", "check-nonrepeat",
        "auth-ok", "auth-unknown", "test-timeout", "test-usb-errors"
    ])
    ap.add_argument("--port", help="Porta serial explícita (ex.: /dev/ttyACM0)")
    ap.add_argument("--host", type=int, default=1, choices=[1, 2], help="Host sintético (1 ou 2)")
    ap.add_argument("--dev-pub", help="Chave pública hex do dispositivo (opcional)")
    ap.add_argument("--count", type=int, default=3, help="Quantidade de handshakes em check-nonrepeat")
    args = ap.parse_args()

    if args.cmd == "list-ports":
        cmd_list_ports()
        return

    if not args.port:
        ap.error("--port é obrigatório para este comando")

    link = SerialLink(args.port)
    try:
        if args.cmd == "info":
            cmd_info(link)
        elif args.cmd == "pubkey":
            cmd_pubkey(link)
        elif args.cmd == "selftest":
            cmd_selftest(link)
        elif args.cmd == "bench":
            cmd_bench(link)
        elif args.cmd == "provision":
            cmd_provision(link)
        elif args.cmd == "reset-exp":
            cmd_reset_exp(link)
        elif args.cmd == "test-usb-errors":
            cmd_test_usb_errors(link)
        else:
            dev_pub = resolve_dev_pub(link, args.dev_pub)
            if args.cmd == "check-nonrepeat":
                cmd_check_nonrepeat(link, dev_pub, args.count)
            elif args.cmd == "auth-unknown":
                st, pay, ms = run_noise_ik(link, SYNTH_UNAUTH_PRIV, dev_pub)
                assert st == "ERR" and pay == b"UNAUTH_HOST", (st, pay)
                print(f"[OK] Host desconhecido rejeitado ({pay.decode()}) em {ms:.2f} ms")
            elif args.cmd == "test-timeout":
                print("[INFO] NÃO pressione BOOTSEL (aguardando timeout de ~10s)...")
                st, pay, ms = run_noise_ik(link, SYNTH_HOST1_PRIV, dev_pub, wait_timeout_s=13.0)
                assert st == "ERR" and pay == b"PHYS_TIMEOUT", (st, pay)
                print(f"[OK] Timeout físico rejeitado ({pay.decode()})")
            elif args.cmd == "auth-ok":
                hpriv = SYNTH_HOST1_PRIV if args.host == 1 else SYNTH_HOST2_PRIV
                print(f"[AÇÃO] Pressione e solte o botão BOOTSEL do Pico em até 10s (host {args.host})...")
                st, pay, lat = run_noise_ik(link, hpriv, dev_pub, wait_timeout_s=13.0)
                assert st == "OK" and pay == SYNTH_KHW, (st, pay)
                hs_ms, wait_ms = lat
                print(f"[OK] K_hw sintético recebido e verificado! handshake={hs_ms:.2f} ms, espera+op={wait_ms:.2f} ms")
    finally:
        link.close()


if __name__ == "__main__":
    main()
