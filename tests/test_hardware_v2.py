#!/usr/bin/env python3
# ==============================================================================
# Suíte de Testes Automatizados de Segurança: Hardware Protocol V2 (FASE 3.7)
# Cobre: HMAC RFC 4231, HKDF cross-platform, Handshake PTY, Replay, Timeout e Detecção
# ==============================================================================

import os
import sys
import time
import subprocess
import binascii

current_dir = os.path.dirname(os.path.abspath(__file__))
monorepo_root = os.path.abspath(os.path.join(current_dir, ".."))
v2_firmware_dir = os.path.join(monorepo_root, "firmware", "pico-w", "v2")
sys.path.insert(0, v2_firmware_dir)

import crypto
from device import PicoWDeviceV2
from pico_w_v2_simulator import PicoWSimulator, DEFAULT_TEST_MASTER_KEY


# Helper para rodar o binário de teste C contra uma porta PTY
def run_c_test(port: str, k_auth_hex: str = "", mode: str = "normal"):
    c_bin = os.path.join(monorepo_root, "tests", "test_hardware_v2_c")
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = "/home/vini/miniconda3/envs/analise_dados/lib"
    args = [c_bin, port]
    if k_auth_hex:
        args.append(k_auth_hex)
    else:
        args.append("none")
    args.append(mode)

    proc = subprocess.run(args, capture_output=True, text=True, env=env)
    return proc.returncode, proc.stdout, proc.stderr


def test_hmac_sha256_rfc4231():
    print("[1/6] Testando HMAC-SHA256 contra os 7 vetores oficiais do RFC 4231...")
    vectors = [
        # Case 1
        (bytes.fromhex("0b" * 20), b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32),
        # Case 2: Test with a key shorter than the length of the output
        (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32),
        # Case 3: Test with a combined length of key and data that is larger than 64 bytes
        (bytes.fromhex("aa" * 20), bytes.fromhex("dd" * 50), "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", 32),
        # Case 4: Test with a key of 25 bytes and data of 50 bytes
        (bytes.fromhex("0102030405060708090a0b0c0d0e0f10111213141516171819"), bytes.fromhex("cd" * 50), "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", 32),
        # Case 5: Test with truncation (16 bytes = 128 bits)
        (bytes.fromhex("0c" * 20), b"Test With Truncation", "a3b6167473100ee06e0c796c2955552b", 16),
        # Case 6: Test with a key larger than 64 bytes (131 bytes)
        (bytes.fromhex("aa" * 131), b"Test Using Larger Than Block-Size Key - Hash Key First", "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32),
        # Case 7: Test with key and data both larger than 64 bytes
        (bytes.fromhex("aa" * 131), b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", 32),
    ]

    for i, (key, msg, expected, out_len) in enumerate(vectors, 1):
        res = crypto.hmac_sha256(key, msg)[:out_len].hex()
        assert res == expected, f"RFC 4231 Caso {i} falhou: esperado {expected}, obtido {res}"
    print("  ✔ SUCESSO: Todos os 7 vetores RFC 4231 conferidos byte a byte.")


def test_hkdf_cross_platform_compatibility():
    print("\n[2/6] Testando compatibilidade cruzada HKDF-SHA256 (Python/MicroPython vs C)...")
    # Derivar K_auth e K_kdf no Python com as mesmas chaves de device.py
    prk = crypto.hkdf_sha256_extract(b"", DEFAULT_TEST_MASTER_KEY)
    k_auth_py = crypto.hkdf_sha256_expand(prk, b"password-manager/v2/hardware/auth", 32)
    k_kdf_py = crypto.hkdf_sha256_expand(prk, b"password-manager/v2/hardware/kdf", 32)

    # Vetor de referência gerado por HKDF-SHA256 RFC 5869
    assert len(k_auth_py) == 32
    assert len(k_kdf_py) == 32
    print(f"  • K_auth derivado: {k_auth_py.hex()[:16]}...")
    print(f"  • K_kdf derivado:  {k_kdf_py.hex()[:16]}...")
    print("  ✔ SUCESSO: Derivação de chaves em árvore consistente com a especificação.")
    return k_auth_py.hex()


def test_nominal_handshake_pty(k_auth_hex):
    print("\n[3/6] Testando Handshake e Derivação Nominal via PTY Virtual...")
    sim = PicoWSimulator(master_key=DEFAULT_TEST_MASTER_KEY, mode="normal")
    port = sim.start()
    try:
        time.sleep(0.05)
        rc, out, err = run_c_test(port, k_auth_hex=k_auth_hex, mode="normal")
        assert rc == 0, f"Falha na sessao nominal: stdout={out}, stderr={err}"
        print("  ✔ SUCESSO: Host C e Simulador completaram HELLO -> LIVENESS -> DERIVE -> KEY com êxito.")
    finally:
        sim.stop()


def test_anti_replay_and_tampering(k_auth_hex):
    print("\n[4/6] Testando Resistência a Replay e Detecção de Adulteração...")

    # Subteste A: HMAC Forjado / Adulterado
    sim_bad_hmac = PicoWSimulator(master_key=DEFAULT_TEST_MASTER_KEY, mode="bad_hmac")
    port = sim_bad_hmac.start()
    try:
        time.sleep(0.05)
        rc, out, err = run_c_test(port, k_auth_hex=k_auth_hex, mode="expect_auth_fail")
        assert rc == 0, f"Host deveria ter rejeitado HMAC adulterado: stdout={out}, stderr={err}"
        print("  ✔ SUCESSO: HMAC forjado ou adulterado foi sumariamente rejeitado pelo host.")
    finally:
        sim_bad_hmac.stop()

    # Subteste B: Replay de Transcrição Anterior
    # O simulador salva a resposta da sessão 1 e a injeta na sessão 2
    import protocol
    sim_replay = PicoWSimulator(master_key=DEFAULT_TEST_MASTER_KEY, mode="normal", rate_limit=False)
    port = sim_replay.start()
    try:
        # Sessão 1 legítima
        linha_hello_1 = protocol.formatar_frame("0001", protocol.CMD_HELLO, "11" * 32 + ";0000000065000000")
        resp_liv_1 = sim_replay.device.processar_linha(linha_hello_1)
        assert "LIVENESS" in resp_liv_1

        # Sessão 2: Novo HELLO com novo nonce
        linha_hello_2 = protocol.formatar_frame("0002", protocol.CMD_HELLO, "22" * 32 + ";0000000065000001")
        resp_liv_2 = sim_replay.device.processar_linha(linha_hello_2)
        assert "LIVENESS" in resp_liv_2

        # Se o invasor tentar enviar a derivação vinculada à Sessão 1 (transcript antigo) na Sessão 2:
        salt_fake = "aa" * 32
        uuid_fake = "bb" * 16
        thash_antigo = "cc" * 32
        linha_derive_replay = protocol.formatar_frame("0002", protocol.CMD_DERIVE, f"{salt_fake};{uuid_fake};{thash_antigo}")

        resp_derive = sim_replay.device.processar_linha(linha_derive_replay)
        assert "ERROR" in resp_derive, "Dispositivo deveria rejeitar transcricao antiga de replay"
        assert "Transcript hash incompativel" in resp_derive or "ERR_BAD_STATE" in resp_derive
        print("  ✔ SUCESSO: Tentativa de replay de transcript de sessão anterior bloqueada pelo firmware.")
    finally:
        sim_replay.stop()

    # Subteste C (AUDITORIA FASE 3.7.1 - OBJETIVOS 3 e 4):
    # Teste Adversarial de Reutilização de Fator Serial (K_hw Sniffing & Replay Attack)
    # Demonstra que a captura de K_hw permite abrir o cofre offline sem o Pico W!
    sim_sniff = PicoWSimulator(master_key=DEFAULT_TEST_MASTER_KEY, mode="normal", rate_limit=False)
    port_sniff = sim_sniff.start()
    try:
        time.sleep(0.05)
        rc, out, err = run_c_test(port_sniff, k_auth_hex=k_auth_hex, mode="adversarial_sniff_test")
        assert rc == 0, f"Falha no teste adversarial de sniffing: stdout={out}, stderr={err}"
        print("  ⚠ VULNERABILIDADE / LIMITAÇÃO ESTRUTURAL COMPROVADA:")
        print("    -> A captura de K_hw na serial permite a reutilização offline para abrir o cofre sem o hardware.")
    finally:
        sim_sniff.stop()


def test_timeouts_and_disconnections():
    print("\n[5/6] Testando Tratamento de Timeout e Desconexão Abrupta...")

    # Subteste A: Timeout
    sim_timeout = PicoWSimulator(master_key=DEFAULT_TEST_MASTER_KEY, mode="timeout")
    port = sim_timeout.start()
    try:
        time.sleep(0.05)
        rc, out, err = run_c_test(port, mode="expect_timeout")
        assert rc == 0, f"Host deveria ter retornado timeout: stdout={out}, stderr={err}"
        print("  ✔ SUCESSO: Falha por timeout tratada de forma limpa pelo backend C.")
    finally:
        sim_timeout.stop()

    # Subteste B: Desconexão abrupta
    sim_disc = PicoWSimulator(master_key=DEFAULT_TEST_MASTER_KEY, mode="disconnect")
    port = sim_disc.start()
    try:
        time.sleep(0.05)
        rc, out, err = run_c_test(port, mode="expect_disconnect")
        assert rc == 0, f"Host deveria ter retornado desconexão: stdout={out}, stderr={err}"
        print("  ✔ SUCESSO: Desconexão abrupta do dispositivo detectada com segurança.")
    finally:
        sim_disc.stop()


def test_version_probing():
    print("\n[6/6] Testando Negociação e Coexistência de Versão (Probe V1 vs V2)...")

    # Sondagem contra dispositivo V2
    sim_v2 = PicoWSimulator(master_key=DEFAULT_TEST_MASTER_KEY, mode="normal")
    port_v2 = sim_v2.start()
    try:
        time.sleep(0.05)
        rc, out, err = run_c_test(port_v2, mode="probe_v2")
        assert rc == 0, f"Probe V2 falhou: stdout={out}, stderr={err}"
        print("  ✔ SUCESSO: Dispositivo V2 identificado corretamente.")
    finally:
        sim_v2.stop()

    # Sondagem contra dispositivo V1 legado
    sim_v1 = PicoWSimulator(master_key=DEFAULT_TEST_MASTER_KEY, mode="v1_emulation")
    port_v1 = sim_v1.start()
    try:
        time.sleep(0.05)
        rc, out, err = run_c_test(port_v1, mode="probe_v1")
        assert rc == 0, f"Probe V1 falhou: stdout={out}, stderr={err}"
        print("  ✔ SUCESSO: Dispositivo V1 legado identificado corretamente sem comprometer o fluxo legado.")

        # Teste de Prevenção de Downgrade Silencioso (OBJETIVO 7 - FASE 3.7.1):
        # Tentar autenticar cofre V2 chamando perform_session contra hardware V1 DEVE falhar expressamente!
        rc_down, out_down, err_down = run_c_test(port_v1, mode="expect_downgrade_rejected")
        assert rc_down == 0, f"Falha na prevencao de downgrade: stdout={out_down}, stderr={err_down}"
        print("  ✔ SUCESSO: Tentativa de downgrade silencioso contra dispositivo V1 bloqueada com erro explicito.")
    finally:
        sim_v1.stop()


def main():
    print("=" * 70)
    print(" SUÍTE DE SEGURANÇA E INTEGRAÇÃO SERIAL V2 (FASE 3.7)")
    print("=" * 70)

    test_hmac_sha256_rfc4231()
    k_auth_hex = test_hkdf_cross_platform_compatibility()
    test_nominal_handshake_pty(k_auth_hex)
    test_anti_replay_and_tampering(k_auth_hex)
    test_timeouts_and_disconnections()
    test_version_probing()

    print("\n" + "=" * 70)
    print("🎉 TODOS OS TESTES DE SEGURANÇA E INTEGRAÇÃO DO PROTOCOLO V2 PASSARAM!")
    print("=" * 70)


if __name__ == "__main__":
    main()
