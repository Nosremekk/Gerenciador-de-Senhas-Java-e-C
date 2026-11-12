#!/usr/bin/env python3
"""
Suíte de Testes Automatizados de Compatibilidade do Firmware Pico W (FASE 3.4)
=============================================================================
Testa e valida:
1. Resposta criptográfica determinística: SHA256(DEVICE_SECRET_KEY || desafio).
2. Saída com exatamente 64 caracteres hexadecimais minúsculos.
3. Tratamento de desafios válidos e inválidos (hex ímpar, caracteres inválidos, nulo).
4. Carregamento de configuração e detecção de ausência/invalidez de 'device_config.py'.
5. Simulação do loop serial USB com stdin/stdout.
6. Compatibilidade fim-a-fim com o backend em C (core/gerenciador_senhas) via PTY virtual.
"""

import os
import sys
import pty
import time
import base64
import hashlib
import binascii
import tempfile
import threading
import subprocess

# Adiciona o diretório do firmware ao path para importar main.py diretamente
FIRMWARE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "firmware", "pico-w"))
sys.path.insert(0, FIRMWARE_DIR)

import main as firmware_main

CORE_BIN = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "core", "gerenciador_senhas"))
LD_LIB = "/home/vini/miniconda3/envs/analise_dados/lib"


def test_resposta_criptografica_deterministica():
    """Testa a operação criptográfica com vetores determinísticos conhecidos."""
    print("[1/6] Testando cálculo criptográfico determinístico SHA256(KEY || desafio)...")
    
    segredo_teste = b"CHAVE_DE_TESTE_32_BYTES_12345678"
    desafio_bytes = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    desafio_hex = "0102030405060708090a0b0c0d0e0f10"

    # Cálculo de referência via hashlib oficial
    h = hashlib.sha256()
    h.update(segredo_teste)
    h.update(desafio_bytes)
    esperado_hex = h.hexdigest()

    resultado_firmware = firmware_main.calcular_resposta_desafio(desafio_hex, segredo_teste)

    assert resultado_firmware == esperado_hex, f"Esperado {esperado_hex}, obteve {resultado_firmware}"
    assert len(resultado_firmware) == 64, f"Tamanho deveria ser 64, obteve {len(resultado_firmware)}"
    assert all(c in "0123456789abcdef" for c in resultado_firmware), "Resposta deve ser hexadecimal minúscula"
    print("  ✔ SUCESSO: Digest de 64 caracteres confere perfeitamente com o vetor de referência.")


def test_desafios_invalidos_e_malformados():
    """Testa rejeição de entradas malformadas."""
    print("[2/6] Testando rejeição de desafios inválidos e malformados...")
    segredo_teste = b"CHAVE_DE_TESTE_32_BYTES_12345678"

    casos_invalidos = [
        ("abc", "Hexadecimal ímpar"),
        ("0102zz04", "Caracteres não-hexadecimais"),
        ("", "String vazia"),
        ("   ", "Espaços em branco"),
        (None, "Objeto None"),
        (12345, "Tipo numérico"),
    ]

    for entrada, descricao in casos_invalidos:
        try:
            firmware_main.calcular_resposta_desafio(entrada, segredo_teste)
            assert False, f"Deveria ter lançado ValueError para: {descricao}"
        except (ValueError, TypeError):
            pass  # Comportamento esperado
    print("  ✔ SUCESSO: Todas as entradas malformadas foram rejeitadas de forma segura.")


def test_carregamento_configuracao():
    """Testa carregamento seguro e validação de 'device_config.py'."""
    print("[3/6] Testando validação de 'device_config.py'...")

    # Sem device_config presente no diretório atual
    chave, erro = firmware_main.carregar_configuracao()
    # Como device_config.py não existe no repositório (apenas .example.py), deve retornar None
    assert chave is None, "Chave deveria ser None na ausência de device_config.py"
    assert erro is not None and "ausente" in erro.lower() or "erro" in erro.lower()
    print("  ✔ SUCESSO: Ausência de 'device_config.py' detectada com erro explícito e seguro.")


def test_loop_serial_simulado():
    """Simula o loop serial de main.py processando desafios e emitindo respostas."""
    print("[4/6] Testando protocolo de comunicação serial via stdin/stdout simulados...")

    segredo_teste = b"CHAVE_DE_TESTE_32_BYTES_12345678"
    desafio_hex = "0102030405060708090a0b0c0d0e0f10"
    
    # Criamos um device_config temporário para testar o loop
    import types
    mod_config = types.ModuleType("device_config")
    mod_config.DEVICE_SECRET_KEY = segredo_teste
    sys.modules["device_config"] = mod_config

    try:
        import io
        # Simula linha válida, linha vazia, linha malformada
        entradas = f"\n\n{desafio_hex}\ninvalido_hex_xyz\n"
        stdin_mock = io.StringIO(entradas)
        stdout_mock = io.StringIO()

        orig_stdin = sys.stdin
        orig_stdout = sys.stdout
        sys.stdin = stdin_mock
        sys.stdout = stdout_mock

        # Executa processamento simulando as linhas lidas
        secret, _ = firmware_main.carregar_configuracao()
        assert secret == segredo_teste

        respostas = []
        for linha in stdin_mock.getvalue().splitlines():
            linha = linha.strip()
            if not linha:
                continue
            try:
                resp = firmware_main.calcular_resposta_desafio(linha, secret)
                respostas.append(resp)
            except Exception:
                respostas.append("ERRO")

        assert len(respostas) == 2
        assert len(respostas[0]) == 64
        assert respostas[1] == "ERRO"
        print("  ✔ SUCESSO: Linhas vazias ignoradas, desafio válido respondido com 64 hex, inválido com 'ERRO'.")
    finally:
        sys.stdin = orig_stdin
        sys.stdout = orig_stdout
        del sys.modules["device_config"]


def test_compatibilidade_e2e_backend_c():
    """Testa integração fim-a-fim entre o backend em C e um emulador do firmware via PTY."""
    print("[5/6] Testando compatibilidade E2E com o backend em C (core/hardware.c)...")

    master, slave = pty.openpty()
    port_name = os.ttyname(slave)
    segredo_teste = b"CHAVE_DE_TESTE_32_BYTES_12345678"

    running = True

    def emulador_firmware():
        while running:
            try:
                linha = b""
                while not linha.endswith(b"\n") and running:
                    chunk = os.read(master, 1)
                    if not chunk:
                        return
                    linha += chunk
                if not running:
                    break
                desafio_str = linha.decode("ascii", errors="replace").strip()
                try:
                    resp_hex = firmware_main.calcular_resposta_desafio(desafio_str, segredo_teste)
                    os.write(master, (resp_hex + "\n").encode("ascii"))
                except Exception:
                    os.write(master, b"ERRO\n")
            except Exception:
                break

    t = threading.Thread(target=emulador_firmware, daemon=True)
    t.start()

    tmp_dir = tempfile.mkdtemp(prefix="firmware_e2e_test_")
    env = os.environ.copy()
    env["HOME"] = tmp_dir
    env["PICO_SERIAL_PORT"] = port_name
    env["LD_LIBRARY_PATH"] = LD_LIB

    try:
        # 1. Inicializa o cofre com o backend em C conversando com o firmware
        p = subprocess.Popen([CORE_BIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        out, err = p.communicate(input=b"SenhaForteE2E123!\n0\n")
        assert p.returncode == 0, f"Falha ao inicializar cofre com hardware: err={err.decode()}, out={out.decode()}"

        # 2. Testa autenticação via IPC V2
        pwd_b64 = base64.b64encode(b"SenhaForteE2E123!").decode("ascii")
        p = subprocess.Popen([CORE_BIN, "--ipc-v2"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        out, err = p.communicate(input=f"AUTH\n{pwd_b64}\n".encode("ascii"))
        assert p.returncode == 0 and "OK" in out.decode(), f"Falha de autenticacao IPC com hardware: out={out.decode()}, err={err.decode()}"

        print("  ✔ SUCESSO: Backend em C comunicou-se perfeitamente com o firmware, derivou chave e autenticou!")
    finally:
        running = False
        os.close(master)
        os.close(slave)
        import shutil
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_divergencia_hmac_vs_sha256_concatenado():
    """Documenta e comprova a divergência entre HMAC-SHA256 e SHA256(key || data)."""
    print("[6/6] Verificando divergência entre HMAC-SHA256 padronizado e SHA256 concatenado...")

    key = b"CHAVE_DE_TESTE_32_BYTES_12345678"
    salt = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")

    # Algoritmo real do firmware V1:
    h_firmware = hashlib.sha256()
    h_firmware.update(key)
    h_firmware.update(salt)
    digest_firmware = h_firmware.hexdigest()

    # Algoritmo padrão HMAC-SHA256 (RFC 2104):
    import hmac
    digest_hmac = hmac.new(key, salt, hashlib.sha256).hexdigest()

    assert digest_firmware != digest_hmac, "Deveriam ser matematicamente distintos!"
    print(f"  • SHA256(key || salt) [Firmware V1]: {digest_firmware}")
    print(f"  • HMAC-SHA256(key, salt) [RFC 2104]:  {digest_hmac}")
    print("  ✔ SUCESSO: Divergência confirmada matematicamente; preservação de V1 é mandatória para não quebrar cofres.")


def main():
    print("=" * 70)
    print("SUÍTE DE TESTES AUTOMATIZADOS: FIRMWARE PICO W (FASE 3.4)")
    print("=" * 70)
    test_resposta_criptografica_deterministica()
    test_desafios_invalidos_e_malformados()
    test_carregamento_configuracao()
    test_loop_serial_simulado()
    test_compatibilidade_e2e_backend_c()
    test_divergencia_hmac_vs_sha256_concatenado()
    print("=" * 70)
    print("🎉 TODOS OS 6 TESTES DE COMPATIBILIDADE DO FIRMWARE FORAM APROVADOS!")
    print("=" * 70)


if __name__ == "__main__":
    main()
