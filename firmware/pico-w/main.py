# ==============================================================================
# Firmware MicroPython para Raspberry Pi Pico W (Protocolo V1 Legado)
# Componente de Autenticação por Fator Físico de Hardware
# ==============================================================================

import sys

# Compatibilidade transparente entre MicroPython (uhashlib/ubinascii) e CPython (hashlib/binascii)
try:
    import uhashlib as hashlib
except ImportError:
    import hashlib

try:
    import ubinascii as binascii
except ImportError:
    import binascii


def carregar_configuracao():
    """
    Carrega a chave secreta individual a partir de 'device_config.py'.
    Retorna uma tupla (chave_bytes, erro_str).
    """
    try:
        import device_config
    except ImportError:
        return None, "ERRO: Arquivo 'device_config.py' ausente no dispositivo."
    except Exception as e:
        return None, "ERRO: Falha ao importar 'device_config.py'."

    secret = getattr(device_config, "DEVICE_SECRET_KEY", None)

    if secret is None:
        return None, "ERRO: 'DEVICE_SECRET_KEY' nao encontrada em device_config.py."

    if not isinstance(secret, (bytes, bytearray)):
        return None, "ERRO: 'DEVICE_SECRET_KEY' deve ser do tipo bytes."

    if len(secret) == 0:
        return None, "ERRO: 'DEVICE_SECRET_KEY' nao pode ser vazia."

    return bytes(secret), None


def calcular_resposta_desafio(desafio_hex: str, secret_key: bytes) -> str:
    """
    Calcula a resposta criptográfica para o desafio recebido via protocolo V1:
        SHA256(DEVICE_SECRET_KEY || desafio_bytes)
    
    Retorna 64 caracteres hexadecimais em caso de sucesso.
    Lança ValueError em caso de entrada malformada ou inválida.
    """
    if not isinstance(desafio_hex, str):
        raise ValueError("Desafio deve ser uma string hexadecimal.")

    linha_limpa = desafio_hex.strip()
    if not linha_limpa:
        raise ValueError("Desafio vazio.")

    # Converte a string hexadecimal em bytes
    desafio_bytes = binascii.unhexlify(linha_limpa.encode("ascii"))

    # Operação criptográfica do protocolo V1
    h = hashlib.sha256()
    h.update(secret_key)
    h.update(desafio_bytes)
    digest = h.digest()

    return binascii.hexlify(digest).decode("ascii")


def executar_loop_servico():
    """
    Loop principal de serviço serial USB CDC.
    Lê desafios pela entrada padrão (sys.stdin) e escreve respostas em sys.stdout.
    """
    secret_key, err_cfg = carregar_configuracao()

    while True:
        linha = sys.stdin.readline()
        if not linha:
            continue

        linha = linha.strip()
        if not linha:
            continue

        # Fail-safe: se a configuração for inválida ou ausente, responde com erro explícito
        if secret_key is None:
            sys.stdout.write("ERRO_CONFIG\n")
            continue

        try:
            resposta_hex = calcular_resposta_desafio(linha, secret_key)
            sys.stdout.write(resposta_hex + "\n")
        except Exception:
            # Qualquer erro de parsing ou hex inválido retorna ERRO padronizado
            sys.stdout.write("ERRO\n")


if __name__ == "__main__":
    executar_loop_servico()
