# ==============================================================================
# Firmware MicroPython para Raspberry Pi Pico W — Protocolo V2
# Módulo Criptográfico: HMAC-SHA256 (RFC 2104), HKDF-SHA256 (RFC 5869) e CSPRNG
# ==============================================================================

try:
    import uhashlib as hashlib
except ImportError:
    import hashlib

try:
    import ubinascii as binascii
except ImportError:
    import binascii

try:
    import uos as os
except ImportError:
    import os

try:
    import utime as time
except ImportError:
    import time

# Constantes Criptográficas
SHA256_BLOCK_SIZE = 64
SHA256_DIGEST_SIZE = 32

# Estado volátil acumulado para mistura de entropia
_ENTROPY_POOL = bytearray(32)


def sha256(data: bytes) -> bytes:
    """Calcula o digest SHA-256 de dados binários."""
    h = hashlib.sha256()
    h.update(data)
    return h.digest()


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """
    Calcula HMAC-SHA256 conforme especificado na RFC 2104 / FIPS PUB 198-1.
    Compatível com chaves de qualquer tamanho.
    """
    if len(key) > SHA256_BLOCK_SIZE:
        key = sha256(key)
    if len(key) < SHA256_BLOCK_SIZE:
        key = key + b"\x00" * (SHA256_BLOCK_SIZE - len(key))

    # Prepara pads interno e externo (RFC 2104)
    o_key_pad = bytearray(b ^ 0x5C for b in key)
    i_key_pad = bytearray(b ^ 0x36 for b in key)

    inner = hashlib.sha256()
    inner.update(i_key_pad)
    inner.update(msg)
    inner_digest = inner.digest()

    outer = hashlib.sha256()
    outer.update(o_key_pad)
    outer.update(inner_digest)
    return outer.digest()


def hkdf_sha256_extract(salt: bytes, ikm: bytes) -> bytes:
    """Etapa HKDF-Extract conforme RFC 5869."""
    if not salt:
        salt = b"\x00" * SHA256_DIGEST_SIZE
    return hmac_sha256(salt, ikm)


def hkdf_sha256_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """Etapa HKDF-Expand conforme RFC 5869."""
    if length <= 0 or length > 255 * SHA256_DIGEST_SIZE:
        raise ValueError("Comprimento invalido para HKDF-Expand.")

    okm = bytearray()
    t = b""
    counter = 1

    while len(okm) < length:
        step_input = t + info + bytes([counter])
        t = hmac_sha256(prk, step_input)
        okm.extend(t)
        counter += 1

    return bytes(okm[:length])


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    """Pipeline completo HKDF-SHA256 (Extract + Expand) conforme RFC 5869."""
    prk = hkdf_sha256_extract(salt, ikm)
    return hkdf_sha256_expand(prk, info, length)


def gerar_nonce(tamanho: int = 32) -> bytes:
    """
    Gera nonces imprevisíveis no Raspberry Pi Pico W.
    Mecanismo de Defesa em Profundidade:
    1. Obtém bytes do CSPRNG do sistema via os.urandom().
    2. Mistura com timestamp de microsegundos de hardware (time.ticks_us()).
    3. Mistura com o pool volátil acumulado da sessão.
    Falha de forma estrita e segura se os.urandom não estiver disponível.
    """
    global _ENTROPY_POOL
    if not hasattr(os, "urandom"):
        raise RuntimeError("CSPRNG indisponivel: os.urandom ausente nesta plataforma.")

    raw_random = os.urandom(tamanho)
    try:
        us_timer = time.ticks_us().to_bytes(8, "big")
    except Exception:
        us_timer = b"\x00\x00\x00\x00\x00\x00\x00\x00"

    # Mistura criptográfica via SHA-256
    mixer = hashlib.sha256()
    mixer.update(raw_random)
    mixer.update(us_timer)
    mixer.update(_ENTROPY_POOL)
    mixed_entropy = mixer.digest()

    # Atualiza o pool volátil para a próxima chamada
    _ENTROPY_POOL = bytearray(mixed_entropy)

    if tamanho == 32:
        return mixed_entropy
    elif tamanho < 32:
        return mixed_entropy[:tamanho]
    else:
        # Se requisitar mais de 32 bytes, expande com HKDF
        return hkdf_sha256_expand(mixed_entropy, b"PICO_V2_NONCE_EXPAND", tamanho)


def limpar_memoria(buffer):
    """Zera buffers mutáveis para higiene de memória em MicroPython."""
    if isinstance(buffer, (bytearray, memoryview)):
        for i in range(len(buffer)):
            buffer[i] = 0
