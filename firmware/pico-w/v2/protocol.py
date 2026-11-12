# ==============================================================================
# Firmware MicroPython para Raspberry Pi Pico W — Protocolo V2
# Módulo de Protocolo: Enquadramento, Parsing, CRC16 e Mensagens
# ==============================================================================

try:
    import ubinascii as binascii
except ImportError:
    import binascii

MAGIC_V2 = "PICOV02"
MAX_FRAME_SIZE = 256

# Comandos V2
CMD_HELLO = "HELLO"
CMD_LIVENESS = "LIVENESS"
CMD_DERIVE = "DERIVE"
CMD_KEY = "KEY"
CMD_ERROR = "ERROR"

# Códigos de Erro Estruturados
ERR_BAD_MAGIC = "ERR_BAD_MAGIC"
ERR_BAD_CRC = "ERR_BAD_CRC"
ERR_BAD_STATE = "ERR_BAD_STATE"
ERR_TIMEOUT = "ERR_TIMEOUT"
ERR_MALFORMED = "ERR_MALFORMED"
ERR_RATE_LIMIT = "ERR_RATE_LIMIT"
ERR_CONFIG = "ERR_CONFIG"
ERR_INTERNAL = "ERR_INTERNAL"


def crc16_ccitt(data: bytes) -> int:
    """Calcula CRC16-CCITT (Polinômio 0x1021, valor inicial 0xFFFF)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= (byte << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def formatar_frame(seq_hex: str, cmd: str, payload_str: str) -> str:
    """
    Empacota uma mensagem no formato canônico do protocolo V2:
        PICOV02:<SEQ>:<CMD>:<PAYLOAD>:<CRC16>\n
    """
    corpo = f"{MAGIC_V2}:{seq_hex}:{cmd}:{payload_str}:"
    crc_val = crc16_ccitt(corpo.encode("ascii"))
    frame = f"{corpo}{crc_val:04X}\n"
    if len(frame) > MAX_FRAME_SIZE:
        raise ValueError("Tamanho do frame excedeu o limite maximo de 256 bytes.")
    return frame


def parse_frame(linha: str):
    """
    Realiza o parsing rigoroso de uma linha recebida pela porta serial.
    Retorna uma tupla (sucesso: bool, seq_hex: str, cmd: str, payload: str, erro_codigo: str).
    """
    if not isinstance(linha, str):
        return False, "", "", "", ERR_MALFORMED

    linha_limpa = linha.strip()
    if not linha_limpa:
        return False, "", "", "", ERR_MALFORMED

    if len(linha_limpa) > MAX_FRAME_SIZE:
        return False, "", "", "", ERR_MALFORMED

    partes = linha_limpa.split(":")
    if len(partes) < 5:
        return False, "", "", "", ERR_MALFORMED

    magic = partes[0]
    seq_hex = partes[1]
    cmd = partes[2]
    # O payload pode conter múltiplos elementos, mas no nosso formato o penúltimo é payload e o último é CRC16
    crc_str = partes[-1]
    payload = ":".join(partes[3:-1])

    if magic != MAGIC_V2:
        return False, seq_hex, cmd, payload, ERR_BAD_MAGIC

    # Validação do CRC16
    corpo_esperado = ":".join(partes[:-1]) + ":"
    try:
        crc_recebido = int(crc_str, 16)
        crc_calculado = crc16_ccitt(corpo_esperado.encode("ascii"))
        if crc_recebido != crc_calculado:
            return False, seq_hex, cmd, payload, ERR_BAD_CRC
    except ValueError:
        return False, seq_hex, cmd, payload, ERR_BAD_CRC

    return True, seq_hex, cmd, payload, None
