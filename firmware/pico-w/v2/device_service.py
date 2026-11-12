# ==============================================================================
# Firmware MicroPython para Raspberry Pi Pico W — Protocolo V2
# Loop Principal de Serviço USB Serial CDC
# ==============================================================================

import sys
from device import PicoWDeviceV2


def carregar_chave():
    try:
        import config
        key = getattr(config, "PICO_V2_MASTER_KEY", None)
        if isinstance(key, (bytes, bytearray)) and len(key) >= 32:
            return bytes(key)
    except Exception:
        pass
    return None


def main():
    chave = carregar_chave()
    dispositivo = PicoWDeviceV2(master_key=chave, rate_limit_enabled=True)

    while True:
        try:
            linha = sys.stdin.readline()
            if not linha:
                continue
            resposta = dispositivo.processar_linha(linha)
            sys.stdout.write(resposta)
        except Exception:
            # Em caso de exceção de baixo nível, responde erro genérico
            sys.stdout.write("PICOV02:0000:ERROR:ERR_INTERNAL:Falha no loop principal:0000\n")


if __name__ == "__main__":
    main()
