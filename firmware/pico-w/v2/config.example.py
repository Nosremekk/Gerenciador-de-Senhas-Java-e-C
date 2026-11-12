# ==============================================================================
# Firmware MicroPython para Raspberry Pi Pico W — Protocolo V2
# Modelo de Configuração de Hardware V2 (Chave Mestra do Token)
# ==============================================================================

# GERE SUA CHAVE COM:
# python3 -c "import secrets; print(repr(secrets.token_bytes(32)))"

# ATENÇÃO: NUNCA COMMITAR A CHAVE REAL NESTE ARQUIVO.
# COPIE ESTE ARQUIVO PARA 'config.py' NO SEU DISPOSITIVO E INSIRA SUA CHAVE.

PICO_V2_MASTER_KEY = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"
