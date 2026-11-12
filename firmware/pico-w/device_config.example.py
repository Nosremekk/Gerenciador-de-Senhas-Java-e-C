# ==============================================================================
# CONFIGURAÇÃO DE EXEMPLO DO DISPOSITIVO (NÃO UTILIZAR EM PRODUÇÃO)
# ==============================================================================
#
# Instruções de Uso:
# 1. Copie este arquivo para 'device_config.py' no seu Raspberry Pi Pico W:
#      cp device_config.example.py device_config.py
# 2. Gere uma chave aleatória e segura de 32 bytes (256 bits):
#      python3 -c "import secrets; print(repr(secrets.token_bytes(32)))"
# 3. Substitua o valor abaixo pela chave gerada.
# 4. Transfira 'device_config.py' e 'main.py' para a raiz do Raspberry Pi Pico W.
#
# AVISO CRÍTICO DE SEGURANÇA:
# - NUNCA compartilhe, versione ou commite o arquivo 'device_config.py' real.
# - NUNCA altere esta chave após inicializar um cofre, pois a chave física é
#   combinada matematicamente com a senha mestra para derivar a chave de
#   decriptação. Alterar o segredo tornará o cofre PERMANENTEMENTE INACESSÍVEL!
# - Faça um backup físico e seguro (ex.: anotação em papel protegido) desta chave.
# ==============================================================================

DEVICE_SECRET_KEY = b"EXEMPLO_CHAVE_32B_NAO_USAR_PROD"
