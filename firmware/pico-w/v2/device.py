# ==============================================================================
# Firmware MicroPython para Raspberry Pi Pico W — Protocolo V2
# Máquina de Estados do Dispositivo e Lógica de Desafio-Resposta
# ==============================================================================

try:
    import utime as time
except ImportError:
    import time

try:
    import ubinascii as binascii
except ImportError:
    import binascii

from crypto import (
    hmac_sha256,
    hkdf_sha256,
    hkdf_sha256_extract,
    hkdf_sha256_expand,
    sha256,
    gerar_nonce,
    limpar_memoria,
)
from protocol import (
    CMD_HELLO,
    CMD_LIVENESS,
    CMD_DERIVE,
    CMD_KEY,
    CMD_ERROR,
    ERR_BAD_MAGIC,
    ERR_BAD_CRC,
    ERR_BAD_STATE,
    ERR_TIMEOUT,
    ERR_MALFORMED,
    ERR_RATE_LIMIT,
    ERR_CONFIG,
    ERR_INTERNAL,
    formatar_frame,
    parse_frame,
)

# Constantes de Contexto Criptográfico (Separação de Domínios)
CTX_AUTH_KEY = b"password-manager/v2/hardware/auth"
CTX_KDF_KEY = b"password-manager/v2/hardware/kdf"
CTX_LIVENESS_TAG = b"password-manager/v2/hardware/liveness"
CTX_VAULT_FACTOR = b"password-manager/v2/hardware-factor"

# Constantes da Máquina de Estados
STATE_IDLE = 0
STATE_LIVENESS_ISSUED = 1

# Timeouts e Políticas de Segurança
LIVENESS_TIMEOUT_SECONDS = 3.0
RATE_LIMIT_MIN_INTERVAL_SECONDS = 1.0  # Intervalo de segurança anti-bruteforce


class PicoWDeviceV2:
    def __init__(self, master_key: bytes = None, rate_limit_enabled: bool = True):
        self.state = STATE_IDLE
        self.rate_limit_enabled = rate_limit_enabled
        self.last_attempt_time = 0.0

        # Estado da sessão ativa
        self.session_seq = "0000"
        self.n_host = None
        self.n_token = None
        self.session_start_time = 0.0
        self.transcript_hash = None

        # Chaves derivadas do token
        self.k_master = None
        self.k_auth = None
        self.k_kdf = None

        if master_key is not None:
            self.configurar_chaves(master_key)

    def configurar_chaves(self, master_key: bytes):
        """Deriva as chaves de domínio a partir do segredo mestre do token."""
        if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < 32:
            raise ValueError("A chave mestre deve possuir no minimo 32 bytes.")

        self.k_master = bytes(master_key)
        # Extrai PRK e deriva k_auth e k_kdf com separação estrita de domínios
        prk = hkdf_sha256_extract(b"", self.k_master)
        self.k_auth = hkdf_sha256_expand(prk, CTX_AUTH_KEY, 32)
        self.k_kdf = hkdf_sha256_expand(prk, CTX_KDF_KEY, 32)

    def reset_session(self):
        """Limpa o estado da sessão ativa de forma segura."""
        self.state = STATE_IDLE
        self.session_seq = "0000"
        self.n_host = None
        self.n_token = None
        self.session_start_time = 0.0
        self.transcript_hash = None

    def processar_linha(self, linha: str) -> str:
        """
        Ponto de entrada para processamento de uma linha recebida pela serial.
        Retorna o frame serial de resposta formatado com CRC16.
        """
        agora = time.time()

        # 1. Verificação de Rate Limiting
        if self.rate_limit_enabled and (agora - self.last_attempt_time) < RATE_LIMIT_MIN_INTERVAL_SECONDS:
            return formatar_frame("0000", CMD_ERROR, f"{ERR_RATE_LIMIT}:Aguarde intervalo minimo")
        self.last_attempt_time = agora

        # 2. Parsing do Frame
        valido, seq_hex, cmd, payload, err_codigo = parse_frame(linha)
        if not valido:
            return formatar_frame(seq_hex if seq_hex else "0000", CMD_ERROR, err_codigo)

        # 3. Verificação de Chave do Dispositivo
        if self.k_auth is None or self.k_kdf is None:
            return formatar_frame(seq_hex, CMD_ERROR, ERR_CONFIG)

        # 4. Despacho por Comando e Estado
        if cmd == CMD_HELLO:
            return self._handle_hello(seq_hex, payload)
        elif cmd == CMD_DERIVE:
            return self._handle_derive(seq_hex, payload)
        else:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_BAD_STATE}:Comando desconhecido")

    def _handle_hello(self, seq_hex: str, payload: str) -> str:
        """
        Processa o comando HELLO:
        Payload esperado: <N_host_hex (64 chars)>;<Timestamp_hex (16 chars)>
        """
        partes = payload.split(";")
        if len(partes) != 2:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_MALFORMED}:Parametros de HELLO invalidos")

        n_host_hex = partes[0]
        if len(n_host_hex) != 64:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_MALFORMED}:N_host deve ter 32 bytes hex")

        try:
            self.n_host = binascii.unhexlify(n_host_hex.encode("ascii"))
        except Exception:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_MALFORMED}:N_host nao eh hexadecimal valido")

        # Gera N_token fresco via CSPRNG de hardware
        try:
            self.n_token = gerar_nonce(32)
        except Exception as e:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_INTERNAL}:Falha no gerador de nonces")

        # Constrói o Transcript da Sessão de Liveness
        transcript = self.n_host + self.n_token + CTX_LIVENESS_TAG
        self.transcript_hash = sha256(transcript)

        # Calcula a Tag de Liveness
        auth_tag = hmac_sha256(self.k_auth, transcript)

        self.session_seq = seq_hex
        self.session_start_time = time.time()
        self.state = STATE_LIVENESS_ISSUED

        n_token_hex = binascii.hexlify(self.n_token).decode("ascii")
        auth_tag_hex = binascii.hexlify(auth_tag).decode("ascii")
        payload_resposta = f"{n_token_hex};{auth_tag_hex}"

        return formatar_frame(seq_hex, CMD_LIVENESS, payload_resposta)

    def _handle_derive(self, seq_hex: str, payload: str) -> str:
        """
        Processa o comando DERIVE:
        Payload esperado: <Vault_Salt_hex (64 chars)>;<Vault_UUID_hex (32 chars)>;<Transcript_Hash_hex (64 chars)>
        """
        # Validação estrita de estado
        if self.state != STATE_LIVENESS_ISSUED:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_BAD_STATE}:Liveness pendente ou expirado")

        # Validação de Sequência / Sessão
        if seq_hex != self.session_seq:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_BAD_STATE}:Sequencia incompativel")

        # Validação de Janela de Tempo (3.0s)
        if (time.time() - self.session_start_time) > LIVENESS_TIMEOUT_SECONDS:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_TIMEOUT}:Janela de autenticacao expirada")

        partes = payload.split(";")
        if len(partes) != 3:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_MALFORMED}:Parametros de DERIVE invalidos")

        salt_hex, uuid_hex, thash_hex = partes

        if len(salt_hex) != 64 or len(uuid_hex) != 32 or len(thash_hex) != 64:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_MALFORMED}:Tamanhos de parametros invalidos")

        try:
            salt_bytes = binascii.unhexlify(salt_hex.encode("ascii"))
            uuid_bytes = binascii.unhexlify(uuid_hex.encode("ascii"))
            thash_bytes = binascii.unhexlify(thash_hex.encode("ascii"))
        except Exception:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_MALFORMED}:Parametros contem hex invalido")

        # Valida vinculação com a sessão atual
        if thash_bytes != self.transcript_hash:
            self.reset_session()
            return formatar_frame(seq_hex, CMD_ERROR, f"{ERR_BAD_STATE}:Transcript hash incompativel com a sessao")

        # Derivação determinística do fator de hardware V2
        # Info vincula o UUID do cofre e o contexto CTX_VAULT_FACTOR
        kdf_info = uuid_bytes + CTX_VAULT_FACTOR
        k_hw = hkdf_sha256(salt_bytes, self.k_kdf, kdf_info, 32)

        # Calcula tag autenticando a resposta vinculada à sessão
        key_tag = hmac_sha256(self.k_auth, k_hw + self.transcript_hash)

        # Sessão de uso único: reseta o estado imediatamente
        self.reset_session()

        k_hw_hex = binascii.hexlify(k_hw).decode("ascii")
        key_tag_hex = binascii.hexlify(key_tag).decode("ascii")
        payload_resposta = f"{k_hw_hex};{key_tag_hex}"

        return formatar_frame(seq_hex, CMD_KEY, payload_resposta)
