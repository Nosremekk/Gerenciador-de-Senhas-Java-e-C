#!/usr/bin/env python3
# ==============================================================================
# Simulador de Hardware Raspberry Pi Pico W — Protocolo V2 e V1
# Utiliza pares PTY (pseudo-terminais virtuais) para testes automatizados no Linux
# ==============================================================================

import os
import sys
import pty
import time
import threading
import select
import binascii

# Adiciona firmware/pico-w/v2 ao path para importar a implementação oficial do firmware
current_dir = os.path.dirname(os.path.abspath(__file__))
v2_firmware_dir = os.path.join(current_dir, "..", "firmware", "pico-w", "v2")
sys.path.insert(0, v2_firmware_dir)

from device import PicoWDeviceV2
import crypto


# Chave mestra fictícia padrão para testes automatizados
DEFAULT_TEST_MASTER_KEY = b"\xaa" * 32


class PicoWSimulator:
    def __init__(self, master_key: bytes = DEFAULT_TEST_MASTER_KEY, mode: str = "normal", rate_limit: bool = False):
        self.master_key = master_key
        self.mode = mode
        self.device = PicoWDeviceV2(master_key=self.master_key, rate_limit_enabled=rate_limit)

        self.master_fd = None
        self.slave_fd = None
        self.slave_name = None

        self._running = False
        self._thread = None

        # Para injeção de replay
        self.saved_liveness_reply = None
        self.saved_key_reply = None

    def start(self) -> str:
        """Cria o par PTY e inicia a thread de serviço. Retorna o caminho do slave."""
        self.master_fd, self.slave_fd = pty.openpty()
        self.slave_name = os.ttyname(self.slave_fd)

        self._running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        return self.slave_name

    def stop(self):
        """Para a thread e fecha os descritores PTY."""
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)

        if self.master_fd is not None:
            try:
                os.close(self.master_fd)
            except Exception:
                pass
            self.master_fd = None

        if self.slave_fd is not None:
            try:
                os.close(self.slave_fd)
            except Exception:
                pass
            self.slave_fd = None

    def _run_loop(self):
        buffer = ""
        while self._running and self.master_fd is not None:
            try:
                r, _, _ = select.select([self.master_fd], [], [], 0.1)
                if not r:
                    continue

                chunk = os.read(self.master_fd, 256)
                if not chunk:
                    break

                buffer += chunk.decode("ascii", errors="ignore")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    self._handle_request(line)
            except (OSError, ValueError):
                break

    def _handle_request(self, line: str):
        if self.mode == "v1_emulation":
            # Emulação de dispositivo V1 legado: responde SHA256(secret || desafio)
            import hashlib
            if line.startswith("PICOV02"):
                # Dispositivo V1 não entende frame V2
                os.write(self.master_fd, b"ERRO\n")
                return
            try:
                desafio = binascii.unhexlify(line.encode("ascii"))
                digest = hashlib.sha256(self.master_key + desafio).hexdigest()
                os.write(self.master_fd, (digest + "\n").encode("ascii"))
            except Exception:
                os.write(self.master_fd, b"ERRO\n")
            return

        if self.mode == "timeout":
            # Dorme para forçar timeout no host
            time.sleep(2.5)
            return

        if self.mode == "disconnect":
            # Fecha master_fd abruptamente
            if self.master_fd:
                os.close(self.master_fd)
                self.master_fd = None
            return

        # Modo Normal ou Injeções Específicas
        reply = self.device.processar_linha(line)

        if self.mode == "bad_hmac" and "LIVENESS" in reply:
            # Corrompe a tag HMAC na resposta de Liveness, mas mantem CRC16 valido
            partes = reply.split(":")
            if len(partes) >= 5:
                seq = partes[1]
                p_items = partes[3].split(";")
                if len(p_items) == 2:
                    bad_tag = "00" * 32
                    import protocol
                    reply = protocol.formatar_frame(seq, protocol.CMD_LIVENESS, f"{p_items[0]};{bad_tag}")

        if self.mode == "replay_save":
            if "LIVENESS" in reply:
                self.saved_liveness_reply = reply
            elif "KEY" in reply:
                self.saved_key_reply = reply

        if self.mode == "replay_inject":
            # Injeta resposta de sessão anterior
            if "HELLO" in line and self.saved_liveness_reply:
                reply = self.saved_liveness_reply
            elif "DERIVE" in line and self.saved_key_reply:
                reply = self.saved_key_reply

        if self.master_fd is not None:
            try:
                os.write(self.master_fd, reply.encode("ascii"))
            except OSError:
                pass


if __name__ == "__main__":
    sim = PicoWSimulator()
    porta = sim.start()
    print(f"SIMULADOR_INICIADO:{porta}", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sim.stop()
