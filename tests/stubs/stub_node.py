"""Stub sockets and mock nodes for Phase 0 contract validation."""
import json
import socket
import threading
import time
from typing import Callable, Optional
from schema.models import Ack, Action, MutateCmd, Verdict, parse_payload


class StubSocketNode:
    """Lightweight plain socket node for Phase 0 schema contract exchange verification."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self.server_sock: Optional[socket.socket] = None
        self.is_running = False
        self.received_messages = []
        self.handler: Optional[Callable[[dict], dict]] = None
        self._thread: Optional[threading.Thread] = None

    def start(self, handler: Optional[Callable[[dict], dict]] = None):
        self.handler = handler
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind((self.host, self.port))
        self.port = self.server_sock.getsockname()[1]
        self.server_sock.listen(5)
        self.is_running = True

        self._thread = threading.Thread(target=self._listen_loop, daemon=True)
        self._thread.start()

    def _listen_loop(self):
        while self.is_running:
            try:
                client, _ = self.server_sock.accept()
                with client:
                    data = b""
                    while True:
                        chunk = client.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                        if b"\n" in chunk:
                            break
                    if not data:
                        continue
                    raw_str = data.decode("utf-8").strip()
                    payload = json.loads(raw_str)
                    self.received_messages.append(payload)

                    if self.handler:
                        resp = self.handler(payload)
                        client.sendall(json.dumps(resp).encode("utf-8") + b"\n")
                    else:
                        ack = Ack(
                            ref_nonce=payload.get("nonce", "0000000000000000"),
                            status="SUCCESS",
                            details="Stub received message"
                        )
                        client.sendall(ack.model_dump_json().encode("utf-8") + b"\n")
            except Exception:
                if not self.is_running:
                    break

    def stop(self):
        self.is_running = False
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=1.0)

    @classmethod
    def send_message(cls, host: str, port: int, message_dict: dict, timeout: float = 2.0) -> dict:
        """Send message to a target stub socket node and receive reply."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            s.sendall(json.dumps(message_dict).encode("utf-8") + b"\n")
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b"\n" in chunk:
                    break
            return json.loads(data.decode("utf-8").strip())
