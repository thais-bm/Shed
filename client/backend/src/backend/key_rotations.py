import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .serpent_enc import SerpentProtocol

class KeyRotations:
    def __init__(
        self,
        session_key: bytes,
        key_rotation_interval: int = 3600,
        audit: bool = True,
    ):
        if key_rotation_interval <= 0:
            raise ValueError("Intervalo deve ser positivo")

        self.session_key = session_key
        self.key_rotation_interval = key_rotation_interval
        self.audit = audit

        self.protocols = {}

    def current_epoch(self, current_time=None) -> int:
        if current_time is None:
            current_time = time.time()

        return int(current_time // self.key_rotation_interval)

    def get_protocol(self, epoch: int, cache: bool = True, direction: str = "") -> SerpentProtocol:
        if epoch < 0:
            raise ValueError("Época inválida")

        cache_key = epoch if not direction else (epoch, direction)
        if cache and cache_key in self.protocols:
            return self.protocols[cache_key]

        epoch_bytes = epoch.to_bytes(8, "big")
        info = (
            b"serpent-key-rotation-v1"
            if not direction
            else f"serpent-key-rotation-v1:{direction}".encode("utf-8")
        )
        epoch_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=epoch_bytes,
            info=info,
        ).derive(self.session_key)

        protocol = SerpentProtocol(epoch_key, audit=self.audit)
        if cache:
            self.protocols[cache_key] = protocol

        return protocol

    def rotate_keys(self, current_time=None, direction: str = "") -> int:
        epoch = self.current_epoch(current_time)

        # Garante que a chave desta época/direção foi derivada.
        self.get_protocol(epoch, direction=direction)

        return epoch

    def clear(self) -> None:
        for protocol in self.protocols.values():
            protocol.clear()
        self.protocols.clear()
        self.session_key = b""
