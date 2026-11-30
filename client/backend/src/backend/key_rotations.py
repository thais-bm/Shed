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

    def get_protocol(self, epoch: int, cache: bool = True) -> SerpentProtocol:
        if epoch < 0:
            raise ValueError("Época inválida")

        if cache and epoch in self.protocols:
            return self.protocols[epoch]

        epoch_bytes = epoch.to_bytes(8, "big")
        epoch_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=epoch_bytes,
            info=b"serpent-key-rotation-v1",
        ).derive(self.session_key)

        protocol = SerpentProtocol(epoch_key, audit=self.audit)
        if cache:
            self.protocols[epoch] = protocol

        return protocol

    def rotate_keys(self, current_time=None) -> int:
        epoch = self.current_epoch(current_time)

        # Garante que a chave desta época foi derivada.
        self.get_protocol(epoch)

        return epoch

    def clear(self) -> None:
        for protocol in self.protocols.values():
            protocol.clear()
        self.protocols.clear()
        self.session_key = b""
