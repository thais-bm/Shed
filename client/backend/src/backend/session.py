# client/backend/src/backend/session.py
import hashlib
import hmac
import json
import time
from .crypto import ECDHManager, IdentityKeyManager
from .audit import SecurityAuditor
from .serpent_enc import SerpentProtocol
from .key_rotations import KeyRotations
from .relay_protection import ReplayWindow

# Tolerância máxima para timestamps no futuro (relógios dessincronizados).
# Não há limite para mensagens "antigas": o Relé guarda mensagens offline (Store-and-Forward).
MAX_FUTURE_SKEW_SECONDS = 300
ROTATION_PACKET_MAGIC = b"SKR1"
ROTATION_EPOCH_LENGTH = 8
REPLAY_WINDOW_SIZE = 64


class ReplayError(ValueError):
    """Mensagem rejeitada pela proteção anti-replay (repetida, fora de ordem, refletida ou com timestamp inválido)."""


class SecureSession:
    """
    Representa uma sessão segura entre dois participantes.
    Suporta handshakes ECDH autenticados por assinatura ECDSA (Chave de Identidade).

    Proteção contra Replay: cada mensagem cifrada carrega, DENTRO do payload autenticado
    (Encrypt-then-MAC), um contador de sequência crescente por direção, um timestamp e o
    identificador do remetente. O receptor aceita mensagens fora de ordem dentro de uma janela
    deslizante de 64 sequências, rejeitando duplicatas e mensagens antigas fora da janela.
    """

    def __init__(self, my_identity_public_key_pem: bytes | None = None):
        self.ecdh: ECDHManager | None = ECDHManager()
        self.identity_manager = IdentityKeyManager()
        self.my_identity_public_key_pem = my_identity_public_key_pem
        self.peer_identity_public_key_pem: bytes | None = None
        self.private_key, self.public_key = self.ecdh.generate_key_pair()
        self.key_rotations = None
        # A chave efêmera não muda durante a sessão: exporta para PEM uma única vez
        self._public_key_pem = self.ecdh.export_public_key(self.public_key)
        self.session_key: bytes | None = None
        self.serpent: SerpentProtocol | None = None
        self.peer_public_key_pem: bytes | None = None  # Retém a chave para a impressão digital
        self.send_seq = 0  # Último número de sequência enviado
        self.recv_seq = 0  # Último número de sequência aceito do par
        self.recv_window = ReplayWindow(REPLAY_WINDOW_SIZE)
        self._send_direction = ""
        self._recv_direction = ""
        self.key_confirmed = False
        self.transcript_hash: bytes | None = None
        self.handshake_role: str | None = None
        self.handshake_init_envelope: dict | None = None
        self.handshake_reply_envelope: dict | None = None

    @property
    def is_established(self) -> bool:
        """Propriedade auxiliar para verificar se a sessão já está pronta para cifrar."""
        return self.serpent is not None and self.key_confirmed

    def get_public_key(self) -> bytes:
        return self._public_key_pem

    def get_signed_public_key(self, identity_private_key) -> tuple[bytes, bytes]:
        """
        Exporta a chave pública efêmera ECDH e gera sua assinatura digital ECDSA
        usando a Chave Privada de Identidade permanente do usuário.
        """
        pub_pem = self.get_public_key()
        signature = self.identity_manager.sign_ephemeral_key(identity_private_key, pub_pem)
        return pub_pem, signature

    def establish_session(
        self,
        peer_public_key_pem: bytes,
        signature: bytes | None = None,
        peer_identity_public_key_pem: bytes | None = None,
        *,
        transcript_hash: bytes | None = None,
        signed_payload: bytes | None = None,
        require_key_confirmation: bool = False,
    ):
        # 1. Exige chave de identidade do par e assinatura ECDSA válida em todo handshake
        if not peer_identity_public_key_pem:
            raise ValueError(
                "Chave pública de identidade do contato ausente no handshake autenticado."
            )
        if not signature:
            raise ValueError("Assinatura ECDSA ausente no handshake autenticado.")
        if require_key_confirmation and (
            not transcript_hash or not signed_payload or len(transcript_hash) != 32
        ):
            raise ValueError("O handshake autenticado exige transcript completo.")
        if signed_payload is None:
            self.identity_manager.verify_ephemeral_key(
                peer_identity_public_key_pem=peer_identity_public_key_pem,
                ephemeral_public_key_pem=peer_public_key_pem,
                signature=signature,
            )
        else:
            self.identity_manager.verify_handshake_payload(
                peer_identity_public_key_pem,
                signed_payload,
                signature,
            )
        self.peer_identity_public_key_pem = peer_identity_public_key_pem

        # 2. Guarda a chave pública recebida do par e deriva a chave simétrica
        self.peer_public_key_pem = peer_public_key_pem
        if self.ecdh is None or self.private_key is None:
            raise RuntimeError("As chaves efêmeras ECDH desta sessão já foram descartadas.")
        peer_public_key = self.ecdh.load_public_key(peer_public_key_pem)
        self.session_key = self.ecdh.derive_sym_key(
            self.private_key,
            peer_public_key,
            transcript_hash=transcript_hash,
        )
        self.transcript_hash = transcript_hash
        self.key_confirmed = not require_key_confirmation
        self.private_key = None
        self.ecdh = None
        my_id = self._sender_id(self.get_public_key())
        peer_id = self._sender_id(peer_public_key_pem)
        self._send_direction = f"{my_id}->{peer_id}"
        self._recv_direction = f"{peer_id}->{my_id}"
        self.key_rotations = KeyRotations(
            session_key=self.session_key,
            key_rotation_interval=3600,
        )
        self.serpent = SerpentProtocol(self.session_key)
        self.send_seq = 0
        self.recv_seq = 0

    def key_confirmation(self, role: str, sender: str, recipient: str) -> str:
        if self.session_key is None or self.transcript_hash is None:
            raise RuntimeError("Não há transcript de handshake para confirmar.")
        if role not in {"initiator", "responder"}:
            raise ValueError("Papel de confirmação de chave inválido.")
        message = b"\0".join(
            (
                b"shed-key-confirm-v1",
                role.encode("utf-8"),
                sender.strip().lower().encode("utf-8"),
                recipient.strip().lower().encode("utf-8"),
                self.transcript_hash,
            )
        )
        return hmac.new(self.session_key, message, hashlib.sha256).hexdigest()

    def verify_key_confirmation(
        self,
        role: str,
        sender: str,
        recipient: str,
        confirmation: str,
    ) -> bool:
        if not isinstance(confirmation, str):
            return False
        try:
            supplied = bytes.fromhex(confirmation)
        except ValueError:
            return False
        expected = bytes.fromhex(self.key_confirmation(role, sender, recipient))
        return hmac.compare_digest(supplied, expected)

    def mark_key_confirmed(self) -> None:
        if self.serpent is None or self.transcript_hash is None:
            raise RuntimeError("Não é possível confirmar uma sessão sem transcript.")
        self.key_confirmed = True

    def close(self) -> None:
        """Descarta referências às chaves e aos protocolos criptográficos desta sessão."""
        self.private_key = None
        self.session_key = None
        if self.serpent is not None:
            self.serpent.clear()
        if self.key_rotations is not None:
            self.key_rotations.clear()
        self.serpent = None
        self.key_rotations = None
        self.ecdh = None
        self.key_confirmed = False
        self.transcript_hash = None

    def get_safety_number(self) -> str:
        if self.serpent is None:
            raise RuntimeError("A sessão precisa derivar a chave para gerar o Safety Number.")
        if self.my_identity_public_key_pem is None or self.peer_identity_public_key_pem is None:
            raise RuntimeError(
                "O Safety Number exige as chaves públicas de identidade permanentes dos dois participantes."
            )

        chaves_ordenadas = sorted(
            [self.my_identity_public_key_pem, self.peer_identity_public_key_pem]
        )
        digest = hashlib.sha256(chaves_ordenadas[0] + chaves_ordenadas[1]).digest()

        blocos = []
        for i in range(0, 12, 2):
            numero = int.from_bytes(digest[i : i + 2], byteorder="big") % 100000
            blocos.append(f"{numero:05d}")

        return " ".join(blocos)

    @staticmethod
    def _sender_id(public_key_pem: bytes) -> str:
        """Identificador curto de quem enviou (derivado da chave efêmera), para barrar mensagens refletidas."""
        return hashlib.sha256(public_key_pem).hexdigest()[:16]

    def encrypt(self, message: str) -> bytes:
        if not self.is_established:
            raise RuntimeError("A sessão segura ainda não foi estabelecida.")
        epoch = self.key_rotations.rotate_keys(direction=self._send_direction)
        protocol = self.key_rotations.get_protocol(epoch, direction=self._send_direction)
        self.send_seq += 1
        SecurityAuditor.log_step(
            "REPLAY",
            f"Anti-replay (envio): cabeçalho seq={self.send_seq} embutido DENTRO do texto a cifrar.",
            "Campos: seq (contador), ts (timestamp), sid (identidade do remetente) + texto.",
        )
        envelope = {
            "seq": self.send_seq,
            "ts": int(time.time()),
            "sid": self._sender_id(self.get_public_key()),
            "text": message,
        }
        epoch_header = ROTATION_PACKET_MAGIC + epoch.to_bytes(ROTATION_EPOCH_LENGTH, "big")
        encrypted_message = protocol.encrypt_message(
            json.dumps(envelope, separators=(",", ":")),
            aad=epoch_header,
        )
        return epoch_header + encrypted_message

    def decrypt(self, payload: bytes) -> str:
        if not self.is_established:
            raise RuntimeError("A sessão segura ainda não foi estabelecida.")
        if not payload.startswith(ROTATION_PACKET_MAGIC):
            self._reject("Pacote legado sem separação direcional foi rejeitado.")
            raise ReplayError("Pacote legado sem cabeçalho de rotação.")
        header_length = len(ROTATION_PACKET_MAGIC) + ROTATION_EPOCH_LENGTH
        if len(payload) < header_length:
            raise ValueError("Pacote de rotação corrompido ou muito pequeno.")
        epoch_header = payload[:header_length]
        epoch = int.from_bytes(payload[len(ROTATION_PACKET_MAGIC):header_length], "big")
        protocol = self.key_rotations.get_protocol(
            epoch, cache=False, direction=self._recv_direction
        )
        plaintext = protocol.decrypt_message(payload[header_length:], aad=epoch_header)
        try:
            envelope = json.loads(plaintext)
            seq, ts, sid, text = envelope["seq"], envelope["ts"], envelope["sid"], envelope["text"]
            if (
                not isinstance(seq, int)
                or isinstance(seq, bool)
                or not isinstance(ts, int)
                or isinstance(ts, bool)
                or not isinstance(text, str)
            ):
                raise TypeError
        except (ValueError, KeyError, TypeError) as exc:
            self._reject("Payload sem cabeçalho anti-replay válido (seq/ts/sid).")
            raise ReplayError("Payload sem cabeçalho anti-replay válido (seq/ts/sid).") from exc

        if self.peer_public_key_pem is not None and sid != self._sender_id(self.peer_public_key_pem):
            self._reject("Mensagem não foi enviada pelo par desta sessão (possível reflexão).")
            raise ReplayError("Mensagem não foi enviada pelo par desta sessão (possível reflexão).")
        if ts > time.time() + MAX_FUTURE_SKEW_SECONDS:
            self._reject("Timestamp da mensagem está no futuro além da tolerância.")
            raise ReplayError("Timestamp da mensagem está no futuro além da tolerância.")
        if seq <= 0 or not self.recv_window.accept(seq):
            self._reject(
                f"REPLAY DETECTADO: seq={seq} duplicada ou fora da janela "
                f"(maior aceita={self.recv_window.highest}, janela={REPLAY_WINDOW_SIZE})."
            )
            raise ReplayError(
                f"Replay detectado: seq={seq} duplicada ou fora da janela "
                f"(maior aceita={self.recv_window.highest}, janela={REPLAY_WINDOW_SIZE})."
            )

        SecurityAuditor.log_step(
            "REPLAY",
            f"Anti-replay (recebimento): seq={seq} ACEITO (maior aceita era {self.recv_seq}).",
            f"Remetente confere (sid {sid}) | timestamp={ts}",
        )
        self.recv_seq = self.recv_window.highest
        return text

    @staticmethod
    def _reject(motivo: str) -> None:
        SecurityAuditor.log_step("REPLAY", f"MENSAGEM REJEITADA: {motivo}", "O pacote foi descartado e nada foi salvo no histórico.")
