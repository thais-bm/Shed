# client/backend/src/backend/state.py
import asyncio
from pydantic import BaseModel, Field, field_validator
from .limits import (
    MAX_MESSAGE_TEXT_BYTES,
    MAX_PASSWORD_LENGTH,
    MAX_USERNAME_LENGTH,
    MIN_USERNAME_LENGTH,
    USERNAME_PATTERN,
)
from .runtime import relay_url
from .session import SecureSession

# Em desenvolvimento usam loopback; em produção exigem HTTPS/WSS configurados no ambiente.
RELAY_WS_BASE_URL = relay_url(
    "SHED_RELAY_WS_URL",
    "ws://127.0.0.1:8000",
    "wss",
)
RELAY_HTTP_BASE_URL = relay_url(
    "SHED_RELAY_HTTP_URL",
    "http://127.0.0.1:8000",
    "https",
)


# Modelos Pydantic compartilhados
class MessagePayload(BaseModel):
    text: str = Field(..., max_length=MAX_MESSAGE_TEXT_BYTES)

    @field_validator("text")
    @classmethod
    def enforce_utf8_size(cls, value: str) -> str:
        try:
            encoded_size = len(value.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise ValueError("Message text must be valid UTF-8.") from exc
        if encoded_size > MAX_MESSAGE_TEXT_BYTES:
            raise ValueError("Message text exceeds the maximum allowed size.")
        return value


class AuthCredentialsPayload(BaseModel):
    username: str = Field(
        ...,
        min_length=MIN_USERNAME_LENGTH,
        max_length=MAX_USERNAME_LENGTH,
        pattern=USERNAME_PATTERN,
    )
    password: str = Field(..., max_length=MAX_PASSWORD_LENGTH)


class ClientState:
    """
    Centraliza o estado em memória da instância local do cliente,
    evitando variáveis globais espalhadas entre múltiplos arquivos.
    """

    def __init__(self) -> None:
        self.username: str | None = None
        self.relay_jwt_token: str | None = None
        self.local_storage_key: bytes | None = None
        self.identity_private_key = None
        self.identity_public_key_pem: str | None = None

        # Mapeia: username_do_contato -> Instância de SecureSession
        self.active_sessions: dict[str, SecureSession] = {}
        # Fila local de mensagens aguardando término do handshake ECDH
        self.pending_handshake_messages: dict[str, list[str]] = {}
        # Fila local de payloads cifrados recebidos enquanto o handshake ainda estava em andamento
        self.pending_incoming_ciphertexts: dict[str, list[str]] = {}

        # Conexão e tarefa de background do WebSocket com o Relé
        self.relay_websocket = None
        self.relay_listener_task: asyncio.Task | None = None

    def clear_sessions(self) -> None:
        for session in self.active_sessions.values():
            session.close()
        self.active_sessions.clear()
        self.pending_handshake_messages.clear()
        self.pending_incoming_ciphertexts.clear()


state = ClientState()
