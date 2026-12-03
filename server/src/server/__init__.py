import asyncio
import json
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Path,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm

from .audit import RelayAuditor
from .auth import (
    DUMMY_PASSWORD_HASH,
    authentication_rate_limiter,
    create_access_token,
    decode_access_token,
    get_current_user,
    hash_password,
    oauth2_scheme,
    validate_jwt_secret,
    verify_password,
)
from .database import RelayDatabase, get_db
from .limits import (
    MAX_ENVELOPE_BYTES,
    MAX_HTTP_BODY_BYTES,
    MAX_PASSWORD_LENGTH,
    MAX_WEBSOCKET_FRAME_BYTES,
    RequestBodyLimitMiddleware,
    USERNAME_PATTERN,
    is_valid_username,
)
from .schemas import (
    FriendsListResponse,
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserPublic,
    IdentityKeyUpdateRequest,
)
from .runtime import is_production, trusted_proxy_ips
from .transport import ProductionTransportMiddleware

@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_jwt_secret()
    if is_production():
        trusted_proxy_ips()
    yield


DEFAULT_ALLOWED_ORIGINS = [
    "http://127.0.0.1:5173",
    "http://127.0.0.1:5174",
    "http://localhost:5173",
    "http://localhost:5174",
]


def _get_allowed_origins() -> list[str]:
    raw = os.getenv("SHED_ALLOWED_ORIGINS", "")
    if not raw.strip():
        return DEFAULT_ALLOWED_ORIGINS
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


PRODUCTION_MODE = is_production()
app = FastAPI(
    title="Shed Relay Server",
    lifespan=lifespan,
    docs_url=None if PRODUCTION_MODE else "/docs",
    redoc_url=None if PRODUCTION_MODE else "/redoc",
    openapi_url=None if PRODUCTION_MODE else "/openapi.json",
)
app.add_middleware(
    RequestBodyLimitMiddleware,
    max_body_bytes=MAX_HTTP_BODY_BYTES,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)
app.add_middleware(ProductionTransportMiddleware)

UsernamePath = Annotated[str, Path(min_length=3, max_length=32, pattern=USERNAME_PATTERN)]

connections: dict[str, WebSocket] = {}
CLIENT_ENVELOPE_TYPES = frozenset(
    {"KEY_EXCHANGE_INIT", "KEY_EXCHANGE_REPLY", "KEY_EXCHANGE_CONFIRM", "CHAT_MESSAGE"}
)


@app.get("/", tags=["Status & Auditoria"])
async def relay_info() -> dict[str, str]:
    return {"service": "Shed Relé Server", "status": "ok"}


@app.get("/health", tags=["Status & Auditoria"])
async def relay_health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/audit-log", tags=["Status & Auditoria"])
async def relay_audit_log(
    current_user: str = Depends(get_current_user),
) -> dict[str, object]:
    """Retorna o histórico de auditoria do Servidor Relé (visão da rede Zero-Knowledge)."""
    if is_production():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")
    return {"username": current_user, "relay_audit_log": RelayAuditor.get_history()}


# =============================================================================
# Rotas de Autenticação (Registro e Login)
# =============================================================================
@app.post(
    "/auth/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Autenticação"],
)
async def register_user(
    payload: RegisterRequest,
    request: Request,
    db: RelayDatabase = Depends(get_db),
) -> TokenResponse:
    username = payload.username.strip().lower()
    client_ip = request.client.host if request.client else "unknown"
    authentication_rate_limiter.check(
        client_ip,
    )
    authentication_rate_limiter.record_attempt(client_ip)
    pwd_hash = hash_password(payload.password)

    try:
        db.create_user(
            username=username,
            password_hash=pwd_hash,
            public_identity_key=payload.public_identity_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    id_preview = (
        f"fingerprint {RelayAuditor.fingerprint(payload.public_identity_key)} (SECP384R1, só a parte PÚBLICA)"
        if payload.public_identity_key
        else "Não enviada"
    )
    RelayAuditor.banner(
        f"REGISTRO DE CONTA '{username}' NO RELÉ",
        "O Relé guarda apenas: hash Argon2 do segredo de login + chave pública de identidade.",
    )
    RelayAuditor.log_step(
        "AUTH",
        f"Nova conta registrada no Relé: '{username}'",
        f"Recebido (relay_login_secret): fingerprint {RelayAuditor.fingerprint(payload.password)} (NÃO é a senha do usuário)\n"
        "Armazenado                   : hash Argon2id (omitido dos logs)\n"
        f"Chave de Identidade Pública  : {id_preview}\n"
        "O Relé NUNCA recebe: a senha, a local_storage_key ou qualquer chave privada.",
    )

    token = create_access_token(username)
    return TokenResponse(access_token=token, username=username)


def _authenticate_and_issue_token(
    username: str,
    password: str,
    db: RelayDatabase,
) -> TokenResponse:
    if not is_valid_username(username.strip()):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Nome de usuário inválido.",
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Senha acima do tamanho máximo permitido.",
        )
    normalized = username.strip().lower()
    user = db.get_user(normalized)
    password_matches = verify_password(
        password,
        user["password_hash"] if user is not None else DUMMY_PASSWORD_HASH,
    )

    if user is None or not password_matches:
        RelayAuditor.log_step("AUTH", f"Tentativa de login recusada para '{normalized}'.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuário ou senha incorretos.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    RelayAuditor.log_step("AUTH", f"Login validado via Argon2 para '{normalized}'. Token JWT emitido.")
    token = create_access_token(normalized)
    return TokenResponse(access_token=token, username=normalized)


@app.post("/auth/login", response_model=TokenResponse, tags=["Autenticação"])
async def login_user(
    payload: LoginRequest,
    request: Request,
    db: RelayDatabase = Depends(get_db),
) -> TokenResponse:
    """Login via JSON (utilizado pela API local e clientes externos)."""
    client_ip = request.client.host if request.client else "unknown"
    authentication_rate_limiter.check(client_ip)
    try:
        result = _authenticate_and_issue_token(payload.username, payload.password, db)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            authentication_rate_limiter.record_failure(client_ip)
        raise
    authentication_rate_limiter.clear_ip(client_ip)
    return result


@app.post("/auth/token", response_model=TokenResponse, include_in_schema=False)
async def login_swagger_oauth2(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: RelayDatabase = Depends(get_db),
) -> TokenResponse:
    """Endpoint OAuth2 interno acionado pelo botão 'Authorize' (Username + Password) do Swagger UI."""
    client_ip = request.client.host if request.client else "unknown"
    authentication_rate_limiter.check(client_ip)
    try:
        result = _authenticate_and_issue_token(form_data.username, form_data.password, db)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            authentication_rate_limiter.record_failure(client_ip)
        raise
    authentication_rate_limiter.clear_ip(client_ip)
    return result


@app.post("/auth/logout", tags=["Autenticação"])
async def logout_user(
    token: str = Depends(oauth2_scheme),
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> dict[str, str]:
    claims = decode_access_token(token, db)
    if claims is None:
        raise HTTPException(status_code=401, detail="Token inválido ou revogado.")
    db.revoke_token(claims["jti"], claims["exp"])
    connection = connections.get(current_user)
    if connection is not None:
        await connection.close(code=1008, reason="Token revogado")
    return {"status": "Token revogado."}


# =============================================================================
# Rotas de Descoberta de Usuários e Gestão de Amizades
# =============================================================================
@app.get("/users/search", response_model=list[UserPublic], tags=["Amigos & Descoberta"])
async def search_users(
    q: str = Query(
        ...,
        min_length=1,
        max_length=32,
        description="Termo de busca pelo username",
    ),
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> list[dict]:
    return db.search_users(query=q, exclude_username=current_user)


@app.get("/users/{target_username}/identity-key", response_model=UserPublic, tags=["Amigos & Descoberta"])
async def get_user_identity_key(
    target_username: UsernamePath,
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> dict:
    user = db.get_user(target_username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuário não encontrado.",
        )
    RelayAuditor.log_step(
        "HANDSHAKE",
        f"'{current_user}' consultou a Chave Pública de Identidade de '{user['username']}' para verificação ECDSA/TOFU.",
    )
    return {
        "username": user["username"],
        "public_identity_key": user["public_identity_key"],
        "created_at": user["created_at"],
    }


@app.put("/users/me/identity-key", tags=["Amigos & Descoberta"])
async def rotate_identity_key(
    payload: IdentityKeyUpdateRequest,
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> dict[str, str]:
    if not db.update_user_identity_key(current_user, payload.public_identity_key):
        raise HTTPException(status_code=404, detail="Usuário não encontrado.")
    RelayAuditor.log_step("AUTH", f"Chave pública de identidade atualizada para '{current_user}'.")
    return {"status": "Chave pública de identidade atualizada."}


@app.get("/friends", response_model=FriendsListResponse, tags=["Amigos & Descoberta"])
async def list_friends(
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> dict[str, list[str]]:
    return db.get_friends_list(current_user)


@app.post("/friends/request/{target_username}", tags=["Amigos & Descoberta"])
async def send_friend_request(
    target_username: UsernamePath,
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> dict[str, str]:
    try:
        resulting_status = db.send_friend_request(current_user, target_username)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    RelayAuditor.log_step(
        "FRIENDS",
        f"Solicitação de amizade: '{current_user}' -> '{target_username.strip().lower()}'",
        f"Status: {resulting_status}",
    )
    return {
        "status": resulting_status,
        "target": target_username.strip().lower(),
    }


@app.post("/friends/accept/{requester_username}", tags=["Amigos & Descoberta"])
async def accept_friend_request(
    requester_username: UsernamePath,
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> dict[str, str]:
    try:
        resulting_status = db.respond_friend_request(
            addressee=current_user,
            requester=requester_username,
            accept=True,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    RelayAuditor.log_step(
        "FRIENDS",
        f"Amizade confirmada entre '{current_user}' e '{requester_username.strip().lower()}'!",
        "Roteamento E2EE Friends-Only liberado entre os dois usuários.",
    )
    return {
        "status": resulting_status,
        "friend": requester_username.strip().lower(),
    }


@app.post("/friends/reject/{requester_username}", tags=["Amigos & Descoberta"])
async def reject_friend_request(
    requester_username: UsernamePath,
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> dict[str, str]:
    try:
        resulting_status = db.respond_friend_request(
            addressee=current_user,
            requester=requester_username,
            accept=False,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    RelayAuditor.log_step(
        "FRIENDS",
        f"'{current_user}' recusou a solicitação de amizade de '{requester_username.strip().lower()}'.",
    )
    return {
        "status": resulting_status,
        "requester": requester_username.strip().lower(),
    }


@app.delete("/friends/{friend_username}", tags=["Amigos & Descoberta"])
async def remove_friend(
    friend_username: UsernamePath,
    current_user: str = Depends(get_current_user),
    db: RelayDatabase = Depends(get_db),
) -> dict[str, str]:
    removed = db.remove_friend(current_user, friend_username)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vínculo de amizade não encontrado.",
        )
    RelayAuditor.log_step(
        "FRIENDS",
        f"Vínculo de amizade removido entre '{current_user}' e '{friend_username.strip().lower()}'.",
    )
    return {"status": "REMOVED", "friend": friend_username.strip().lower()}


# =============================================================================
# Conexão WebSocket de Roteamento E2EE
# =============================================================================
@app.websocket("/ws/{username}")
async def relay(
    websocket: WebSocket,
    username: str,
    authorization: str | None = Header(default=None),
    db: RelayDatabase = Depends(get_db),
) -> None:
    if not is_valid_username(username.strip()):
        await websocket.accept()
        await websocket.close(code=1008, reason="Nome de usuário inválido")
        return
    username = username.strip().lower()

    scheme, separator, token = (authorization or "").partition(" ")
    token = token.strip() if separator and scheme.lower() == "bearer" else ""

    # Toda conexão exige um JWT válido emitido para uma conta registrada
    claims = decode_access_token(token, db) if token else None
    token_username = claims.get("sub") if claims else None
    if token_username != username or db.get_user(username) is None:
        RelayAuditor.log_step(
            "WS",
            f"Conexão WebSocket BLOQUEADA para '{username}'!",
            "Motivo: Token JWT ausente ou inválido (tentativa de impersonação).",
        )
        await websocket.accept()
        await websocket.close(code=1008, reason="Não autorizado: token inválido ou ausente")
        return

    await websocket.accept()

    previous_connection = connections.get(username)
    if previous_connection is not None:
        await previous_connection.close(code=1008, reason="Usuário conectado em outra sessão")

    connections[username] = websocket
    RelayAuditor.log_step("WS", f"Túnel WebSocket aberto para '{username}' (ONLINE).")

    try:
        pending_messages = db.get_pending_offline_messages(username)
        if pending_messages:
            RelayAuditor.log_step(
                "OFFLINE",
                f"Entregando fila Store-and-Forward para '{username}'.",
                f"Total de pacotes cifrados pendentes: {len(pending_messages)}",
            )
            for pending_message in pending_messages:
                await websocket.send_text(
                    json.dumps(
                        {
                            "type": "OFFLINE_DELIVERY",
                            "from": "relay",
                            "id": pending_message["id"],
                            "envelope": json.loads(pending_message["envelope_json"]),
                        }
                    )
                )

        while True:
            token_expiry = int(claims["exp"])
            remaining = token_expiry - int(datetime.now(timezone.utc).timestamp())
            if remaining <= 0 or db.is_token_revoked(claims["jti"]):
                await websocket.close(code=1008, reason="Token expirado ou revogado")
                return
            try:
                websocket_message = await asyncio.wait_for(
                    websocket.receive(),
                    timeout=min(remaining, 30),
                )
            except asyncio.TimeoutError:
                continue
            if websocket_message["type"] == "websocket.disconnect":
                raise WebSocketDisconnect(
                    websocket_message.get("code", 1000),
                    websocket_message.get("reason"),
                )
            raw_message = websocket_message.get("text")
            if not isinstance(raw_message, str):
                await websocket.close(code=1003, reason="Envie envelopes como texto JSON")
                return

            message_bytes = len(raw_message.encode("utf-8"))
            if message_bytes > MAX_WEBSOCKET_FRAME_BYTES:
                await websocket.close(code=1009, reason="Mensagem WebSocket acima do limite")
                return
            if message_bytes > MAX_ENVELOPE_BYTES:
                await websocket.close(code=1009, reason="Envelope acima do limite")
                return
            envelope = json.loads(raw_message)

            if not isinstance(envelope, dict):
                await websocket.close(code=1008, reason="Envelope inválido")
                return

            if str(envelope.get("type", "")).upper() == "OFFLINE_ACK":
                if str(envelope.get("from", "")).strip().lower() != username:
                    await websocket.close(code=1008, reason="Remetente inválido")
                    return
                message_id = envelope.get("id")
                if not isinstance(message_id, int) or isinstance(message_id, bool) or message_id <= 0:
                    await websocket.close(code=1008, reason="ACK inválido")
                    return
                if db.acknowledge_offline_message(username, message_id):
                    RelayAuditor.log_step(
                        "OFFLINE",
                        f"Entrega da mensagem offline {message_id} confirmada por '{username}'.",
                    )
                continue

            sender = envelope.get("from")
            if (
                not is_valid_username(sender.strip() if isinstance(sender, str) else sender)
                or sender.strip().lower() != username
            ):
                await websocket.close(code=1008, reason="Remetente inválido")
                return

            recipient = envelope.get("to")
            if not is_valid_username(recipient.strip() if isinstance(recipient, str) else recipient):
                await websocket.close(code=1008, reason="Destinatário ausente")
                return

            recipient = recipient.strip().lower()
            envelope_type_value = envelope.get("type")
            if (
                not isinstance(envelope_type_value, str)
                or not envelope_type_value
                or len(envelope_type_value) > 32
                or not envelope_type_value.replace("_", "").isalnum()
            ):
                await websocket.close(code=1008, reason="Tipo de envelope inválido")
                return
            if envelope_type_value not in CLIENT_ENVELOPE_TYPES:
                await websocket.close(code=1008, reason="Tipo de envelope não permitido")
                return

            # Roteamento Friends-Only: usuários autenticados só podem enviar envelopes para amigos aceitos
            if not db.are_friends(username, recipient):
                RelayAuditor.log_step(
                    "FRIENDS",
                    f"Envio bloqueado ({username} -> {recipient}): Usuários não são amigos aceitos.",
                )
                await websocket.send_text(
                    json.dumps(
                        {
                            "type": "ERROR",
                            "from": "relay",
                            "to": username,
                            "reason": f"Envio bloqueado: '{recipient}' não está na sua lista de amigos aceitos.",
                        }
                    )
                )
                continue

            envelope_type = str(envelope.get("type", "UNKNOWN")).upper()

            destination = connections.get(recipient)
            if destination is not None:
                RelayAuditor.log_envelope_in_transit(envelope, delivered_online=True)
                await destination.send_text(raw_message)
            else:
                # Store-and-Forward: guarda o envelope cifrado para quando o destinatário conectar
                RelayAuditor.log_envelope_in_transit(envelope, delivered_online=False)
                if not db.save_offline_message(
                    recipient=recipient,
                    sender=username,
                    envelope_json=raw_message,
                    envelope_type=envelope_type,
                ):
                    await websocket.send_text(
                        json.dumps(
                            {
                                "type": "ERROR",
                                "from": "relay",
                                "to": username,
                                "code": "OFFLINE_QUEUE_FULL",
                                "reason": (
                                    f"A fila offline de '{recipient}' está cheia. "
                                    "A nova mensagem não foi armazenada."
                                ),
                            }
                        )
                    )
                    continue
                await websocket.send_text(
                    json.dumps(
                        {
                            "type": "OFFLINE_QUEUED",
                            "from": "relay",
                            "to": username,
                            "recipient": recipient,
                            "envelope_type": envelope_type,
                        }
                    )
                )
    except WebSocketDisconnect:
        RelayAuditor.log_step("WS", f"Usuário '{username}' desconectou do túnel WebSocket (OFFLINE).")
        return
    except json.JSONDecodeError:
        await websocket.close(code=1003, reason="Mensagem deve ser JSON válido")
    finally:
        if connections.get(username) is websocket:
            del connections[username]


# SERVIDOR PORTA 8000
def main() -> None:
    import uvicorn

    uvicorn.run(
        "server:app",
        host="127.0.0.1",
        port=8000,
        reload=not is_production(),
        proxy_headers=True,
        forwarded_allow_ips=trusted_proxy_ips(),
        ws_max_size=MAX_WEBSOCKET_FRAME_BYTES,
    )
