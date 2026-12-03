# client/backend/src/backend/routes.py
import hmac
import json
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi.security import OAuth2PasswordRequestForm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .audit import SecurityAuditor
from .limits import MAX_USERNAME_LENGTH, MIN_USERNAME_LENGTH, USERNAME_PATTERN
from .local_auth import (
    get_relay_auth_headers,
    logout_offline_mode,
    perform_local_login,
    register_local_account,
    require_authenticated_user,
)
from .relay_client import relay_request, send_handshake_init
from .state import (
    AuthCredentialsPayload,
    IdentityFingerprintConfirmationPayload,
    MessagePayload,
    SafetyNumberVerificationPayload,
    state,
)
from .storage import LocalStorage

auth_router = APIRouter(prefix="/auth", tags=["Autenticação"])
friends_router = APIRouter(tags=["Amigos & Descoberta"])
chat_router = APIRouter(prefix="/chat", tags=["Chat E2EE"])
UsernamePath = Annotated[
    str,
    Path(
        min_length=MIN_USERNAME_LENGTH,
        max_length=MAX_USERNAME_LENGTH,
        pattern=USERNAME_PATTERN,
    ),
]


async def _fetch_current_peer_identity_key(
    contato: str,
    headers: dict[str, str],
) -> str:
    data = await relay_request(
        "GET",
        f"/users/{contato}/identity-key",
        headers=headers,
    )
    public_key_pem = data.get("public_identity_key")
    if not isinstance(public_key_pem, str):
        raise HTTPException(status_code=502, detail="O relé retornou uma chave de identidade inválida.")
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except ValueError as exc:
        raise HTTPException(
            status_code=502,
            detail="O relé retornou uma chave de identidade inválida.",
        ) from exc
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve,
        ec.SECP384R1,
    ):
        raise HTTPException(
            status_code=502,
            detail="A chave de identidade do contato não é EC SECP384R1.",
        )
    return public_key_pem.strip()


# =============================================================================
# Rotas de Autenticação (/auth/*)
# =============================================================================
@auth_router.post("/register")
async def registrar_conta(payload: AuthCredentialsPayload):
    return await register_local_account(payload)


@auth_router.post("/login")
async def login_conta(payload: AuthCredentialsPayload):
    """Login via JSON (para o frontend React)."""
    return await perform_local_login(payload.username, payload.password)


@auth_router.post("/token", include_in_schema=False)
async def login_swagger_oauth2(form_data: OAuth2PasswordRequestForm = Depends()):
    """Endpoint OAuth2 acionado pelo botão 'Authorize' (Username + Password) do Swagger UI."""
    return await perform_local_login(form_data.username, form_data.password)


@auth_router.post("/logout")
async def logout_modo_offline(current_user: str = Depends(require_authenticated_user)):
    return await logout_offline_mode(current_user)


# =============================================================================
# Rotas de Descoberta de Usuários e Gestão de Amigos (proxy para o Relé)
# =============================================================================
@friends_router.get("/users/search")
async def buscar_usuarios(
    q: str = Query(..., min_length=1, max_length=MAX_USERNAME_LENGTH),
    headers: dict[str, str] = Depends(get_relay_auth_headers),
):
    return await relay_request("GET", "/users/search", headers=headers, params={"q": q})


@friends_router.get("/friends")
async def listar_amigos(headers: dict[str, str] = Depends(get_relay_auth_headers)):
    return await relay_request("GET", "/friends", headers=headers)


@friends_router.post("/friends/request/{contato}")
async def enviar_solicitacao_amizade(
    contato: UsernamePath,
    headers: dict[str, str] = Depends(get_relay_auth_headers),
):
    return await relay_request("POST", f"/friends/request/{contato}", headers=headers)


@friends_router.post("/friends/accept/{contato}")
async def aceitar_solicitacao_amizade(
    contato: UsernamePath,
    headers: dict[str, str] = Depends(get_relay_auth_headers),
):
    return await relay_request("POST", f"/friends/accept/{contato}", headers=headers)


@friends_router.post("/friends/reject/{contato}")
async def recusar_solicitacao_amizade(
    contato: UsernamePath,
    headers: dict[str, str] = Depends(get_relay_auth_headers),
):
    return await relay_request("POST", f"/friends/reject/{contato}", headers=headers)


@friends_router.delete("/friends/{contato}")
async def remover_amigo(
    contato: UsernamePath,
    headers: dict[str, str] = Depends(get_relay_auth_headers),
):
    contato_limpo = contato.strip().lower()
    res = await relay_request("DELETE", f"/friends/{contato_limpo}", headers=headers)
    sessao = state.active_sessions.pop(contato_limpo, None)
    if sessao:
        sessao.close()
    return res


# =============================================================================
# Rotas de Chat E2EE (/chat/*)
# =============================================================================
@chat_router.post("/start/{contato}")
async def iniciar_chat(
    contato: UsernamePath,
    current_user: str = Depends(require_authenticated_user),
):
    """O React chama esta rota quando o usuário clica num contato para iniciar o handshake."""
    contato = contato.strip().lower()
    sessao = state.active_sessions.get(contato)

    if sessao and sessao.is_established:
        return {"status": "Sessão E2EE já estabelecida.", "signed": state.identity_private_key is not None}

    if sessao and not sessao.is_established:
        return {
            "status": "Convite ECDH já enviado anteriormente. Aguardando resposta do contato.",
            "signed": state.identity_private_key is not None,
        }

    await send_handshake_init(contato, current_user)
    return {"status": "Convite ECDH enviado.", "signed": state.identity_private_key is not None}


@chat_router.post("/send/{contato}")
async def enviar_mensagem(
    contato: UsernamePath,
    payload: MessagePayload,
    current_user: str = Depends(require_authenticated_user),
):
    """
    Exige handshake concluído e Safety Number confirmado antes de cifrar e enviar.
    Mensagens não são enfileiradas em claro enquanto o handshake está pendente.
    """
    if not state.relay_websocket:
        raise HTTPException(status_code=503, detail="Sem conexão com o relé.")

    contato = contato.strip().lower()
    sessao = state.active_sessions.get(contato)

    if not sessao or not sessao.is_established:
        if not sessao:
            await send_handshake_init(contato, current_user)
        raise HTTPException(
            status_code=428,
            detail="Conclua o handshake e confirme o Safety Number antes de enviar mensagens.",
        )

    if state.local_storage_key is None:
        raise HTTPException(status_code=409, detail="O cofre local está bloqueado.")
    db = LocalStorage(current_user)
    try:
        is_verified, _ = db.get_safety_number_verification(
            contato,
            sessao.get_safety_number(),
            state.local_storage_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not is_verified:
        raise HTTPException(
            status_code=428,
            detail="Compare e confirme o Safety Number antes de enviar mensagens.",
        )

    mensagem = {
        "type": "CHAT_MESSAGE",
        "from": current_user,
        "to": contato,
        "payload": sessao.encrypt(payload.text).hex(),
    }
    await state.relay_websocket.send(json.dumps(mensagem))

    LocalStorage(
        current_user,
        local_storage_key=state.local_storage_key,
    ).save_message(contact_username=contato, is_sender=True, content=payload.text)
    return {"status": "Mensagem cifrada e enviada."}


@chat_router.get("/safety-number/{contato}")
async def obter_safety_number(
    contato: UsernamePath,
    current_user: str = Depends(require_authenticated_user),
):
    """O React chama esta rota para preencher o modal de segurança."""
    sessao = state.active_sessions.get(contato.strip().lower())
    if not sessao or not sessao.is_established:
        raise HTTPException(status_code=400, detail="Sessão não estabelecida.")
    try:
        if state.local_storage_key is None:
            raise ValueError("O cofre local está bloqueado.")
        safety_number = sessao.get_safety_number()
        verified, previously_verified = LocalStorage(current_user).get_safety_number_verification(
            contato.strip().lower(),
            safety_number,
            state.local_storage_key,
        )
        return {
            "safety_number": safety_number,
            "verified": verified,
            "previously_verified": previously_verified,
        }
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@chat_router.post("/safety-number/{contato}/verify")
async def verify_safety_number(
    contato: UsernamePath,
    payload: SafetyNumberVerificationPayload,
    current_user: str = Depends(require_authenticated_user),
):
    sessao = state.active_sessions.get(contato.strip().lower())
    if not sessao or not sessao.is_established:
        raise HTTPException(status_code=400, detail="Sessão não estabelecida.")
    if state.local_storage_key is None:
        raise HTTPException(status_code=409, detail="O cofre local está bloqueado.")

    try:
        current_safety_number = sessao.get_safety_number()
        if not hmac.compare_digest(payload.safety_number, current_safety_number):
            raise HTTPException(
                status_code=409,
                detail="O Safety Number mudou. Atualize e compare o código novamente.",
            )
        db = LocalStorage(current_user)
        db.get_safety_number_verification(
            contato.strip().lower(),
            current_safety_number,
            state.local_storage_key,
        )
        db.record_safety_number_verification(
            contato.strip().lower(),
            current_safety_number,
            state.local_storage_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return {"verified": True}


@chat_router.get("/identity-fingerprint/{contato}")
async def obter_fingerprint_identidade(
    contato: UsernamePath,
    current_user: str = Depends(require_authenticated_user),
    headers: dict[str, str] = Depends(get_relay_auth_headers),
):
    public_key_pem = await _fetch_current_peer_identity_key(contato.strip().lower(), headers)
    return {"fingerprint": SecurityAuditor.fingerprint(public_key_pem)}


@chat_router.post("/retrust/{contato}")
async def reconfiar_identidade(
    contato: UsernamePath,
    payload: IdentityFingerprintConfirmationPayload,
    current_user: str = Depends(require_authenticated_user),
    headers: dict[str, str] = Depends(get_relay_auth_headers),
):
    contato_limpo = contato.strip().lower()
    public_key_pem = await _fetch_current_peer_identity_key(contato_limpo, headers)
    current_fingerprint = SecurityAuditor.fingerprint(public_key_pem)
    if not hmac.compare_digest(payload.fingerprint.upper(), current_fingerprint):
        raise HTTPException(
            status_code=409,
            detail="A chave de identidade mudou desde a comparação. Compare o fingerprint atual novamente.",
        )

    try:
        if state.local_storage_key is None:
            raise HTTPException(status_code=409, detail="O cofre local está bloqueado.")
        LocalStorage(
            current_user,
            local_storage_key=state.local_storage_key,
        ).replace_pinned_contact_identity(
            contato_limpo,
            public_key_pem,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    sessao = state.active_sessions.pop(contato_limpo, None)
    if sessao:
        sessao.close()
    return {
        "status": "Identidade atualizada após confirmação manual do fingerprint.",
        "fingerprint": current_fingerprint,
    }


@chat_router.get("/history/{contato}")
async def obter_historico(
    contato: UsernamePath,
    current_user: str = Depends(require_authenticated_user),
):
    """O React chama esta rota para carregar as mensagens antigas da tela."""
    if state.local_storage_key is None:
        raise HTTPException(status_code=409, detail="O cofre local está bloqueado.")
    historico = LocalStorage(
        current_user,
        local_storage_key=state.local_storage_key,
    ).get_chat_history(contato.strip().lower())
    return {"history": historico}


@chat_router.get("/audit-log")
async def obter_log_auditoria(
    current_user: str = Depends(require_authenticated_user),
):
    """Retorna o passo a passo criptográfico (ECDH, ECDSA, HKDF, Serpent, HMAC, TOFU) desta instância."""
    return {"username": current_user, "audit_log": SecurityAuditor.get_history()}
