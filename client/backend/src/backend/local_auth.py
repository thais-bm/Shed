# client/backend/src/backend/local_auth.py
import base64
import json
import secrets

import httpx
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

from .crypto import IdentityKeyManager, PasswordKeyDeriver
from .limits import MAX_PASSWORD_LENGTH, is_valid_username
from .relay_client import relay_request, restart_relay_listener, stop_relay_listener
from .state import AuthCredentialsPayload, state
from .storage import LocalStorage

# OAuth2PasswordBearer habilita o botão "Authorize" (Username + Password) no Swagger UI (/docs)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token", auto_error=False)


def _extract_jwt_subject(token: str) -> str | None:
    """Extrai o claim 'sub' apenas para diferenciar 403 (outro usuário) de 401 (token inválido)."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        sub = payload.get("sub")
        return sub.strip().lower() if isinstance(sub, str) and sub.strip() else None
    except Exception:
        return None


def require_authenticated_user(
    token: str | None = Depends(oauth2_scheme),
) -> str:
    """
    Valida o Bearer token enviado na requisição e vincula ao usuário ativo desta instância local.
    - Sem token: 401 Unauthorized
    - Token de outro usuário: 403 Forbidden
    - Token inválido/expirado ou instância sem login: 401 Unauthorized
    """
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de autenticação ausente. Envie o cabeçalho Authorization: Bearer <token>.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not state.username or not state.local_api_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Nenhum usuário autenticado nesta instância local. Faça login em /auth/login.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if secrets.compare_digest(token, state.local_api_token):
        return state.username

    token_subject = _extract_jwt_subject(token)
    if token_subject is not None and token_subject != state.username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token pertence a outro usuário e não tem permissão nesta instância local.",
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token de autenticação inválido ou expirado.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_relay_auth_headers(token: str | None = Depends(oauth2_scheme)) -> dict[str, str]:
    require_authenticated_user(token)
    if not state.relay_jwt_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token do relé indisponível. Faça login novamente.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return {"Authorization": f"Bearer {state.relay_jwt_token}"}


def _normalize_username(username: str) -> str:
    clean_username = username.strip().lower()
    if not is_valid_username(clean_username):
        raise HTTPException(status_code=422, detail="Nome de usuário inválido.")
    return clean_username


def _token_response(status_message: str, **extra) -> dict:
    return {
        "access_token": state.local_api_token,
        "token_type": "bearer",
        "username": state.username,
        "status": status_message,
        **extra,
    }


async def register_local_account(payload: AuthCredentialsPayload) -> dict:
    """
    1. Deriva duas chaves independentes (Split-Key) a partir da senha mestre.
    2. Gera o par de Chaves de Identidade ECDSA (SECP384R1).
    3. Cifra a chave privada de identidade com `local_storage_key` e salva no SQLite local.
    4. Envia apenas `relay_login_secret` e `public_identity_key` ao Servidor Relé.
    """
    clean_username = _normalize_username(payload.username)

    # 1. Split-Key Derivation com Argon2id + sal aleatório por usuário
    kdf_salt = PasswordKeyDeriver.generate_salt()
    local_storage_key, relay_login_secret = PasswordKeyDeriver.derive_master_keys(
        clean_username, payload.password, salt=kdf_salt
    )

    # 2. Gera par de Chaves de Identidade ECDSA
    id_manager = IdentityKeyManager()
    priv_key, pub_key = id_manager.generate_identity_key_pair()
    pub_pem = id_manager.export_public_key(pub_key).decode("utf-8")
    encrypted_priv_pem = id_manager.export_private_key(priv_key, local_storage_key=local_storage_key)

    # 3. Registra no Servidor Relé (sem nunca enviar a senha mestre real!)
    token_data = await relay_request(
        "POST",
        "/auth/register",
        json_body={
            "username": clean_username,
            "password": relay_login_secret,
            "public_identity_key": pub_pem,
        },
    )

    # 4. Salva identidade cifrada e sal do KDF no banco local e ativa em memória
    LocalStorage(clean_username).save_my_identity(
        encrypted_priv_pem, pub_pem, kdf_salt=kdf_salt
    )

    state.clear_sessions()
    state.username = clean_username
    state.local_storage_key = local_storage_key
    state.identity_private_key = priv_key
    state.identity_public_key_pem = pub_pem
    state.relay_jwt_token = token_data["access_token"]
    state.local_api_token = secrets.token_urlsafe(32)

    await restart_relay_listener()
    return _token_response("Conta registrada com Split-Key e Identidade ECDSA.", public_identity_key=pub_pem)


async def perform_local_login(username: str, password: str) -> dict:
    """
    Fluxo unificado de login local (usado tanto por /auth/login quanto pelo botão Authorize do Swagger):
    1. Carrega o sal aleatório da conta local e executa Split-Key Derivation (Argon2id + HKDF).
    2. Desbloqueia a Chave Privada de Identidade ECDSA no SQLite local.
    3. Autentica no Servidor Relé usando `relay_login_secret` e conecta ao WebSocket.
    """
    clean_username = _normalize_username(username)
    if len(password) > MAX_PASSWORD_LENGTH:
        raise HTTPException(status_code=422, detail="Senha acima do tamanho máximo permitido.")

    stored_identity = LocalStorage(clean_username).get_my_identity()
    kdf_salt = (
        stored_identity["kdf_salt"]
        if stored_identity and stored_identity.get("kdf_salt")
        else PasswordKeyDeriver.generate_salt()
    )

    local_storage_key, relay_login_secret = PasswordKeyDeriver.derive_master_keys(
        clean_username, password, salt=kdf_salt
    )

    identity_private_key = None
    identity_public_key_pem = None

    if stored_identity:
        try:
            identity_private_key = IdentityKeyManager().load_private_key(
                stored_identity["encrypted_private_key_pem"],
                local_storage_key=local_storage_key,
            )
            identity_public_key_pem = stored_identity["public_key_pem"]
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Usuário ou senha incorretos.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    token_data = await relay_request(
        "POST",
        "/auth/login",
        json_body={"username": clean_username, "password": relay_login_secret},
    )
    LocalStorage(
        clean_username,
        local_storage_key=local_storage_key,
    ).encrypt_legacy_history()

    # Só altera o estado depois que o relé confirmou o login (evita estado parcial em caso de erro)
    state.clear_sessions()
    state.username = clean_username
    state.local_storage_key = local_storage_key
    state.identity_private_key = identity_private_key
    state.identity_public_key_pem = identity_public_key_pem
    state.relay_jwt_token = token_data["access_token"]
    state.local_api_token = secrets.token_urlsafe(32)

    await restart_relay_listener()
    return _token_response("Login realizado, cofre local desbloqueado e mensagens offline sincronizadas.")


async def logout_offline_mode(current_user: str) -> dict:
    """
    Revoga o JWT no relé quando possível e encerra a sessão local.
    """
    relay_token = state.relay_jwt_token
    relay_token_revoked = relay_token is None
    revocation_warning = None
    if relay_token:
        try:
            await relay_request(
                "POST",
                "/auth/logout",
                headers={"Authorization": f"Bearer {relay_token}"},
            )
            relay_token_revoked = True
        except HTTPException as exc:
            if exc.status_code == status.HTTP_401_UNAUTHORIZED:
                relay_token_revoked = True
            else:
                revocation_warning = (
                    "Sessão local encerrada, mas não foi possível confirmar a revogação "
                    "do token no relé."
                )
        except httpx.RequestError:
            revocation_warning = (
                "Sessão local encerrada offline; o token do relé não pôde ser revogado "
                "e continuará válido até expirar."
            )

    await stop_relay_listener()
    state.clear_sessions()
    state.relay_jwt_token = None
    state.local_api_token = None
    state.local_storage_key = None
    state.identity_private_key = None
    state.identity_public_key_pem = None
    result = {
        "status": f"Usuário '{current_user}' desconectado do Relé (Modo Offline ativo).",
        "online": False,
        "relay_token_revoked": relay_token_revoked,
    }
    if revocation_warning:
        result["revocation_warning"] = revocation_warning
    return result
