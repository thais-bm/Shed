import hashlib
import os
import secrets
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from pwdlib import PasswordHash

# Configurações do JWT
JWT_SECRET_ENV = "SHED_JWT_SECRET"
INSECURE_DEVELOPMENT_SECRET = "shed-dev-secret-key-change-in-production-32bytes!"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 24

# Motor Argon2 para hash seguro de senhas
password_hasher = PasswordHash.recommended()
DUMMY_PASSWORD_HASH = password_hasher.hash(secrets.token_urlsafe(32))


class AuthenticationRateLimiter:
    """Per-process sliding-window limits for authentication attempts."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 15 * 60,
        max_buckets: int = 10_000,
    ):
        if max_attempts <= 0 or window_seconds <= 0 or max_buckets <= 0:
            raise ValueError("Rate-limit settings must be positive.")
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_buckets = max_buckets
        self._attempts: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def check(self, client_ip: str, username: str) -> None:
        now = time.monotonic()
        ip_key = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()
        username_key = hashlib.sha256(username.strip().lower().encode("utf-8")).hexdigest()
        keys = (f"ip:{ip_key}", f"username:{username_key}")

        with self._lock:
            buckets = []
            retry_after = 0
            for key in keys:
                attempts = self._attempts.get(key)
                if attempts is None:
                    attempts = deque()
                else:
                    self._attempts.move_to_end(key)
                    while attempts and now - attempts[0] >= self.window_seconds:
                        attempts.popleft()
                buckets.append((key, attempts))
                if len(attempts) >= self.max_attempts:
                    retry_after = max(
                        retry_after,
                        int(self.window_seconds - (now - attempts[0]) + 0.999),
                    )

            if retry_after:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Muitas tentativas de autenticação. Tente novamente mais tarde.",
                    headers={"Retry-After": str(max(1, retry_after))},
                )

            for key, attempts in buckets:
                attempts.append(now)
                self._attempts[key] = attempts
                self._attempts.move_to_end(key)
            while len(self._attempts) > self.max_buckets:
                self._attempts.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._attempts.clear()


authentication_rate_limiter = AuthenticationRateLimiter()

# OAuth2PasswordBearer faz o botão "Authorize" do Swagger (/docs) pedir Username e Password!
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token", auto_error=False)


def get_jwt_secret() -> str:
    """Lê e valida o segredo JWT configurado pelo operador."""
    secret = os.getenv(JWT_SECRET_ENV)
    if not secret or not secret.strip():
        raise RuntimeError(
            f"Configuração inválida: defina {JWT_SECRET_ENV} antes de iniciar o servidor."
        )

    secret = secret.strip()
    if secret == INSECURE_DEVELOPMENT_SECRET:
        raise RuntimeError(
            f"Configuração inválida: {JWT_SECRET_ENV} não pode usar o segredo de desenvolvimento conhecido."
        )
    if len(secret) < 32:
        raise RuntimeError(
            f"Configuração inválida: {JWT_SECRET_ENV} deve conter pelo menos 32 caracteres."
        )
    return secret


def validate_jwt_secret() -> None:
    """Falha explicitamente durante o startup se o segredo JWT não for seguro."""
    get_jwt_secret()


def hash_password(plain_password: str) -> str:
    """Gera o hash Argon2 da senha em texto limpo."""
    return password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Valida se a senha em texto limpo corresponde ao hash Argon2 salvo."""
    return password_hasher.verify(plain_password, hashed_password)


def create_access_token(username: str, expires_delta: timedelta | None = None) -> str:
    """Cria um token JWT assinado para o usuário autenticado."""
    expire = datetime.now(timezone.utc) + (
        expires_delta if expires_delta else timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    )
    payload = {
        "sub": username.strip().lower(),
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=ALGORITHM)


def verify_access_token(token: str) -> str | None:
    """
    Decodifica e valida o token JWT.
    Retorna o username ('sub') se válido ou None se inválido/expirado.
    """
    secret = get_jwt_secret()
    try:
        payload = jwt.decode(token, secret, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not isinstance(username, str) or not username:
            return None
        return username
    except jwt.PyJWTError:
        return None


def get_current_user(
    token: str | None = Depends(oauth2_scheme),
) -> str:
    """Dependência FastAPI para proteger rotas REST que exigem login."""
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de autenticação ausente.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    username = verify_access_token(token)
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido ou expirado.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return username
