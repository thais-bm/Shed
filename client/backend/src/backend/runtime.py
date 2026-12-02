import os
from urllib.parse import urlsplit


def environment_mode() -> str:
    mode = os.getenv("SHED_ENV", "development").strip().lower()
    if mode not in {"development", "production"}:
        raise RuntimeError("SHED_ENV deve ser 'development' ou 'production'.")
    return mode


def is_production() -> bool:
    return environment_mode() == "production"


def relay_url(env_name: str, default: str, required_scheme: str) -> str:
    value = os.getenv(env_name, default).strip().rstrip("/")
    parsed = urlsplit(value)
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError(f"{env_name} deve ser uma URL-base válida.")
    if is_production() and parsed.scheme != required_scheme:
        raise RuntimeError(f"{env_name} deve usar {required_scheme} em produção.")
    allowed_schemes = {"https", "wss"} if is_production() else {
        "http",
        "https",
        "ws",
        "wss",
    }
    if parsed.scheme not in allowed_schemes:
        raise RuntimeError(f"{env_name} usa um esquema de URL não suportado.")
    if required_scheme == "https" and parsed.scheme not in {"http", "https"}:
        raise RuntimeError(f"{env_name} deve ser uma URL HTTP.")
    if required_scheme == "wss" and parsed.scheme not in {"ws", "wss"}:
        raise RuntimeError(f"{env_name} deve ser uma URL WebSocket.")
    return value
