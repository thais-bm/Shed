import os


def environment_mode() -> str:
    mode = os.getenv("SHED_ENV", "development").strip().lower()
    if mode not in {"development", "production"}:
        raise RuntimeError("SHED_ENV deve ser 'development' ou 'production'.")
    return mode


def is_production() -> bool:
    return environment_mode() == "production"


def trusted_proxy_ips() -> str:
    value = os.getenv("SHED_TRUSTED_PROXY_IPS", "127.0.0.1").strip()
    addresses = [address.strip() for address in value.split(",")]
    if not value or any(not address or address == "*" for address in addresses):
        raise RuntimeError("SHED_TRUSTED_PROXY_IPS deve restringir os proxies confiáveis.")
    return value
