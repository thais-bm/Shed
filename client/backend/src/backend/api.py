# client/backend/src/backend/api.py
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .limits import MAX_HTTP_BODY_BYTES, RequestBodyLimitMiddleware
from .relay_client import stop_relay_listener
from .runtime import is_production
from .routes import auth_router, chat_router, friends_router
from .state import state
from .transport import ProductionLoopbackMiddleware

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


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Encerra o listener e descarta as chaves de sessão ao desligar a API local."""
    yield
    await stop_relay_listener()
    state.clear_sessions()


PRODUCTION_MODE = is_production()
app = FastAPI(
    title="Shed Local API",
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
app.add_middleware(ProductionLoopbackMiddleware)

# Registro dos módulos de rotas
app.include_router(auth_router)
app.include_router(friends_router)
app.include_router(chat_router)


@app.get("/", tags=["Status"])
async def api_info():
    return {
        "service": "Shed Local API",
        "username": state.username,
        "authenticated": state.relay_jwt_token is not None,
        "online": state.relay_websocket is not None,
        "status": "ok",
    }


@app.get("/health", tags=["Status"])
async def api_health():
    return {
        "status": "ok",
        "username": state.username,
        "authenticated": state.relay_jwt_token is not None,
        "online": state.relay_websocket is not None,
    }