import asyncio

import pytest

from backend.runtime import relay_url
from backend.transport import ProductionLoopbackMiddleware


def test_production_rejects_insecure_relay_urls(monkeypatch):
    monkeypatch.setenv("SHED_ENV", "production")
    monkeypatch.setenv("SHED_RELAY_HTTP_URL", "http://relay.example")

    with pytest.raises(RuntimeError, match="https"):
        relay_url("SHED_RELAY_HTTP_URL", "http://127.0.0.1:8000", "https")

    monkeypatch.setenv("SHED_RELAY_WS_URL", "ws://relay.example")
    with pytest.raises(RuntimeError, match="wss"):
        relay_url("SHED_RELAY_WS_URL", "ws://127.0.0.1:8000", "wss")


def test_development_allows_loopback_relay_urls(monkeypatch):
    monkeypatch.setenv("SHED_ENV", "development")
    monkeypatch.delenv("SHED_RELAY_HTTP_URL", raising=False)
    monkeypatch.delenv("SHED_RELAY_WS_URL", raising=False)

    assert (
        relay_url(
            "SHED_RELAY_HTTP_URL",
            "http://127.0.0.1:8000",
            "https",
        )
        == "http://127.0.0.1:8000"
    )
    assert (
        relay_url(
            "SHED_RELAY_WS_URL",
            "ws://127.0.0.1:8000",
            "wss",
        )
        == "ws://127.0.0.1:8000"
    )


@pytest.mark.parametrize(
    ("client_address", "expected_status"),
    [("127.0.0.1", 200), ("203.0.113.10", 403)],
)
def test_production_api_is_loopback_only(
    monkeypatch, client_address, expected_status
):
    monkeypatch.setenv("SHED_ENV", "production")
    response_statuses = []

    async def app(scope, receive, send):
        await send(
            {"type": "http.response.start", "status": 200, "headers": []}
        )
        await send({"type": "http.response.body", "body": b""})

    async def send(message):
        if message["type"] == "http.response.start":
            response_statuses.append(message["status"])

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    middleware = ProductionLoopbackMiddleware(app)
    asyncio.run(
        middleware(
            {
                "type": "http",
                "client": (client_address, 12345),
            },
            receive,
            send,
        )
    )

    assert response_statuses == [expected_status]
