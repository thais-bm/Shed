import ipaddress
import json

from .runtime import is_production


class ProductionLoopbackMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if is_production() and scope["type"] == "http":
            client = scope.get("client")
            try:
                is_loopback = (
                    client is not None
                    and ipaddress.ip_address(client[0]).is_loopback
                )
            except (TypeError, ValueError):
                is_loopback = False

            if not is_loopback:
                body = json.dumps(
                    {"detail": "The local API is only available on loopback."}
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 403,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return

        await self.app(scope, receive, send)
