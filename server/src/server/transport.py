import json

from .runtime import is_production


class ProductionTransportMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if not is_production():
            await self.app(scope, receive, send)
            return

        if scope["type"] == "http" and scope.get("scheme") != "https":
            body = json.dumps(
                {"detail": "HTTPS is required in production."}
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 400,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        if scope["type"] == "websocket" and scope.get("scheme") != "wss":
            await send(
                {
                    "type": "websocket.close",
                    "code": 1008,
                    "reason": "WSS is required in production.",
                }
            )
            return

        await self.app(scope, receive, send)
