import re

MAX_HTTP_BODY_BYTES = 256 * 1024
MAX_WEBSOCKET_FRAME_BYTES = 64 * 1024
MAX_ENVELOPE_BYTES = 32 * 1024
MAX_PASSWORD_LENGTH = 128
MIN_USERNAME_LENGTH = 3
MAX_USERNAME_LENGTH = 32
USERNAME_PATTERN = r"^[A-Za-z0-9_.-]+$"
_USERNAME_RE = re.compile(USERNAME_PATTERN)


def is_valid_username(value: object) -> bool:
    return (
        isinstance(value, str)
        and MIN_USERNAME_LENGTH <= len(value) <= MAX_USERNAME_LENGTH
        and _USERNAME_RE.fullmatch(value) is not None
    )


class RequestBodyLimitMiddleware:
    def __init__(self, app, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_length_values = [
            value for name, value in scope["headers"] if name.lower() == b"content-length"
        ]
        if content_length_values:
            if len(content_length_values) != 1:
                await self._send_error(send, 400, "Invalid Content-Length header.", scope["http_version"])
                return
            try:
                content_length = int(content_length_values[0])
            except ValueError:
                await self._send_error(send, 400, "Invalid Content-Length header.", scope["http_version"])
                return
            if content_length < 0:
                await self._send_error(send, 400, "Invalid Content-Length header.", scope["http_version"])
                return
            if content_length > self.max_body_bytes:
                await self._send_error(
                    send,
                    413,
                    "Request body exceeds the maximum allowed size.",
                    scope["http_version"],
                )
                return

        chunks = []
        total_bytes = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue

            chunk = message.get("body", b"")
            total_bytes += len(chunk)
            if total_bytes > self.max_body_bytes:
                await self._send_error(
                    send,
                    413,
                    "Request body exceeds the maximum allowed size.",
                    scope["http_version"],
                )
                return

            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        body_sent = False

        async def replay_receive():
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _send_error(send, status_code: int, detail: str, http_version: str) -> None:
        body = ('{"detail":"' + detail + '"}').encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        if http_version == "1.1":
            headers.append((b"connection", b"close"))
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": body})
