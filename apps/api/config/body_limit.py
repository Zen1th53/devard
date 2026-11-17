"""Limit actual HTTP bytes before Django ASGI spools request bodies to disk."""


class TooLarge(Exception):
    pass


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        maximum = (
            251 * 1024 * 1024
            if path.endswith("/snapshots")
            else 20 * 1024 * 1024
            if path.endswith("/report")
            else 1024 * 1024
        )
        consumed = 0

        async def bounded_receive():
            nonlocal consumed
            message = await receive()
            consumed += len(message.get("body", b""))
            if consumed > maximum:
                raise TooLarge()
            return message

        try:
            await self.app(scope, bounded_receive, send)
        except TooLarge:
            await send(
                {
                    "type": "http.response.start",
                    "status": 413,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send(
                {"type": "http.response.body", "body": b'{"detail":"Request body limit exceeded"}'}
            )
