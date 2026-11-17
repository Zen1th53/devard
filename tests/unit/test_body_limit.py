import asyncio
import unittest

from apps.api.config.body_limit import BodyLimit


class BodyLimitTests(unittest.TestCase):
    def test_chunked_oversize_stops_before_downstream_reads_entire_body(self):
        consumed = 0
        sent = []

        async def app(scope, receive, send):
            while True:
                message = await receive()
                if not message.get("more_body"):
                    break

        async def receive():
            nonlocal consumed
            consumed += 1
            return {"type": "http.request", "body": b"x" * (600 * 1024), "more_body": True}

        async def send(message):
            sent.append(message)

        asyncio.run(
            BodyLimit(app)({"type": "http", "path": "/api/v1/session/login"}, receive, send)
        )
        self.assertEqual(consumed, 2)
        self.assertEqual(sent[0]["status"], 413)
