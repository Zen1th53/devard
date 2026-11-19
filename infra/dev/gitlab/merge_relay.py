"""Local Docker bridge-only relay to the host API tunnel; no general proxy."""

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PATH = "/api/v1/internal/gitlab/merge-permit"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != PATH:
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 8192 or self.headers.get("Transfer-Encoding"):
                self.send_error(400)
                return
            body = self.rfile.read(size)
            connection = http.client.HTTPConnection("127.0.0.1", 18000, timeout=10)
            try:
                connection.request(
                    "POST",
                    PATH,
                    body=body,
                    headers={
                        "Content-Type": "application/json",
                        "X-AppSec-Hook-Signature": self.headers.get("X-AppSec-Hook-Signature", ""),
                    },
                )
                response = connection.getresponse()
                result = response.read(8193)
                if len(result) > 8192:
                    raise ValueError()
                self.send_response(response.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(result)))
                self.end_headers()
                self.wfile.write(result)
            finally:
                connection.close()
        except Exception:
            self.send_error(503)


if __name__ == "__main__":
    # Docker bridge address in the dedicated local Colima VM. No LAN-facing bind.
    ThreadingHTTPServer(("172.17.0.1", 18001), Handler).serve_forever()
