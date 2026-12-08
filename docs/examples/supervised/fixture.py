"""Loopback-only test server with two fixed, read-only HEAD endpoints."""
from http.server import BaseHTTPRequestHandler, HTTPServer


class Fixture(BaseHTTPRequestHandler):
    def do_HEAD(self):
        if self.path not in ("/", "/about"):
            self.send_error(404)
            return
        self.send_response(200 if self.path == "/" else 204)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), Fixture).serve_forever()
