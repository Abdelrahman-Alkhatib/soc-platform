"""A small local web server used by the application's own interface.

It listens on this computer only. Requests must name a local host, and every
request that changes something must carry a header that other websites cannot send,
so a page open in another tab cannot drive the application.
"""
from __future__ import annotations

import json
import mimetypes
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl, unquote, urlsplit

LOCAL_NAMES = {"127.0.0.1", "localhost"}
MAX_BODY = 64 * 1024 * 1024


class ApiError(Exception):
    """An error whose text is safe and useful to show in the interface."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


Route = Callable[[dict], object]


def make_server(web: Path, get: dict[str, Route], post: dict[str, Route], port: int) -> ThreadingHTTPServer:
    web = web.resolve()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "LocalApp"
        sys_version = ""

        def log_message(self, *args):  # keep the terminal readable
            pass

        def reply(self, status: int, body: bytes, kind: str):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def json(self, status: int, value: object):
            self.reply(status, json.dumps(value, default=str).encode(), "application/json")

        def allowed_host(self) -> bool:
            return (self.headers.get("Host") or "").rsplit(":", 1)[0] in LOCAL_NAMES

        def run(self, routes: dict[str, Route], path: str, args: dict):
            route = routes.get(path)
            if not route:
                return self.json(404, {"error": "There is nothing at this address."})
            try:
                self.json(200, route(args))
            except ApiError as error:
                self.json(error.status, {"error": str(error)})
            except Exception as error:  # noqa: BLE001 - reported, never hidden
                print(f"{path}: {type(error).__name__}: {error}")
                self.json(500, {"error": "Something went wrong. The terminal has the details."})

        def do_GET(self):
            if not self.allowed_host():
                return self.json(403, {"error": "Open this application at localhost."})
            url = urlsplit(self.path)
            if url.path.startswith("/api/"):
                return self.run(get, url.path[5:], dict(parse_qsl(url.query)))
            target = (web / (unquote(url.path).lstrip("/") or "index.html")).resolve()
            if not target.is_relative_to(web) or not target.is_file():
                return self.json(404, {"error": "There is nothing at this address."})
            kind = "text/javascript" if target.suffix == ".js" else mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            self.reply(200, target.read_bytes(), kind)

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            if size > MAX_BODY:
                self.close_connection = True
                return self.json(413, {"error": "That file is too large for the local interface."})
            raw = self.rfile.read(size)
            if not self.allowed_host() or self.headers.get("X-Local-App") != "1":
                return self.json(403, {"error": "This request did not come from the application."})
            try:
                args = json.loads(raw or b"{}")
            except ValueError:
                return self.json(400, {"error": "The request was not valid JSON."})
            if not isinstance(args, dict):
                return self.json(400, {"error": "The request was not valid."})
            self.run(post, urlsplit(self.path).path[5:], args)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(web: Path, get: dict[str, Route], post: dict[str, Route], port: int, name: str, open_browser: bool = True):
    server = make_server(web, get, post, port)
    address = f"http://localhost:{port}"
    print(f"{name} is running at {address}. Press Ctrl+C to stop it.")
    if open_browser:
        threading.Timer(0.6, webbrowser.open, [address]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.server_close()
