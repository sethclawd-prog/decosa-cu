"""A tiny local site for the examples: serves examples/*.html on 127.0.0.1 and records every write it receives."""
from __future__ import annotations

import http.server
import pathlib
import threading

HERE = pathlib.Path(__file__).resolve().parent


class Site:
    def __init__(self) -> None:
        self.writes: list[tuple[str, str, int]] = []      # (method, path, body bytes) that reached the server
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                name = (self.path.split("?")[0].strip("/") or "form.html")
                f = HERE / name
                if not (f.suffix == ".html" and f.is_file() and f.parent == HERE):
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(f.read_bytes())

            def _write(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                site.writes.append((self.command, self.path, len(body)))
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>Claim received</h1></body></html>")

            do_POST = do_PUT = do_PATCH = do_DELETE = _write

            def log_message(self, *a):
                pass

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}/"
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._srv.shutdown()
