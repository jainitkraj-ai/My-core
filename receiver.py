"""MyCore's local test receiver, using only the Python standard library."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import tempfile
import time

PAGE = Path(__file__).with_name("index.html").read_bytes()


class Receiver(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(PAGE)

    def do_POST(self):
        if self.path != "/receive":
            self.send_error(404)
            return
        code = self.headers.get("X-MyCore-Code", "").encode()
        if not secrets.compare_digest(self.server.code, code):
            self.reply(403, b"Incorrect session code")
            return
        length = self.headers.get("Content-Length", "")
        if not length.isascii() or not length.isdecimal() or len(length) > 19:
            self.reply(411, b"Valid file size required")
            return

        size = int(length)
        started = time.monotonic()
        digest = hashlib.sha256()
        directory = self.server.directory
        partial = None
        name = f"mycore-{secrets.token_hex(12)}.bin"
        try:
            with tempfile.NamedTemporaryFile(dir=directory, prefix=".mycore-part-",
                                             delete=False) as destination:
                partial = Path(destination.name)
                remaining = size
                while remaining:
                    chunk = self.rfile.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        raise EOFError
                    destination.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                destination.flush()
                os.fsync(destination.fileno())
            os.link(partial, directory / name)
        except (EOFError, TimeoutError):
            self.reply(400, b"Transfer ended before the full file was saved")
            return
        except OSError:
            self.reply(500, b"Could not save the file")
            return
        finally:
            if partial is not None:
                partial.unlink(missing_ok=True)

        summary = {
            "name": name, "bytes": size, "sha256": digest.hexdigest(),
            "seconds": time.monotonic() - started,
        }
        self.reply(201, json.dumps(summary).encode(), "application/json")

    def reply(self, status, body, content_type="text/plain; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--out", type=Path, default=Path("received"))
    args = parser.parse_args()
    args.out.mkdir(mode=0o700, parents=True, exist_ok=True)
    code = secrets.token_hex(12)
    with ThreadingHTTPServer((args.bind, args.port), Receiver) as server:
        server.directory = args.out
        server.code = code.encode()
        print(f"MyCore receiver at http://{args.bind}:{server.server_port}/", flush=True)
        print(f"Session code: {code}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
