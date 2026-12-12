from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class QuarantineHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"Revivor quarantine upstream\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Revivor-Quarantine", "true")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 3001), QuarantineHandler)
    print("Revivor quarantine listener on http://127.0.0.1:3001", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()