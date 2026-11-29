import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class B(BaseHTTPRequestHandler):
    def log_message(self, *x):
        pass

    def o(self, s, x, ct="application/json"):
        z = json.dumps(x).encode() if isinstance(x, (dict, list)) else x.encode()
        self.send_response(s)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(z)))
        self.end_headers()
        self.wfile.write(z)

    def j(self):
        n = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(n))


from pathlib import Path

K = "iot-bootstrap-6br-2026"
F = Path("/app/flag.txt")


class X(B):
    def do_GET(self):
        if self.path == "/.well-known/core":
            self.o(
                205,
                '</sensors/temp>;rt="temperature",</diagnostics/commissioning>;rt="diagnostic",</diagnostics/firmware-audit>;rt="diagnostic"',
                "application/link-format",
            )
        elif self.path == "/diagnostics/commissioning":
            self.o(205, {"bootstrap_key": K, "commissioning": "enabled"})
        elif self.path == "/diagnostics/firmware-audit":
            (
                self.o(205, {"flag": F.read_text().strip()})
                if self.headers.get("X-Bootstrap-Key") == K
                else self.o(401, {"error": "bootstrap key required"})
            )
        else:
            (
                self.o(200, {"hint": "GET /.well-known/core"})
                if self.path == "/"
                else self.o(404, {"error": "not found"})
            )


ThreadingHTTPServer(("0.0.0.0", 5021), X).serve_forever()
