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


import base64, hashlib, hmac
from pathlib import Path

SEEN = set()
F = Path("/app/flag.txt")


def go(e):
    q = {"partial_iv": e["partial_iv"], "inner_b64": e["inner_b64"]}
    z = hmac.new(
        Path("/app/oscore.key").read_bytes(),
        json.dumps(q, sort_keys=True, separators=(",", ":")).encode(),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(z, e.get("tag", "")):
        return 401, {"error": "bad tag"}
    if e["partial_iv"] in SEEN:
        return 409, {"error": "replayed Partial IV"}
    SEEN.add(e["partial_iv"])
    x = json.loads(base64.b64decode(e["inner_b64"]))
    return (
        (205, {"flag": F.read_text().strip()})
        if e["outer_options"]["uri_path"] == "/actuators/maintenance"
        and x["payload"]["request"] == "diagnostic"
        else (205, {"result": "telemetry accepted"})
    )


class X(B):
    def do_GET(self):
        (
            self.o(205, json.loads(Path("/app/captured-envelope.json").read_text()))
            if self.path == "/capture"
            else self.o(200, {"endpoints": ["GET /capture", "POST /relay"]})
        )

    def do_POST(self):
        try:
            s, x = go(self.j())
        except Exception:
            s, x = 400, {"error": "invalid envelope"}
        self.o(s, x)


ThreadingHTTPServer(("0.0.0.0", 5023), X).serve_forever()
