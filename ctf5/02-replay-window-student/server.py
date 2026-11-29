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


import hashlib, hmac
from pathlib import Path

SEEN = {"bridge-77"}
F = Path("/app/flag.txt")


def ok(e):
    q = {x: e[x] for x in ("sender_id", "partial_iv", "payload")}
    z = hmac.new(
        Path("/app/replay.key").read_bytes(),
        json.dumps(q, sort_keys=True, separators=(",", ":")).encode(),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(z, e.get("tag", ""))


def go(e):
    if not ok(e):
        return 401, {"error": "bad tag"}
    if e["message_id"] in SEEN:
        return 409, {"error": "duplicate message ID"}
    SEEN.add(e["message_id"])
    return 205, (
        {"flag": F.read_text().strip()}
        if e["payload"]["command"] == "unlock"
        else {"result": "accepted"}
    )


class X(B):
    def do_GET(self):
        (
            self.o(205, json.loads(Path("/app/captured-command.json").read_text()))
            if self.path == "/capture"
            else self.o(200, {"endpoints": ["GET /capture", "POST /command"]})
        )

    def do_POST(self):
        try:
            s, x = go(self.j())
        except Exception:
            s, x = 400, {"error": "invalid envelope"}
        self.o(s, x)


ThreadingHTTPServer(("0.0.0.0", 5022), X).serve_forever()
