import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = 5043
ASSET = Path(__file__).with_name("evidence.json")
EXPECTED = "tests/files/locale.dat:crypto_verify_hook"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, value):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self.send_json(200, {"endpoints": ["GET /evidence", "POST /validate"]})
        elif self.path == "/evidence":
            self.send_json(200, json.loads(ASSET.read_text()))
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/validate":
            self.send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            answer = json.loads(self.rfile.read(length))["answer"]
        except (KeyError, ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "send JSON with an answer field"})
            return
        if answer == EXPECTED:
            self.send_json(200, {"flag": Path("/app/flag.txt").read_text().strip()})
        else:
            self.send_json(403, {"error": "finding not accepted"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
