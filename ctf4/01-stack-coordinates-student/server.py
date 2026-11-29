"""Small HTTP wrapper for this deliberately vulnerable teaching binary.

Only the purpose-built challenge executable is invoked.  The service accepts a
hex-encoded byte string so students can work from Windows with Python's
standard library instead of a Linux terminal.
"""
import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
BINARY = HERE / "challenge"
MAX_PAYLOAD = 1024


def binary_info():
    result = subprocess.run([str(BINARY), "--info"], capture_output=True,
                            text=True, timeout=2, check=True)
    return json.loads(result.stdout)


class Handler(BaseHTTPRequestHandler):
    server_version = "ROPTeachingLab/1.0"

    def log_message(self, fmt, *args):
        return

    def send_json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.send_json(200, {"service": binary_info()["challenge"],
                                 "endpoints": {"info": "GET /info", "run": "POST /run"}})
        elif self.path == "/info":
            self.send_json(200, binary_info())
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/run":
            self.send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_PAYLOAD * 2 + 100:
                raise ValueError("request is too large")
            request = json.loads(self.rfile.read(length))
            payload = bytes.fromhex(request["payload_hex"])
            if not payload or len(payload) > MAX_PAYLOAD:
                raise ValueError("payload must contain 1 to 1024 bytes")
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
            self.send_json(400, {"error": str(error)})
            return
        try:
            result = subprocess.run([str(BINARY)], input=payload,
                                    capture_output=True, timeout=2)
            output = (result.stdout + result.stderr).decode("utf-8", "replace")
            self.send_json(200, {"returncode": result.returncode, "output": output})
        except subprocess.TimeoutExpired:
            self.send_json(408, {"error": "challenge timed out"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 5011), Handler).serve_forever()
