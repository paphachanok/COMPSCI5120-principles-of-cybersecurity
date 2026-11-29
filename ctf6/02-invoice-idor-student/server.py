import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs


class B(BaseHTTPRequestHandler):
    def log_message(self, *x):
        pass

    def o(self, s, x):
        b = json.dumps(x).encode()
        self.send_response(s)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))


from pathlib import Path

FLAG = Path("/app/flag.txt").read_text().strip()
INVOICES = {
    "1001": {"owner": "student", "amount": 15},
    "1002": {"owner": "admin", "amount": 9000, "note": "FLAG"},
}


class X(B):
    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/":
            self.o(
                200,
                {
                    "your_invoice": "/api/invoices/1001",
                    "hint": "Cookie SID=student-session",
                },
            )
            return
        if not self.headers.get("Cookie") == "SID=student-session":
            self.o(401, {"error": "login required"})
            return
        prefix, _, ident = p.rpartition("/")
        if prefix != "/api/invoices":
            self.o(404, {"error": "missing"})
            return
        item = INVOICES.get(ident)
        if not item:
            self.o(404, {"error": "missing"})
            return
        result = dict(item)
        if result.get("note") == "FLAG":
            result["note"] = FLAG
        self.o(200, result)


ThreadingHTTPServer(("0.0.0.0", 5032), X).serve_forever()
