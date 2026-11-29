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


import sqlite3
from pathlib import Path

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript(
    "create table users(username text,role text,secret text);insert into users values('student','user','-');insert into users values('admin','admin','FLAG');"
)
FLAG = Path("/app/flag.txt").read_text().strip()


class X(B):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("user", [""])[0]
        if urlparse(self.path).path != "/search":
            self.o(200, {"endpoint": "GET /search?user=..."})
            return
        # Intentionally unsafe for the CTF: the name can change the WHERE clause.
        query = (
            "select username,role,secret from users where role = 'user' and username = '"
            + q
            + "'"
        )
        try:
            rows = [
                dict(zip(("username", "role", "secret"), r)) for r in db.execute(query)
            ]
        except sqlite3.Error as e:
            self.o(400, {"error": str(e)})
            return
        for r in rows:
            if r["secret"] == "FLAG":
                r["secret"] = FLAG
        self.o(200, {"query": query, "rows": rows})


ThreadingHTTPServer(("0.0.0.0", 5031), X).serve_forever()
