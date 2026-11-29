import json
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qs
class B(BaseHTTPRequestHandler):
 def log_message(self,*x):pass
 def o(self,s,x):
  b=json.dumps(x).encode();self.send_response(s);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
 def body(self):return json.loads(self.rfile.read(int(self.headers.get("Content-Length","0"))))
from http.cookies import CookieError, SimpleCookie
from pathlib import Path

FLAG = Path("/app/flag.txt").read_text().strip()
# Intentionally predictable for the CTF.
SESSIONS = {f"{user}-session": user for user in ("student", "admin")}


class X(B):
    def do_GET(self):
        path = urlparse(self.path).path
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            self.o(400, {"error": "invalid cookie"})
            return
        session = cookies.get("session_id")
        user = SESSIONS.get(session.value) if session else None

        if path == "/profile":
            if user is None:
                self.o(401, {"error": "valid session required"})
            else:
                self.o(200, {"user": user})
        elif path == "/admin":
            if user == "admin":
                self.o(200, {"flag": FLAG})
            else:
                self.o(403, {"error": "administrator session required"})
        else:
            self.o(200, {"endpoints": ["GET /profile", "GET /admin"]})


ThreadingHTTPServer(("0.0.0.0", 5033), X).serve_forever()
