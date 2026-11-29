"""A tiny RSA vault: intentionally vulnerable standalone teaching service.
Students may inspect this file; flag.txt exists only on the remote server.
Requires Python 3.10+ (standard library only).
"""
import argparse
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import math

HERE = Path(__file__).resolve().parent
CHALLENGE = "rsa"
API_PATH = "/api/rsa"

def is_prime(n):
    return n >= 2 and all(n % d for d in range(2, math.isqrt(n) + 1))

def small_prime():
    while True:
        candidate = 10001 + 2 * secrets.randbelow(25000)
        if is_prime(candidate):
            return candidate

class Challenge:
    def __init__(self):
        self.e = 65537
        while True:
            p, q = small_prime(), small_prime()
            if p != q and math.gcd(self.e, (p - 1) * (q - 1)) == 1:
                break
        self.n = p * q
        self.rsa_message = 2 + secrets.randbelow(self.n - 3)
        self.rsa_ciphertext = pow(self.rsa_message, self.e, self.n)

    def public(self):
        return {"n": self.n, "e": self.e, "c": self.rsa_ciphertext,
                "scheme": "textbook RSA: c = pow(m, e, n); m is an integer, 0 < m < n",
                "submit": {"m": "recovered integer in decimal"}}

    def submit(self, data):
        return int(data["m"]) == self.rsa_message

HOME = b'''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>A tiny RSA vault</title>
<style>body{font:17px system-ui;max-width:850px;margin:40px auto;padding:0 20px;
background:#f5f7fa;color:#17283d}textarea,pre{box-sizing:border-box;width:100%;padding:16px;
background:white;border:1px solid #adb9c5;border-radius:8px;font:15px monospace}
pre{white-space:pre-wrap;overflow-wrap:anywhere}button,select{font:inherit;padding:8px;margin:5px 8px 8px 0}
label{display:block;margin:15px 0 6px}</style>
<h1>4. A tiny RSA vault</h1>
<p>Use the CTFd handout and downloaded server.py. Solve this challenge to make the
server read its flag.txt. Submit the returned flag to CTFd.</p>
<p>This console sends JSON requests. You can also use the supplied Python client in IDLE.</p>
<button id="get">Get challenge data (GET)</button>
<label for="body">Submission or encryption request (JSON)</label>
<textarea id="body" rows="6">{}</textarea><button id="post">Send request (POST)</button>
<h2>Response</h2><pre id="output" aria-live="polite">Get this challenge's public data to begin.</pre>
<script>
async function send(method){
 const out=document.getElementById('output');
 try{const options={method};if(method==='POST'){
 options.headers={'Content-Type':'application/json'};
 options.body=JSON.stringify(JSON.parse(document.getElementById('body').value));}
 const response=await fetch('api/rsa',options);
 out.textContent=JSON.stringify(await response.json(),null,2);
 }catch(error){out.textContent=String(error);}}
document.getElementById('get').onclick=()=>send('GET');
document.getElementById('post').onclick=()=>send('POST');
</script></html>'''

def handler_for(state, flag_file):

    class Handler(BaseHTTPRequestHandler):

        def reply(self, status, value, content_type='application/json'):
            body = value if isinstance(value, bytes) else json.dumps(value).encode()
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(body)

        def challenge(self):
            return CHALLENGE if self.path == API_PATH else None

        def do_GET(self):
            if self.path == '/':
                return self.reply(200, HOME, 'text/html; charset=utf-8')
            name = self.challenge()
            if name is None:
                return self.reply(404, {'error': 'Not found'})
            self.reply(200, state.public())

        def do_POST(self):
            name = self.challenge()
            if name is None:
                return self.reply(404, {'error': 'Not found'})
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 4096:
                    return self.reply(413, {'error': 'JSON body must be 1-4096 bytes'})
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError('JSON object required')
                result = state.submit(data)
            except (ValueError, KeyError, TypeError, UnicodeError, AttributeError, OverflowError):
                return self.reply(400, {'error': 'Invalid request; check types, fields and encoding'})
            if isinstance(result, dict):
                return self.reply(200, result)
            if not result:
                return self.reply(403, {'error': 'Proof rejected; try again'})
            try:
                flag = flag_file.read_text(encoding='utf-8').strip()
            except OSError:
                return self.reply(500, {'error': 'Flag missing; contact the lab instructor'})
            self.reply(200, {'flag': flag})

        def log_message(self, format, *args):
            super().log_message(format, *args)
    return Handler

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5003)
    parser.add_argument("--flag", type=Path, default=HERE / "flag.txt")
    args = parser.parse_args()
    if not args.flag.is_file() or not args.flag.read_text(encoding="utf-8").strip():
        parser.error(f"Create a non-empty {args.flag} before starting")
    service = ThreadingHTTPServer((args.host, args.port), handler_for(Challenge(), args.flag))
    print(f"{CHALLENGE} listening on {args.host}:{args.port}; secrets change on restart.", flush=True)
    try:
        service.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        service.server_close()


if __name__ == "__main__":
    main()
