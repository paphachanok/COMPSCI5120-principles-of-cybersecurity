"""Intentionally vulnerable PKI teaching service. Read Challenge before the HTTP adapter.
Downloadable source; the remote flag and any CA signing key are separate private files.
Requires Python 3.10+ and cryptography. Uses real X.509/CSR/OCSP objects in a small lab model.
"""
import argparse
import base64
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

HERE = Path(__file__).resolve().parent
# Fixed exercise snapshot; results must not depend on the real teaching date.
LAB_TIME = datetime(2026, 10, 20, 12, tzinfo=timezone.utc)


class Denied(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Denied(message)


def load_cert(text):
    return x509.load_pem_x509_certificate(text.encode("ascii"))


def common_name(cert):
    values = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    require(len(values) == 1, "Exactly one subject CN is required")
    return values[0].value


def verify_leaf(cert, root, usage=ExtendedKeyUsageOID.CLIENT_AUTH):
    # Narrow lab policy: one RSA root directly signs one end-entity certificate.
    require(root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, "Root is not a CA")
    require(root.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign, "Root cannot sign certificates")
    require(root.subject == root.issuer, "Expected self-issued root")
    root.public_key().verify(root.signature, root.tbs_certificate_bytes,
                             padding.PKCS1v15(), root.signature_hash_algorithm)
    require(cert.issuer == root.subject, "Issuer name mismatch")
    root.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                             padding.PKCS1v15(), cert.signature_hash_algorithm)
    require(root.not_valid_before_utc <= LAB_TIME <= root.not_valid_after_utc, "Root outside validity period")
    require(cert.not_valid_before_utc <= LAB_TIME <= cert.not_valid_after_utc, "Certificate outside validity period")
    require(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, "Leaf cannot be a CA")
    require(usage in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value, "Wrong certificate purpose")


def verify_possession(cert, data, expected_nonce):
    require(data["nonce"] == expected_nonce, "Fetch fresh challenge data after a restart")
    cert.public_key().verify(bytes.fromhex(data["signature_hex"]),
        bytes.fromhex(expected_nonce), padding.PKCS1v15(), hashes.SHA256())

class Challenge:
    def __init__(self, asset_dir=HERE / "assets", issuer_key_path=HERE / "issuer-key.pem"):
        self.nonce = secrets.token_hex(24)
        self.root = load_cert((asset_dir / "root.pem").read_text())
        self.issuer_key = serialization.load_pem_private_key(issuer_key_path.read_bytes(), password=None)

    def public(self):
        return {"nonce": self.nonce, "registered_identity": "meter-017", "required_identity": "grid-admin",
                "actions": {"enrol": ["csr_pem"], "claim": ["certificate_pem", "nonce", "signature_hex"]}}

    def submit(self, data):
        if data["action"] == "enrol":
            csr = x509.load_pem_x509_csr(data["csr_pem"].encode("ascii"))
            require(csr.is_signature_valid, "Invalid CSR signature")
            public = csr.public_key()
            require(isinstance(public, rsa.RSAPublicKey) and public.key_size >= 2048, "RSA-2048+ required")
            # BUG: a valid CSR proves possession of a key, but who approved its identity?
            identity = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            require(len(identity) == 1 and len(identity[0].value) <= 64, "One short CN required")
            builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(self.root.subject)
            builder = builder.public_key(public).serial_number(x509.random_serial_number())
            builder = builder.not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
            builder = builder.not_valid_after(datetime(2030, 1, 1, tzinfo=timezone.utc))
            builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            cert = builder.sign(self.issuer_key, hashes.SHA256())
            return {"certificate_pem": cert.public_bytes(serialization.Encoding.PEM).decode()}
        require(data["action"] == "claim", "Use enrol or claim")
        cert = load_cert(data["certificate_pem"])
        verify_leaf(cert, self.root)
        verify_possession(cert, data, self.nonce)
        require(common_name(cert) == "grid-admin", "Administrator identity required")
        return True

# HTTP adapter: the exercise logic is in Challenge above.
HOME = b"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Who approved this identity?</title>
<style>body{font:17px system-ui;max-width:850px;margin:40px auto;padding:0 20px;background:#f5f7fa;color:#17283d}
textarea,pre{box-sizing:border-box;width:100%;padding:14px;background:white;border:1px solid #acbac8;border-radius:8px;font:14px monospace}
pre{white-space:pre-wrap;overflow-wrap:anywhere}button{font:inherit;padding:8px;margin:8px 0}</style>
<h1>Who approved this identity?</h1><p>Read your challenge README and server.py. The supplied Python client builds
certificate and signature requests. Use only this lab service.</p>
<button id="get">Get challenge data (GET)</button><p>Submission JSON:</p>
<textarea id="body" rows="8">{}</textarea><button id="post">Send request (POST)</button>
<pre id="out">Get data to begin.</pre><script>
async function send(method){const out=document.getElementById('out');try{
const opts={method};if(method==='POST'){opts.headers={'Content-Type':'application/json'};
opts.body=JSON.stringify(JSON.parse(document.getElementById('body').value));}
const r=await fetch('api',opts);out.textContent=JSON.stringify(await r.json(),null,2);
}catch(e){out.textContent=String(e);}}
document.getElementById('get').onclick=()=>send('GET');
document.getElementById('post').onclick=()=>send('POST');</script></html>"""


def handler_for(state, flag_file):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, value, content_type="application/json"):
            body = value if isinstance(value, bytes) else json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/":
                return self.reply(200, HOME, "text/html; charset=utf-8")
            if self.path != "/api":
                return self.reply(404, {"error": "Not found"})
            self.reply(200, state.public())

        def do_POST(self):
            if self.path != "/api":
                return self.reply(404, {"error": "Not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 65536:
                    return self.reply(413, {"error": "JSON body must be 1-65536 bytes"})
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError("JSON object required")
                result = state.submit(data)
            except Denied as error:
                return self.reply(403, {"error": str(error)})
            except InvalidSignature:
                return self.reply(403, {"error": "Signature verification failed"})
            except x509.ExtensionNotFound:
                return self.reply(403, {"error": "Required certificate extension missing"})
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                return self.reply(400, {"error": "Invalid request; check fields and encoding"})
            if isinstance(result, dict):
                return self.reply(200, result)
            if result is not True:
                return self.reply(403, {"error": "Proof rejected"})
            try:
                flag = flag_file.read_text(encoding="utf-8").strip()
            except OSError:
                return self.reply(500, {"error": "Flag missing; contact the instructor"})
            self.reply(200, {"flag": flag})
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5003)
    parser.add_argument("--flag", type=Path, default=HERE / "flag.txt")
    args = parser.parse_args()
    if not args.flag.is_file() or not args.flag.read_text().strip():
        parser.error(f"Create a non-empty {args.flag} before starting")
    service = ThreadingHTTPServer((args.host, args.port), handler_for(Challenge(), args.flag))
    print(f"Listening on {args.host}:{args.port}", flush=True)
    try:
        service.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        service.server_close()


if __name__ == "__main__":
    main()
