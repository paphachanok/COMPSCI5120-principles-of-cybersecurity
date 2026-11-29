"""Windows-friendly lab client. Standard library only. IDLE is optional.
Run `py client.py` to see usage. Import get/post and the helpers in a separate solution.py.
Disposable lab keys in assets/ belong to the student/attacker, not to the real server.
"""
import base64
import hashlib
import json
from pathlib import Path
import textwrap
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE_URL = "https://pebble.dcs.gla.ac.uk:5003"
HERE = Path(__file__).resolve().parent


def asset(name):
    return HERE / "assets" / name


def get():
    with urlopen(BASE_URL.rstrip("/") + "/api", timeout=15) as response:
        return json.load(response)


def post(payload):
    request = Request(BASE_URL.rstrip("/") + "/api", data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=15) as response:
            return json.load(response)
    except HTTPError as error:
        return json.loads(error.read())


def show_json(payload):
    """Print a request ready to paste into the browser JSON console."""
    print(json.dumps(payload, indent=2))


def sign(message, key_file):
    """Lab helper: RSA PKCS#1 v1.5/SHA-256. Do not implement production RSA this way."""
    key = json.loads(Path(key_file).read_text())
    n, d = int(key["n"]), int(key["d"])
    size = (n.bit_length() + 7) // 8
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
    encoded = b"\x00\x01" + b"\xff" * (size - len(digest_info) - 3) + b"\x00" + digest_info
    return pow(int.from_bytes(encoded, "big"), d, n).to_bytes(size, "big")


def possession_payload(cert_file, key_file, data=None):
    data = get() if data is None else data
    return {"certificate_pem": Path(cert_file).read_text(), "nonce": data["nonce"],
            "signature_hex": sign(bytes.fromhex(data["nonce"]), key_file).hex()}

def der(tag, value):
    length = len(value)
    if length < 128:
        encoded_length = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded_length = bytes([128 + len(raw)]) + raw
    return bytes([tag]) + encoded_length + value


def integer(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 128:
        raw = b"\x00" + raw
    return der(2, raw)


def make_csr(identity):
    """Build and sign a real PKCS#10 CSR. ASN.1 encoding is supplied, not an exercise."""
    key_file = asset("student-key.json")
    key = json.loads(key_file.read_text())
    rsa_alg = bytes.fromhex("300d06092a864886f70d0101010500")
    signature_alg = bytes.fromhex("300d06092a864886f70d01010b0500")
    public = der(0x30, integer(int(key["n"])) + integer(int(key["e"])))
    spki = der(0x30, rsa_alg + der(3, b"\x00" + public))
    cn = der(0x30, bytes.fromhex("0603550403") + der(12, identity.encode("utf-8")))
    subject = der(0x30, der(0x31, cn))
    request_info = der(0x30, integer(0) + subject + spki + der(0xA0, b""))
    request = der(0x30, request_info + signature_alg + der(3, b"\x00" + sign(request_info, key_file)))
    body = "\n".join(textwrap.wrap(base64.b64encode(request).decode(), 64))
    return "-----BEGIN CERTIFICATE REQUEST-----\n" + body + "\n-----END CERTIFICATE REQUEST-----\n"


def enrol(identity):
    """Request a certificate; save successful issuance beside this client."""
    response = post({"action": "enrol", "csr_pem": make_csr(identity)})
    if "certificate_pem" in response:
        (HERE / "issued.pem").write_text(response["certificate_pem"])
    return response


def claim(certificate_file=None):
    cert = HERE / "issued.pem" if certificate_file is None else Path(certificate_file)
    payload = possession_payload(cert, asset("student-key.json"))
    payload["action"] = "claim"
    return post(payload)


if __name__ == "__main__":
    print("Who approved this identity?")
    print("Use a script beside client.py: from client import get, post")
    print("Edit BASE_URL if your instructor announces another address. No pip packages needed.")
