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

BASE_URL = "https://pebble.dcs.gla.ac.uk:5004"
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

def claim(status_filename):
    payload = possession_payload(asset("operator.pem"), asset("recovered-operator-key.json"))
    payload["ocsp_b64"] = base64.b64encode(asset(status_filename).read_bytes()).decode()
    return post(payload)


if __name__ == "__main__":
    print("Revoked, but replayed")
    print("Use a script beside client.py: from client import get, post")
    print("Edit BASE_URL if your instructor announces another address. No pip packages needed.")
