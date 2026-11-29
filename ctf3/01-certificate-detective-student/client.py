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

BASE_URL = "https://pebble.dcs.gla.ac.uk:5001"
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



if __name__ == "__main__":
    print("Certificate detective")
    print("Use a script beside client.py: from client import get, post")
    print("Edit BASE_URL if your instructor announces another address. No pip packages needed.")
