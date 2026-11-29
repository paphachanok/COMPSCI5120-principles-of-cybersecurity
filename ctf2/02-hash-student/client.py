"""Open in Windows IDLE and press F5. Uses only Python's standard library.
Edit BASE_URL to match the address announced by your instructor.
Functions get() and post() can then be called from the IDLE Shell.
Do not run server.py locally: your local instance would have different secrets.
"""
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE_URL = "http://pebble.dcs.gla.ac.uk:5001"


def request(payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    req = Request(BASE_URL.rstrip("/") + "/api/hash", data=body,
                  headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=15) as response:
            return json.load(response)
    except HTTPError as error:
        return json.loads(error.read())


def get():
    return request()


def post(payload):
    return request(payload)


if __name__ == "__main__":
    print("Ready. Start with data = get(), then print(data).")
    print("No extra Python packages are required for this client.")
