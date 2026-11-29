import json
from urllib.request import Request, urlopen

BASE_URL = "https://pebble.dcs.gla.ac.uk:5043"


def evidence():
    with urlopen(BASE_URL + "/evidence") as response:
        return json.load(response)


def validate(answer):
    request = Request(
        BASE_URL + "/validate",
        data=json.dumps({"answer": answer}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request) as response:
        return json.load(response)


if __name__ == "__main__":
    print(json.dumps(evidence(), indent=2))
    # suspicious artifact path : injected build-time hook, found in the release manifest in /evidence.
    print(validate("tests/files/locale.dat:crypto_verify_hook"))
