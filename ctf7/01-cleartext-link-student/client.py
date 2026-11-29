import json
from urllib.request import Request, urlopen

BASE_URL = "https://pebble.dcs.gla.ac.uk:5041"


def evidence():
    with urlopen(BASE_URL + "/evidence") as response:
        return json.load(response)


def validate(answer):
    request = Request(
        BASE_URL + "/validate",
        data=json.dumps({"answer": answer}).encode(),
        headers={
          "Content-Type": "application/json",
      
        },
        method="POST",
    )
    with urlopen(request) as response:
        return json.load(response)


if __name__ == "__main__":
    print(json.dumps(evidence(), indent=2))
    # Credential found in cleartext in the decoded /evidence payload.
    print(validate("field-access-token:WINDMILL-7"))
