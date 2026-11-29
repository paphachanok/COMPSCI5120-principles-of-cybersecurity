import json
from urllib.request import Request, urlopen

BASE_URL = "https://pebble.dcs.gla.ac.uk:5023"
file_path = "./assets/captured-envelope.json"
# print(json.dumps(json.load(urlopen(BASE_URL + "/capture")), indent=2))

# Bug: server.py's HMAC tag covers only partial_iv and inner_b64, but the
# flag decision also checks outer_options.uri_path, which isn't signed.

# To exploit it, edit outer_options.uri_path in ./assets/captured-envelope.json to
# "/actuators/maintenance" - the exact string server.py checks for - while
# leaving inner_b64/tag/partial_iv untouched. The signature still verifies
# since uri_path isn't covered by it, so the server accepts the forged
# routing option and returns the flag.

# 1. Read the JSON file from your local folder
with open(file_path, "r", encoding="utf-8") as f:
    payload_data = json.load(f)

# 2. Convert the payload data into raw JSON bytes
json_bytes = json.dumps(payload_data).encode("utf-8")

# 3. Prepare the POST request to /replay
post_url = BASE_URL + "/relay"
req = Request(post_url, data=json_bytes)

# 4. Add the required content header
req.add_header("Content-Type", "application/json")

# 5. Send the POST request and print the server's response
print(urlopen(req).read().decode())
