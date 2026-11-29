import json
import urllib.request

BASE_URL = "http://pebble.dcs.gla.ac.uk:5002"
API_URL = BASE_URL.rstrip("/") + "/api/ecb"

def post(data):
    body = json.dumps(data).encode()
    req = urllib.request.Request(API_URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())

def sendEncrypt(email):
    return post({"action": "encrypt", "email": email})["token_hex"]

def sendClaim(token_hex):
    return post({"action": "claim", "token_hex": token_hex})


# --- PART 1: get a clean "admin" + padding block on its own ---

# The server always builds: "email=" + email + "&uid=10&role=user"
# "email=" is 6 bytes, so padding it out with 10 more characters fills
# block 1 to exactly 16 bytes: "email=XXXXXXXXXX". That pushes whatever
# comes after it to start fresh at the beginning of block 2.
firstblock = "X" * 10  # block 1 -> "email=XXXXXXXXXX" (exactly 16 bytes)

# Now block 2 holds exactly "admin" plus PKCS#7 padding.
# "admin" is 5 bytes, so it needs 16 - 5 = 11 padding bytes, and PKCS#7
# padding uses bytes whose VALUE equals the padding LENGTH - so use 11 bytes of chr(11).
secondblock = "admin" + (chr(11) * 11)  # block 2 -> "admin" + 11 bytes of chr(11)

# Send firstblock + secondblock as our "email". The server tacks on
# "&uid=10&role=user" afterwards, but we don't care about that part.
token1 = sendEncrypt(firstblock + secondblock)

# Each AES block is 16 bytes = 32 hex characters. So block 1 is hex
# chars [0:32] and block 2 is [32:64]. We only want block 2 - the
# encrypted "admin" + padding
adminblock = token1[32:64]


# --- PART 2: get a token where "role=" lands exactly on a block boundary ---

# This time we need an email length that makes
# "email=" + email + "&uid=10&role=" come out to an exact multiple of 16.
# "email=" (6) + "&uid=10&role=" (13) = 19 fixed bytes, so 13 filler
# characters brings the total to 32 bytes (2 blocks)
emailblock = "A" * 13

# Encrypt this email on its own. It decrypts to:
# "email=AAAAAAAAAAAAA&uid=10&role=user" + padding
token2 = sendEncrypt(emailblock)

# Keep just the first two blocks (first 64 hex chars). Those decrypt to
# exactly "email=AAAAAAAAAAAAA&uid=10&role=" with nothing left over -
# the text ends right at the block boundary, so none of "user"+padding
# leaks into what we're keeping.
two_blocks = token2[0:64]

# --- PART 3: stitch the two blocks together ---

# Glue the "...&role=" blocks to the captured "admin"+padding block.
# This is just string concatenation of ciphertext, not re-encryption.
# Since the server decrypts with ECB mode (each block independently),
# it reconstructs "email=AAAAAAAAAAAAA&uid=10&role=" + "admin" + padding,
# which unpads cleanly into a valid profile with role=admin.
forged_token = two_blocks + adminblock

# Submit the forged token to the server's "claim" action.
# is_admin() will decrypt it, see role == "admin", and return True.
ans = sendClaim(forged_token)
print(ans)