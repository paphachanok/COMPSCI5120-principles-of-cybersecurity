# The administrator block

**Windows tools:** browser and Python 3.10+ with IDLE. The Python client needs no extra packages.

1. Extract this challenge ZIP into its own folder with Windows **Extract All**.
2. Visit `http://pebble.dcs.gla.ac.uk:5002/` (instructor must confirm the address).
3. Read this challenge's `server.py` in an editor. You do not need to run the server.
4. Open this folder's `client.py` in IDLE, check `BASE_URL`, save, then press F5.
5. In the IDLE Shell, run `data = get()` followed by `print(data)`.

For a longer script, save it in this challenge's folder and use `from client import get, post`.
Only use this folder's client with this challenge. GET obtains public data; POST sends
a JSON object. The browser console offers the same requests. Successful proofs make
the server read its own `flag.txt`; submit the returned `GLA{...}` flag to CTFd.
The flag file is not included in this student download.

Secrets change if this challenge's service restarts. Fetch fresh data and repeat your
work after a restart. A restart of another challenge does not affect this one.
Use only the supplied service; no shell account or scanning is required.

## 3. The administrator block

**Slides:** 8–11 and 23: ECB, encryption modes, chosen-plaintext access.

The server issues AES-ECB tokens for profiles of the form
`email=<your input>&uid=10&role=user`. You may request tokens for chosen email strings.
Create a token that decrypts to a profile with `role=admin`, without learning the AES key.

**GET:** `/api/ecb` describes the format. Inspect `encrypt_profile()` and `is_admin()`.

**Request a token:**

```python
result = post({"action": "encrypt", "email": "student@example.org"})
token = bytes.fromhex(result["token_hex"])
blocks = [token[i:i+16] for i in range(0, len(token), 16)]
```

AES blocks are 16 bytes. One byte is two hex characters. The strings `&` and `=`
are blocked in your input, so directly inserting `&role=admin` will fail. ASCII
control characters are accepted. For example, Python `"\x0b"` produces one byte
with value 11. In the browser's JSON box, use `"\u000b"` for the same character.

PKCS#7 padding appends `k` bytes, each with value `k`, where `k` is the number of
bytes needed to reach the next block boundary. A full block of padding is added
when the input is already aligned. Consider a final block containing `admin`
followed by valid padding.

**Submit:** `post({"action": "claim", "token_hex": "your forged ciphertext in hex"})`.

**Explain:** Why can an encrypted block be moved between tokens made with the same
key? Would a fresh CBC IV alone provide integrity? How would authenticated encryption
change the outcome? This is a concrete chosen-plaintext exercise, not a complete
formal IND-CPA or IND-CCA security game.
