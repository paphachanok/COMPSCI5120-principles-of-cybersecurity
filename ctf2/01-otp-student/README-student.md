# A pad used twice

**Windows tools:** browser and Python 3.10+ with IDLE. The Python client needs no extra packages.

1. Extract this challenge ZIP into its own folder with Windows **Extract All**.
2. Visit `http://pebble.dcs.gla.ac.uk:5000/` (instructor must confirm the address).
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

## 1. A pad used twice

**Slides:** 5–7: XOR, one-time pads, secret-key encryption.

A developer used the same 16-byte pad to encrypt a public demonstration message and
a secret access code. Recover the access code and use it to unlock the first flag.

**GET:** `/api/otp` gives the known plaintext and two ciphertexts in hexadecimal.
Inspect `Challenge.__init__()` and `Challenge.public()` in `server.py`.

**Submit:** `post({"secret_hex": "your recovered secret in hexadecimal"})`.
The secret is arbitrary bytes, so submit its hex representation rather than decoding it as text.

Useful Python operations:

```python
raw = bytes.fromhex("00112233")
text = "hello".encode("utf-8")
print(raw.hex())
print(5 ^ 3)  # XOR two integers
```

**Explain:** Why does reusing a pad reveal relationships between messages? What changes
if the second message uses a fresh independent pad?
