# Salt is not a shield

**Windows tools:** browser and Python 3.10+ with IDLE. The Python client needs no extra packages.

1. Extract this challenge ZIP into its own folder with Windows **Extract All**.
2. Visit `http://pebble.dcs.gla.ac.uk:5001/` (instructor must confirm the address).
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

## 2. Salt is not a shield

**Slides:** 13–15: hashes, preimage resistance, salt and password hashing.

The server uses a random salt but a fast general-purpose hash. An audit shows that
the password comes from the supplied `wordlist.txt`. Recover it with an offline
dictionary search; send only the matching candidate to the server.

**GET:** `/api/hash` gives the salt, digest and exact hashing format:
`SHA-256(UTF-8(salt + ':' + password))`.

Read the supplied wordlist without changing case or adding a newline to a password:

```python
import hashlib
from pathlib import Path
words = Path(__file__).with_name("wordlist.txt").read_text().splitlines()
example = hashlib.sha256("salt:example".encode("utf-8")).hexdigest()
```

**Submit:** `post({"password": "recovered password"})`.

**Explain:** Does this break SHA-256 preimage resistance? Why does salt prevent
precomputation but still allow guessing against a single stolen hash? Which
password-hashing functions from the slides would make guessing more expensive?
