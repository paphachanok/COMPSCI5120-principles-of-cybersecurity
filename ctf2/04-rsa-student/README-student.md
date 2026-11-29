# A tiny RSA vault

**Windows tools:** browser and Python 3.10+ with IDLE. The Python client needs no extra packages.

1. Extract this challenge ZIP into its own folder with Windows **Extract All**.
2. Visit `http://pebble.dcs.gla.ac.uk:5003/` (instructor must confirm the address).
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

## 4. A tiny RSA vault

**Slides:** 18 and 26–30: modular arithmetic, textbook RSA, factoring and padding.

The server encrypted an integer access code using textbook RSA. The public modulus
was accidentally generated from very small primes. Factor it, recover the private
exponent and decrypt the access code.

**GET:** `/api/rsa` gives `n`, `e` and `c`. The message is an integer; there is no
text encoding or padding to reverse.

Use trial division up to `math.isqrt(n)` to find a factor `p`, then obtain `q`.
For distinct primes, `phi = (p - 1) * (q - 1)`. Python can compute a modular inverse
with `pow(e, -1, phi)` and modular exponentiation with `pow(c, d, n)`.

**Submit:** `post({"m": recovered_integer})`.

**Explain:** Why is this practical for the lab modulus? Does the same trial-division
approach scale to real RSA keys? Why does a larger modulus alone still leave textbook
RSA unsuitable for general encryption?
