# 2. Bring your own CA

**Time:** 12 minutes. **Points:** 20. **Slides:** 10–19 (impersonation, CA and trust).
**Service:** https://pebble.dcs.gla.ac.uk:5002/

A gateway verifies certificate signatures and a proof that you own the certificate's
private key. Yet its choice of trusted CA is wrong. Use the supplied test materials
to authenticate as `grid-admin`, without changing any certificate or breaking RSA.

## Start

Extract this challenge ZIP into its own folder. Read `Challenge.submit()` in
`server.py` and inspect the files in `assets/`:

- `root.pem`: the gateway's intended trusted root.
- `student.pem`: your normal certificate from that root, for `lab-student`.
- `student-test-root.pem`: a separate testing CA that the gateway should not trust.
- `test-admin.pem`: a `grid-admin` test certificate signed by the testing CA.
- `student-key.json`: your disposable lab private key, matching both end-entity certificates.

These test credentials are supplied as part of the scenario. They are not credentials
for a real university service. The server's flag and CA signing keys are not included.

Save this baseline script beside `client.py`, then run it with your usual Python
editor or `py solution.py` in Windows Terminal:

```python
from client import claim
print(claim("student.pem", "root.pem"))
```

The normal identity should be rejected for administrator access. No student-side
package installation is required. IDLE is optional; do not run server.py locally.

## Your task

`claim(certificate_name, root_name)` fetches a server nonce, signs it with your lab
key and submits the selected certificate and root. Change the selection so the
gateway accepts an administrator identity. Find the precise line in `server.py`
where untrusted request data decides the trust anchor.

The JSON contains `certificate_pem`, `root_pem`, `nonce` and `signature_hex`.
The client supplies the long PEM strings and signature; you do not need to type them
into the browser. To inspect a request yourself:

```python
from client import asset, possession_payload, show_json
payload = possession_payload(asset("student.pem"), asset("student-key.json"))
payload["root_pem"] = asset("root.pem").read_text()
show_json(payload)
```

A successful claim makes this service read its own `flag.txt`. Submit the returned
flag to this CTFd challenge. If the service restarts, rerun your script to fetch a
fresh nonce. Do not share answers with other pairs.

**Explain:** Why does successful signature verification not by itself establish
trust? Which root should the gateway have used, and who should control that choice?

This is an application-level certificate check delivered over HTTPS, not a TLS
certificate-validation exercise.
Use only this lab service; no scanning or server shell is required.
