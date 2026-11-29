# 4. Revoked, but replayed

**Time:** 15 minutes. **Points:** 25. **Slides:** 21–26 and 38 (revocation and IoT).
**Service:** https://pebble.dcs.gla.ac.uk:5004/

An operator's private key was compromised. The CA revoked the certificate, but an
IoT gateway accepts a signed status response supplied with the certificate. Can
you replay an older response to regain access?

## Start

Extract this ZIP into its own folder. The scenario supplies the compromised device's
`operator.pem` certificate and `recovered-operator-key.json` in `assets/`. It also
contains two real signed OCSP responses and a readable `status-report.json`.
No real credentials are involved. The CA private key and remote flag are absent.

Save this baseline script beside `client.py`, then run it with your usual Python
editor or `py solution.py` in Windows Terminal:

```python
from client import claim
print(claim("current-revoked.der"))
```

This should be rejected. No student-side pip packages are required. IDLE is optional.

## Your task

Read `Challenge.submit()` in `server.py` and the readable status report. Evaluate
the responses at the lab's fixed time, **20 October 2026, 12:00 UTC**, regardless of
your computer's clock. Which checks does the gateway perform? Which check is missing?

Select a different response file with `claim(status_filename)`. The helper supplies
the certificate, nonce signature and Base64-encoded response, using request fields
`certificate_pem`, `nonce`, `signature_hex` and `ocsp_b64`.

Find a request that returns the flag **without editing the signed response**.
Changing its contents invalidates its signature. This server reads its own
`flag.txt` after a successful claim; submit the returned flag to CTFd.

The fixtures use fixed `thisUpdate` and `nextUpdate` times. Their `producedAt` is
the time the teaching fixtures were generated; use the stated lab snapshot and
the status validity interval for this exercise. Do not assume a signed `GOOD`
response is valid forever.

**Explain:** Why did the current response fail while another succeeded? Which
freshness and revocation-policy checks should the relying party apply? Would a
valid digital signature alone prevent this replay?

The client proves possession of the compromised key to keep this a certificate
and revocation exercise, rather than just accepting public certificate bytes.
This is a simulated application-level status check delivered over HTTPS, not a live
OCSP server or TLS-stapling implementation. Do not run server.py locally or test
unrelated services.
