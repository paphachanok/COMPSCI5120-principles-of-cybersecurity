# 1. Certificate detective

**Time:** 8 minutes. **Points:** 10. **Slides:** 15–19 and 21–22.
**Service:** https://pebble.dcs.gla.ac.uk:5001/

A control-room browser needs a certificate for `control.grid.example`. Five
certificates have arrived. Choose the one that satisfies every check at the lab's
fixed time, **20 October 2026, 12:00 UTC**. The real date on your computer does not
affect this exercise.

## Start

Extract this ZIP to its own folder with Windows **Extract All**. Read `server.py`;
focus on `Challenge.submit()`. Open `assets/certificate-report.json` in an editor,
or click **Get challenge data** in the browser console. You can also use a short
script saved beside `client.py`:

```python
from client import get
import json
print(json.dumps(get(), indent=2))
```

Run with your usual Python editor or Windows Terminal: `py solution.py`. IDLE is
optional. No extra packages are needed on the student computer. Do not run server.py
locally: its remote flag file is deliberately absent from your download.

## Your task

Check the **DNS Subject Alternative Name (SAN)**, validity dates and actual signer
fingerprint against the supplied trusted root. The issuer's printed name alone is
not enough. This lab's policy requires an exact DNS SAN; a matching CN without a
SAN does not count. All five candidates are real X.509 certificates in `assets/`.
The report supplies readable fields so you do not need a certificate parser.
`verified_signer_sha256` describes the signer of the certificate; it is report
metadata, not a field encoded inside an X.509 certificate.

Send the selected ID using the browser JSON box:

```json
{"certificate_id": "YOUR_CANDIDATE_ID"}
```

Or use `post({"certificate_id": chosen_id})` from the client. Candidate IDs are
`A`–`E`; submit one ID at a time. A successful proof makes the server read its
`flag.txt`. Copy the returned `GLA{...}` flag into this CTFd challenge.

**Explain:** Give one reason for rejecting each of the other four certificates.
Why is an issuer name insufficient evidence of trust?

Use only the supplied service and files. No OpenSSL commands, scanning or shell
account on pebble are required.
