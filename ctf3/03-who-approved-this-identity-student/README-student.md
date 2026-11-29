# 3. Who approved this identity?

**Time:** 15 minutes. **Points:** 25. **Slides:** 15, 20–21, 28 and 51–58.
**Service:** https://pebble.dcs.gla.ac.uk:5003/

You are registered as `meter-017`. An automated enrolment endpoint validates the
signature on your Certificate Signing Request (CSR), then asks its CA to sign it.
Obtain a certificate that lets you claim access as `grid-admin`.

## Start

Extract this challenge ZIP into its own folder. Read `Challenge.public()` and
`Challenge.submit()` in `server.py`. Your own disposable RSA key is provided in
`assets/student-key.json`; the actual CA private key is kept on the server.

Save this baseline script beside `client.py`, then run it with your usual Python
editor or `py solution.py` in Windows Terminal:

```python
from client import enrol, claim

issued = enrol("meter-017")
print("Certificate issued:", "certificate_pem" in issued)
print(claim())
```

It should issue a normal device certificate but reject that certificate for
administrator access. `enrol()` saves the certificate as `issued.pem` beside the
client; `claim()` reads it and signs a fresh server challenge with your own key.
No extra Python packages are required on the student machine. IDLE is optional.

## Your task

Study which identity the CA copies into the issued certificate. Does anyone check
whether your registered device is allowed to request that identity? Change your
request, obtain the required certificate, then use it to retrieve the flag.

The supplied `make_csr(identity)` creates a real signed PKCS#10 CSR. Its DER/ASN.1
and RSA helpers are provided to keep the exercise short; you are not expected to
implement or modify them. Changing bytes in an existing CSR without signing it
again makes its signature invalid. `enrol(identity)` builds and signs a fresh CSR.

The two request shapes are:

```python
{"action": "enrol", "csr_pem": signed_csr_text}
{"action": "claim", "certificate_pem": issued_certificate_text,
 "nonce": server_nonce, "signature_hex": proof_of_key_possession}
```

The client helpers construct these requests. Successful enrolment alone does not
return the flag: use the issued identity in the claim stage. Successful claims read
this server's `flag.txt`; submit the result to this CTFd challenge.

**Explain:** What does a valid CSR signature prove? What separate check should a
Registration Authority perform before the CA issues the certificate?

Use only the lab service. This simplified exercise demonstrates an enrolment policy
mistake; it is not an implementation of EST, SCEP or CMP. Do not run server.py locally.
