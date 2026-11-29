from client import claim

# Bug: the gateway checks the OCSP response's signature, issuer and status,
# but never checks thisUpdate/nextUpdate freshness - so an old "GOOD" response
# from before the key was compromised and revoked can just be replayed.
print(claim("cached-good.der"))