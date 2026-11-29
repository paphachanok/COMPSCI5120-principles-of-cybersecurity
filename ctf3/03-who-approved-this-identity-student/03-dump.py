from client import enrol, claim

# Bug: the CA checks the CSR's signature but not who's allowed to use the
# identity in it, so we just ask for CN=grid-admin instead of meter-017.
issued = enrol("grid-admin")
print("Certificate issued:", "certificate_pem" in issued)
print(claim())